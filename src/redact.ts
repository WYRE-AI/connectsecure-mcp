/**
 * Redact secrets from log lines and tool output. Never log access tokens,
 * client secrets, or Client-Auth-Token material.
 *
 * Gateway request secrets are scoped to the request that supplied them.
 * Environment-configured secrets stay available for the process lifetime.
 * Cached access tokens are redactable in process logs, but they are not
 * applied to another request's tool output.
 */
import { AsyncLocalStorage } from 'node:async_hooks';

const SECRET_KEY = /pass(word|wd)?|secret|token|authorization|api[_-]?key|client[_-]?secret|client-auth-token|bearer/i;
const BEARER = /\bBearer\s+[A-Za-z0-9\-._~+/]+=*/gi;

const processLiterals = new Set<string>();
const cachedTokenCounts = new Map<string, number>();
const requestLiterals = new AsyncLocalStorage<Set<string>>();

function normalizeLiteral(value: string | undefined): string | undefined {
  const trimmed = value?.trim();
  if (!trimmed || trimmed.length < 8) return undefined;
  return trimmed;
}

/** Register a process-lifetime literal (env-mode client secret). */
export function rememberProcessSecret(value: string | undefined): void {
  const trimmed = normalizeLiteral(value);
  if (trimmed) processLiterals.add(trimmed);
}

/** Register a literal for the current request only. No-op outside a request scope. */
export function rememberRequestSecret(value: string | undefined): void {
  const trimmed = normalizeLiteral(value);
  if (!trimmed) return;
  requestLiterals.getStore()?.add(trimmed);
}

/** Keep a cached session token redactable for as long as the cache holds it. */
export function rememberCachedToken(value: string | undefined): void {
  const trimmed = normalizeLiteral(value);
  if (!trimmed) return;
  cachedTokenCounts.set(trimmed, (cachedTokenCounts.get(trimmed) ?? 0) + 1);
}

/** Drop one cache reference to a token. */
export function forgetCachedToken(value: string | undefined): void {
  const trimmed = normalizeLiteral(value);
  if (!trimmed) return;
  const next = (cachedTokenCounts.get(trimmed) ?? 0) - 1;
  if (next <= 0) cachedTokenCounts.delete(trimmed);
  else cachedTokenCounts.set(trimmed, next);
}

/** Run `fn` with a fresh request-scoped secret set. */
export function withRequestSecrets<T>(fn: () => T): T {
  return requestLiterals.run(new Set<string>(), fn);
}

/** Test-only. */
export function clearSecretLiterals(): void {
  processLiterals.clear();
  cachedTokenCounts.clear();
  requestLiterals.getStore()?.clear();
}

function isWordChar(ch: string): boolean {
  return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch === '_';
}

function isJwtChar(ch: string): boolean {
  return isWordChar(ch) || ch === '-';
}

function isWordBoundary(input: string, index: number): boolean {
  const before = index > 0 ? isWordChar(input[index - 1]!) : false;
  const after = index < input.length ? isWordChar(input[index]!) : false;
  return before !== after;
}

/**
 * Linear JWT scan. Each character is visited a constant number of times;
 * a failed candidate advances past the bytes it already consumed.
 */
export function redactJwts(input: string): string {
  let out = '';
  let i = 0;
  while (i < input.length) {
    if (input.startsWith('eyJ', i) && isWordBoundary(input, i)) {
      let j = i + 3;
      const firstStart = j;
      while (j < input.length && isJwtChar(input[j]!)) j += 1;
      if (j > firstStart && input[j] === '.') {
        j += 1;
        const secondStart = j;
        while (j < input.length && isJwtChar(input[j]!)) j += 1;
        if (j > secondStart && input[j] === '.') {
          j += 1;
          const thirdStart = j;
          while (j < input.length && isJwtChar(input[j]!)) j += 1;
          if (j > thirdStart && (j === input.length || !isWordChar(input[j]!))) {
            out += '[REDACTED_JWT]';
            i = j;
            continue;
          }
        }
      }
    }
    out += input[i];
    i += 1;
  }
  return out;
}

function activeLiterals(extras: Array<string | undefined>): string[] {
  const values = new Set<string>();
  for (const lit of processLiterals) values.add(lit);
  // Outside a request, cached tokens stay redactable so a late log line
  // cannot print a still-cached session. Inside a request, only that
  // request's secrets apply, so one pod cannot censor another tenant.
  if (!requestLiterals.getStore()) {
    for (const lit of cachedTokenCounts.keys()) values.add(lit);
  }
  for (const lit of requestLiterals.getStore() ?? []) values.add(lit);
  for (const lit of extras) {
    const trimmed = lit?.trim();
    if (trimmed && trimmed.length >= 4) values.add(trimmed);
  }
  return [...values].sort((a, b) => b.length - a.length);
}

export function redactText(input: string, extras: Array<string | undefined> = []): string {
  let out = input;
  out = out.replace(BEARER, 'Bearer [REDACTED]');
  out = redactJwts(out);
  for (const lit of activeLiterals(extras)) {
    out = out.split(lit).join('[REDACTED]');
  }
  return out;
}

function redactString(value: string): string {
  return redactText(value);
}

export function redactUnknown(value: unknown, maxChars = 80_000): string {
  const seen = new WeakSet<object>();
  const walk = (v: unknown): unknown => {
    if (typeof v === 'string') return redactString(v);
    if (v === null || typeof v !== 'object') return v;
    if (seen.has(v as object)) return '[Circular]';
    seen.add(v as object);
    if (Array.isArray(v)) return v.map(walk);
    const out: Record<string, unknown> = {};
    for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
      if (SECRET_KEY.test(k)) {
        out[k] = '[REDACTED]';
      } else {
        out[k] = walk(val);
      }
    }
    return out;
  };
  let text: string;
  try {
    const walked = walk(value);
    text = typeof walked === 'string' ? walked : (JSON.stringify(walked, null, 2) ?? String(value));
  } catch {
    text = redactText(String(value));
  }
  const redacted = redactText(text);
  if (redacted.length > maxChars) {
    return `${redacted.slice(0, maxChars)}\n…[truncated ${redacted.length - maxChars} chars]`;
  }
  return redacted;
}
