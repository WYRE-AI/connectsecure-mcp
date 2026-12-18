/**
 * Redact secrets from log lines and tool output. Never log access tokens,
 * client secrets, or Client-Auth-Token material.
 *
 * Redaction literals live only in the current request's AsyncLocalStorage.
 * They are never copied into a process-global set, so one tenant cannot
 * hide another tenant's tool output or log lines. Short or generic values
 * are ignored because substring redaction of those would erase ordinary text.
 */
import { AsyncLocalStorage } from 'node:async_hooks';

const SECRET_KEY = /pass(word|wd)?|secret|token|authorization|api[_-]?key|client[_-]?secret|client-auth-token|bearer/i;
const BEARER = /\bBearer\s+[A-Za-z0-9\-._~+/]+=*/gi;

/** Minimum length before a literal is specific enough to redact by substring. */
export const MIN_REDACTION_LITERAL_LENGTH = 12;

const GENERIC_LITERALS = new Set([
  'access_token',
  'access-token',
  'authorization',
  'client_secret',
  'client-secret',
  'changeme1234',
  'password1234',
  'undefined',
  'nullnullnull',
  'connectsecure',
]);

const requestLiterals = new AsyncLocalStorage<Set<string>>();

function normalizeLiteral(value: string | undefined): string | undefined {
  const trimmed = value?.trim();
  if (!trimmed || trimmed.length < MIN_REDACTION_LITERAL_LENGTH) return undefined;
  if (GENERIC_LITERALS.has(trimmed.toLowerCase())) return undefined;
  if (new Set(trimmed).size < 4) return undefined;
  return trimmed;
}

/** Register a literal for the current request only. No-op outside a request scope. */
export function rememberRequestSecret(value: string | undefined): void {
  const trimmed = normalizeLiteral(value);
  if (!trimmed) return;
  requestLiterals.getStore()?.add(trimmed);
}

/** True when a request-scoped secret set is active. */
export function hasRequestSecrets(): boolean {
  return requestLiterals.getStore() !== undefined;
}

/** Run `fn` with a fresh request-scoped secret set. Nested calls reuse the active set. */
export function withRequestSecrets<T>(fn: () => T): T {
  if (requestLiterals.getStore()) return fn();
  return requestLiterals.run(new Set<string>(), fn);
}

/** Test-only. */
export function clearSecretLiterals(): void {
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
  for (const lit of requestLiterals.getStore() ?? []) values.add(lit);
  for (const lit of extras) {
    const trimmed = normalizeLiteral(lit);
    if (trimmed) values.add(trimmed);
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
