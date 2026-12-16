/**
 * Redact secrets from log lines and tool output. Never log access tokens,
 * client secrets, or Client-Auth-Token material.
 */

const SECRET_KEY = /pass(word|wd)?|secret|token|authorization|api[_-]?key|client[_-]?secret|client-auth-token|bearer/i;
const BEARER = /\bBearer\s+[A-Za-z0-9\-._~+/]+=*/gi;
const JWT = /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g;

const extraLiterals = new Set<string>();

/** Register a literal that must never appear in logs (e.g. the current request's client secret). */
export function rememberSecretLiteral(value: string | undefined): void {
  const trimmed = value?.trim();
  if (trimmed && trimmed.length >= 8) extraLiterals.add(trimmed);
}

/** Test-only. */
export function clearSecretLiterals(): void {
  extraLiterals.clear();
}

export function redactText(input: string, extras: Array<string | undefined> = []): string {
  let out = input;
  out = out.replace(BEARER, 'Bearer [REDACTED]');
  out = out.replace(JWT, '[REDACTED_JWT]');
  for (const lit of [...extraLiterals, ...extras]) {
    if (!lit || lit.length < 4) continue;
    out = out.split(lit).join('[REDACTED]');
  }
  return out;
}

export function redactUnknown(value: unknown, maxChars = 80_000): string {
  const seen = new WeakSet<object>();
  const walk = (v: unknown): unknown => {
    if (v === null || typeof v !== 'object') return v;
    if (seen.has(v as object)) return '[Circular]';
    seen.add(v as object);
    if (Array.isArray(v)) return v.map(walk);
    const out: Record<string, unknown> = {};
    for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
      if (SECRET_KEY.test(k)) {
        out[k] = '[REDACTED]';
      } else if (typeof val === 'string' && (BEARER.test(val) || JWT.test(val))) {
        BEARER.lastIndex = 0;
        JWT.lastIndex = 0;
        out[k] = redactText(val);
      } else {
        out[k] = walk(val);
      }
    }
    return out;
  };
  let text: string;
  try {
    text = JSON.stringify(walk(value), null, 2) ?? String(value);
  } catch {
    text = String(value);
  }
  if (text.length > maxChars) {
    return `${text.slice(0, maxChars)}\n…[truncated ${text.length - maxChars} chars]`;
  }
  return redactText(text);
}
