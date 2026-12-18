import { afterEach, describe, expect, it } from 'vitest';
import {
  clearSecretLiterals,
  redactJwts,
  redactText,
  redactUnknown,
  rememberCachedToken,
  rememberProcessSecret,
  rememberRequestSecret,
  withRequestSecrets,
  forgetCachedToken,
} from '../redact.js';

afterEach(() => {
  clearSecretLiterals();
});

describe('redactUnknown', () => {
  it('redacts a registered secret before JSON escaping', () => {
    rememberProcessSecret('sec"ret\\value');
    const text = redactUnknown({ note: 'prefix sec"ret\\value suffix' });
    expect(text).not.toContain('sec"ret');
    expect(text).toContain('[REDACTED]');
  });

  it('redacts before truncating an oversized payload', () => {
    const secret = 'super-secret-token-value';
    rememberProcessSecret(secret);
    // Prefix short enough that the raw secret crosses the 50-char cutoff; the
    // full [REDACTED] marker must still appear (truncation-before-redact would fail).
    const text = redactUnknown({ blob: `${'a'.repeat(20)}${secret}${'b'.repeat(40)}` }, 50);
    expect(text).not.toContain(secret);
    expect(text).toContain('[REDACTED]');
    expect(text).toContain('truncated');
  });
});

describe('secret scopes', () => {
  it('does not apply a request secret after the request ends', () => {
    withRequestSecrets(() => {
      rememberRequestSecret('gateway-secret-aaaa');
      expect(redactText('gateway-secret-aaaa')).toBe('[REDACTED]');
    });
    expect(redactText('gateway-secret-aaaa')).toBe('gateway-secret-aaaa');
  });

  it('keeps a cached token redactable until the cache drops it', () => {
    rememberCachedToken('cached-access-token');
    expect(redactText('cached-access-token')).toBe('[REDACTED]');
    forgetCachedToken('cached-access-token');
    expect(redactText('cached-access-token')).toBe('cached-access-token');
  });

  it('does not let one cached token redact another request output', () => {
    rememberCachedToken('other-tenant-token');
    withRequestSecrets(() => {
      rememberRequestSecret('this-tenant-token');
      const text = redactUnknown({ note: 'other-tenant-token and this-tenant-token' });
      expect(text).toContain('other-tenant-token');
      expect(text).not.toContain('this-tenant-token');
      expect(text).toContain('[REDACTED]');
    });
    expect(redactText('other-tenant-token')).toBe('[REDACTED]');
  });
});

describe('redactJwts', () => {
  it('redacts a JWT and leaves surrounding text', () => {
    const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature';
    expect(redactJwts(`token ${jwt} end`)).toBe('token [REDACTED_JWT] end');
  });
});
