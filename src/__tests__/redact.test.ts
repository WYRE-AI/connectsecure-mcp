import { afterEach, describe, expect, it } from 'vitest';
import {
  clearSecretLiterals,
  redactJwts,
  redactText,
  redactUnknown,
  rememberRequestSecret,
  withRequestSecrets,
} from '../redact.js';

afterEach(() => {
  clearSecretLiterals();
});

describe('redactUnknown', () => {
  it('redacts a registered secret before JSON escaping', () => {
    withRequestSecrets(() => {
      rememberRequestSecret('sec"ret\\value');
      const text = redactUnknown({ note: 'prefix sec"ret\\value suffix' });
      expect(text).not.toContain('sec"ret');
      expect(text).toContain('[REDACTED]');
    });
  });

  it('redacts before truncating an oversized payload', () => {
    const secret = 'super-secret-token-value';
    withRequestSecrets(() => {
      rememberRequestSecret(secret);
      // Prefix short enough that the raw secret crosses the 50-char cutoff; the
      // full [REDACTED] marker must still appear (truncation-before-redact would fail).
      const text = redactUnknown({ blob: `${'a'.repeat(20)}${secret}${'b'.repeat(40)}` }, 50);
      expect(text).not.toContain(secret);
      expect(text).toContain('[REDACTED]');
      expect(text).toContain('truncated');
    });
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

  it('does not apply request A literals to request B output', () => {
    const shared = 'tenant-a-secret-9f3a and tenant-b-secret-1c8e';
    const fromA = withRequestSecrets(() => {
      rememberRequestSecret('tenant-a-secret-9f3a');
      return redactUnknown({ note: shared });
    });
    const fromB = withRequestSecrets(() => {
      rememberRequestSecret('tenant-b-secret-1c8e');
      return redactUnknown({ note: shared });
    });
    expect(fromA).not.toContain('tenant-a-secret-9f3a');
    expect(fromA).toContain('tenant-b-secret-1c8e');
    expect(fromB).toContain('tenant-a-secret-9f3a');
    expect(fromB).not.toContain('tenant-b-secret-1c8e');
  });

  it('skips literals that are too short or too generic to redact safely', () => {
    withRequestSecrets(() => {
      rememberRequestSecret('short-token');
      rememberRequestSecret('access_token');
      rememberRequestSecret('aaaaaaaaaaaa');
      expect(redactText('short-token access_token aaaaaaaaaaaa')).toBe(
        'short-token access_token aaaaaaaaaaaa',
      );
    });
  });
});

describe('redactJwts', () => {
  it('redacts a JWT and leaves surrounding text', () => {
    const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature';
    expect(redactJwts(`token ${jwt} end`)).toBe('token [REDACTED_JWT] end');
  });
});
