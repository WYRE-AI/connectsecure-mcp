import { afterEach, describe, expect, it } from 'vitest';
import {
  authCacheSize,
  clearAuthCache,
  getCachedSession,
  invalidateCachedSessionIfCurrent,
  putCachedSession,
} from '../auth-cache.js';
import { AUTH_CACHE_MAX_ENTRIES } from '../config.js';
import { clearSecretLiterals, redactText } from '../redact.js';
import { CREDS } from './helpers.js';

afterEach(() => {
  clearAuthCache();
  clearSecretLiterals();
});

describe('auth cache', () => {
  it('does not drop a newer token when an older token is invalidated', () => {
    putCachedSession(CREDS, { accessToken: 'old-access-token', userId: 'u1' });
    putCachedSession(CREDS, { accessToken: 'new-access-token', userId: 'u1' });
    expect(invalidateCachedSessionIfCurrent(CREDS, 'old-access-token')).toBe(false);
    expect(getCachedSession(CREDS)?.accessToken).toBe('new-access-token');
  });

  it('evicts expired sessions without a later lookup of that key', () => {
    const now = Date.now();
    putCachedSession(CREDS, { accessToken: 'expired-access-token', userId: 'u1', expiresAt: now - 1 }, now - 10);
    expect(getCachedSession(CREDS, now)).toBeUndefined();
    expect(authCacheSize()).toBe(0);
    expect(redactText('expired-access-token')).toBe('expired-access-token');
  });

  it('caps the number of cached sessions', () => {
    for (let i = 0; i < AUTH_CACHE_MAX_ENTRIES + 3; i += 1) {
      putCachedSession(
        { ...CREDS, clientId: `client-${i}` },
        { accessToken: `access-token-${i}-xxxx`, userId: 'u1', expiresAt: Date.now() + 60_000 + i },
      );
    }
    expect(authCacheSize()).toBe(AUTH_CACHE_MAX_ENTRIES);
  });
});
