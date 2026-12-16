import { createHash } from 'node:crypto';
import { AUTH_CACHE_TTL_MS } from './config.js';
import type { AuthSession, ConnectSecureCredentials } from './types.js';

interface CacheEntry extends AuthSession {
  key: string;
}

const cache = new Map<string, CacheEntry>();

export function credentialsCacheKey(creds: ConnectSecureCredentials): string {
  return createHash('sha256')
    .update([creds.podUrl, creds.tenantName, creds.clientId, creds.clientSecret].join('\0'))
    .digest('hex');
}

export function getCachedSession(creds: ConnectSecureCredentials, now = Date.now()): AuthSession | undefined {
  const key = credentialsCacheKey(creds);
  const entry = cache.get(key);
  if (!entry) return undefined;
  if (entry.expiresAt <= now) {
    cache.delete(key);
    return undefined;
  }
  return { accessToken: entry.accessToken, userId: entry.userId, expiresAt: entry.expiresAt };
}

export function putCachedSession(
  creds: ConnectSecureCredentials,
  session: Omit<AuthSession, 'expiresAt'> & { expiresAt?: number },
  now = Date.now(),
): AuthSession {
  const key = credentialsCacheKey(creds);
  const stored: CacheEntry = {
    key,
    accessToken: session.accessToken,
    userId: session.userId,
    expiresAt: session.expiresAt ?? now + AUTH_CACHE_TTL_MS,
  };
  cache.set(key, stored);
  return { accessToken: stored.accessToken, userId: stored.userId, expiresAt: stored.expiresAt };
}

export function invalidateCachedSession(creds: ConnectSecureCredentials): void {
  cache.delete(credentialsCacheKey(creds));
}

/** Test-only. */
export function clearAuthCache(): void {
  cache.clear();
}
