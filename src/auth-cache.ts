import { createHash } from 'node:crypto';
import { AUTH_CACHE_MAX_ENTRIES, AUTH_CACHE_TTL_MS } from './config.js';
import { forgetCachedToken, rememberCachedToken } from './redact.js';
import type { AuthSession, ConnectSecureCredentials } from './types.js';

interface CacheEntry extends AuthSession {
  key: string;
}

const cache = new Map<string, CacheEntry>();

const sweepTimer = setInterval(() => {
  evictExpired(Date.now());
}, 60_000);
sweepTimer.unref();

export function credentialsCacheKey(creds: ConnectSecureCredentials): string {
  return createHash('sha256')
    .update([creds.podUrl, creds.tenantName, creds.clientId, creds.clientSecret].join('\0'))
    .digest('hex');
}

function dropEntry(key: string): void {
  const entry = cache.get(key);
  if (!entry) return;
  cache.delete(key);
  forgetCachedToken(entry.accessToken);
}

function evictExpired(now: number): void {
  for (const [key, entry] of cache) {
    if (entry.expiresAt <= now) dropEntry(key);
  }
}

function evictOverflow(): void {
  while (cache.size > AUTH_CACHE_MAX_ENTRIES) {
    let oldestKey: string | undefined;
    let oldestExpiry = Infinity;
    for (const [key, entry] of cache) {
      if (entry.expiresAt < oldestExpiry) {
        oldestExpiry = entry.expiresAt;
        oldestKey = key;
      }
    }
    if (!oldestKey) break;
    dropEntry(oldestKey);
  }
}

export function getCachedSession(creds: ConnectSecureCredentials, now = Date.now()): AuthSession | undefined {
  evictExpired(now);
  const key = credentialsCacheKey(creds);
  const entry = cache.get(key);
  if (!entry) return undefined;
  if (entry.expiresAt <= now) {
    dropEntry(key);
    return undefined;
  }
  return { accessToken: entry.accessToken, userId: entry.userId, expiresAt: entry.expiresAt };
}

export function putCachedSession(
  creds: ConnectSecureCredentials,
  session: Omit<AuthSession, 'expiresAt'> & { expiresAt?: number },
  now = Date.now(),
): AuthSession {
  evictExpired(now);
  const key = credentialsCacheKey(creds);
  const previous = cache.get(key);
  if (previous) forgetCachedToken(previous.accessToken);
  const stored: CacheEntry = {
    key,
    accessToken: session.accessToken,
    userId: session.userId,
    expiresAt: session.expiresAt ?? now + AUTH_CACHE_TTL_MS,
  };
  cache.set(key, stored);
  rememberCachedToken(stored.accessToken);
  evictOverflow();
  return { accessToken: stored.accessToken, userId: stored.userId, expiresAt: stored.expiresAt };
}

/** Drop the cached session only when it is still the one that was rejected. */
export function invalidateCachedSessionIfCurrent(creds: ConnectSecureCredentials, accessToken: string): boolean {
  const key = credentialsCacheKey(creds);
  const entry = cache.get(key);
  if (!entry || entry.accessToken !== accessToken) return false;
  dropEntry(key);
  return true;
}

export function invalidateCachedSession(creds: ConnectSecureCredentials): void {
  dropEntry(credentialsCacheKey(creds));
}

/** Test-only. */
export function clearAuthCache(): void {
  for (const key of [...cache.keys()]) dropEntry(key);
}

/** Test-only. */
export function authCacheSize(): number {
  return cache.size;
}
