/**
 * ConnectSecure API client.
 *
 * Gateway mode injects X-ConnectSecure-* headers; the sidecar mints a short-lived
 * token via POST /w/authorize, caches {access_token, user_id} under a hash of the
 * four credential fields (TTL < 2h), and sends Authorization + X-USER-ID upstream.
 * The customer pod URL is re-validated and DNS-pinned on every outbound call;
 * redirects are refused. Tokens, secrets, and Client-Auth-Token are never logged.
 */
import { AsyncLocalStorage } from 'node:async_hooks';
import type { Dispatcher } from 'undici';
import {
  credentialsCacheKey,
  getCachedSession,
  invalidateCachedSessionIfCurrent,
  putCachedSession,
} from './auth-cache.js';
import { isGatewayMode, MAX_UPSTREAM_BYTES, REQUEST_TIMEOUT_MS } from './config.js';
import { pinPodUrl, rejectIfRedirect } from './pod-url.js';
import { rememberProcessSecret, rememberRequestSecret, withRequestSecrets } from './redact.js';
import {
  ConnectSecureApiError,
  ConnectSecureAuthError,
  CredentialError,
  PodUrlError,
  type ConnectSecureCredentials,
} from './types.js';
import { VERSION } from './version.js';

const credentialStore = new AsyncLocalStorage<ConnectSecureCredentials>();

export const POD_URL_HEADER = 'x-connectsecure-pod-url';
export const TENANT_NAME_HEADER = 'x-connectsecure-tenant-name';
export const CLIENT_ID_HEADER = 'x-connectsecure-client-id';
export const CLIENT_SECRET_HEADER = 'x-connectsecure-client-secret';

export function runWithCredentials<T>(creds: ConnectSecureCredentials, fn: () => T): T {
  return withRequestSecrets(() => {
    rememberRequestSecret(creds.clientSecret);
    return credentialStore.run(creds, fn);
  });
}

export function resolveCredentials(): ConnectSecureCredentials {
  const scoped = credentialStore.getStore();
  if (scoped) return scoped;
  if (isGatewayMode()) {
    throw new CredentialError(
      'No ConnectSecure credentials on this request. Gateway mode requires the X-ConnectSecure-* headers.',
    );
  }
  const podUrl = process.env.CONNECTSECURE_POD_URL?.trim();
  const tenantName = process.env.CONNECTSECURE_TENANT_NAME?.trim();
  const clientId = process.env.CONNECTSECURE_CLIENT_ID?.trim();
  const clientSecret = process.env.CONNECTSECURE_CLIENT_SECRET?.trim();
  if (!podUrl || !tenantName || !clientId || !clientSecret) {
    throw new CredentialError(
      'Missing ConnectSecure credentials. Set CONNECTSECURE_POD_URL, CONNECTSECURE_TENANT_NAME, CONNECTSECURE_CLIENT_ID, and CONNECTSECURE_CLIENT_SECRET.',
    );
  }
  rememberProcessSecret(clientSecret);
  return { podUrl, tenantName, clientId, clientSecret };
}

export function buildClientAuthToken(tenantName: string, clientId: string, clientSecret: string): string {
  return Buffer.from(`${tenantName}+${clientId}:${clientSecret}`, 'utf8').toString('base64');
}

export interface ApiRequest {
  method: 'GET' | 'POST' | 'DELETE' | 'PATCH';
  /** Path beginning with /r/, /w/, or /d/. */
  path: string;
  query?: Record<string, string | number | undefined>;
  body?: unknown;
}

type PinnableInit = RequestInit & { dispatcher?: Dispatcher };

async function authorize(creds: ConnectSecureCredentials, origin: string, dispatcher: Dispatcher): Promise<{ accessToken: string; userId: string }> {
  const url = new URL('/w/authorize', `${origin}/`);
  const init: PinnableInit = {
    method: 'POST',
    headers: {
      'Client-Auth-Token': buildClientAuthToken(creds.tenantName, creds.clientId, creds.clientSecret),
      Accept: 'application/json',
      'User-Agent': `connectsecure-mcp/${VERSION}`,
    },
    redirect: 'manual',
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    dispatcher,
  };

  let res: Response;
  try {
    res = await fetch(url, init);
  } catch (err) {
    if (err instanceof PodUrlError) throw err;
    throw new ConnectSecureApiError('Could not reach ConnectSecure to authorize.');
  }

  rejectIfRedirect(res, 'Authorize');
  if (!res.ok) {
    await res.body?.cancel().catch(() => undefined);
    if (res.status === 401 || res.status === 403) {
      throw new ConnectSecureAuthError(
        `ConnectSecure rejected the API credentials (authorize failed, HTTP ${res.status}).`,
        res.status,
      );
    }
    throw new ConnectSecureApiError(`ConnectSecure authorize failed (HTTP ${res.status}).`, res.status);
  }
  const text = await readBoundedText(res);

  let parsed: unknown;
  try {
    parsed = text ? JSON.parse(text) : null;
  } catch {
    throw new ConnectSecureApiError('ConnectSecure authorize returned a non-JSON body.');
  }
  const data = (parsed as { data?: { access_token?: unknown; user_id?: unknown } } | null)?.data;
  const accessToken = typeof data?.access_token === 'string' ? data.access_token : '';
  const userId = typeof data?.user_id === 'string' || typeof data?.user_id === 'number' ? String(data.user_id) : '';
  if (!accessToken || !userId) {
    throw new ConnectSecureApiError('ConnectSecure authorize response was missing access_token or user_id.');
  }
  rememberRequestSecret(accessToken);
  return { accessToken, userId };
}

const inflightAuthorize = new Map<string, Promise<{ accessToken: string; userId: string; expiresAt: number }>>();

async function sessionFor(creds: ConnectSecureCredentials, origin: string, dispatcher: Dispatcher, force = false) {
  if (!force) {
    const cached = getCachedSession(creds);
    if (cached) {
      rememberRequestSecret(cached.accessToken);
      return cached;
    }
  }
  const key = credentialsCacheKey(creds);
  const pending = inflightAuthorize.get(key);
  if (pending) {
    const shared = await pending;
    rememberRequestSecret(shared.accessToken);
    return shared;
  }
  const operation = (async () => {
    const minted = await authorize(creds, origin, dispatcher);
    return putCachedSession(creds, minted);
  })();
  inflightAuthorize.set(key, operation);
  try {
    return await operation;
  } finally {
    if (inflightAuthorize.get(key) === operation) inflightAuthorize.delete(key);
  }
}

function buildUrl(origin: string, path: string, query?: ApiRequest['query']): URL {
  if (!path.startsWith('/')) throw new ConnectSecureApiError('Refusing to call a non-absolute API path.');
  if (path.includes('://') || path.includes('\\')) throw new ConnectSecureApiError('Refusing to call an unsafe API path.');
  const url = new URL(path, `${origin}/`);
  if (url.origin !== origin) throw new ConnectSecureApiError('Refusing to call a path outside the pinned pod origin.');
  if (query) {
    for (const [key, value] of Object.entries(query)) {
      if (value === undefined || value === '') continue;
      url.searchParams.set(key, String(value));
    }
  }
  return url;
}

async function readBoundedText(res: Response, maxBytes = MAX_UPSTREAM_BYTES): Promise<string> {
  const declared = Number.parseInt(res.headers.get('content-length') ?? '', 10);
  if (Number.isFinite(declared) && declared > maxBytes) {
    await res.body?.cancel().catch(() => undefined);
    throw new ConnectSecureApiError(`ConnectSecure response exceeded ${maxBytes} bytes; narrow the query.`);
  }
  if (!res.body) return '';
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > maxBytes) {
      await reader.cancel().catch(() => undefined);
      throw new ConnectSecureApiError(`ConnectSecure response exceeded ${maxBytes} bytes; narrow the query.`);
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function sendOnce(
  creds: ConnectSecureCredentials,
  req: ApiRequest,
  accessToken: string,
  userId: string,
  origin: string,
  dispatcher: Dispatcher,
): Promise<Response> {
  const url = buildUrl(origin, req.path, req.query);
  const headers: Record<string, string> = {
    Authorization: `Bearer ${accessToken}`,
    'X-USER-ID': userId,
    Accept: 'application/json',
    'User-Agent': `connectsecure-mcp/${VERSION}`,
  };
  let body: string | undefined;
  if (req.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(req.body);
  }
  const init: PinnableInit = {
    method: req.method,
    headers,
    body,
    redirect: 'manual',
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    dispatcher,
  };
  return fetch(url, init);
}

export async function connectSecureRequest(req: ApiRequest, creds: ConnectSecureCredentials = resolveCredentials()): Promise<unknown> {
  const { origin, pinned } = await pinPodUrl(creds.podUrl);
  const dispatcher = pinned.dispatcher;
  try {
    let session = await sessionFor(creds, origin, dispatcher, false);
    let res = await sendOnce(creds, req, session.accessToken, session.userId, origin, dispatcher);
    rejectIfRedirect(res, 'ConnectSecure API');

    if (res.status === 401) {
      await res.body?.cancel().catch(() => undefined);
      invalidateCachedSessionIfCurrent(creds, session.accessToken);
      const replacement = getCachedSession(creds);
      if (replacement && replacement.accessToken !== session.accessToken) {
        session = replacement;
        rememberRequestSecret(session.accessToken);
      } else {
        session = await sessionFor(creds, origin, dispatcher, true);
      }
      res = await sendOnce(creds, req, session.accessToken, session.userId, origin, dispatcher);
      rejectIfRedirect(res, 'ConnectSecure API');
      if (res.status === 401) {
        invalidateCachedSessionIfCurrent(creds, session.accessToken);
      }
    }

    if (!res.ok) {
      await res.body?.cancel().catch(() => undefined);
      if (res.status === 401 || res.status === 403) {
        throw new ConnectSecureAuthError(
          `ConnectSecure rejected the request credentials or permissions (HTTP ${res.status}).`,
          res.status,
        );
      }
      throw new ConnectSecureApiError(`ConnectSecure API error (HTTP ${res.status}).`, res.status);
    }
    const text = await readBoundedText(res);
    if (!text) return null;
    try {
      return JSON.parse(text) as unknown;
    } catch {
      throw new ConnectSecureApiError(`ConnectSecure API returned a non-JSON body for ${req.method} ${req.path}.`, res.status);
    }
  } finally {
    await dispatcher.destroy().catch(() => undefined);
  }
}

export async function connectSecureGet(path: string, query?: ApiRequest['query']): Promise<unknown> {
  return connectSecureRequest({ method: 'GET', path, query });
}

export async function connectSecurePost(path: string, body?: unknown, query?: ApiRequest['query']): Promise<unknown> {
  return connectSecureRequest({ method: 'POST', path, query, body: body ?? {} });
}

export async function connectSecureDelete(path: string, query?: ApiRequest['query']): Promise<unknown> {
  return connectSecureRequest({ method: 'DELETE', path, query });
}
