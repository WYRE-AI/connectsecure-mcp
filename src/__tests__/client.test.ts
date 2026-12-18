import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as dns from 'node:dns';
import { clearAuthCache } from '../auth-cache.js';
import {
  buildClientAuthToken,
  connectSecureGet,
  connectSecureRequest,
  runWithCredentials,
} from '../client.js';
import { clearSecretLiterals } from '../redact.js';
import { authorizeOk, CREDS, FAKE_ACCESS_TOKEN, FAKE_POD, FAKE_USER_ID, jsonResponse, mockUpstream } from './helpers.js';

beforeEach(() => {
  clearAuthCache();
  clearSecretLiterals();
  vi.spyOn(dns.promises, 'resolve4').mockResolvedValue(['8.8.8.8']);
  vi.spyOn(dns.promises, 'resolve6').mockRejectedValue(Object.assign(new Error('ENODATA'), { code: 'ENODATA' }));
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  clearAuthCache();
});

describe('buildClientAuthToken', () => {
  it('uses tenant+client_id:client_secret UTF-8 base64', () => {
    const token = buildClientAuthToken('Tenant', 'cid', 'csec');
    expect(Buffer.from(token, 'base64').toString('utf8')).toBe('Tenant+cid:csec');
  });
});

describe('connectSecureRequest', () => {
  it('authorizes, caches, and sends Bearer + X-USER-ID', async () => {
    const { calls } = mockUpstream([
      authorizeOk(),
      (call) => {
        if (call.method === 'GET' && call.url.pathname === '/r/company/companies') {
          return jsonResponse({ data: [{ id: 1 }] });
        }
        return undefined;
      },
    ]);

    await runWithCredentials(CREDS, () => connectSecureGet('/r/company/companies', { limit: 1 }));

    expect(calls[0].method).toBe('POST');
    expect(calls[0].url.href).toBe(`${FAKE_POD}/w/authorize`);
    expect(calls[0].redirect).toBe('manual');
    expect(calls[0].headers['client-auth-token']).toBe(buildClientAuthToken(CREDS.tenantName, CREDS.clientId, CREDS.clientSecret));
    expect(calls[0].headers.authorization).toBeUndefined();

    expect(calls[1].method).toBe('GET');
    expect(calls[1].headers.authorization).toBe(`Bearer ${FAKE_ACCESS_TOKEN}`);
    expect(calls[1].headers['x-user-id']).toBe(FAKE_USER_ID);
    expect(calls[1].redirect).toBe('manual');

    // Second call uses cache — no second authorize.
    await runWithCredentials(CREDS, () => connectSecureGet('/r/company/companies', { limit: 1 }));
    expect(calls.filter((c) => c.url.pathname === '/w/authorize')).toHaveLength(1);
    expect(calls.filter((c) => c.url.pathname === '/r/company/companies')).toHaveLength(2);
  });

  it('re-authorizes on 401', async () => {
    let companiesHits = 0;
    const { calls } = mockUpstream([
      authorizeOk(),
      (call) => {
        if (call.url.pathname === '/r/company/companies') {
          companiesHits += 1;
          if (companiesHits === 1) return new Response('expired', { status: 401 });
          return jsonResponse({ data: [] });
        }
        return undefined;
      },
    ]);

    await runWithCredentials(CREDS, () => connectSecureGet('/r/company/companies'));
    expect(calls.filter((c) => c.url.pathname === '/w/authorize')).toHaveLength(2);
    expect(companiesHits).toBe(2);
  });

  it('refuses redirects from authorize and API', async () => {
    mockUpstream([
      () => new Response(null, { status: 302, headers: { Location: 'https://evil.example/' } }),
    ]);
    await expect(runWithCredentials(CREDS, () => connectSecureGet('/r/company/companies'))).rejects.toThrow(/redirect/);

    clearAuthCache();
    mockUpstream([
      authorizeOk(),
      () => new Response(null, { status: 301, headers: { Location: 'http://169.254.169.254/' } }),
    ]);
    await expect(runWithCredentials(CREDS, () => connectSecureGet('/r/company/companies'))).rejects.toThrow(/redirect/);
  });

  it('shares one authorize across concurrent cache misses', async () => {
    let authorizeHits = 0;
    mockUpstream([
      (call) => {
        if (call.method === 'POST' && call.url.pathname === '/w/authorize') {
          authorizeHits += 1;
          return jsonResponse({ data: { access_token: FAKE_ACCESS_TOKEN, user_id: FAKE_USER_ID } });
        }
        return undefined;
      },
      () => jsonResponse({ data: [] }),
    ]);

    await Promise.all([
      runWithCredentials(CREDS, () => connectSecureGet('/r/company/companies')),
      runWithCredentials(CREDS, () => connectSecureGet('/r/company/companies')),
    ]);
    expect(authorizeHits).toBe(1);
  });

  it('surfaces the vendor status when an error body exceeds the size limit', async () => {
    mockUpstream([
      authorizeOk(),
      () =>
        new Response('x'.repeat(64), {
          status: 503,
          headers: { 'content-length': String(8 * 1024 * 1024) },
        }),
    ]);
    await expect(runWithCredentials(CREDS, () => connectSecureGet('/r/company/companies'))).rejects.toThrow(/HTTP 503/);
  });

  it('includes the HTTP status on auth failures', async () => {
    mockUpstream([() => new Response('nope', { status: 401 })]);
    await expect(runWithCredentials(CREDS, () => connectSecureGet('/r/company/companies'))).rejects.toThrow(/HTTP 401/);
  });

  it('refuses SSRF pod URLs before dialing', async () => {
    process.env.CONNECTSECURE_ALLOWED_POD_HOSTS = '127.0.0.1';
    const { fetchMock } = mockUpstream([]);
    await expect(
      runWithCredentials({ ...CREDS, podUrl: 'https://127.0.0.1' }, () => connectSecureRequest({ method: 'GET', path: '/r/company/companies' })),
    ).rejects.toThrow(/rejected|non-public/i);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('refuses unapproved public pod hosts before dialing', async () => {
    const { fetchMock } = mockUpstream([]);
    await expect(
      runWithCredentials(
        { ...CREDS, podUrl: 'https://evil.example.com' },
        () => connectSecureRequest({ method: 'GET', path: '/r/company/companies' }),
      ),
    ).rejects.toThrow(/not an approved ConnectSecure pod/);
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
