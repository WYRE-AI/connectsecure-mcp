import { createHmac } from 'node:crypto';
import { vi } from 'vitest';
import type { CallToolResult } from '../tools/types.js';

export const FAKE_POD = 'https://pod401.myconnectsecure.com';
export const FAKE_TENANT = 'acme-tenant';
export const FAKE_CLIENT_ID = 'cs-client-id-not-real-aaaa';
export const FAKE_CLIENT_SECRET = 'cs-client-secret-not-real-bbbbcccc';
export const FAKE_ACCESS_TOKEN = 'cs-access-token-not-real-dddd';
export const FAKE_USER_ID = 'user-12345';
export const FAKE_S2S_SECRET = 'test-s2s-7Hq2Lw9Zr4Kx8Mv3Nb6Pc1Td5Fg0Yj';

export const CREDS = {
  podUrl: FAKE_POD,
  tenantName: FAKE_TENANT,
  clientId: FAKE_CLIENT_ID,
  clientSecret: FAKE_CLIENT_SECRET,
};

export function textOf(result: CallToolResult): string {
  const block = result.content?.[0];
  if (!block || block.type !== 'text') throw new Error(`Expected text content, got ${JSON.stringify(block)}`);
  return block.text;
}

export function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', ...headers } });
}

export function mintS2s(secret: string, nowSeconds = Math.floor(Date.now() / 1000)): string {
  const v1 = createHmac('sha256', secret).update(`t=${nowSeconds}`).digest('hex');
  return `t=${nowSeconds},v1=${v1}`;
}

export interface RecordedCall {
  method: string;
  url: URL;
  headers: Record<string, string>;
  redirect: RequestRedirect | undefined;
  body: unknown;
  dispatcher?: unknown;
}

export type Route = (call: RecordedCall) => Response | undefined | Promise<Response | undefined>;

export function mockUpstream(routes: Route[] = []) {
  const calls: RecordedCall[] = [];
  const fetchMock = vi.fn(async (input: string | URL | Request, init?: RequestInit & { dispatcher?: unknown }) => {
    const url = new URL(String(input));
    const headers: Record<string, string> = {};
    new Headers(init?.headers).forEach((value, key) => {
      headers[key] = value;
    });
    const call: RecordedCall = {
      method: init?.method ?? 'GET',
      url,
      headers,
      redirect: init?.redirect,
      body: init?.body,
      dispatcher: init?.dispatcher,
    };
    calls.push(call);
    for (const route of routes) {
      const response = await route(call);
      if (response) return response;
    }
    return new Response(`unmatched ${call.method} ${url.pathname}`, { status: 599 });
  });
  vi.stubGlobal('fetch', fetchMock);
  return { calls, fetchMock };
}

export function authorizeOk(): Route {
  return (call) => {
    if (call.method === 'POST' && call.url.pathname === '/w/authorize') {
      return jsonResponse({ data: { access_token: FAKE_ACCESS_TOKEN, user_id: FAKE_USER_ID } });
    }
    return undefined;
  };
}

export function always(respond: (call: RecordedCall) => Response): Route {
  return (call) => respond(call);
}
