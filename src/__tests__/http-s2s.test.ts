import { afterEach, describe, expect, it, vi } from 'vitest';
import { createServer as createNetServer } from 'node:net';
import { resetGatewayLock } from '../config.js';
import { resolveHttpConfig, s2sSecretProblem, startHttpServer, StartupError } from '../http.js';
import { resetToolsets } from '../tools/index.js';
import { FAKE_S2S_SECRET, mintS2s } from './helpers.js';

async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = createNetServer();
    s.listen(0, '127.0.0.1', () => {
      const addr = s.address();
      if (!addr || typeof addr === 'string') {
        s.close();
        reject(new Error('no port'));
        return;
      }
      const { port } = addr;
      s.close(() => resolve(port));
    });
  });
}

afterEach(() => {
  resetGatewayLock();
  resetToolsets();
  vi.restoreAllMocks();
});

describe('S2S / startup', () => {
  it('refuses placeholder CONDUIT_S2S_SECRET', () => {
    expect(s2sSecretProblem('replace-with-a-real-secret')).toMatch(/placeholder/);
    expect(s2sSecretProblem('conduit-s2s-secret')).toMatch(/placeholder/);
    expect(() =>
      resolveHttpConfig({
        AUTH_MODE: 'gateway',
        CONDUIT_S2S_SECRET: 'replace-with-a-real-secret',
        MCP_HTTP_PORT: '8080',
      }),
    ).toThrow(StartupError);
  });

  it('requires CONDUIT_S2S_SECRET unless insecure-dev', () => {
    expect(() => resolveHttpConfig({ AUTH_MODE: 'gateway', MCP_HTTP_PORT: '8080' })).toThrow(/CONDUIT_S2S_SECRET/);
    const cfg = resolveHttpConfig({ AUTH_MODE: 'gateway', MCP_ALLOW_INSECURE_DEV: '1', MCP_HTTP_PORT: '8080' });
    expect(cfg.s2sSecret).toBe('');
    expect(cfg.host).toBe('127.0.0.1');
  });

  it('rejects /mcp without a valid X-Gateway-S2S header', async () => {
    const port = await freePort();
    const server = await startHttpServer({
      s2sSecret: FAKE_S2S_SECRET,
      host: '127.0.0.1',
      port,
      authMode: 'gateway',
      allowedHosts: null,
    });
    try {
      const missing = await fetch(`http://127.0.0.1:${port}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
      });
      expect(missing.status).toBe(401);

      const bad = await fetch(`http://127.0.0.1:${port}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Gateway-S2S': 't=1,v1=00' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
      });
      expect(bad.status).toBe(401);

      const health = await fetch(`http://127.0.0.1:${port}/health`);
      expect(health.status).toBe(200);
      expect(await health.json()).toMatchObject({ status: 'ok' });

      // Valid S2S but missing tier header → 400 fail closed (before credential check).
      const noTiers = await fetch(`http://127.0.0.1:${port}/mcp`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Gateway-S2S': mintS2s(FAKE_S2S_SECRET),
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
      });
      expect(noTiers.status).toBe(400);
      expect(await noTiers.text()).toMatch(/X-Conduit-Tool-Tiers/);

      // Valid S2S + tiers but missing ConnectSecure headers → 401 credentials.
      const noCreds = await fetch(`http://127.0.0.1:${port}/mcp`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Gateway-S2S': mintS2s(FAKE_S2S_SECRET),
          'X-Conduit-Tool-Tiers': 'read',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
      });
      expect(noCreds.status).toBe(401);
      expect(await noCreds.text()).toMatch(/X-ConnectSecure/);

      const oversized = await fetch(`http://127.0.0.1:${port}/mcp`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Gateway-S2S': mintS2s(FAKE_S2S_SECRET),
        },
        body: 'x'.repeat(1024 * 1024 + 8),
      });
      expect(oversized.status).toBe(413);
    } finally {
      await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
    }
  });

  it('rejects unknown-only X-Conduit-Tool-Tiers', async () => {
    const port = await freePort();
    const server = await startHttpServer({
      s2sSecret: FAKE_S2S_SECRET,
      host: '127.0.0.1',
      port,
      authMode: 'gateway',
      allowedHosts: null,
    });
    try {
      const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Gateway-S2S': mintS2s(FAKE_S2S_SECRET),
          'X-Conduit-Tool-Tiers': 'write,pending',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
      });
      expect(res.status).toBe(400);
      expect(await res.text()).toMatch(/names no enabled tiers/);
    } finally {
      await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
    }
  });
});
