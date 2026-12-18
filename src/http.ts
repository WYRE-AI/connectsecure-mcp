import { createServer as createHttpServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import {
  CLIENT_ID_HEADER,
  CLIENT_SECRET_HEADER,
  POD_URL_HEADER,
  runWithCredentials,
  TENANT_NAME_HEADER,
} from './client.js';
import {
  lockGatewayMode,
  MAX_BODY_BYTES,
  parseAuthMode,
  requireTierHeader,
  TOOL_TIERS_HEADER,
  type AuthMode,
} from './config.js';
import { withRequestSecrets } from './redact.js';
import { verifyS2sHeader, S2S_HEADER } from './s2s-verify.js';
import { createServer } from './server.js';
import { getDefaultToolset, toolsetForTiers } from './tools/index.js';
import type { ConnectSecureCredentials, ToolTier } from './types.js';
import { logger } from './utils/logger.js';

/**
 * HTTP transport. Fails closed:
 * - refuses to start without a real CONDUIT_S2S_SECRET (>= 32 chars, not a
 *   known placeholder) unless MCP_ALLOW_INSECURE_DEV=1, which binds 127.0.0.1 only;
 * - AUTH_MODE=gateway takes credentials only from X-ConnectSecure-* headers;
 * - X-Conduit-Tool-Tiers is required on /mcp and can only narrow
 *   CONNECTSECURE_TOOL_TIERS; missing/empty/unknown-only headers fail closed.
 */

const LOOPBACK_HOST = '127.0.0.1';
export const MIN_S2S_SECRET_LENGTH = 32;

const KNOWN_PLACEHOLDER_SECRETS = new Set([
  'replace-with-a-real-secret',
  'replace-with-openssl-rand-hex-32',
  'your-s2s-secret',
  'your-secret',
  'changeme',
  'change-me',
  'placeholder',
  'secret',
  'example',
  'replace-me',
  's2s-secret',
  'conduit-s2s-secret',
]);

export class StartupError extends Error {}

export interface HttpConfig {
  s2sSecret: string;
  host: string;
  port: number;
  authMode: AuthMode;
  allowedHosts: ReadonlySet<string> | null;
}

function isLoopbackHost(host: string): boolean {
  const normalized = host.trim().toLowerCase().replace(/^\[(.+)\]$/, '$1');
  return normalized === '127.0.0.1' || normalized === 'localhost' || normalized === '::1';
}

/** Placeholder, too short, or a short pattern repeated. */
export function s2sSecretProblem(secret: string): string | null {
  if (KNOWN_PLACEHOLDER_SECRETS.has(secret.toLowerCase())) return 'is a known placeholder';
  if (/replace|changeme|change-me|placeholder|example|your-?secret/i.test(secret)) return 'looks like a placeholder';
  if (secret.length < MIN_S2S_SECRET_LENGTH) return `is shorter than ${MIN_S2S_SECRET_LENGTH} characters`;
  if (/^(.{1,8}?)\1+$/.test(secret)) return 'is a repeated character pattern';
  if (new Set(secret).size < 8) return 'has too few distinct characters';
  return null;
}

function parseAllowedHosts(raw: string | undefined): ReadonlySet<string> | null {
  const entries = (raw ?? '')
    .split(',')
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);
  return entries.length ? new Set(entries) : null;
}

export function resolveHttpConfig(env: NodeJS.ProcessEnv = process.env): HttpConfig {
  let authMode: AuthMode;
  try {
    authMode = parseAuthMode(env.AUTH_MODE);
  } catch (err) {
    throw new StartupError((err as Error).message);
  }

  const port = Number.parseInt(env.MCP_HTTP_PORT || '8080', 10);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new StartupError('MCP_HTTP_PORT must be a valid TCP port.');

  const configuredHost = (env.MCP_HTTP_HOST ?? '').trim();
  const secret = (env.CONDUIT_S2S_SECRET ?? '').trim();
  let host = configuredHost || LOOPBACK_HOST;

  if (!secret) {
    if (env.MCP_ALLOW_INSECURE_DEV !== '1') {
      throw new StartupError(
        'Refusing to start HTTP server: CONDUIT_S2S_SECRET is empty. Set it to the gateway-provisioned secret (openssl rand -hex 32), or set MCP_ALLOW_INSECURE_DEV=1 for local development only.',
      );
    }
    if (configuredHost && !isLoopbackHost(configuredHost)) {
      logger.error(`MCP_HTTP_HOST=${configuredHost} ignored: MCP_ALLOW_INSECURE_DEV=1 without CONDUIT_S2S_SECRET binds ${LOOPBACK_HOST} only.`);
    }
    logger.error(
      'SECURITY WARNING: starting HTTP WITHOUT service-to-service authentication (MCP_ALLOW_INSECURE_DEV=1). Local development only; bound to 127.0.0.1.',
    );
    host = LOOPBACK_HOST;
  } else {
    const problem = s2sSecretProblem(secret);
    if (problem) {
      throw new StartupError(`Refusing to start HTTP server: CONDUIT_S2S_SECRET ${problem}. Generate one with \`openssl rand -hex 32\`.`);
    }
  }

  if (authMode === 'env') {
    const missing = ['CONNECTSECURE_POD_URL', 'CONNECTSECURE_TENANT_NAME', 'CONNECTSECURE_CLIENT_ID', 'CONNECTSECURE_CLIENT_SECRET'].filter(
      (k) => !(env[k] ?? '').trim(),
    );
    if (missing.length) {
      throw new StartupError(`AUTH_MODE=env requires ${missing.join(', ')}.`);
    }
  }

  const allowedHosts = parseAllowedHosts(env.MCP_ALLOWED_HOSTS) ?? (secret ? null : new Set(['127.0.0.1', 'localhost', '::1']));
  return { s2sSecret: secret, host, port, authMode, allowedHosts };
}

function headerValue(value: string | string[] | undefined): string | undefined {
  const raw = Array.isArray(value) ? value[0] : value;
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  if (res.headersSent) return;
  res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(body));
}

function hostAllowed(req: IncomingMessage, allowed: ReadonlySet<string> | null): boolean {
  if (!allowed) return true;
  const host = (req.headers.host ?? '').trim().toLowerCase();
  if (!host) return false;
  if (allowed.has(host)) return true;
  const bracketed = host.match(/^\[([^\]]+)\](?::\d+)?$/);
  if (bracketed) return allowed.has(bracketed[1]) || allowed.has(`[${bracketed[1]}]`);
  return allowed.has(host.replace(/:\d+$/, ''));
}

function requestPath(req: IncomingMessage): string | undefined {
  try {
    return new URL(req.url || '/', 'http://localhost').pathname;
  } catch {
    return undefined;
  }
}

class BodyTooLargeError extends Error {}

async function readJsonBody(req: IncomingMessage): Promise<unknown> {
  const declared = Number.parseInt(req.headers['content-length'] ?? '', 10);
  if (Number.isFinite(declared) && declared > MAX_BODY_BYTES) throw new BodyTooLargeError();
  const chunks: Buffer[] = [];
  let size = 0;
  // destroyOnReturn false: an oversize body must leave the socket open long
  // enough to write the 413 response.
  const iterator = req.iterator({ destroyOnReturn: false });
  for (;;) {
    const { done, value } = await iterator.next();
    if (done) break;
    const buf = value as Buffer;
    size += buf.length;
    if (size > MAX_BODY_BYTES) throw new BodyTooLargeError();
    chunks.push(buf);
  }
  const text = Buffer.concat(chunks).toString('utf8');
  return text ? JSON.parse(text) : undefined;
}

function gatewayCredentials(req: IncomingMessage): ConnectSecureCredentials | undefined {
  const podUrl = headerValue(req.headers[POD_URL_HEADER]);
  const tenantName = headerValue(req.headers[TENANT_NAME_HEADER]);
  const clientId = headerValue(req.headers[CLIENT_ID_HEADER]);
  const clientSecret = headerValue(req.headers[CLIENT_SECRET_HEADER]);
  if (!podUrl || !tenantName || !clientId || !clientSecret) return undefined;
  return { podUrl, tenantName, clientId, clientSecret };
}

function tierHeader(req: IncomingMessage): string | undefined {
  const raw = req.headers[TOOL_TIERS_HEADER];
  if (raw === undefined) return undefined;
  return Array.isArray(raw) ? raw.join(',') : raw;
}

export async function startHttpServer(config: HttpConfig = resolveHttpConfig()): Promise<Server> {
  if (config.authMode === 'gateway') lockGatewayMode();
  const toolset = getDefaultToolset();

  const httpServer = createHttpServer(async (req, res) => {
    const pathname = requestPath(req);
    if (pathname === undefined) {
      sendJson(res, 400, { error: 'Bad request: malformed request target.' });
      return;
    }

    if (pathname === '/health') {
      sendJson(res, 200, { status: 'ok', transport: 'http', mode: config.authMode, timestamp: new Date().toISOString() });
      return;
    }
    if (pathname !== '/mcp') {
      sendJson(res, 404, { error: 'Not found', endpoints: ['/mcp', '/health'] });
      return;
    }
    if (!hostAllowed(req, config.allowedHosts)) {
      sendJson(res, 403, { error: 'Forbidden: Host header is not in MCP_ALLOWED_HOSTS.' });
      return;
    }
    if (config.s2sSecret && !verifyS2sHeader(headerValue(req.headers[S2S_HEADER]), config.s2sSecret)) {
      sendJson(res, 401, { error: 'Missing or invalid X-Gateway-S2S header: this endpoint only accepts requests signed by the gateway.' });
      return;
    }
    if (req.method !== 'POST') {
      res.setHeader('Allow', 'POST');
      sendJson(res, 405, { jsonrpc: '2.0', error: { code: -32000, message: 'Method not allowed: this server is stateless; use POST.' }, id: null });
      return;
    }

    let body: unknown;
    try {
      body = await readJsonBody(req);
    } catch (err) {
      if (err instanceof BodyTooLargeError) {
        sendJson(res, 413, { error: `Request body exceeds ${MAX_BODY_BYTES} bytes.` });
        res.once('finish', () => req.destroy());
      } else {
        sendJson(res, 400, { jsonrpc: '2.0', error: { code: -32700, message: 'Parse error' }, id: null });
      }
      return;
    }

    const handle = async (tiers: ReadonlySet<ToolTier>) => {
      const server = createServer(toolsetForTiers(tiers));
      const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
      res.on('close', () => {
        void transport.close();
        void server.close();
      });
      await server.connect(transport);
      await transport.handleRequest(req, res, body);
    };

    try {
      const tierResult = requireTierHeader(toolset.tiers, tierHeader(req));
      if (!tierResult.ok) {
        sendJson(res, 400, { error: tierResult.error });
        return;
      }
      if (tierResult.tiers.size < toolset.tiers.size) {
        logger.debug('Tool tiers narrowed by header', { configured: [...toolset.tiers], effective: [...tierResult.tiers] });
      }

      if (config.authMode === 'gateway') {
        const creds = gatewayCredentials(req);
        if (!creds) {
          sendJson(res, 401, {
            error:
              'Unauthorized: missing required gateway headers X-ConnectSecure-Pod-Url, X-ConnectSecure-Tenant-Name, X-ConnectSecure-Client-Id, X-ConnectSecure-Client-Secret.',
          });
          return;
        }
        await runWithCredentials(creds, () => handle(tierResult.tiers));
        return;
      }
      await withRequestSecrets(() => handle(tierResult.tiers));
    } catch (err) {
      logger.error('Unhandled MCP request error', { errorType: err instanceof Error ? err.constructor.name : typeof err });
      sendJson(res, 500, { jsonrpc: '2.0', error: { code: -32603, message: 'Internal error' }, id: null });
    }
  });

  await new Promise<void>((resolve, reject) => {
    const onError = (err: Error) => reject(err);
    httpServer.once('error', onError);
    httpServer.listen(config.port, config.host, () => {
      httpServer.off('error', onError);
      logger.info(`HTTP streaming server listening on ${config.host}:${config.port}`, {
        mode: config.authMode,
        tiers: [...toolset.tiers],
        tools: toolset.tools.length,
        hostAllowlist: config.allowedHosts ? config.allowedHosts.size : 'off',
      });
      resolve();
    });
  });

  return httpServer;
}

if (process.env.VITEST !== 'true') {
  if (process.env.MCP_TRANSPORT === 'http') {
    try {
      const config = resolveHttpConfig();
      getDefaultToolset();
      startHttpServer(config).catch((error: unknown) => {
        logger.error('Fatal startup error', { error: error instanceof Error ? error.message : String(error) });
        process.exit(1);
      });
    } catch (error) {
      logger.error(error instanceof Error ? error.message : String(error));
      process.exit(1);
    }
  } else {
    await import('./index.js');
  }
}
