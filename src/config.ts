import type { ToolTier } from './types.js';

export type { ToolTier };

export const ALL_TIERS: readonly ToolTier[] = ['read', 'write', 'destructive'];

/** Default: read + write. Destructive tools need CONNECTSECURE_ENABLE_DESTRUCTIVE=true. */
export const DEFAULT_TIERS: readonly ToolTier[] = ['read', 'write'];

export type AuthMode = 'gateway' | 'env';

export const TOOL_TIERS_ENV = 'CONNECTSECURE_TOOL_TIERS';
export const TOOL_TIERS_HEADER = 'x-conduit-tool-tiers';
export const ENABLE_DESTRUCTIVE_ENV = 'CONNECTSECURE_ENABLE_DESTRUCTIVE';

export const MAX_BODY_BYTES = 1024 * 1024;
export const MAX_LIMIT = 100;
/** Token cache TTL: under ConnectSecure's ≤2h expiry. */
export const AUTH_CACHE_TTL_MS = 90 * 60 * 1000;
export const MAX_RESPONSE_CHARS = 80_000;
export const MAX_UPSTREAM_BYTES = 4 * 1024 * 1024;
export const REQUEST_TIMEOUT_MS = 30_000;

export const PORTAL_HOST = 'portal.myconnectsecure.com';

export function parseAuthMode(raw: string | undefined): AuthMode {
  const value = (raw ?? '').trim().toLowerCase() || 'env';
  if (value !== 'gateway' && value !== 'env') {
    throw new Error(`AUTH_MODE must be "gateway" or "env" (got "${(raw ?? '').trim()}").`);
  }
  return value;
}

let gatewayLocked = false;

export function lockGatewayMode(): void {
  gatewayLocked = true;
}

/** Test-only. */
export function resetGatewayLock(): void {
  gatewayLocked = false;
}

export function isGatewayMode(): boolean {
  if (gatewayLocked) return true;
  try {
    return parseAuthMode(process.env.AUTH_MODE) === 'gateway';
  } catch {
    return true;
  }
}

export function destructiveEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return /^(true|1)$/i.test((env[ENABLE_DESTRUCTIVE_ENV] ?? '').trim());
}

/**
 * Parses CONNECTSECURE_TOOL_TIERS. Unset → DEFAULT_TIERS. Destructive is still
 * gated by CONNECTSECURE_ENABLE_DESTRUCTIVE even when listed here.
 */
export function parseToolTiers(raw: string | undefined, env: NodeJS.ProcessEnv = process.env): ReadonlySet<ToolTier> {
  const trimmed = (raw ?? '').trim();
  const base = new Set<ToolTier>();
  if (!trimmed) {
    for (const t of DEFAULT_TIERS) base.add(t);
  } else {
    for (const part of trimmed.split(',')) {
      const value = part.trim().toLowerCase();
      if (!value) continue;
      if (!(ALL_TIERS as readonly string[]).includes(value)) {
        throw new Error(`Invalid ${TOOL_TIERS_ENV} entry "${value}". Allowed: ${ALL_TIERS.join(', ')}.`);
      }
      base.add(value as ToolTier);
    }
    if (base.size === 0) {
      for (const t of DEFAULT_TIERS) base.add(t);
    }
  }
  if (!destructiveEnabled(env)) base.delete('destructive');
  return base;
}

export function narrowTiers(configured: ReadonlySet<ToolTier>, header: string | undefined): ReadonlySet<ToolTier> {
  if (header === undefined) return configured;
  const requested = new Set<ToolTier>();
  for (const part of header.split(',')) {
    const value = part.trim().toLowerCase();
    if ((ALL_TIERS as readonly string[]).includes(value) && configured.has(value as ToolTier)) {
      requested.add(value as ToolTier);
    }
  }
  return requested;
}
