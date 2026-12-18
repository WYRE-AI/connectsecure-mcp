/**
 * Normalize and SSRF-guard the customer-supplied ConnectSecure pod URL.
 * portal.myconnectsecure.com is a sign-in portal, not an API host.
 *
 * Before any Client-Auth-Token is sent, the host must be an allowed ConnectSecure
 * cloud suffix (*.myconnectsecure.com, excluding portal) or an exact host listed
 * in CONNECTSECURE_ALLOWED_POD_HOSTS. Only https on port 443 is accepted.
 */
import net from 'node:net';
import type { Dispatcher } from 'undici';
import {
  ALLOWED_POD_HOSTS_ENV,
  BUILTIN_POD_HOST_SUFFIXES,
  PORTAL_HOST,
} from './config.js';
import { validateAndPinVendorUrl, type PinnedDialTarget } from './safe-url.js';
import { PodUrlError } from './types.js';

function hostnameWithoutRootDot(hostname: string): string {
  return hostname.replace(/\.$/, '');
}

/**
 * Canonical host form used for allowlist membership. IPv6 literals are
 * compressed through the WHATWG URL parser so expanded and shortened
 * spellings of the same address compare equal.
 */
function canonicalizeHost(hostname: string): string {
  const host = hostnameWithoutRootDot(hostname.replace(/^\[|\]$/g, '').toLowerCase());
  if (net.isIP(host) === 6) {
    try {
      return new URL(`https://[${host}]/`).hostname.replace(/^\[|\]$/g, '');
    } catch {
      return host;
    }
  }
  return host;
}

function parseExtraAllowedHosts(env: NodeJS.ProcessEnv = process.env): ReadonlySet<string> {
  const raw = (env[ALLOWED_POD_HOSTS_ENV] ?? '').trim();
  if (!raw) return new Set();
  const hosts = new Set<string>();
  for (const part of raw.split(',')) {
    const host = canonicalizeHost(part.trim());
    if (!host) continue;
    const isIp = net.isIP(host) !== 0;
    if (!isIp && (host.includes('/') || host.includes(':') || host.includes(' '))) {
      throw new PodUrlError(
        `${ALLOWED_POD_HOSTS_ENV} entries must be bare hostnames or IP literals (got "${part.trim()}").`,
      );
    }
    hosts.add(host);
  }
  return hosts;
}

/** True when host is a ConnectSecure cloud pod or an exact env allowlist entry. */
export function isAllowedPodHost(hostname: string, env: NodeJS.ProcessEnv = process.env): boolean {
  const host = canonicalizeHost(hostname);
  if (!host || host === PORTAL_HOST) return false;
  for (const suffix of BUILTIN_POD_HOST_SUFFIXES) {
    if (host === suffix || host.endsWith(`.${suffix}`)) return true;
  }
  return parseExtraAllowedHosts(env).has(host);
}

/**
 * Validate scheme, port, and host allowlist, then return the origin.
 * This does not resolve DNS or pin the destination IP; callers that send
 * credentials must use {@link pinPodUrl}.
 */
export function normalizePodUrl(raw: string, env: NodeJS.ProcessEnv = process.env): string {
  const trimmed = raw.trim();
  if (!trimmed) throw new PodUrlError('Pod URL is required.');

  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    throw new PodUrlError('Pod URL is not a valid URL.');
  }

  if (url.protocol !== 'https:') {
    throw new PodUrlError('Pod URL must use https.');
  }

  const host = canonicalizeHost(url.hostname);
  if (!host) throw new PodUrlError('Pod URL is missing a hostname.');

  if (url.port && url.port !== '443') {
    throw new PodUrlError('Pod URL must use https on port 443.');
  }

  if (host === PORTAL_HOST) {
    throw new PodUrlError(
      'Pod URL must be your ConnectSecure pod host (for example https://pod401.myconnectsecure.com), not portal.myconnectsecure.com.',
    );
  }

  if (!isAllowedPodHost(host, env)) {
    throw new PodUrlError(
      `Pod URL host "${host}" is not an approved ConnectSecure pod. Use a *.myconnectsecure.com pod (not portal), or add an exact on-prem hostname to ${ALLOWED_POD_HOSTS_ENV}.`,
    );
  }

  // Origin only: strip path, query, and credentials. Keep IPv6 brackets when present.
  return url.hostname.includes(':') ? `https://[${host}]` : `https://${host}`;
}

/**
 * Normalize the pod URL, then resolve and pin a public dial target.
 * The caller owns `pinned.dispatcher` and must destroy it after the request.
 */
export async function pinPodUrl(raw: string, env: NodeJS.ProcessEnv = process.env): Promise<{ origin: string; pinned: PinnedDialTarget }> {
  const origin = normalizePodUrl(raw, env);
  try {
    const pinned = await validateAndPinVendorUrl(origin);
    return { origin, pinned };
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Pod URL rejected.';
    throw new PodUrlError(`Pod URL rejected: ${message}`);
  }
}

export function rejectIfRedirect(res: Response, label = 'Pod URL'): void {
  if ((res.status >= 300 && res.status < 400) || res.type === 'opaqueredirect') {
    throw new PodUrlError(`${label} returned an unexpected redirect (HTTP ${res.status}) — refusing to follow it.`);
  }
}

export type { Dispatcher };
