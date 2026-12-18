/**
 * Normalize and SSRF-guard the customer-supplied ConnectSecure pod URL.
 * portal.myconnectsecure.com is a sign-in portal, not an API host.
 */
import type { Dispatcher } from 'undici';
import { PORTAL_HOST } from './config.js';
import { validateAndPinVendorUrl, type PinnedDialTarget } from './safe-url.js';
import { PodUrlError } from './types.js';

function hostnameWithoutRootDot(hostname: string): string {
  return hostname.replace(/\.$/, '');
}

export function normalizePodUrl(raw: string): string {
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

  const host = hostnameWithoutRootDot(url.hostname.replace(/^\[|\]$/g, '').toLowerCase());
  if (!host) throw new PodUrlError('Pod URL is missing a hostname.');
  if (host === PORTAL_HOST) {
    throw new PodUrlError(
      'Pod URL must be your ConnectSecure pod host (for example https://pod401.myconnectsecure.com), not portal.myconnectsecure.com.',
    );
  }

  // Origin only: strip path, query, and credentials. url.origin keeps IPv6 brackets.
  if (url.port && url.port !== '443') {
    return `https://${url.hostname.includes(':') ? `[${host}]` : host}:${url.port}`;
  }
  return url.hostname.includes(':') ? `https://[${host}]` : `https://${host}`;
}

export async function pinPodUrl(raw: string): Promise<{ origin: string; pinned: PinnedDialTarget }> {
  const origin = normalizePodUrl(raw);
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
