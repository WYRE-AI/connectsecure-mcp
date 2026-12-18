import { promises as dns, lookup as dnsLookup } from 'node:dns';
import net from 'node:net';
import { Agent, buildConnector, type Dispatcher } from 'undici';

/**
 * Validate a user-supplied vendor base URL before fetch().
 *
 * Why: a number of vendor `validate()` smoke tests fetch a URL the user
 * just typed into the credentials form. Without this guard the gateway
 * becomes an SSRF primitive — any logged-in user can probe `169.254.169.254`
 * (Azure IMDS), `localhost:5432` (Postgres), internal sidecar containers,
 * and infer existence/state from response status + timing.
 *
 * Rules:
 *   - protocol must be `https:`.
 *   - hostname must resolve to at least one address, and EVERY resolved
 *     address must be a public, routable IP. Mixed-result rejection
 *     prevents DNS rebinding into a private range after validation.
 *   - rejects any URL whose hostname is itself a literal disallowed IP.
 *
 * The caller does its own fetch() afterwards; that re-resolves DNS, so
 * a TOCTOU window exists. For credential-validation smoke tests the
 * window is small and the impact is bounded by the vendor's own auth.
 */
export async function validateVendorBaseUrl(input: string): Promise<void> {
  await resolveAndValidate(input);
}

/**
 * Shared resolve+validate core for validateVendorBaseUrl and
 * validateAndPinVendorUrl. Literal-IP inputs return that IP as the sole
 * "resolved" address (no DNS involved) so a caller pinning to the return
 * value behaves correctly for both cases.
 */
async function resolveAndValidate(input: string): Promise<{ hostname: string; addrs: string[] }> {
  let url: URL;
  try {
    url = new URL(input);
  } catch {
    throw new Error('Invalid URL.');
  }

  if (url.protocol !== 'https:') {
    throw new Error('URL must use https.');
  }

  // URL parser returns IPv6 hostnames wrapped in brackets ("[::1]"); strip
  // them before passing to net.isIP / DNS.
  const hostname = url.hostname.replace(/^\[|\]$/g, '');
  if (!hostname) throw new Error('URL is missing a hostname.');

  if (net.isIP(hostname)) {
    if (!isPublicIp(hostname)) {
      throw new Error('URL points to a non-public IP.');
    }
    return { hostname, addrs: [hostname] };
  }

  const [v4Result, v6Result] = await Promise.allSettled([
    dns.resolve4(hostname),
    dns.resolve6(hostname),
  ]);
  const addrs = [
    ...(v4Result.status === 'fulfilled' ? v4Result.value : []),
    ...(v6Result.status === 'fulfilled' ? v6Result.value : []),
  ];

  if (addrs.length === 0) {
    // Dual-stack: a host with only one of v4/v6 is not an error (that's the
    // common case, not the failure path) — only throw when BOTH rejected.
    // Preserve one real rejection as `.cause` so a caller distinguishing
    // ENOTFOUND (typo) from EAI_AGAIN (transient) — see vendor-config.ts's
    // isDnsResolutionError — isn't left with a flattened generic message.
    // When both reject, prefer a transient EAI_AGAIN over ENOTFOUND: a resolver
    // blip on either family means we can't claim the name is missing, so the
    // caller must keep failing open rather than 422 a possibly-valid tenant.
    const causes = [v4Result, v6Result]
      .filter((r): r is PromiseRejectedResult => r.status === 'rejected')
      .map((r) => r.reason);
    const cause = causes.find((r) => (r as { code?: unknown } | null)?.code === 'EAI_AGAIN') ?? causes[0];
    throw new Error('Hostname did not resolve.', cause ? { cause } : undefined);
  }

  // DNS rebinding mitigation: every resolved address must be public.
  for (const ip of addrs) {
    if (!isPublicIp(ip)) {
      throw new Error('Hostname resolves to a non-public IP.');
    }
  }

  return { hostname, addrs };
}

/**
 * Node's global `fetch()` type doesn't declare a `dispatcher` option even
 * though undici (its real, underlying implementation) supports it — cast a
 * fetch() options literal to this type at any call site passing
 * `dispatcher: injection.containerUrlDispatcher` (WYREAI-301 / H1).
 */
export type PinnableRequestInit = RequestInit & { dispatcher?: Dispatcher };

export interface PinnedDialTarget {
  /** The exact addresses resolveAndValidate confirmed public, snapshotted
   * at scan time — for tests/logging only, do not use to build a URL. */
  addresses: string[];
  /** Pass as fetch()'s `dispatcher` option. Every connection made through
   * this dispatcher is forced to one of `addresses` and never performs its
   * own DNS resolution — so a DNS answer that changes between validation
   * and the fetch (a rebinding attack) cannot redirect the connection.
   * TLS servername/SNI and the request's Host header are unaffected (they
   * still come from the URL passed to fetch()), so certificate validation
   * and virtual hosting are unchanged. The connected peer address is also
   * re-checked with isPublicIp before the socket is used. Caller must `dispatcher.destroy()`
   * after the fetch (or fetches) using it complete, to avoid leaking a
   * per-call socket pool. */
  dispatcher: Dispatcher;
}

/**
 * Validate `input` exactly like validateVendorBaseUrl, but ALSO return a
 * dispatcher pinned to the validated IP snapshot — a "scan-time IP-set
 * snapshot checked at dial" (WYREAI-301 / H1). This closes the DNS-rebinding
 * SSRF gap for any tenant-controlled `resolveContainerUrl` vendor at the
 * hot-path fetch itself, not just at one-time credential validation: even if
 * the attacker flips DNS the instant after this call resolves, the fetch()
 * issued through the returned dispatcher still only ever dials an address
 * from THIS snapshot, never a fresh lookup.
 */
export async function validateAndPinVendorUrl(
  input: string,
  connectOptions: buildConnector.BuildOptions = {},
): Promise<PinnedDialTarget> {
  const { addrs } = await resolveAndValidate(input);
  return {
    addresses: addrs,
    dispatcher: createPublicOnlyAgent({ ...connectOptions, lookup: buildPinnedLookup(addrs) }),
  };
}

/** One element of a `dns.lookup` `{ all: true }` result. */
export interface PinnedLookupAddress {
  address: string;
  family: number;
}

/**
 * Builds a `dns.lookup`-compatible function that ALWAYS answers from
 * `addrs` (the scan-time snapshot), regardless of what a real DNS query
 * would return right now — this is the actual pinning mechanism, factored
 * out for direct unit testing without needing a live Agent/socket.
 *
 * Node's Happy Eyeballs path (`autoSelectFamily`, on by default) calls
 * lookup with `{ all: true }` and requires the callback's second argument
 * to be `{ address, family }[]`. Returning the single-address
 * `(err, address, family)` form makes Node read `address` off a string
 * and throw `ERR_INVALID_IP_ADDRESS` (`Invalid IP address: undefined`),
 * which undici wraps as `TypeError: fetch failed` before any HTTP status.
 * A v4-only snapshot must not fail the dial just because no IPv6 pin
 * exists: when the requested family is absent, the other pinned family
 * is used. Every address returned is still from `addrs`.
 */
export type PinnedLookupFunction = (
  hostname: string,
  options: { family?: number | 'IPv4' | 'IPv6'; all?: boolean; hints?: number } | undefined,
  callback: (
    err: Error | null,
    address: string | PinnedLookupAddress[],
    family?: number,
  ) => void,
) => void;

export function buildPinnedLookup(addrs: string[]): PinnedLookupFunction {
  return (_hostname, options, callback) => {
    const wantFamily = normalizeFamily(options?.family);
    const familyMatches = wantFamily
      ? addrs.filter((ip) => net.isIP(ip) === wantFamily)
      : addrs;
    // Missing IPv6 (the common customer-hosted case: A record, no AAAA)
    // is not fatal when an IPv4 pin exists. Same the other way around.
    const candidates = familyMatches.length > 0 ? familyMatches : addrs;
    if (candidates.length === 0) {
      callback(new Error('No pinned address available for the requested IP family.'), '', 0);
      return;
    }
    if (options?.all) {
      callback(
        null,
        candidates.map((address) => ({ address, family: net.isIP(address) })),
      );
      return;
    }
    const address = candidates[0];
    callback(null, address, net.isIP(address));
  };
}

function normalizeFamily(family: number | 'IPv4' | 'IPv6' | undefined): number {
  if (family === 'IPv4') return 4;
  if (family === 'IPv6') return 6;
  return family ?? 0;
}

/**
 * Returns true only if `ip` is a public, routable address.
 * Rejects: loopback, link-local, RFC1918, CGNAT (100.64.0.0/10),
 * IANA reserved (192.0.0.0/24, 192.0.2.0/24, 198.18.0.0/15, 198.51.100.0/24,
 * 203.0.113.0/24, 240.0.0.0/4), the cloud-metadata addresses
 * (169.254.169.254, fd00:ec2::254), and every IPv6 address outside global
 * unicast (2000::/3) — ULA, link-local, multicast, unspecified, loopback,
 * IPv4-compatible, NAT64 local-use. IPv6 forms that embed an IPv4 address
 * (IPv4-mapped, IPv4-translated, NAT64 64:ff9b::/96, 6to4) are judged by the
 * embedded IPv4 address, in either dotted or hex notation (WHATWG URL
 * serializes `[::ffff:127.0.0.1]` as `[::ffff:7f00:1]`). Anything that does
 * not parse, or carries a zone id, is rejected.
 */
export function isPublicIp(ip: string): boolean {
  const family = net.isIP(ip);
  if (family === 4) return isPublicIpv4(ip);
  if (family === 6) {
    const hextets = parseIpv6(ip);
    return hextets !== null && isPublicIpv6(hextets);
  }
  return false;
}

/** Cause code carried by the connector's peer refusal (never shown to tenants). */
export const PEER_NON_PUBLIC = 'peer_non_public';

/** The single customer-facing text for every failed connect to a tenant URL. */
export const CONNECT_FAILED_MESSAGE = 'Could not connect.';

/**
 * Split a failed fetch to a tenant-supplied URL into a fixed customer-facing
 * `message` and a server-side-only `cause` code. The message is identical for
 * every failure, so it cannot be used to tell an open internal port from a
 * closed one (DNS-rebinding port oracle). The cause is the peer-refusal code
 * or the errno NAME (ECONNREFUSED, ETIMEDOUT, ...), never an IP, port or
 * message; log it, do not return it.
 */
export function describeConnectFailure(err: unknown): { message: string; cause: string } {
  const code = err instanceof Error && err.cause instanceof Error
    ? (err.cause as Error & { code?: unknown }).code
    : undefined;
  const cause = typeof code === 'string' && /^[A-Za-z0-9_]{1,40}$/.test(code) ? code : 'unknown';
  return { message: CONNECT_FAILED_MESSAGE, cause };
}

/**
 * Undici connector that refuses to talk to a non-public peer, with the same
 * `peer_non_public` error at both checkpoints:
 *  1. before the dial: every address the lookup returns must pass `isAllowed`,
 *     so no TCP/TLS exchange with a non-public host ever starts and nothing
 *     about it (open, closed, speaks TLS) can reach the caller;
 *  2. after the dial: the socket's actual peer address is checked again, which
 *     covers literal IPs (no lookup) and any other way the address was obtained.
 */
export function publicOnlyConnector(
  options: buildConnector.BuildOptions = {},
  isAllowed: (ip: string) => boolean = isPublicIp,
): buildConnector.connector {
  const lookup = checkedLookup(((options as { lookup?: LookupFn }).lookup ?? dnsLookup) as LookupFn, isAllowed);
  const connect = buildConnector({ ...options, lookup } as buildConnector.BuildOptions);
  return (opts, callback) => {
    connect(opts, (err, socket) => {
      if (err) {
        callback(err, null);
        return;
      }
      const remote = socket.remoteAddress;
      if (!remote || !isAllowed(remote)) {
        socket.destroy();
        callback(peerNonPublicError(), null);
        return;
      }
      callback(null, socket);
    });
  };
}

function peerNonPublicError(): Error {
  return Object.assign(new Error('Connection to a non-public IP refused.'), { code: PEER_NON_PUBLIC });
}

type LookupFn = (hostname: string, options: unknown, callback: (...args: unknown[]) => void) => void;

/** Wrap a dns.lookup-compatible function so a non-allowed answer is an error, not a dial target. */
function checkedLookup(lookup: LookupFn, isAllowed: (ip: string) => boolean): LookupFn {
  return (hostname, options, callback) => {
    lookup(hostname, options, (err, address, family) => {
      if (err) {
        callback(err, address, family);
        return;
      }
      const answers = Array.isArray(address) ? (address as Array<{ address: string }>).map((a) => a.address) : [address as string];
      if (!answers.every(isAllowed)) {
        callback(peerNonPublicError(), undefined, undefined);
        return;
      }
      callback(null, address, family);
    });
  };
}

/**
 * An undici Agent whose every connection is checked by publicOnlyConnector.
 * Use this instead of `new Agent({ connect: {...} })` for any fetch to a
 * tenant-supplied URL, in particular one that disables TLS verification.
 */
export function createPublicOnlyAgent(connectOptions: buildConnector.BuildOptions = {}): Agent {
  return new Agent({ connect: publicOnlyConnector(connectOptions) });
}

function isPublicIpv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return false;
  }
  const [a, b, c] = parts;
  // 0.0.0.0/8 — current network
  if (a === 0) return false;
  // 10.0.0.0/8
  if (a === 10) return false;
  // 100.64.0.0/10 — CGNAT
  if (a === 100 && b >= 64 && b <= 127) return false;
  // 127.0.0.0/8 — loopback
  if (a === 127) return false;
  // 169.254.0.0/16 — link-local + IMDS (169.254.169.254)
  if (a === 169 && b === 254) return false;
  // 172.16.0.0/12
  if (a === 172 && b >= 16 && b <= 31) return false;
  // 192.0.0.0/24 — IANA IETF protocol assignments
  if (a === 192 && b === 0 && c === 0) return false;
  // 192.0.2.0/24 — TEST-NET-1
  if (a === 192 && b === 0 && c === 2) return false;
  // 192.168.0.0/16
  if (a === 192 && b === 168) return false;
  // 198.18.0.0/15 — benchmark
  if (a === 198 && (b === 18 || b === 19)) return false;
  // 198.51.100.0/24 — TEST-NET-2
  if (a === 198 && b === 51 && c === 100) return false;
  // 203.0.113.0/24 — TEST-NET-3
  if (a === 203 && b === 0 && c === 113) return false;
  // 224.0.0.0/4 — multicast
  if (a >= 224 && a <= 239) return false;
  // 240.0.0.0/4 — reserved
  if (a >= 240) return false;
  return true;
}

/**
 * Expands an IPv6 literal into its eight 16-bit groups. Returns null for
 * anything that is not a plain IPv6 address, including zone-scoped
 * addresses (`fe80::1%eth0`), which are never valid public targets.
 */
function parseIpv6(ip: string): number[] | null {
  if (net.isIP(ip) !== 6 || ip.includes('%')) return null;
  let s = ip.toLowerCase();
  const lastColon = s.lastIndexOf(':');
  const tail = s.slice(lastColon + 1);
  if (tail.includes('.')) {
    if (!net.isIPv4(tail)) return null;
    const [a, b, c, d] = tail.split('.').map(Number);
    s = `${s.slice(0, lastColon + 1)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const groups = (part: string): number[] =>
    part === '' ? [] : part.split(':').map((g) => (/^[0-9a-f]{1,4}$/.test(g) ? parseInt(g, 16) : NaN));
  const head = groups(halves[0]);
  const rest = halves.length === 2 ? groups(halves[1]) : [];
  if ([...head, ...rest].some(Number.isNaN)) return null;
  if (halves.length === 1) return head.length === 8 ? head : null;
  const fill = 8 - head.length - rest.length;
  if (fill < 1) return null;
  return [...head, ...new Array<number>(fill).fill(0), ...rest];
}

function embeddedIpv4(h: number[], at: number): string {
  return `${h[at] >> 8}.${h[at] & 0xff}.${h[at + 1] >> 8}.${h[at + 1] & 0xff}`;
}

function allZero(h: number[], from: number, to: number): boolean {
  return h.slice(from, to).every((g) => g === 0);
}

function isPublicIpv6(h: number[]): boolean {
  // IPv4-mapped ::ffff:0:0/96
  if (allZero(h, 0, 5) && h[5] === 0xffff) return isPublicIpv4(embeddedIpv4(h, 6));
  // IPv4-translated ::ffff:0:0:0/96 (RFC 2765)
  if (allZero(h, 0, 4) && h[4] === 0xffff && h[5] === 0) return isPublicIpv4(embeddedIpv4(h, 6));
  // NAT64 well-known prefix 64:ff9b::/96 (RFC 6052)
  if (h[0] === 0x64 && h[1] === 0xff9b && allZero(h, 2, 6)) return isPublicIpv4(embeddedIpv4(h, 6));
  // Allowlist: only global unicast 2000::/3 is routable. This also rejects
  // ::, ::1, IPv4-compatible ::/96, ULA, link-local, site-local, multicast,
  // discard-only 100::/64 and NAT64 local-use 64:ff9b:1::/48.
  if ((h[0] & 0xe000) !== 0x2000) return false;
  // 2001::/23 — IETF protocol assignments (Teredo, ORCHID, benchmarking, …)
  if (h[0] === 0x2001 && h[1] < 0x0200) return false;
  // 2001:db8::/32 — documentation
  if (h[0] === 0x2001 && h[1] === 0x0db8) return false;
  // 2002::/16 — 6to4, judged by the embedded IPv4 address
  if (h[0] === 0x2002) return isPublicIpv4(embeddedIpv4(h, 1));
  // 3fff::/20 — documentation (RFC 9637)
  if (h[0] === 0x3fff && h[1] < 0x1000) return false;
  return true;
}
