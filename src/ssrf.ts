import { isIP } from 'node:net';

export type UrlGuard = (url: string) => Promise<string | null> | string | null;

export const MAX_REDIRECTS = 5;

export class SsrfBlockedError extends Error {
  readonly url: string;
  readonly reason: string;

  constructor(url: string, reason: string) {
    super(`Blocked by SSRF policy (${reason}): ${url}`);
    this.name = 'SsrfBlockedError';
    this.url = url;
    this.reason = reason;
  }
}

function ipv4Private(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  return (
    a === 0 || // 0.0.0.0/8
    a === 10 || // 10.0.0.0/8 (RFC 1918)
    a === 127 || // 127.0.0.0/8 (loopback)
    (a === 100 && b >= 64 && b <= 127) || // 100.64.0.0/10 (CGNAT)
    (a === 169 && b === 254) || // 169.254.0.0/16 (link-local & cloud metadata)
    (a === 172 && b >= 16 && b <= 31) || // 172.16.0.0/12 (RFC 1918)
    (a === 192 && b === 168) || // 192.168.0.0/16 (RFC 1918)
    (a === 192 && b === 0) || // 192.0.0.0/24 & 192.0.2.0/24
    (a === 198 && (b === 18 || b === 19)) || // 198.18.0.0/15 (benchmarking)
    a >= 224 // 224.0.0.0/4 multicast & 240.0.0.0/4 reserved/broadcast
  );
}

function expandIpv6(ip: string): number[] | null {
  const cleaned = ip.split('%')[0].toLowerCase();
  const parts = cleaned.split('::');
  if (parts.length > 2) return null;

  const parseSegmentList = (seg: string): number[] | null => {
    if (!seg) return [];
    const tokens = seg.split(':');
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (tok.includes('.')) {
        if (i !== tokens.length - 1 || isIP(tok) !== 4) return null;
        const octets = tok.split('.').map(Number);
        out.push((octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
        out.push(parseInt(tok, 16));
      }
    }
    return out;
  };

  const head = parseSegmentList(parts[0]);
  const tail = parts.length === 2 ? parseSegmentList(parts[1]) : [];
  if (!head || !tail) return null;

  if (parts.length === 1) {
    return head.length === 8 ? head : null;
  }

  const missing = 8 - (head.length + tail.length);
  if (missing < 1) return null;
  return [...head, ...new Array<number>(missing).fill(0), ...tail];
}

function ipv4FromHextets(hi: number, lo: number): string {
  return `${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`;
}

export function isPrivateIp(ip: string): boolean {
  const stripped = ip.split('%')[0];
  const v = isIP(stripped);
  if (v === 4) return ipv4Private(stripped);
  if (v === 6) {
    const g = expandIpv6(stripped);
    if (!g) return true;
    const [g0, g1, g2, g3, g4, g5, g6, g7] = g;

    // Unspecified :: and loopback ::1
    if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0 && g6 === 0) {
      if (g7 === 0 || g7 === 1) return true;
    }

    // IPv4-mapped ::ffff:0:0/96
    if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) {
      return ipv4Private(ipv4FromHextets(g6, g7));
    }

    // IPv4-compatible ::/96
    if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
      return ipv4Private(ipv4FromHextets(g6, g7));
    }

    // NAT64 well-known prefix 64:ff9b::/96
    if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
      return ipv4Private(ipv4FromHextets(g6, g7));
    }

    // ULA fc00::/7
    if ((g0 & 0xfe00) === 0xfc00) return true;
    // Link-local fe80::/10
    if ((g0 & 0xffc0) === 0xfe80) return true;
    // Site-local deprecated fec0::/10
    if ((g0 & 0xffc0) === 0xfec0) return true;
    // Multicast ff00::/8
    if ((g0 & 0xff00) === 0xff00) return true;

    return false;
  }
  return false;
}

/**
 * Synchronous SSRF guard: returns a human-readable rejection reason, or null when allowed.
 */
export function ssrfViolation(rawUrl: string): string | null {
  let u: URL;
  try {
    u = new URL(rawUrl);
  } catch {
    return 'Invalid URL';
  }

  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    return `Protocol ${u.protocol} is not allowed`;
  }
  if (u.username || u.password) {
    return 'Credentials in URL are not allowed';
  }

  const host = u.hostname.replace(/^\[|\]$/g, '').replace(/\.+$/, '').toLowerCase();
  if (!host) return 'Empty host';

  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal')
  ) {
    return `Host ${host} is internal`;
  }

  if (isIP(host.split('%')[0])) {
    if (isPrivateIp(host)) {
      return `Address ${host} is private or reserved`;
    }
    return null;
  }

  if (!host.includes('.')) {
    return `Host ${host} is not a public hostname`;
  }

  return null;
}

/**
 * DNS-rebinding guard: runs synchronous SSRF checks and ensures resolved IPs are public.
 */
export async function ssrfViolationDns(rawUrl: string): Promise<string | null> {
  const basic = ssrfViolation(rawUrl);
  if (basic) return basic;

  const host = new URL(rawUrl).hostname.replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (isIP(host.split('%')[0])) return null;

  try {
    const { lookup } = await import('node:dns/promises');
    const addrs = await lookup(host, { all: true });
    const bad = addrs.find((a) => isPrivateIp(a.address));
    return bad ? `Host ${host} resolves to private address` : null;
  } catch {
    // Unresolved hosts will surface as normal network errors during fetch
    return null;
  }
}

export interface HeadersLike {
  get(name: string): string | null;
  entries?: () => IterableIterator<[string, string]>;
}

export interface FetchResponseLike {
  ok: boolean;
  status: number;
  headers?: HeadersLike | Headers;
  text: () => Promise<string>;
}

export type SafeFetchLike = (
  url: string,
  init?: { signal?: AbortSignal; redirect?: RequestRedirect; headers?: Record<string, string> },
) => Promise<FetchResponseLike>;

const FALLBACK_HEADER_NAMES = [
  'server',
  'x-powered-by',
  'cf-ray',
  'x-vercel-id',
  'x-vercel-cache',
  'x-shopify-stage',
  'x-github-request-id',
  'via',
  'content-type',
];

function extractHeadersMap(headers?: HeadersLike | Headers): Record<string, string> {
  const out: Record<string, string> = {};
  if (!headers) return out;

  if (typeof (headers as Headers).entries === 'function') {
    for (const [k, v] of (headers as Headers).entries()) {
      out[k.toLowerCase()] = v;
    }
    return out;
  }

  for (const name of FALLBACK_HEADER_NAMES) {
    const val = headers.get(name);
    if (val !== null) {
      out[name] = val;
    }
  }
  return out;
}

/**
 * Fetches a URL with strict SSRF validation on the initial target and every HTTP redirect hop.
 */
export async function safeFetch(
  url: string,
  fetchFn: SafeFetchLike,
  timeoutMs: number,
  guard: UrlGuard = ssrfViolation,
  maxRedirects = MAX_REDIRECTS,
  requestHeaders?: Record<string, string>,
): Promise<{
  ok: boolean;
  status: number;
  body: string;
  finalUrl: string;
  headers: Record<string, string>;
}> {
  let currentUrl = url;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const violation = await guard(currentUrl);
    if (violation) {
      throw new SsrfBlockedError(currentUrl, violation);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetchFn(currentUrl, {
        signal: controller.signal,
        redirect: 'manual',
        ...(requestHeaders ? { headers: requestHeaders } : {}),
      });

      const location = res.headers?.get('location');
      if (res.status >= 300 && res.status < 400 && location) {
        if (hop === maxRedirects) {
          throw new Error(`Too many redirects (>${maxRedirects}) for ${url}`);
        }
        let nextUrl: string;
        try {
          nextUrl = new URL(location, currentUrl).toString();
        } catch {
          throw new SsrfBlockedError(location, 'Invalid redirect location');
        }
        currentUrl = nextUrl;
        continue;
      }

      const body = await res.text();
      return {
        ok: res.ok,
        status: res.status,
        body,
        finalUrl: currentUrl,
        headers: extractHeadersMap(res.headers),
      };
    } finally {
      clearTimeout(timer);
    }
  }

  throw new Error(`Too many redirects (>${maxRedirects}) for ${url}`);
}
