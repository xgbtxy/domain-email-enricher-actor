import * as cheerio from 'cheerio';
import { checkDomainDnsHygiene, type DnsResolverLike } from './dnsHygiene.js';
import {
  safeFetch,
  SsrfBlockedError,
  ssrfViolation,
  type SafeFetchLike,
  type UrlGuard,
} from './ssrf.js';
import type {
  DnsHygieneResult,
  DomainEnrichmentResult,
  JsonLdSummary,
  OpenGraphMetadata,
  SocialLinks,
} from './types.js';

export interface DomainEnrichOptions {
  inspectPages?: boolean;
  checkDns?: boolean;
  maxPagesPerDomain?: number;
  requestTimeoutMs?: number;
  fetchFn: SafeFetchLike;
  dnsFn?: DnsResolverLike;
  guard?: UrlGuard;
}

export function normalizeDomainTarget(raw: string): { domain: string; initialUrl: string } {
  const trimmed = raw.trim();
  const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  const parsed = new URL(withScheme);
  const domain = parsed.hostname.replace(/^www\./i, '').replace(/\.+$/, '').toLowerCase();
  return { domain, initialUrl: parsed.toString() };
}

const EMAIL_FINDER_REGEX = /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g;
const ASSET_EMAIL_SUFFIXES = ['.png', '.jpg', '.jpeg', '.gif', '.svg', '.webp', '.css', '.js', '.woff', '.woff2'];

function extractEmails($: cheerio.CheerioAPI): string[] {
  const found = new Set<string>();

  $('a[href^="mailto:"]').each((_, el) => {
    const href = $(el).attr('href') ?? '';
    const raw = href.replace(/^mailto:/i, '').split('?')[0].trim().toLowerCase();
    if (raw && EMAIL_FINDER_REGEX.test(raw)) {
      found.add(raw);
    }
    EMAIL_FINDER_REGEX.lastIndex = 0;
  });

  const text = $('body').text();
  const matches = text.match(EMAIL_FINDER_REGEX) ?? [];
  for (const match of matches) {
    const lower = match.toLowerCase();
    if (ASSET_EMAIL_SUFFIXES.some((ext) => lower.endsWith(ext))) continue;
    found.add(lower);
  }

  return Array.from(found).slice(0, 50);
}

function classifySocialUrl(rawUrl: string, social: SocialLinks): void {
  let u: URL;
  try {
    u = new URL(rawUrl);
  } catch {
    return;
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return;
  const host = u.hostname.toLowerCase();
  const clean = u.toString();

  if (host === 'linkedin.com' || host.endsWith('.linkedin.com')) {
    if (!social.linkedin.includes(clean)) social.linkedin.push(clean);
  } else if (host === 'twitter.com' || host.endsWith('.twitter.com') || host === 'x.com' || host.endsWith('.x.com')) {
    if (!social.twitter.includes(clean)) social.twitter.push(clean);
  } else if (host === 'github.com' || host.endsWith('.github.com')) {
    if (!social.github.includes(clean)) social.github.push(clean);
  } else if (host === 'youtube.com' || host.endsWith('.youtube.com') || host === 'youtu.be') {
    if (!social.youtube.includes(clean)) social.youtube.push(clean);
  }
}

function extractJsonLd($: cheerio.CheerioAPI, social: SocialLinks): JsonLdSummary {
  const types = new Set<string>();
  const sameAsSet = new Set<string>();
  let organizationName: string | null = null;
  let organizationUrl: string | null = null;

  const walk = (node: unknown): void => {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      for (const item of node) walk(item);
      return;
    }

    const obj = node as Record<string, unknown>;
    const rawType = obj['@type'];
    const nodeTypes: string[] = [];
    if (typeof rawType === 'string') {
      types.add(rawType);
      nodeTypes.push(rawType);
    } else if (Array.isArray(rawType)) {
      for (const t of rawType) {
        if (typeof t === 'string') {
          types.add(t);
          nodeTypes.push(t);
        }
      }
    }

    if (nodeTypes.some((t) => /organization|corporation|localbusiness/i.test(t))) {
      if (!organizationName && typeof obj.name === 'string' && obj.name.trim()) {
        organizationName = obj.name.trim();
      }
      if (!organizationUrl && typeof obj.url === 'string' && obj.url.trim()) {
        organizationUrl = obj.url.trim();
      }
    }

    if (Array.isArray(obj.sameAs)) {
      for (const s of obj.sameAs) {
        if (typeof s === 'string' && s.trim()) {
          sameAsSet.add(s.trim());
          classifySocialUrl(s.trim(), social);
        }
      }
    } else if (typeof obj.sameAs === 'string' && obj.sameAs.trim()) {
      sameAsSet.add(obj.sameAs.trim());
      classifySocialUrl(obj.sameAs.trim(), social);
    }

    if (Array.isArray(obj['@graph'])) {
      walk(obj['@graph']);
    }
  };

  $('script[type="application/ld+json"]').each((_, el) => {
    const raw = $(el).text().trim();
    if (!raw) return;
    try {
      const parsed = JSON.parse(raw);
      walk(parsed);
    } catch {
      // Ignore malformed JSON-LD blocks
    }
  });

  return {
    types: Array.from(types),
    organizationName,
    organizationUrl,
    sameAs: Array.from(sameAsSet),
  };
}

export function detectTechStack(html: string, headers: Record<string, string>): string[] {
  const detected = new Set<string>();
  const lowerHtml = html.toLowerCase();
  const server = (headers['server'] ?? '').toLowerCase();
  const poweredBy = (headers['x-powered-by'] ?? '').toLowerCase();

  // Next.js
  if (
    lowerHtml.includes('__next_data__') ||
    lowerHtml.includes('/_next/static/') ||
    poweredBy.includes('next.js')
  ) {
    detected.add('Next.js');
  }

  // React
  if (
    lowerHtml.includes('data-reactroot') ||
    lowerHtml.includes('__react_devtools') ||
    lowerHtml.includes('react-dom') ||
    detected.has('Next.js')
  ) {
    detected.add('React');
  }

  // Astro
  if (
    lowerHtml.includes('astro-island') ||
    lowerHtml.includes('/_astro/') ||
    /name=["']generator["'][^>]*astro/i.test(html)
  ) {
    detected.add('Astro');
  }

  // Cloudflare
  if (
    server.includes('cloudflare') ||
    Boolean(headers['cf-ray']) ||
    lowerHtml.includes('cdn-cgi/')
  ) {
    detected.add('Cloudflare');
  }

  // Vercel
  if (
    server.includes('vercel') ||
    Boolean(headers['x-vercel-id']) ||
    Boolean(headers['x-vercel-cache'])
  ) {
    detected.add('Vercel');
  }

  // Shopify
  if (
    Boolean(headers['x-shopify-stage']) ||
    lowerHtml.includes('cdn.shopify.com') ||
    lowerHtml.includes('shopify.theme')
  ) {
    detected.add('Shopify');
  }

  // WordPress
  if (
    lowerHtml.includes('/wp-content/') ||
    lowerHtml.includes('/wp-includes/') ||
    /name=["']generator["'][^>]*wordpress/i.test(html)
  ) {
    detected.add('WordPress');
  }

  // Stripe
  if (lowerHtml.includes('js.stripe.com') || lowerHtml.includes('checkout.stripe.com')) {
    detected.add('Stripe');
  }

  // HubSpot
  if (
    lowerHtml.includes('js.hs-scripts.com') ||
    lowerHtml.includes('js.hsforms.net') ||
    lowerHtml.includes('hubspot.com')
  ) {
    detected.add('HubSpot');
  }

  // Intercom
  if (
    lowerHtml.includes('widget.intercom.io') ||
    lowerHtml.includes('intercomsettings')
  ) {
    detected.add('Intercom');
  }

  // PostHog
  if (
    lowerHtml.includes('app.posthog.com') ||
    lowerHtml.includes('us.i.posthog.com') ||
    lowerHtml.includes('eu.i.posthog.com') ||
    lowerHtml.includes('posthog.init')
  ) {
    detected.add('PostHog');
  }

  // Segment
  if (lowerHtml.includes('cdn.segment.com/analytics.js') || lowerHtml.includes('analytics.load(')) {
    detected.add('Segment');
  }

  // Tailwind
  if (
    lowerHtml.includes('tailwindcss') ||
    /class=["'][^"']*\b(?:flex|grid|px-\d|py-\d|mx-auto|text-slate-|bg-slate-)\b/.test(html)
  ) {
    detected.add('Tailwind');
  }

  return Array.from(detected);
}

/**
 * Enriches a public B2B domain with DNS hygiene (MX/SPF/DMARC) and optional
 * homepage + /contact + /about HTML/JSON-LD/OpenGraph/Tech-Stack inspection.
 */
export async function enrichDomain(
  rawTarget: string,
  options: DomainEnrichOptions,
): Promise<DomainEnrichmentResult> {
  const checkedAt = new Date().toISOString();
  const guard = options.guard ?? ssrfViolation;
  const inspectPages = options.inspectPages ?? true;
  const checkDns = options.checkDns ?? true;
  const maxPagesPerDomain = options.maxPagesPerDomain ?? 2;
  const requestTimeoutMs = options.requestTimeoutMs ?? 10000;

  let domain: string;
  let initialUrl: string;
  try {
    const norm = normalizeDomainTarget(rawTarget);
    domain = norm.domain;
    initialUrl = norm.initialUrl;
  } catch {
    return {
      recordType: 'domain',
      target: rawTarget,
      url: rawTarget,
      finalUrl: null,
      statusCode: null,
      title: null,
      description: null,
      openGraph: { title: null, description: null, image: null, siteName: null, type: null },
      jsonLd: { types: [], organizationName: null, organizationUrl: null, sameAs: [] },
      emails: [],
      socialLinks: { linkedin: [], twitter: [], github: [], youtube: [] },
      techStack: [],
      pagesInspected: [],
      dns: null,
      hygieneScore: null,
      error: `Invalid domain or URL: ${rawTarget}`,
      checkedAt,
    };
  }

  const initialViolation = await guard(initialUrl);
  if (initialViolation) {
    return {
      recordType: 'domain',
      target: domain,
      url: initialUrl,
      finalUrl: null,
      statusCode: null,
      title: null,
      description: null,
      openGraph: { title: null, description: null, image: null, siteName: null, type: null },
      jsonLd: { types: [], organizationName: null, organizationUrl: null, sameAs: [] },
      emails: [],
      socialLinks: { linkedin: [], twitter: [], github: [], youtube: [] },
      techStack: [],
      pagesInspected: [],
      dns: null,
      hygieneScore: null,
      error: `Blocked by SSRF policy (${initialViolation}): ${initialUrl}`,
      checkedAt,
    };
  }

  let dns: DnsHygieneResult | null = null;
  if (checkDns) {
    dns = await checkDomainDnsHygiene(domain, {
      dnsFn: options.dnsFn,
      fetchFn: options.fetchFn,
      guard,
      timeoutMs: Math.min(requestTimeoutMs, 5000),
    });
  }

  let finalUrl: string | null = null;
  let statusCode: number | null = null;
  let title: string | null = null;
  let description: string | null = null;
  const openGraph: OpenGraphMetadata = {
    title: null,
    description: null,
    image: null,
    siteName: null,
    type: null,
  };
  let jsonLd: JsonLdSummary = {
    types: [],
    organizationName: null,
    organizationUrl: null,
    sameAs: [],
  };
  const emailSet = new Set<string>();
  const socialLinks: SocialLinks = { linkedin: [], twitter: [], github: [], youtube: [] };
  const techStackSet = new Set<string>();
  const pagesInspected: string[] = [];
  let pageError: string | undefined;

  if (inspectPages) {
    const origin = new URL(initialUrl).origin;
    const candidateUrls = [initialUrl];
    if (maxPagesPerDomain > 1) {
      for (const path of ['/contact', '/about', '/contact-us', '/about-us']) {
        if (candidateUrls.length >= maxPagesPerDomain) break;
        const candidate = `${origin}${path}`;
        if (!candidateUrls.includes(candidate)) {
          candidateUrls.push(candidate);
        }
      }
    }

    for (let i = 0; i < candidateUrls.length; i++) {
      const targetUrl = candidateUrls[i];
      try {
        const res = await safeFetch(targetUrl, options.fetchFn, requestTimeoutMs, guard);
        if (i === 0) {
          finalUrl = res.finalUrl;
          statusCode = res.status;
        }
        if (!res.ok) {
          if (i === 0) {
            pageError = `HTTP ${res.status} fetching ${targetUrl}`;
          }
          continue;
        }

        pagesInspected.push(res.finalUrl);
        const $ = cheerio.load(res.body);

        if (i === 0) {
          const ogTitle = $('meta[property="og:title"]').attr('content')?.trim() || null;
          const ogDescription = $('meta[property="og:description"]').attr('content')?.trim() || null;
          openGraph.title = ogTitle;
          openGraph.description = ogDescription;
          openGraph.image = $('meta[property="og:image"]').attr('content')?.trim() || null;
          openGraph.siteName = $('meta[property="og:site_name"]').attr('content')?.trim() || null;
          openGraph.type = $('meta[property="og:type"]').attr('content')?.trim() || null;

          title = $('title').first().text().trim() || ogTitle || $('h1').first().text().trim() || null;
          description =
            $('meta[name="description"]').attr('content')?.trim() || ogDescription || null;

          jsonLd = extractJsonLd($, socialLinks);
        }

        for (const email of extractEmails($)) {
          emailSet.add(email);
        }

        $('a[href]').each((_, el) => {
          const href = $(el).attr('href');
          if (!href) return;
          try {
            const abs = new URL(href, res.finalUrl).toString();
            classifySocialUrl(abs, socialLinks);
          } catch {
            // Ignore invalid href
          }
        });

        for (const tech of detectTechStack(res.body, res.headers)) {
          techStackSet.add(tech);
        }
      } catch (err) {
        if (err instanceof SsrfBlockedError) {
          if (i === 0) {
            return {
              recordType: 'domain',
              target: domain,
              url: initialUrl,
              finalUrl: null,
              statusCode: null,
              title: null,
              description: null,
              openGraph,
              jsonLd,
              emails: [],
              socialLinks,
              techStack: [],
              pagesInspected: [],
              dns: null,
              hygieneScore: null,
              error: err.message,
              checkedAt,
            };
          }
          continue;
        }
        if (i === 0) {
          pageError = err instanceof Error ? err.message : String(err);
        }
      }
    }
  }

  const hasUsefulDns = Boolean(dns && (dns.hasMx || dns.hasSpf || dns.hasDmarc));
  const hasUsefulPage = pagesInspected.length > 0;
  const finalError = !hasUsefulPage && !hasUsefulDns ? pageError ?? dns?.error ?? 'No metadata retrieved' : undefined;

  return {
    recordType: 'domain',
    target: domain,
    url: initialUrl,
    finalUrl,
    statusCode,
    title,
    description,
    openGraph,
    jsonLd,
    emails: Array.from(emailSet),
    socialLinks,
    techStack: Array.from(techStackSet),
    pagesInspected,
    dns,
    hygieneScore: dns ? dns.hygieneScore : null,
    ...(finalError ? { error: finalError } : {}),
    checkedAt,
  };
}
