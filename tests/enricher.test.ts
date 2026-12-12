import { describe, expect, it, vi } from 'vitest';
import { runActor } from '../src/actor.js';
import { PPE_PRICES_USD } from '../src/charging.js';
import { checkDomainDnsHygiene, verifyEmailHygiene, type DnsResolverLike } from '../src/dnsHygiene.js';
import { detectTechStack, enrichDomain } from '../src/enricher.js';
import { ssrfViolation, type FetchResponseLike, type SafeFetchLike } from '../src/ssrf.js';

function makeResponse(
  status: number,
  body: string,
  headers: Record<string, string> = {},
): FetchResponseLike {
  const lower = new Map<string, string>();
  for (const [k, v] of Object.entries(headers)) {
    lower.set(k.toLowerCase(), v);
  }
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: {
      get: (name: string) => lower.get(name.toLowerCase()) ?? null,
    },
    text: async () => body,
  };
}

const fullDnsMock: DnsResolverLike = {
  resolveMx: async () => [
    { priority: 20, exchange: 'alt1.aspmx.l.google.com' },
    { priority: 10, exchange: 'aspmx.l.google.com' },
  ],
  resolveTxt: async (domain: string) => {
    if (domain.startsWith('_dmarc.')) {
      return [['v=DMARC1; p=reject; rua=mailto:dmarc@acme.io']];
    }
    return [['v=spf1 include:_spf.google.com ~all']];
  },
};

describe('SSRF guard', () => {
  it('blocks localhost, RFC1918, CGNAT, metadata, and IPv6 ULA addresses', () => {
    expect(ssrfViolation('http://localhost:3000')).toContain('internal');
    expect(ssrfViolation('http://127.0.0.1/admin')).toContain('private');
    expect(ssrfViolation('http://169.254.169.254/latest/meta-data/')).toContain('private');
    expect(ssrfViolation('http://10.0.0.1/')).toContain('private');
    expect(ssrfViolation('http://172.16.5.4/')).toContain('private');
    expect(ssrfViolation('http://192.168.1.1/')).toContain('private');
    expect(ssrfViolation('http://100.64.0.1/')).toContain('private');
    expect(ssrfViolation('http://[fc00::1]/')).toContain('private');
    expect(ssrfViolation('http://[::ffff:127.0.0.1]/')).toContain('private');
    expect(ssrfViolation('file:///etc/passwd')).toContain('Protocol');
    expect(ssrfViolation('https://apify.com')).toBeNull();
  });

  it('blocks redirects to private internal targets with zero charge', async () => {
    const fetchFn: SafeFetchLike = async () =>
      makeResponse(302, '', { location: 'http://127.0.0.1:8080/secret' });
    const chargeSpy = vi.fn(async () => ({}));

    const { items, summary } = await runActor(
      { domains: ['https://redirector.example.com'], emails: [], checkDns: false },
      {
        fetchFn,
        dnsFn: fullDnsMock,
        chargeClient: { charge: chargeSpy },
        pushData: async () => {},
        setValue: async () => {},
      },
    );

    expect(items).toHaveLength(1);
    expect(items[0].error).toContain('Blocked by SSRF policy');
    expect(summary.domainsEnriched).toBe(0);
    expect(summary.domainsFailed).toBe(1);
    expect(summary.totalChargedUsd).toBe(PPE_PRICES_USD['actor-start']);
    expect(chargeSpy).toHaveBeenCalledTimes(1);
    expect(chargeSpy).toHaveBeenCalledWith({ eventName: 'actor-start', count: 1 });
  });
});

describe('DNS & Email Hygiene', () => {
  it('scores full MX + SPF + DMARC reject as 100', async () => {
    const res = await checkDomainDnsHygiene('acme.io', { dnsFn: fullDnsMock });
    expect(res.hasMx).toBe(true);
    expect(res.mxRecords[0].exchange).toBe('aspmx.l.google.com');
    expect(res.hasSpf).toBe(true);
    expect(res.hasDmarc).toBe(true);
    expect(res.dmarcPolicy).toBe('reject');
    expect(res.hygieneScore).toBe(100);
    expect(res.flags).toEqual([]);
  });

  it('falls back to DoH when node:dns throws transient error', async () => {
    const failingDns: DnsResolverLike = {
      resolveMx: async () => {
        throw Object.assign(new Error('ETIMEOUT'), { code: 'ETIMEOUT' });
      },
      resolveTxt: async () => {
        throw Object.assign(new Error('ETIMEOUT'), { code: 'ETIMEOUT' });
      },
    };

    const dohFetch: SafeFetchLike = async (url) => {
      if (url.includes('type=MX')) {
        return makeResponse(200, JSON.stringify({ Answer: [{ type: 15, data: '10 mx.acme.io.' }] }));
      }
      if (url.includes('_dmarc.acme.io')) {
        return makeResponse(
          200,
          JSON.stringify({ Answer: [{ type: 16, data: '"v=DMARC1; p=none"' }] }),
        );
      }
      return makeResponse(
        200,
        JSON.stringify({ Answer: [{ type: 16, data: '"v=spf1 -all"' }] }),
      );
    };

    const res = await checkDomainDnsHygiene('acme.io', {
      dnsFn: failingDns,
      fetchFn: dohFetch,
    });
    expect(res.resolverUsed).toBe('doh');
    expect(res.hasMx).toBe(true);
    expect(res.hasSpf).toBe(true);
    expect(res.hasDmarc).toBe(true);
    expect(res.dmarcPolicy).toBe('none');
    expect(res.hygieneScore).toBe(90);
    expect(res.flags).toContain('dmarc-policy-none');
  });

  it('flags disposable domains, role accounts, free providers, and invalid syntax', async () => {
    const roleRes = await verifyEmailHygiene('Support@acme.io', { dnsFn: fullDnsMock });
    expect(roleRes.syntaxValid).toBe(true);
    expect(roleRes.isRoleAccount).toBe(true);
    expect(roleRes.isDisposable).toBe(false);
    expect(roleRes.hygieneScore).toBe(90);
    expect(roleRes.deliverableLikelihood).toBe('high');

    const dispRes = await verifyEmailHygiene('user@mailinator.com', { dnsFn: fullDnsMock });
    expect(dispRes.isDisposable).toBe(true);
    expect(dispRes.flags).toContain('disposable-domain');
    expect(dispRes.deliverableLikelihood).toBe('low');

    const freeRes = await verifyEmailHygiene('alice@gmail.com', { dnsFn: fullDnsMock });
    expect(freeRes.isFreeProvider).toBe(true);
    expect(freeRes.flags).toContain('free-provider');

    const invalidRes = await verifyEmailHygiene('not-an-email', { dnsFn: fullDnsMock });
    expect(invalidRes.syntaxValid).toBe(false);
    expect(invalidRes.deliverableLikelihood).toBe('invalid');
    expect(invalidRes.error).toBeDefined();
  });
});

describe('B2B Domain Enricher & PPE Budget Cap', () => {
  const sampleHomepage = `
    <!doctype html>
    <html>
      <head>
        <title>Acme Cloud - B2B Automation</title>
        <meta name="description" content="Enterprise workflow platform" />
        <meta property="og:title" content="Acme Cloud" />
        <meta property="og:site_name" content="Acme" />
        <script type="application/ld+json">
          {
            "@context": "https://schema.org",
            "@type": "Organization",
            "name": "Acme Cloud Inc.",
            "url": "https://acme.io",
            "sameAs": ["https://www.linkedin.com/company/acme-cloud"]
          }
        </script>
        <script src="https://js.stripe.com/v3/"></script>
        <script src="https://js.hs-scripts.com/12345.js"></script>
        <script src="https://cdn.segment.com/analytics.js/v1/abc/analytics.min.js"></script>
      </head>
      <body class="bg-slate-900 text-slate-100 mx-auto">
        <div id="__next">
          <a href="mailto:hello@acme.io">Email Us</a>
          <a href="https://github.com/acme-cloud">GitHub</a>
          <a href="https://x.com/acmecloud">X</a>
        </div>
        <script id="__NEXT_DATA__" type="application/json">{}</script>
      </body>
    </html>
  `;

  const sampleContact = `
    <html>
      <body>
        <p>Reach our sales team at sales@acme.io</p>
        <script src="https://widget.intercom.io/widget/abc"></script>
        <script>posthog.init('phc_test')</script>
      </body>
    </html>
  `;

  it('extracts JSON-LD, OpenGraph, emails, social links, and tech stack across pages', async () => {
    const fetchFn: SafeFetchLike = async (url) => {
      if (url.endsWith('/contact')) {
        return makeResponse(200, sampleContact, { server: 'cloudflare', 'cf-ray': 'abc123' });
      }
      return makeResponse(200, sampleHomepage, {
        server: 'cloudflare',
        'x-vercel-id': 'iad1::123',
      });
    };

    const result = await enrichDomain('acme.io', {
      fetchFn,
      dnsFn: fullDnsMock,
      maxPagesPerDomain: 2,
    });

    expect(result.error).toBeUndefined();
    expect(result.title).toBe('Acme Cloud - B2B Automation');
    expect(result.description).toBe('Enterprise workflow platform');
    expect(result.jsonLd.organizationName).toBe('Acme Cloud Inc.');
    expect(result.jsonLd.types).toContain('Organization');
    expect(result.emails).toContain('hello@acme.io');
    expect(result.emails).toContain('sales@acme.io');
    expect(result.socialLinks.linkedin).toContain('https://www.linkedin.com/company/acme-cloud');
    expect(result.socialLinks.github).toContain('https://github.com/acme-cloud');
    expect(result.socialLinks.twitter).toContain('https://x.com/acmecloud');
    expect(result.techStack).toEqual(
      expect.arrayContaining([
        'Next.js',
        'React',
        'Cloudflare',
        'Vercel',
        'Stripe',
        'HubSpot',
        'Segment',
        'Tailwind',
        'Intercom',
        'PostHog',
      ]),
    );
    expect(result.pagesInspected).toHaveLength(2);
    expect(result.hygieneScore).toBe(100);
  });

  it('detects Astro, Shopify, and WordPress fingerprints', () => {
    expect(detectTechStack('<astro-island></astro-island>', {})).toContain('Astro');
    expect(
      detectTechStack('<script src="https://cdn.shopify.com/s/files/app.js"></script>', {
        'x-shopify-stage': 'production',
      }),
    ).toContain('Shopify');
    expect(
      detectTechStack('<link rel="stylesheet" href="/wp-content/themes/app.css" />', {}),
    ).toContain('WordPress');
  });

  it('enforces maxTotalChargeUsd PPE budget cap and skips remaining targets', async () => {
    const fetchFn: SafeFetchLike = async () => makeResponse(200, sampleHomepage);
    const chargeSpy = vi.fn(async () => ({}));

    // Cap = $0.010 -> actor-start ($0.002) + 1 domain-enriched ($0.008) = $0.010
    const { items, summary } = await runActor(
      {
        domains: ['acme.io', 'stripe.com'],
        emails: ['hello@acme.io'],
        maxPagesPerDomain: 1,
        maxTotalChargeUsd: 0.01,
      },
      {
        fetchFn,
        dnsFn: fullDnsMock,
        chargeClient: { charge: chargeSpy },
        pushData: async () => {},
        setValue: async () => {},
      },
    );

    expect(items).toHaveLength(1);
    expect(summary.domainsEnriched).toBe(1);
    expect(summary.skippedDueToBudget).toBe(2);
    expect(summary.totalChargedUsd).toBe(0.01);
    expect(chargeSpy).toHaveBeenCalledTimes(2);
  });
});
