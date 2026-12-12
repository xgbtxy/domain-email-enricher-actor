import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import type { DnsResolverLike } from '../src/dnsHygiene.js';
import type { SafeFetchLike } from '../src/ssrf.js';
import { startStandbyServer, type StandbyServerHandle } from '../src/standby.js';

const mockDns: DnsResolverLike = {
  resolveMx: async () => [{ priority: 10, exchange: 'mx.apify.com' }],
  resolveTxt: async (domain: string) => {
    if (domain.startsWith('_dmarc.')) {
      return [['v=DMARC1; p=quarantine']];
    }
    return [['v=spf1 include:_spf.google.com ~all']];
  },
};

const mockFetch: SafeFetchLike = async () => ({
  ok: true,
  status: 200,
  headers: {
    get: (name: string) => (name.toLowerCase() === 'server' ? 'cloudflare' : null),
  },
  text: async () =>
    '<html><head><title>Apify</title></head><body><a href="mailto:support@apify.com">Contact</a></body></html>',
});

describe('Standby Streamable HTTP MCP Server', () => {
  let handle: StandbyServerHandle;
  const chargeSpy = vi.fn(async () => ({}));

  beforeAll(async () => {
    handle = await startStandbyServer({
      port: 0,
      fetchFn: mockFetch,
      dnsFn: mockDns,
      chargeClient: { charge: chargeSpy },
    });
  });

  afterAll(async () => {
    await handle.close();
  });

  it('responds to GET / readiness probe and GET /health', async () => {
    const readyRes = await fetch(`${handle.url}/`, {
      headers: { 'x-apify-container-server-readiness-probe': '1' },
    });
    expect(readyRes.status).toBe(200);
    expect(await readyRes.text()).toBe('Ready');

    const healthRes = await fetch(`${handle.url}/health`);
    expect(healthRes.status).toBe(200);
    const healthJson = (await healthRes.json()) as { ok: boolean; mode: string };
    expect(healthJson.ok).toBe(true);
    expect(healthJson.mode).toBe('standby-mcp');
  });

  it('handles initialize, notifications/initialized, and tools/list', async () => {
    const initRes = await fetch(`${handle.url}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: { protocolVersion: '2025-06-18' },
      }),
    });
    expect(initRes.status).toBe(200);
    const initBody = (await initRes.json()) as {
      result: { protocolVersion: string; serverInfo: { name: string } };
    };
    expect(initBody.result.protocolVersion).toBe('2025-06-18');
    expect(initBody.result.serverInfo.name).toBe('domain-email-enricher');

    const notifRes = await fetch(`${handle.url}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        method: 'notifications/initialized',
      }),
    });
    expect(notifRes.status).toBe(202);

    const listRes = await fetch(`${handle.url}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/list',
      }),
    });
    const listBody = (await listRes.json()) as {
      result: { tools: Array<{ name: string; annotations: { readOnlyHint: boolean } }> };
    };
    expect(listBody.result.tools.map((t) => t.name)).toEqual([
      'enrich_b2b_domain',
      'verify_email_hygiene',
    ]);
    expect(listBody.result.tools.every((t) => t.annotations.readOnlyHint)).toBe(true);
  });

  it('executes enrich_b2b_domain and verify_email_hygiene via tools/call', async () => {
    chargeSpy.mockClear();

    const domainRes = await fetch(`${handle.url}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: {
          name: 'enrich_b2b_domain',
          arguments: { domain: 'apify.com', maxPagesPerDomain: 1 },
        },
      }),
    });
    const domainBody = (await domainRes.json()) as {
      result: {
        isError: boolean;
        structuredContent: {
          result: { target: string; techStack: string[]; emails: string[] };
          totalChargedUsd: number;
        };
      };
    };
    expect(domainBody.result.isError).toBe(false);
    expect(domainBody.result.structuredContent.result.target).toBe('apify.com');
    expect(domainBody.result.structuredContent.result.techStack).toContain('Cloudflare');
    expect(domainBody.result.structuredContent.result.emails).toContain('support@apify.com');
    expect(domainBody.result.structuredContent.totalChargedUsd).toBe(0.01);

    const emailRes = await fetch(`${handle.url}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: {
          name: 'verify_email_hygiene',
          arguments: { email: 'support@apify.com' },
        },
      }),
    });
    const emailBody = (await emailRes.json()) as {
      result: {
        isError: boolean;
        structuredContent: {
          result: { isRoleAccount: boolean; hygieneScore: number };
          totalChargedUsd: number;
        };
      };
    };
    expect(emailBody.result.isError).toBe(false);
    expect(emailBody.result.structuredContent.result.isRoleAccount).toBe(true);
    expect(emailBody.result.structuredContent.result.hygieneScore).toBe(90);
    expect(emailBody.result.structuredContent.totalChargedUsd).toBe(0.007);
  });

  it('returns zero charge on SSRF-blocked domain and handles JSON-RPC errors', async () => {
    const ssrfRes = await fetch(`${handle.url}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 5,
        method: 'tools/call',
        params: {
          name: 'enrich_b2b_domain',
          arguments: { domain: 'http://127.0.0.1:8080' },
        },
      }),
    });
    const ssrfBody = (await ssrfRes.json()) as {
      result: { isError: boolean; structuredContent: { totalChargedUsd: number } };
    };
    expect(ssrfBody.result.isError).toBe(true);
    expect(ssrfBody.result.structuredContent.totalChargedUsd).toBe(0);

    const badMethod = await fetch(`${handle.url}/mcp`, { method: 'GET' });
    expect(badMethod.status).toBe(405);

    const parseErr = await fetch(`${handle.url}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{invalid-json',
    });
    expect(parseErr.status).toBe(400);
  });
});
