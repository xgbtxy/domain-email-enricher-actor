import { Actor } from 'apify';
import { ChargeTracker, type ChargeClient } from './charging.js';
import { defaultDnsResolver, verifyEmailHygiene, type DnsResolverLike } from './dnsHygiene.js';
import { enrichDomain } from './enricher.js';
import { ssrfViolation, type SafeFetchLike, type UrlGuard } from './ssrf.js';
import {
  ActorInputSchema,
  type EnricherDatasetItem,
  type RunSummary,
} from './types.js';

export const defaultFetch: SafeFetchLike = async (url, init) => {
  const response = await fetch(url, {
    signal: init?.signal,
    redirect: init?.redirect ?? 'manual',
    headers: {
      'User-Agent': 'DomainEmailEnricher/0.1 (+https://apify.com)',
      ...(init?.headers ?? {}),
    },
  });
  return response;
};

export interface ActorDeps {
  fetchFn?: SafeFetchLike;
  dnsFn?: DnsResolverLike;
  guard?: UrlGuard;
  chargeClient?: ChargeClient;
  pushData?: (item: EnricherDatasetItem) => Promise<void>;
  setValue?: (key: string, value: RunSummary) => Promise<void>;
}

export async function runActor(
  rawInput: unknown,
  deps: ActorDeps = {},
): Promise<{ items: EnricherDatasetItem[]; summary: RunSummary }> {
  const input = ActorInputSchema.parse(rawInput);
  const fetchFn = deps.fetchFn ?? defaultFetch;
  const dnsFn = deps.dnsFn ?? defaultDnsResolver;
  const guard = deps.guard ?? ssrfViolation;
  const pushData = deps.pushData ?? (async (item) => Actor.pushData(item));
  const setValue = deps.setValue ?? (async (key, val) => Actor.setValue(key, val));

  const tracker = new ChargeTracker(deps.chargeClient, input.maxTotalChargeUsd);
  await tracker.safeCharge('actor-start', 1);

  const items: EnricherDatasetItem[] = [];
  let domainsEnriched = 0;
  let domainsFailed = 0;
  let emailsChecked = 0;
  let emailsFailed = 0;
  let skippedDueToBudget = 0;

  for (const domainTarget of input.domains) {
    if (!tracker.canAfford('domain-enriched', 1)) {
      skippedDueToBudget++;
      continue;
    }

    const result = await enrichDomain(domainTarget, {
      inspectPages: input.inspectPages,
      checkDns: input.checkDns,
      maxPagesPerDomain: input.maxPagesPerDomain,
      requestTimeoutMs: input.requestTimeoutMs,
      fetchFn,
      dnsFn,
      guard,
    });

    items.push(result);
    await pushData(result);

    if (result.error) {
      domainsFailed++;
    } else {
      await tracker.safeCharge('domain-enriched', 1);
      domainsEnriched++;
    }
  }

  for (const emailTarget of input.emails) {
    if (!tracker.canAfford('email-checked', 1)) {
      skippedDueToBudget++;
      continue;
    }

    const result = await verifyEmailHygiene(emailTarget, {
      checkDns: input.checkDns,
      dnsFn,
      fetchFn,
      guard,
      timeoutMs: Math.min(input.requestTimeoutMs, 5000),
    });

    items.push(result);
    await pushData(result);

    if (result.error) {
      emailsFailed++;
    } else {
      await tracker.safeCharge('email-checked', 1);
      emailsChecked++;
    }
  }

  const summary: RunSummary = {
    domainsRequested: input.domains.length,
    domainsEnriched,
    domainsFailed,
    emailsRequested: input.emails.length,
    emailsChecked,
    emailsFailed,
    skippedDueToBudget,
    maxTotalChargeUsd: input.maxTotalChargeUsd,
    charges: tracker.getRecords(),
    totalChargedUsd: tracker.getTotalChargedUsd(),
    finishedAt: new Date().toISOString(),
  };

  await setValue('OUTPUT', summary);

  return { items, summary };
}
