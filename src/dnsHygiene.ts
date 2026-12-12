import { resolveMx as nodeResolveMx, resolveTxt as nodeResolveTxt } from 'node:dns/promises';
import { safeFetch, ssrfViolation, type SafeFetchLike, type UrlGuard } from './ssrf.js';
import type { DnsHygieneResult, EmailHygieneResult, MxRecordInfo } from './types.js';

export interface DnsResolverLike {
  resolveMx: (domain: string) => Promise<MxRecordInfo[]>;
  resolveTxt: (domain: string) => Promise<string[][]>;
}

export const defaultDnsResolver: DnsResolverLike = {
  resolveMx: (domain) => nodeResolveMx(domain),
  resolveTxt: (domain) => nodeResolveTxt(domain),
};

const DISPOSABLE_DOMAINS = new Set([
  'mailinator.com',
  'guerrillamail.com',
  'guerrillamail.net',
  'temp-mail.org',
  'tempmail.com',
  '10minutemail.com',
  'yopmail.com',
  'trashmail.com',
  'throwawaymail.com',
  'sharklasers.com',
  'getnada.com',
  'dispostable.com',
  'maildrop.cc',
  'fakeinbox.com',
  'mintemail.com',
  'trashmail.net',
  'mailnesia.com',
]);

const FREE_EMAIL_PROVIDERS = new Set([
  'gmail.com',
  'googlemail.com',
  'yahoo.com',
  'hotmail.com',
  'outlook.com',
  'live.com',
  'msn.com',
  'icloud.com',
  'me.com',
  'mac.com',
  'aol.com',
  'proton.me',
  'protonmail.com',
  'gmx.com',
  'gmx.net',
  'zoho.com',
  'yandex.com',
  'mail.com',
]);

const ROLE_LOCAL_PARTS = new Set([
  'info',
  'support',
  'sales',
  'admin',
  'administrator',
  'contact',
  'hello',
  'help',
  'billing',
  'noreply',
  'no-reply',
  'hr',
  'jobs',
  'careers',
  'marketing',
  'press',
  'security',
  'abuse',
  'postmaster',
  'webmaster',
  'team',
  'office',
  'legal',
  'privacy',
]);

const EMAIL_REGEX = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$/;

function parseDmarcPolicy(record: string): 'none' | 'quarantine' | 'reject' | null {
  const match = record.match(/(?:^|;\s*)p\s*=\s*(none|quarantine|reject)\b/i);
  if (!match) return null;
  return match[1].toLowerCase() as 'none' | 'quarantine' | 'reject';
}

interface DohAnswer {
  type?: number;
  data?: string;
}

interface DohJsonResponse {
  Status?: number;
  Answer?: DohAnswer[];
}

async function queryDoh(
  name: string,
  rrType: 'MX' | 'TXT',
  fetchFn: SafeFetchLike,
  timeoutMs: number,
  guard: UrlGuard,
): Promise<DohAnswer[]> {
  const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${rrType}`;
  const res = await safeFetch(url, fetchFn, timeoutMs, guard, 2, {
    Accept: 'application/dns-json',
  });
  if (!res.ok) {
    throw new Error(`DoH query failed with HTTP ${res.status}`);
  }
  const parsed = JSON.parse(res.body) as DohJsonResponse;
  return Array.isArray(parsed.Answer) ? parsed.Answer : [];
}

async function resolveMxViaDoh(
  domain: string,
  fetchFn: SafeFetchLike,
  timeoutMs: number,
  guard: UrlGuard,
): Promise<MxRecordInfo[]> {
  const answers = await queryDoh(domain, 'MX', fetchFn, timeoutMs, guard);
  const records: MxRecordInfo[] = [];
  for (const ans of answers) {
    if (ans.type !== 15 || !ans.data) continue;
    const parts = ans.data.trim().split(/\s+/);
    if (parts.length >= 2) {
      const priority = Number(parts[0]);
      const exchange = parts[1].replace(/\.+$/, '').toLowerCase();
      if (Number.isFinite(priority) && exchange) {
        records.push({ priority, exchange });
      }
    }
  }
  return records;
}

async function resolveTxtViaDoh(
  domain: string,
  fetchFn: SafeFetchLike,
  timeoutMs: number,
  guard: UrlGuard,
): Promise<string[][]> {
  const answers = await queryDoh(domain, 'TXT', fetchFn, timeoutMs, guard);
  const out: string[][] = [];
  for (const ans of answers) {
    if (ans.type !== 16 || !ans.data) continue;
    const cleaned = ans.data.replace(/^"|"$/g, '').replace(/"\s*"/g, '');
    out.push([cleaned]);
  }
  return out;
}

function isHardDnsNotFound(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const code = (err as { code?: string }).code;
  return code === 'ENOTFOUND' || code === 'ENODATA' || code === 'NXDOMAIN';
}

export interface DnsHygieneOptions {
  dnsFn?: DnsResolverLike;
  fetchFn?: SafeFetchLike;
  guard?: UrlGuard;
  timeoutMs?: number;
  enableDohFallback?: boolean;
}

/**
 * Checks MX, SPF, and DMARC records for a public domain using node:dns/promises
 * with an optional DNS-over-HTTPS (DoH) fallback. Never opens raw SMTP port 25 sockets.
 */
export async function checkDomainDnsHygiene(
  domain: string,
  options: DnsHygieneOptions = {},
): Promise<DnsHygieneResult> {
  const cleanDomain = domain.trim().toLowerCase().replace(/\.+$/, '');
  const dnsFn = options.dnsFn ?? defaultDnsResolver;
  const fetchFn = options.fetchFn;
  const guard = options.guard ?? ssrfViolation;
  const timeoutMs = options.timeoutMs ?? 5000;
  const enableDohFallback = options.enableDohFallback ?? Boolean(fetchFn);

  let resolverUsed: 'node-dns' | 'doh' | 'none' = 'node-dns';
  let mxRecords: MxRecordInfo[] = [];
  let rootTxtRecords: string[][] = [];
  let dmarcTxtRecords: string[][] = [];
  let lastError: string | undefined;

  const tryResolveMx = async (): Promise<MxRecordInfo[]> => {
    try {
      const res = await dnsFn.resolveMx(cleanDomain);
      return [...res].sort((a, b) => a.priority - b.priority);
    } catch (err) {
      if (isHardDnsNotFound(err)) return [];
      if (enableDohFallback && fetchFn) {
        resolverUsed = 'doh';
        const res = await resolveMxViaDoh(cleanDomain, fetchFn, timeoutMs, guard);
        return [...res].sort((a, b) => a.priority - b.priority);
      }
      throw err;
    }
  };

  const tryResolveTxt = async (target: string): Promise<string[][]> => {
    try {
      return await dnsFn.resolveTxt(target);
    } catch (err) {
      if (isHardDnsNotFound(err)) return [];
      if (enableDohFallback && fetchFn) {
        resolverUsed = 'doh';
        return await resolveTxtViaDoh(target, fetchFn, timeoutMs, guard);
      }
      throw err;
    }
  };

  try {
    const [mxRes, spfRes, dmarcRes] = await Promise.allSettled([
      tryResolveMx(),
      tryResolveTxt(cleanDomain),
      tryResolveTxt(`_dmarc.${cleanDomain}`),
    ]);

    if (mxRes.status === 'fulfilled') {
      mxRecords = mxRes.value;
    } else {
      lastError = mxRes.reason instanceof Error ? mxRes.reason.message : String(mxRes.reason);
    }

    if (spfRes.status === 'fulfilled') {
      rootTxtRecords = spfRes.value;
    } else if (!lastError) {
      lastError = spfRes.reason instanceof Error ? spfRes.reason.message : String(spfRes.reason);
    }

    if (dmarcRes.status === 'fulfilled') {
      dmarcTxtRecords = dmarcRes.value;
    } else if (!lastError) {
      lastError = dmarcRes.reason instanceof Error ? dmarcRes.reason.message : String(dmarcRes.reason);
    }

    if (mxRes.status === 'rejected' && spfRes.status === 'rejected' && dmarcRes.status === 'rejected') {
      resolverUsed = 'none';
    }
  } catch (err) {
    resolverUsed = 'none';
    lastError = err instanceof Error ? err.message : String(err);
  }

  const flatRootTxt = rootTxtRecords.map((chunks) => chunks.join(''));
  const spfRecord = flatRootTxt.find((txt) => /^v=spf1\b/i.test(txt.trim())) ?? null;

  const flatDmarcTxt = dmarcTxtRecords.map((chunks) => chunks.join(''));
  const dmarcRecord = flatDmarcTxt.find((txt) => /^v=DMARC1\b/i.test(txt.trim())) ?? null;
  const dmarcPolicy = dmarcRecord ? parseDmarcPolicy(dmarcRecord) : null;

  const hasMx = mxRecords.length > 0;
  const hasSpf = spfRecord !== null;
  const hasDmarc = dmarcRecord !== null;

  const flags: string[] = [];
  if (!hasMx) flags.push('missing-mx');
  if (!hasSpf) flags.push('missing-spf');
  if (!hasDmarc) flags.push('missing-dmarc');
  if (hasDmarc && dmarcPolicy === 'none') flags.push('dmarc-policy-none');

  let hygieneScore = 0;
  if (hasMx) hygieneScore += 45;
  if (hasSpf) hygieneScore += 25;
  if (hasDmarc) {
    hygieneScore += 20;
    if (dmarcPolicy === 'quarantine' || dmarcPolicy === 'reject') {
      hygieneScore += 10;
    }
  }

  return {
    domain: cleanDomain,
    resolverUsed,
    mxRecords,
    hasMx,
    spfRecord,
    hasSpf,
    dmarcRecord,
    hasDmarc,
    dmarcPolicy,
    hygieneScore: Math.min(100, Math.max(0, hygieneScore)),
    flags,
    ...(lastError ? { error: lastError } : {}),
  };
}

export interface EmailHygieneOptions extends DnsHygieneOptions {
  checkDns?: boolean;
}

/**
 * Evaluates email syntax, disposable/free-provider status, role-account status,
 * and optional DNS MX/SPF/DMARC deliverability hygiene without raw SMTP sockets.
 */
export async function verifyEmailHygiene(
  rawEmail: string,
  options: EmailHygieneOptions = {},
): Promise<EmailHygieneResult> {
  const trimmed = rawEmail.trim();
  const normalizedEmail = trimmed.toLowerCase();
  const checkedAt = new Date().toISOString();
  const syntaxValid = EMAIL_REGEX.test(normalizedEmail);

  if (!syntaxValid) {
    return {
      recordType: 'email',
      target: trimmed,
      normalizedEmail,
      localPart: '',
      domain: '',
      syntaxValid: false,
      isDisposable: false,
      isFreeProvider: false,
      isRoleAccount: false,
      deliverableLikelihood: 'invalid',
      hygieneScore: 0,
      flags: ['invalid-syntax'],
      dns: null,
      error: 'Invalid email syntax',
      checkedAt,
    };
  }

  const atIdx = normalizedEmail.lastIndexOf('@');
  const localPart = normalizedEmail.slice(0, atIdx);
  const domain = normalizedEmail.slice(atIdx + 1);

  // SSRF / internal domain check on email domain
  const domainViolation = await (options.guard ?? ssrfViolation)(`https://${domain}`);
  if (domainViolation) {
    return {
      recordType: 'email',
      target: trimmed,
      normalizedEmail,
      localPart,
      domain,
      syntaxValid: true,
      isDisposable: false,
      isFreeProvider: false,
      isRoleAccount: false,
      deliverableLikelihood: 'invalid',
      hygieneScore: 0,
      flags: ['blocked-domain'],
      dns: null,
      error: `Blocked by SSRF policy (${domainViolation}): ${domain}`,
      checkedAt,
    };
  }

  const isDisposable = DISPOSABLE_DOMAINS.has(domain);
  const isFreeProvider = FREE_EMAIL_PROVIDERS.has(domain);
  const baseLocal = localPart.split('+')[0];
  const isRoleAccount = ROLE_LOCAL_PARTS.has(baseLocal);

  const checkDns = options.checkDns ?? true;
  const dns = checkDns ? await checkDomainDnsHygiene(domain, options) : null;

  const flags: string[] = dns ? [...dns.flags] : [];
  if (isDisposable) flags.push('disposable-domain');
  if (isFreeProvider) flags.push('free-provider');
  if (isRoleAccount) flags.push('role-account');

  let hygieneScore = dns ? dns.hygieneScore : 75;
  if (isDisposable) hygieneScore = Math.max(0, hygieneScore - 50);
  if (isRoleAccount) hygieneScore = Math.max(0, hygieneScore - 10);
  if (isFreeProvider) hygieneScore = Math.max(0, hygieneScore - 5);

  let deliverableLikelihood: EmailHygieneResult['deliverableLikelihood'];
  if (isDisposable || (dns && !dns.hasMx)) {
    deliverableLikelihood = 'low';
  } else if (hygieneScore >= 75) {
    deliverableLikelihood = 'high';
  } else if (hygieneScore >= 40) {
    deliverableLikelihood = 'medium';
  } else {
    deliverableLikelihood = 'low';
  }

  return {
    recordType: 'email',
    target: trimmed,
    normalizedEmail,
    localPart,
    domain,
    syntaxValid: true,
    isDisposable,
    isFreeProvider,
    isRoleAccount,
    deliverableLikelihood,
    hygieneScore,
    flags: Array.from(new Set(flags)),
    dns,
    checkedAt,
  };
}
