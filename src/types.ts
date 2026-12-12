import { z } from 'zod';

export type ChargeEventName = 'actor-start' | 'domain-enriched' | 'email-checked';

export interface ChargeRecord {
  eventName: ChargeEventName;
  count: number;
  unitPriceUsd: number;
  totalUsd: number;
  mode: 'apify' | 'local-fallback';
}

export const ActorInputSchema = z
  .object({
    domains: z.array(z.string().min(1)).max(100).default([]),
    emails: z.array(z.string().min(1)).max(200).default([]),
    inspectPages: z.boolean().default(true),
    checkDns: z.boolean().default(true),
    maxPagesPerDomain: z.number().int().min(1).max(5).default(2),
    requestTimeoutMs: z.number().int().min(1000).max(30000).default(10000),
    maxTotalChargeUsd: z.number().min(0).max(100).default(0),
  })
  .strict()
  .refine((data) => data.domains.length > 0 || data.emails.length > 0, {
    message: 'At least one domain/URL or email address must be provided.',
  });

export type ActorInput = z.infer<typeof ActorInputSchema>;

export interface MxRecordInfo {
  exchange: string;
  priority: number;
}

export interface DnsHygieneResult {
  domain: string;
  resolverUsed: 'node-dns' | 'doh' | 'none';
  mxRecords: MxRecordInfo[];
  hasMx: boolean;
  spfRecord: string | null;
  hasSpf: boolean;
  dmarcRecord: string | null;
  hasDmarc: boolean;
  dmarcPolicy: 'none' | 'quarantine' | 'reject' | null;
  hygieneScore: number;
  flags: string[];
  error?: string;
}

export interface EmailHygieneResult {
  recordType: 'email';
  target: string;
  normalizedEmail: string;
  localPart: string;
  domain: string;
  syntaxValid: boolean;
  isDisposable: boolean;
  isFreeProvider: boolean;
  isRoleAccount: boolean;
  deliverableLikelihood: 'high' | 'medium' | 'low' | 'invalid';
  hygieneScore: number;
  flags: string[];
  dns: DnsHygieneResult | null;
  error?: string;
  checkedAt: string;
}

export interface OpenGraphMetadata {
  title: string | null;
  description: string | null;
  image: string | null;
  siteName: string | null;
  type: string | null;
}

export interface SocialLinks {
  linkedin: string[];
  twitter: string[];
  github: string[];
  youtube: string[];
}

export interface JsonLdSummary {
  types: string[];
  organizationName: string | null;
  organizationUrl: string | null;
  sameAs: string[];
}

export interface DomainEnrichmentResult {
  recordType: 'domain';
  target: string;
  url: string;
  finalUrl: string | null;
  statusCode: number | null;
  title: string | null;
  description: string | null;
  openGraph: OpenGraphMetadata;
  jsonLd: JsonLdSummary;
  emails: string[];
  socialLinks: SocialLinks;
  techStack: string[];
  pagesInspected: string[];
  dns: DnsHygieneResult | null;
  hygieneScore: number | null;
  error?: string;
  checkedAt: string;
}

export type EnricherDatasetItem = DomainEnrichmentResult | EmailHygieneResult;

export interface RunSummary {
  domainsRequested: number;
  domainsEnriched: number;
  domainsFailed: number;
  emailsRequested: number;
  emailsChecked: number;
  emailsFailed: number;
  skippedDueToBudget: number;
  maxTotalChargeUsd: number;
  charges: ChargeRecord[];
  totalChargedUsd: number;
  finishedAt: string;
}
