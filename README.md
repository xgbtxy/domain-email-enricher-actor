# B2B Domain, Email Hygiene & Tech-Stack Enricher

A lightweight, 100% browserless Apify Store Actor and Native Standby Streamable HTTP MCP server (`128–512 MB` RAM) for **B2B domain enrichment**, **passive tech-stack fingerprinting**, **contact & JSON-LD extraction**, and **DNS-based email deliverability hygiene** (`MX`, `SPF`, `DMARC`).

Designed for AI agents, RevOps pipelines, lead qualification workflows, Apify MCP (`mcp.apify.com`), Direct Standby MCP (`/mcp`), and zero-account **x402** USDC agent wallets (`agi.apify.com`) via Pay-Per-Event (PPE) automation—without launching headless browsers or opening raw SMTP port-25 sockets.

---

## Key Features

- **B2B Domain & Contact Enrichment (`enrich_b2b_domain`)**:
  - Fetches public homepages and optional `/contact` or `/about` pages (configurable via `maxPagesPerDomain`).
  - Extracts `<title>`, meta descriptions, OpenGraph tags (`og:title`, `og:description`, `og:image`, `og:site_name`, `og:type`), and embedded Schema.org `JSON-LD` (`@type`, `Organization.name`, `Organization.url`, `sameAs`).
  - Collects deduplicated `mailto:` and visible contact email addresses plus social profile URLs (`LinkedIn`, `X/Twitter`, `GitHub`, `YouTube`).
- **Passive Tech-Stack Fingerprinting**:
  - Detects frontend frameworks, hosting/CDN providers, billing, CRM, and analytics tools from HTML markers and HTTP response headers: `Next.js`, `React`, `Astro`, `Cloudflare`, `Vercel`, `Shopify`, `WordPress`, `Stripe`, `HubSpot`, `Intercom`, `PostHog`, `Segment`, and `Tailwind`.
- **DNS-Based Email Deliverability & Hygiene (`verify_email_hygiene`)**:
  - Validates email syntax and flags **disposable domains** (e.g., `mailinator.com`, `yopmail.com`), **free email providers** (e.g., `gmail.com`), and **role accounts** (e.g., `info@`, `support@`, `sales@`, `admin@`).
  - Resolves `MX` records, root `SPF` TXT (`v=spf1`), and `_dmarc.<domain>` `DMARC` TXT (`v=DMARC1` with `none` / `quarantine` / `reject` policy) via `node:dns/promises` with an automatic DNS-over-HTTPS (DoH) fallback.
  - Computes a deterministic `0–100` `hygieneScore` and `deliverableLikelihood` (`high`, `medium`, `low`, `invalid`).
- **Native Standby Streamable HTTP MCP Server (`/mcp`)**:
  - Exposes `enrich_b2b_domain` and `verify_email_hygiene` over JSON-RPC 2.0 (`POST /mcp`) with `readOnlyHint` tool annotations, plus `GET /health` and Apify readiness probe support.
- **Pay-Per-Event (PPE) Budget Guard (`maxTotalChargeUsd`)**:
  - Enforces optional per-run or per-request USD spend caps and guarantees **zero charge** for SSRF-blocked or failed targets.

---

## Pay-Per-Event (PPE) Pricing

| Event Name | Price (USD) | Trigger Condition |
| :--- | :--- | :--- |
| `actor-start` | `$0.002` | Charged once per batch run or successful Standby MCP tool call. |
| `domain-enriched` | `$0.008` | Charged once per public domain successfully enriched with DNS hygiene or website metadata. |
| `email-checked` | `$0.005` | Charged once per valid email address checked for hygiene and DNS records. |

> **Zero-Charge Guarantee:** Targets rejected by the SSRF guard, malformed emails, or unreachable origins that yield no DNS/HTTP metadata are never charged `domain-enriched` or `email-checked`. When `maxTotalChargeUsd > 0` is provided, the Actor stops processing additional targets before exceeding your budget.

---

## Security & SSRF Guarantees

1. **Strict SSRF Guard**: Blocks `localhost`, `.localhost`, `.local`, `.internal`, RFC 1918 private IPv4 ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopback (`127.0.0.0/8`, `::1`), CGNAT (`100.64.0.0/10`), link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`), IPv6 ULA (`fc00::/7`), and IPv4-mapped IPv6 addresses.
2. **DNS Rebinding & Redirect Hop Protection**: Validates resolved IP addresses via `ssrfViolationDns` before connecting and re-validates every HTTP `3xx` redirect `Location` hop up to `MAX_REDIRECTS = 5`.
3. **Zero Raw SMTP Sockets**: Email hygiene uses standard DNS `MX`/`TXT` lookups (`node:dns/promises` + HTTPS DoH fallback) only—never raw TCP port-25 SMTP connections.
4. **Zero Secrets & Stateless Execution**: No API keys, wallet private keys, or credentials are stored or required.

---

## Batch Input Example

```json
{
  "domains": ["apify.com", "https://stripe.com"],
  "emails": ["support@apify.com", "sales@stripe.com"],
  "inspectPages": true,
  "checkDns": true,
  "maxPagesPerDomain": 2,
  "requestTimeoutMs": 10000,
  "maxTotalChargeUsd": 0.05
}
```

## Domain Output Example

```json
{
  "recordType": "domain",
  "target": "apify.com",
  "url": "https://apify.com/",
  "finalUrl": "https://apify.com/",
  "statusCode": 200,
  "title": "Apify: Full-stack web scraping and data extraction platform",
  "description": "Extract data from any website...",
  "techStack": ["Next.js", "React", "Cloudflare", "Tailwind"],
  "emails": ["support@apify.com"],
  "socialLinks": {
    "linkedin": ["https://www.linkedin.com/company/apifytech"],
    "twitter": [],
    "github": ["https://github.com/apify"],
    "youtube": []
  },
  "hygieneScore": 100,
  "checkedAt": "2026-12-12T03:00:00.000Z"
}
```

---

## Standby MCP Usage (`/mcp`)

Send JSON-RPC 2.0 `POST` requests to `/mcp`:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "verify_email_hygiene",
    "arguments": {
      "email": "support@apify.com",
      "checkDns": true,
      "maxTotalChargeUsd": 0.02
    }
  }
}
```

Supported JSON-RPC methods: `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`, `resources/list`, and `prompts/list`. Health check is available at `GET /health`.
