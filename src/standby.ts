import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { z } from 'zod';
import { defaultFetch, type ActorDeps } from './actor.js';
import { ChargeTracker, PPE_PRICES_USD, type ChargeClient } from './charging.js';
import { defaultDnsResolver, verifyEmailHygiene } from './dnsHygiene.js';
import { enrichDomain } from './enricher.js';
import { ssrfViolation } from './ssrf.js';

export const ACTOR_VERSION = '0.1.0';
export const DEFAULT_MCP_PROTOCOL_VERSION = '2025-06-18';
export const SUPPORTED_MCP_PROTOCOL_VERSIONS = [
  '2025-11-25',
  '2025-06-18',
  '2025-03-26',
  '2024-11-05',
] as const;

const MAX_BODY_BYTES = 1_048_576; // 1 MiB JSON-RPC payload cap

const CORS_HEADERS: Record<string, string> = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers':
    'Content-Type, Accept, Authorization, Mcp-Session-Id, Mcp-Protocol-Version',
};

const READ_ONLY_TOOL_ANNOTATIONS = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: true,
} as const;

const EnrichB2bDomainArgsSchema = z
  .object({
    domain: z.string().min(1, 'Domain or URL is required'),
    inspectPages: z.boolean().default(true),
    checkDns: z.boolean().default(true),
    maxPagesPerDomain: z.number().int().min(1).max(5).default(2),
    requestTimeoutMs: z.number().int().min(1000).max(30000).default(10000),
    maxTotalChargeUsd: z.number().min(0).max(100).default(0),
  })
  .strict();

const VerifyEmailHygieneArgsSchema = z
  .object({
    email: z.string().min(1, 'Email address is required'),
    checkDns: z.boolean().default(true),
    requestTimeoutMs: z.number().int().min(1000).max(30000).default(10000),
    maxTotalChargeUsd: z.number().min(0).max(100).default(0),
  })
  .strict();

export const STANDBY_MCP_TOOLS = [
  {
    name: 'enrich_b2b_domain',
    title: 'Enrich B2B Domain (Contacts, Tech Stack & DNS Hygiene)',
    description:
      'Enriches a public B2B domain or URL with homepage/contact metadata, OpenGraph, JSON-LD Organization schemas, visible/mailto emails, social links, passive tech-stack fingerprints, and MX/SPF/DMARC DNS hygiene with strict SSRF protection and optional maxTotalChargeUsd PPE spend cap.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['domain'],
      properties: {
        domain: {
          type: 'string',
          description: 'Public B2B domain or HTTP/HTTPS URL (e.g. "apify.com" or "https://stripe.com").',
        },
        inspectPages: {
          type: 'boolean',
          default: true,
          description: 'Fetch homepage and /contact or /about pages for metadata, contacts, and tech stack.',
        },
        checkDns: {
          type: 'boolean',
          default: true,
          description: 'Resolve MX, SPF, and DMARC TXT records via node:dns with DoH fallback.',
        },
        maxPagesPerDomain: {
          type: 'integer',
          minimum: 1,
          maximum: 5,
          default: 2,
          description: 'Maximum number of pages to inspect per domain (1-5).',
        },
        requestTimeoutMs: {
          type: 'integer',
          minimum: 1000,
          maximum: 30000,
          default: 10000,
          description: 'Per-request HTTP timeout in milliseconds.',
        },
        maxTotalChargeUsd: {
          type: 'number',
          minimum: 0,
          maximum: 100,
          default: 0,
          description: 'Optional PPE spend cap in USD per request (0 = unlimited).',
        },
      },
    },
    annotations: READ_ONLY_TOOL_ANNOTATIONS,
  },
  {
    name: 'verify_email_hygiene',
    title: 'Verify Email Deliverability & DNS Hygiene (MX/SPF/DMARC)',
    description:
      'Checks an email address for syntax validity, disposable domain, free-provider, role-account status, and MX/SPF/DMARC DNS authentication hygiene without opening raw SMTP port-25 sockets.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['email'],
      properties: {
        email: {
          type: 'string',
          description: 'Email address to verify (e.g. "support@apify.com").',
        },
        checkDns: {
          type: 'boolean',
          default: true,
          description: 'Resolve MX, SPF, and DMARC TXT records for the email domain.',
        },
        requestTimeoutMs: {
          type: 'integer',
          minimum: 1000,
          maximum: 30000,
          default: 10000,
          description: 'Per-request DoH fallback timeout in milliseconds.',
        },
        maxTotalChargeUsd: {
          type: 'number',
          minimum: 0,
          maximum: 100,
          default: 0,
          description: 'Optional PPE spend cap in USD per request (0 = unlimited).',
        },
      },
    },
    annotations: READ_ONLY_TOOL_ANNOTATIONS,
  },
] as const;

export type StandbyDeps = Partial<ActorDeps & { port?: number; chargeClient?: ChargeClient }>;

export interface StandbyServerHandle {
  server: Server;
  port: number;
  url: string;
  close: () => Promise<void>;
}

type JsonRpcId = string | number | null;

function sendJson(res: ServerResponse, statusCode: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(statusCode, {
    ...CORS_HEADERS,
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload),
  });
  res.end(payload);
}

function sendJsonRpcResult(res: ServerResponse, id: JsonRpcId, result: unknown): void {
  sendJson(res, 200, {
    jsonrpc: '2.0',
    id,
    result,
  });
}

function sendJsonRpcError(
  res: ServerResponse,
  statusCode: number,
  id: JsonRpcId,
  code: number,
  message: string,
  data?: unknown,
): void {
  sendJson(res, statusCode, {
    jsonrpc: '2.0',
    id,
    error: data === undefined ? { code, message } : { code, message, data },
  });
}

async function readRequestBody(req: IncomingMessage): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    const chunks: Buffer[] = [];
    let totalBytes = 0;

    req.on('data', (chunk: Buffer | string) => {
      const buf = typeof chunk === 'string' ? Buffer.from(chunk) : chunk;
      totalBytes += buf.length;
      if (totalBytes > MAX_BODY_BYTES) {
        reject(new Error('Payload too large'));
        req.destroy();
        return;
      }
      chunks.push(buf);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf-8')));
    req.on('error', reject);
  });
}

function negotiateProtocolVersion(requested: unknown): string {
  if (
    typeof requested === 'string' &&
    (SUPPORTED_MCP_PROTOCOL_VERSIONS as readonly string[]).includes(requested)
  ) {
    return requested;
  }
  return DEFAULT_MCP_PROTOCOL_VERSION;
}

function normalizeRpcId(rawId: unknown): JsonRpcId {
  if (typeof rawId === 'string' || typeof rawId === 'number' || rawId === null) {
    return rawId;
  }
  return null;
}

/**
 * Creates a pure node:http Standby Web & Streamable HTTP MCP Server for Apify Standby Mode.
 */
export function createStandbyServer(deps: StandbyDeps = {}): Server {
  const fetchFn = deps.fetchFn ?? defaultFetch;
  const dnsFn = deps.dnsFn ?? defaultDnsResolver;
  const guard = deps.guard ?? ssrfViolation;
  const chargeClient = deps.chargeClient;

  return createServer(async (req, res) => {
    try {
      const method = (req.method ?? 'GET').toUpperCase();
      const pathname = new URL(req.url ?? '/', 'http://localhost').pathname;

      if (method === 'OPTIONS') {
        res.writeHead(204, CORS_HEADERS);
        res.end();
        return;
      }

      if (method === 'GET' && pathname === '/') {
        if (req.headers['x-apify-container-server-readiness-probe'] !== undefined) {
          const readyText = 'Ready';
          res.writeHead(200, {
            ...CORS_HEADERS,
            'Content-Type': 'text/plain; charset=utf-8',
            'Content-Length': Buffer.byteLength(readyText),
          });
          res.end(readyText);
          return;
        }

        sendJson(res, 200, {
          actor: 'xgbtxy/domain-email-enricher',
          version: ACTOR_VERSION,
          mode: 'standby-mcp',
          mcpEndpoint: '/mcp',
          payPerEvent: {
            'actor-start': PPE_PRICES_USD['actor-start'],
            'domain-enriched': PPE_PRICES_USD['domain-enriched'],
            'email-checked': PPE_PRICES_USD['email-checked'],
          },
        });
        return;
      }

      if (method === 'GET' && pathname === '/health') {
        sendJson(res, 200, {
          ok: true,
          mode: 'standby-mcp',
          version: ACTOR_VERSION,
        });
        return;
      }

      if (pathname === '/mcp') {
        if (method !== 'POST') {
          res.writeHead(405, {
            ...CORS_HEADERS,
            Allow: 'POST, OPTIONS',
            'Content-Type': 'application/json; charset=utf-8',
          });
          res.end(
            JSON.stringify({
              error: 'Method Not Allowed. Send JSON-RPC 2.0 POST requests to /mcp.',
            }),
          );
          return;
        }

        let rawBody: string;
        try {
          rawBody = await readRequestBody(req);
        } catch {
          sendJsonRpcError(res, 400, null, -32600, 'Invalid Request: Payload exceeds size limit');
          return;
        }

        let parsed: unknown;
        try {
          if (!rawBody.trim()) {
            throw new SyntaxError('Empty body');
          }
          parsed = JSON.parse(rawBody);
        } catch {
          sendJsonRpcError(res, 400, null, -32700, 'Parse error');
          return;
        }

        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          sendJsonRpcError(res, 400, null, -32600, 'Invalid Request');
          return;
        }

        const msg = parsed as Record<string, unknown>;
        const hasId = 'id' in msg && msg.id !== undefined;
        const rpcId = normalizeRpcId(msg.id);

        if (
          msg.jsonrpc !== '2.0' ||
          typeof msg.method !== 'string' ||
          msg.method.trim().length === 0 ||
          (hasId &&
            typeof msg.id !== 'string' &&
            typeof msg.id !== 'number' &&
            msg.id !== null)
        ) {
          sendJsonRpcError(res, 400, rpcId, -32600, 'Invalid Request');
          return;
        }

        // JSON-RPC 2.0 Notifications MUST return HTTP 202 with empty body
        if (!hasId) {
          res.writeHead(202, CORS_HEADERS);
          res.end();
          return;
        }

        const rpcMethod = msg.method;
        const params =
          msg.params && typeof msg.params === 'object' && !Array.isArray(msg.params)
            ? (msg.params as Record<string, unknown>)
            : {};

        switch (rpcMethod) {
          case 'initialize': {
            const protocolVersion = negotiateProtocolVersion(params.protocolVersion);
            sendJsonRpcResult(res, rpcId, {
              protocolVersion,
              capabilities: {
                tools: {
                  listChanged: false,
                },
              },
              serverInfo: {
                name: 'domain-email-enricher',
                title: 'B2B Domain, Email Hygiene & Tech-Stack Enricher',
                version: ACTOR_VERSION,
              },
            });
            return;
          }

          case 'ping': {
            sendJsonRpcResult(res, rpcId, {});
            return;
          }

          case 'resources/list': {
            sendJsonRpcResult(res, rpcId, { resources: [] });
            return;
          }

          case 'prompts/list': {
            sendJsonRpcResult(res, rpcId, { prompts: [] });
            return;
          }

          case 'tools/list': {
            sendJsonRpcResult(res, rpcId, { tools: STANDBY_MCP_TOOLS });
            return;
          }

          case 'tools/call': {
            const toolName = params.name;
            if (typeof toolName !== 'string' || !toolName) {
              sendJsonRpcError(res, 200, rpcId, -32602, 'Invalid params: Missing tool name');
              return;
            }

            const rawArgs =
              params.arguments === undefined
                ? {}
                : params.arguments &&
                    typeof params.arguments === 'object' &&
                    !Array.isArray(params.arguments)
                  ? params.arguments
                  : null;

            if (rawArgs === null) {
              sendJsonRpcError(
                res,
                200,
                rpcId,
                -32602,
                'Invalid params: arguments must be an object',
              );
              return;
            }

            if (toolName === 'enrich_b2b_domain') {
              const parsedArgs = EnrichB2bDomainArgsSchema.safeParse(rawArgs);
              if (!parsedArgs.success) {
                sendJsonRpcError(
                  res,
                  200,
                  rpcId,
                  -32602,
                  `Invalid params for enrich_b2b_domain: ${parsedArgs.error.issues.map((i) => i.message).join('; ')}`,
                );
                return;
              }

              const tracker = new ChargeTracker(chargeClient, parsedArgs.data.maxTotalChargeUsd);
              const result = await enrichDomain(parsedArgs.data.domain, {
                inspectPages: parsedArgs.data.inspectPages,
                checkDns: parsedArgs.data.checkDns,
                maxPagesPerDomain: parsedArgs.data.maxPagesPerDomain,
                requestTimeoutMs: parsedArgs.data.requestTimeoutMs,
                fetchFn,
                dnsFn,
                guard,
              });

              if (!result.error) {
                await tracker.safeCharge('actor-start', 1);
                await tracker.safeCharge('domain-enriched', 1);
              }

              const payload = {
                result,
                charges: tracker.getRecords(),
                totalChargedUsd: tracker.getTotalChargedUsd(),
              };

              sendJsonRpcResult(res, rpcId, {
                content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
                structuredContent: payload,
                isError: Boolean(result.error),
              });
              return;
            }

            if (toolName === 'verify_email_hygiene') {
              const parsedArgs = VerifyEmailHygieneArgsSchema.safeParse(rawArgs);
              if (!parsedArgs.success) {
                sendJsonRpcError(
                  res,
                  200,
                  rpcId,
                  -32602,
                  `Invalid params for verify_email_hygiene: ${parsedArgs.error.issues.map((i) => i.message).join('; ')}`,
                );
                return;
              }

              const tracker = new ChargeTracker(chargeClient, parsedArgs.data.maxTotalChargeUsd);
              const result = await verifyEmailHygiene(parsedArgs.data.email, {
                checkDns: parsedArgs.data.checkDns,
                dnsFn,
                fetchFn,
                guard,
                timeoutMs: Math.min(parsedArgs.data.requestTimeoutMs, 5000),
              });

              if (!result.error) {
                await tracker.safeCharge('actor-start', 1);
                await tracker.safeCharge('email-checked', 1);
              }

              const payload = {
                result,
                charges: tracker.getRecords(),
                totalChargedUsd: tracker.getTotalChargedUsd(),
              };

              sendJsonRpcResult(res, rpcId, {
                content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
                structuredContent: payload,
                isError: Boolean(result.error),
              });
              return;
            }

            sendJsonRpcError(res, 200, rpcId, -32602, `Unknown tool: ${toolName}`);
            return;
          }

          default: {
            sendJsonRpcError(res, 200, rpcId, -32601, `Method not found: ${rpcMethod}`);
            return;
          }
        }
      }

      sendJson(res, 404, {
        error: 'Not Found',
        mcpEndpoint: '/mcp',
      });
    } catch (err) {
      if (!res.headersSent) {
        sendJsonRpcError(
          res,
          500,
          null,
          -32603,
          err instanceof Error ? err.message : 'Internal server error',
        );
      } else {
        res.end();
      }
    }
  });
}

/**
 * Starts the Standby HTTP + Streamable MCP server on ACTOR_WEB_SERVER_PORT / APIFY_CONTAINER_PORT / 4321.
 */
export async function startStandbyServer(deps: StandbyDeps = {}): Promise<StandbyServerHandle> {
  const requestedPort =
    deps.port ??
    Number(process.env.ACTOR_WEB_SERVER_PORT || process.env.APIFY_CONTAINER_PORT || 4321);

  const server = createStandbyServer(deps);

  await new Promise<void>((resolve, reject) => {
    const onError = (err: Error) => {
      server.off('listening', onListening);
      reject(err);
    };
    const onListening = () => {
      server.off('error', onError);
      resolve();
    };
    server.once('error', onError);
    server.once('listening', onListening);
    server.listen(requestedPort);
  });

  const addr = server.address() as AddressInfo | null;
  const actualPort = addr && typeof addr === 'object' ? addr.port : requestedPort;

  return {
    server,
    port: actualPort,
    url: `http://127.0.0.1:${actualPort}`,
    close: () =>
      new Promise<void>((resolve, reject) => {
        if (!server.listening) {
          resolve();
          return;
        }
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}
