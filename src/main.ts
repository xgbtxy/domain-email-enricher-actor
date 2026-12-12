import { Actor, log } from 'apify';
import { runActor } from './actor.js';
import { ssrfViolationDns } from './ssrf.js';
import { startStandbyServer } from './standby.js';

await Actor.init();

const isStandbyMode =
  process.env.APIFY_META_ORIGIN === 'STANDBY' ||
  Actor.config.get('metaOrigin') === 'STANDBY';

if (isStandbyMode) {
  const handle = await startStandbyServer({ guard: ssrfViolationDns });
  log.info('B2B Domain & Email Hygiene Enricher Standby MCP server listening', {
    port: handle.port,
    mcpEndpoint: '/mcp',
  });

  await new Promise<void>((resolve) => {
    let closing = false;
    const shutdown = (signal: string) => {
      if (closing) return;
      closing = true;
      log.info(`Received ${signal}; closing Standby MCP server...`);
      void handle.close().finally(() => resolve());
    };
    process.once('SIGINT', () => shutdown('SIGINT'));
    process.once('SIGTERM', () => shutdown('SIGTERM'));
  });

  await Actor.exit();
} else {
  try {
    const input = await Actor.getInput();
    if (!input) {
      throw new Error(
        'Actor input is missing. Provide { "domains": ["apify.com"] } or { "emails": ["support@apify.com"] }.',
      );
    }
    const { summary } = await runActor(input, { guard: ssrfViolationDns });
    log.info('Domain and email enrichment run completed', summary);
  } finally {
    await Actor.exit();
  }
}
