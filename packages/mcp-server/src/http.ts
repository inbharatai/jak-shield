#!/usr/bin/env node
/**
 * MCP HTTP gateway — CLI entry. Resolves config from env, validates the boot
 * config (refuses an unauthenticated gateway on 0.0.0.0), builds the server via
 * the library factory, and listens. All importable logic lives in
 * `./http-server.ts` so the live-HTTP isolation test (review item 14) can boot
 * the real handler without spawning a process.
 */
import { createMcpHttpServer, resolveMcpHttpConfig, validateBootConfig } from './http-server.js';
import { createLogger } from '@jak-shield/shared';

const log = createLogger('mcp-http');

async function main(): Promise<void> {
  const cfg = resolveMcpHttpConfig();
  validateBootConfig(cfg);
  const server = await createMcpHttpServer(cfg);
  server.listen(cfg.port, cfg.host, () => {
    log.info(`JAK Shield MCP HTTP gateway listening on http://${cfg.host}:${cfg.port}/mcp`);
    log.info(`Per-tenant URL format: http://${cfg.host}:${cfg.port}/mcp/<tenantId>`);
    log.info(cfg.requireAuth ? 'API key auth REQUIRED (Authorization: Bearer jks_...)' : 'API key auth DISABLED (SHIELD_MCP_REQUIRE_AUTH=0)');
    log.info(`Body limit ${cfg.maxBodyBytes} bytes; transport cache max ${cfg.maxTransports} / TTL ${cfg.transportTtlMs}ms`);
  });
}

main().catch((err) => {
  log.error('fatal', err);
  process.exit(1);
});