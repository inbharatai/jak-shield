#!/usr/bin/env node
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { createShieldServer, bootSettings } from './server.js';
import { createLogger } from '@jak-shield/shared';
import { assertSigningSecretReady } from '@jak-shield/core';
import { assertCapabilityPolicyReady } from '@jak-shield/policy-engine';

const log = createLogger('mcp-stdio');

async function main(): Promise<void> {
  // P1-18: fail closed in production if the signing secret or the capability-
  // token policy is missing/invalid (enforcement ON but cap-token secret is dev).
  assertSigningSecretReady();
  assertCapabilityPolicyReady();
  await bootSettings();
  const server = createShieldServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
  log.info('JAK Shield MCP server (stdio) ready');
}

main().catch((err) => {
  log.error('fatal', err);
  process.exit(1);
});
