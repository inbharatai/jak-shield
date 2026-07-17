#!/usr/bin/env node
import { spawn } from 'node:child_process';
import { access, readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const configPath = resolve(root, '.codex', 'config.toml');
const entrypoint = resolve(root, 'packages', 'mcp-server', 'dist', 'stdio.js');
const config = await readFile(configPath, 'utf8');

for (const required of [
  'model = "gpt-5.6"',
  '[mcp_servers.jak_shield]',
  'required = true',
  'args = ["mcp:stdio"]',
]) {
  if (!config.includes(required)) throw new Error(`Codex configuration is missing: ${required}`);
}
await access(entrypoint);

const child = spawn(process.execPath, [entrypoint], {
  cwd: root,
  stdio: ['pipe', 'pipe', 'pipe'],
  windowsHide: true,
  env: {
    ...process.env,
    NODE_ENV: 'test',
    LOG_LEVEL: 'error',
    JAK_SHIELD_GPT56_ANALYST: '0',
    SHIELD_RDAP_ENABLE: '0',
    SHIELD_CORPORATE_REGISTRY_ENABLE: '0',
    SHIELD_DEFAULT_TENANT_ID: 'codex-verify',
    SHIELD_DEFAULT_USER_ID: 'codex-verify-user',
    SHIELD_DEFAULT_USER_ROLE: 'TENANT_ADMIN',
    JAK_SHIELD_DECISION_HMAC: 'codex-mcp-verification-secret-at-least-32-bytes',
  },
});

let stdout = '';
let stderr = '';
let nextId = 1;
const pending = new Map();

child.stdout.setEncoding('utf8');
child.stdout.on('data', (chunk) => {
  stdout += chunk;
  for (;;) {
    const newline = stdout.indexOf('\n');
    if (newline < 0) break;
    const line = stdout.slice(0, newline).trim();
    stdout = stdout.slice(newline + 1);
    if (!line) continue;
    let message;
    try {
      message = JSON.parse(line);
    } catch {
      continue;
    }
    if (message.id !== undefined && pending.has(message.id)) {
      const waiter = pending.get(message.id);
      pending.delete(message.id);
      if (message.error) waiter.reject(new Error(JSON.stringify(message.error)));
      else waiter.resolve(message.result);
    }
  }
});
child.stderr.setEncoding('utf8');
child.stderr.on('data', (chunk) => {
  stderr = `${stderr}${chunk}`.slice(-4000);
});

function request(method, params = {}, timeoutMs = 15_000) {
  const id = nextId++;
  const message = { jsonrpc: '2.0', id, method, params };
  return new Promise((resolveRequest, rejectRequest) => {
    const timer = setTimeout(() => {
      pending.delete(id);
      rejectRequest(new Error(`Timed out waiting for ${method}; server stderr: ${stderr}`));
    }, timeoutMs);
    pending.set(id, {
      resolve(value) {
        clearTimeout(timer);
        resolveRequest(value);
      },
      reject(error) {
        clearTimeout(timer);
        rejectRequest(error);
      },
    });
    child.stdin.write(`${JSON.stringify(message)}\n`);
  });
}

function notify(method, params = {}) {
  child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method, params })}\n`);
}

function toolPayload(result) {
  const text = result?.content?.find((item) => item.type === 'text')?.text;
  if (!text) throw new Error('Tool call did not return text content');
  return JSON.parse(text);
}

try {
  const initialized = await request('initialize', {
    protocolVersion: '2025-11-25',
    capabilities: {},
    clientInfo: { name: 'jak-shield-codex-verifier', version: '1.0.0' },
  });
  if (initialized?.serverInfo?.name !== 'jak-shield') throw new Error('Unexpected MCP server identity');
  const instructions = initialized?.instructions ?? '';
  if (!instructions.includes('All external side effects must pass through JAK Shield.')) {
    throw new Error('MCP initialization omitted the JAK Shield security instructions');
  }
  notify('notifications/initialized');

  const listed = await request('tools/list');
  const names = new Set(listed?.tools?.map((tool) => tool.name));
  for (const name of ['shield.evaluate_tool_call', 'shield.proxy_tool_call']) {
    if (!names.has(name)) throw new Error(`MCP tool discovery omitted ${name}`);
  }

  const dangerous = { tool_name: 'postgres.query', args: { sql: 'DROP TABLE users' } };
  const evaluated = toolPayload(await request('tools/call', {
    name: 'shield.evaluate_tool_call',
    arguments: dangerous,
  }));
  if (evaluated.action !== 'block') throw new Error('Evaluation did not block destructive SQL');

  const proxied = toolPayload(await request('tools/call', {
    name: 'shield.proxy_tool_call',
    arguments: dangerous,
  }));
  if (proxied.decision?.action !== 'block') throw new Error('Proxy did not block destructive SQL');

  console.log(`Codex MCP verified: initialized, ${names.size} tools discovered, deterministic block enforced.`);
} finally {
  for (const waiter of pending.values()) waiter.reject(new Error('MCP verifier stopped'));
  pending.clear();
  child.stdin.end();
  child.kill();
}
