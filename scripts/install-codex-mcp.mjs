#!/usr/bin/env node
import { copyFile, mkdir, readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const source = resolve(root, 'configs', 'mcp', 'codex-config.toml');
const target = resolve(root, '.codex', 'config.toml');
const force = process.argv.includes('--force');

await mkdir(dirname(target), { recursive: true });
let existing;
try {
  existing = await readFile(target, 'utf8');
} catch (error) {
  if (error?.code !== 'ENOENT') throw error;
}

const template = await readFile(source, 'utf8');
if (existing !== undefined && existing !== template && !force) {
  throw new Error('Refusing to overwrite .codex/config.toml; rerun with --force after reviewing the diff.');
}

if (existing === template) {
  console.log('Codex MCP project configuration is already installed.');
} else {
  await copyFile(source, target);
  console.log('Installed .codex/config.toml. Restart Codex in this repository to load JAK Shield.');
}
