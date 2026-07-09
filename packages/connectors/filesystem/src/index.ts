import { promises as fs } from 'node:fs';
import * as path from 'node:path';
import { ToolRiskClass } from '@jak-shield/shared';
import type { PolicyDecision, ToolCallContext, ToolExecutionResult } from '@jak-shield/shared';
import { defineTool, registerConnectorTool, type ConnectorTool } from '@jak-shield/connectors-registry';
import { getSandboxRoot } from '@jak-shield/policy-engine';

// P1-11: the sandbox root is resolved to its REALPATH once (cached per lexical
// root) so symlink/junction escape is caught by comparing the realpath of each
// target — not just a lexical `path.relative` check, which a symlink inside the
// sandbox pointing outside (`ln -s /etc/passwd sandbox/escape`) defeats.
const realRootCache = new Map<string, string>();
async function realRoot(root: string): Promise<string> {
  const cached = realRootCache.get(root);
  if (cached) return cached;
  const real = await fs.realpath(root);
  realRootCache.set(root, real);
  return real;
}

/**
 * Resolve `p` to a path that is verifiably inside the sandbox, checking BOTH:
 *   - lexical containment (`..` traversal), and
 *   - realpath containment: resolve the deepest EXISTING ancestor of the target
 *     via realpath and confirm it is under the real sandbox root, then re-attach
 *     any non-existent tail components and re-verify lexical containment.
 * Throws if either check fails. Used by read / write / delete / list.
 */
async function safePath(p: string): Promise<string> {
  const root = getSandboxRoot();
  const resolved = path.resolve(root, p.replace(/^[\/\\]+/, ''));
  const rel = path.relative(root, resolved);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error(`filesystem: refusing to access path outside sandbox: ${p}`);
  }
  const rRoot = await realRoot(root);
  let dir = resolved;
  const tail: string[] = [];
  // Walk up to the deepest existing ancestor, then re-attach the remainder.
  for (;;) {
    let real: string;
    try {
      real = await fs.realpath(dir);
    } catch {
      tail.unshift(path.basename(dir));
      const parent = path.dirname(dir);
      if (parent === dir) throw new Error(`filesystem: cannot resolve ancestor for: ${p}`);
      dir = parent;
      continue;
    }
    const rrel = path.relative(rRoot, real);
    if (rrel.startsWith('..') || path.isAbsolute(rrel)) {
      throw new Error(`filesystem: realpath escapes sandbox: ${p}`);
    }
    let final = real;
    for (const seg of tail) final = path.join(final, seg);
    const frel = path.relative(rRoot, final);
    if (frel.startsWith('..') || path.isAbsolute(frel)) {
      throw new Error(`filesystem: path escapes sandbox after realpath: ${p}`);
    }
    return final;
  }
}

const readTool: ConnectorTool = {
  metadata: defineTool('filesystem.read', 'Read a file inside the JAK Shield sandbox', ToolRiskClass.READ_ONLY, {
    type: 'object',
    properties: {
      path: { type: 'string', description: 'Path relative to the sandbox root' },
    },
    required: ['path'],
  }),
  async execute(args, _ctx: ToolCallContext, _decision: PolicyDecision): Promise<ToolExecutionResult> {
    const p = String(args['path'] ?? '');
    try {
      const file = await safePath(p);
      const data = await fs.readFile(file, 'utf-8');
      return { success: true, data };
    } catch (err) {
      return { success: false, error: (err as Error).message };
    }
  },
};

const writeTool: ConnectorTool = {
  metadata: defineTool('filesystem.write', 'Write a file inside the JAK Shield sandbox', ToolRiskClass.WRITE, {
    type: 'object',
    properties: {
      path: { type: 'string' },
      content: { type: 'string' },
    },
    required: ['path', 'content'],
  }),
  async execute(args): Promise<ToolExecutionResult> {
    const p = String(args['path'] ?? '');
    const content = String(args['content'] ?? '');
    try {
      const file = await safePath(p);
      await fs.mkdir(path.dirname(file), { recursive: true });
      await fs.writeFile(file, content, 'utf-8');
      return { success: true, data: `wrote ${content.length} bytes to ${p}` };
    } catch (err) {
      return { success: false, error: (err as Error).message };
    }
  },
};

const deleteTool: ConnectorTool = {
  metadata: defineTool('filesystem.delete', 'Delete a file inside the JAK Shield sandbox', ToolRiskClass.DESTRUCTIVE, {
    type: 'object',
    properties: { path: { type: 'string' } },
    required: ['path'],
  }),
  async execute(args): Promise<ToolExecutionResult> {
    const p = String(args['path'] ?? '');
    try {
      const file = await safePath(p);
      await fs.unlink(file);
      return { success: true, data: `deleted ${p}` };
    } catch (err) {
      return { success: false, error: (err as Error).message };
    }
  },
};

const listTool: ConnectorTool = {
  metadata: defineTool('filesystem.list', 'List files in a sandbox directory', ToolRiskClass.READ_ONLY, {
    type: 'object',
    properties: { path: { type: 'string', default: '.' } },
  }),
  async execute(args): Promise<ToolExecutionResult> {
    const p = String(args['path'] ?? '.');
    try {
      const dir = await safePath(p);
      const entries = await fs.readdir(dir);
      return { success: true, data: entries.join('\n') };
    } catch (err) {
      return { success: false, error: (err as Error).message };
    }
  },
};

export function registerFilesystemConnector(): void {
  registerConnectorTool(readTool);
  registerConnectorTool(writeTool);
  registerConnectorTool(deleteTool);
  registerConnectorTool(listTool);
}
