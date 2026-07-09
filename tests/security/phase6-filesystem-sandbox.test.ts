/**
 * P1-11 — filesystem connector realpath sandbox.
 *
 * The old `safePath` did only a LEXICAL `path.relative` containment check,
 * which a symlink inside the sandbox pointing outside (`ln -s /etc/passwd
 * sandbox/escape`) defeats: the path looks lexically inside the sandbox but
 * resolves outside it. The fix resolves the sandbox root AND the target's
 * deepest-existing-ancestor via `fs.realpath`, then re-checks containment on
 * the REAL paths.
 *
 * WHY THIS IS ITS OWN FILE: `getSandboxRoot()` (in
 * `@jak-shield/policy-engine`'s `filesystem-sandbox` rule) captures the sandbox
 * root from `SHIELD_FS_SANDBOX_ROOT` at MODULE-LOAD time into a module-level
 * const. The filesystem connector imports `getSandboxRoot` from policy-engine,
 * and `@jak-shield/connectors-registry` itself imports policy-engine. So the
 * FIRST import of policy-engine in this file MUST happen AFTER the env var is
 * set — otherwise the default root (`cwd/.shield-sandbox`) is locked in. This
 * file therefore has NO top-level import that pulls policy-engine; the
 * connector bundle is loaded with a dynamic `await import(...)` inside
 * `beforeAll`, after the env var is set. Vitest isolates the module registry
 * per test FILE, so other files that import policy-engine at their top level do
 * not pollute this file's sandbox root.
 *
 * One sandbox is created for the whole file and shared by every test (the
 * module-level sandbox root + `realRootCache` are captured once, on the first
 * dynamic import, so per-test roots are not possible within a single file).
 *
 * No mocks: the real `fs.realpath`, the real connector tools, real files on
 * disk. Directory junctions are used on Windows (they need no elevated
 * privilege, unlike symlinks) so the escape test actually runs here; `symlink`
 * is used elsewhere.
 */
import { beforeAll, afterAll, describe, expect, it } from 'vitest';
import { mkdtempSync, writeFileSync, rmSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// Junctions work on Windows without admin privilege; symlinks need it. The
// probe uses the platform-appropriate link type so the escape test runs on the
// developer's Windows machine, not only on CI.
const LINK_TYPE: 'junction' | 'dir' = process.platform === 'win32' ? 'junction' : 'dir';

const canSymlink = (() => {
  try {
    const a = mkdtempSync(join(tmpdir(), 'shield-probe-'));
    const b = mkdtempSync(join(tmpdir(), 'shield-probe-'));
    symlinkSync(b, join(a, 'link'), LINK_TYPE);
    rmSync(a, { recursive: true, force: true });
    rmSync(b, { recursive: true, force: true });
    return true;
  } catch {
    return false;
  }
})();

describe('P1-11 filesystem realpath sandbox', () => {
  let sandbox: string;
  // `any`-typed to avoid importing the connector type from a module that would
  // pull policy-engine at this file's top level.
  let read!: { execute: (args: { path: string }) => Promise<{ success: boolean; data?: string; error?: string }> };
  let write!: { execute: (args: { path: string; content: string }) => Promise<{ success: boolean; data?: string; error?: string }> };
  let del!: { execute: (args: { path: string }) => Promise<{ success: boolean; data?: string; error?: string }> };
  let list!: { execute: (args: { path: string }) => Promise<{ success: boolean; data?: string; error?: string }> };

  // The dynamic import of the connector bundle pulls policy-engine + every
  // connector, which under FULL-suite load (concurrent transform/collect across
  // 80+ files) can exceed the default 10s hook timeout — but only then. Run in
  // isolation it completes in ~2s. Give it room so this file is not flaky under
  // `pnpm test:unit`.
  beforeAll(async () => {
    sandbox = mkdtempSync(join(tmpdir(), 'shield-fs-'));
    // MUST be set before the dynamic import so `getSandboxRoot()` captures it.
    process.env.SHIELD_FS_SANDBOX_ROOT = sandbox;
    const { registerAllConnectors } = await import('@jak-shield/connectors-bundle');
    const { getConnectorTool } = await import('@jak-shield/connectors-registry');
    registerAllConnectors();
    read = getConnectorTool('filesystem.read') as typeof read;
    write = getConnectorTool('filesystem.write') as typeof write;
    del = getConnectorTool('filesystem.delete') as typeof del;
    list = getConnectorTool('filesystem.list') as typeof list;
    expect(read).not.toBeNull();
  }, 30000);

  afterAll(() => {
    delete process.env.SHIELD_FS_SANDBOX_ROOT;
    rmSync(sandbox, { recursive: true, force: true });
  });

  it('reads and writes a legit file inside the sandbox (realpath under root)', async () => {
    const w = await write.execute({ path: 'notes/hello.txt', content: 'safe content' });
    expect(w.success).toBe(true);
    const r = await read.execute({ path: 'notes/hello.txt' });
    expect(r.success).toBe(true);
    expect(r.data).toBe('safe content');
  });

  it('lists a sandbox directory', async () => {
    await write.execute({ path: 'lst/a.txt', content: 'a' });
    await write.execute({ path: 'lst/b.txt', content: 'b' });
    const r = await list.execute({ path: 'lst' });
    expect(r.success).toBe(true);
    expect(r.data).toContain('a.txt');
    expect(r.data).toContain('b.txt');
  });

  it('blocks lexical `..` traversal outside the sandbox', async () => {
    const r = await read.execute({ path: '../../../etc/passwd' });
    expect(r.success).toBe(false);
    expect(String(r.error)).toContain('outside sandbox');
  });

  it.skipIf(!canSymlink)('blocks a symlink/junction inside the sandbox pointing outside (realpath escape)', async () => {
    // A directory outside the sandbox, with a secret file, junctioned/symlinked
    // IN. The lexical check passes (`escape` is under sandbox); the realpath
    // check must catch that it resolves outside and refuse.
    const outside = mkdtempSync(join(tmpdir(), 'shield-out-'));
    writeFileSync(join(outside, 'secret.txt'), 'exfil');
    symlinkSync(outside, join(sandbox, 'escape'), LINK_TYPE);
    try {
      const r = await read.execute({ path: 'escape/secret.txt' });
      expect(r.success).toBe(false);
      expect(String(r.error)).toMatch(/escapes sandbox/i);
    } finally {
      rmSync(outside, { recursive: true, force: true });
    }
  });

  it('deletes a file inside the sandbox', async () => {
    await write.execute({ path: 'gone.txt', content: 'x' });
    const d = await del.execute({ path: 'gone.txt' });
    expect(d.success).toBe(true);
    const r = await read.execute({ path: 'gone.txt' });
    expect(r.success).toBe(false); // truly gone
  });
});