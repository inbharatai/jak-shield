import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { makeFakeElectron, cleanup, type FakeElectron } from './helpers.js';

let fe: FakeElectron;
vi.mock('electron', () => ({ app: { isPackaged: false, getAppPath: () => '.', getPath: () => fe._userData } }));

function readerFromChunks(chunks: Uint8Array[]): { read: () => Promise<{ done: boolean; value?: Uint8Array }> } {
  let i = 0;
  return {
    read: async () => {
      if (i >= chunks.length) return { done: true };
      return { done: false, value: chunks[i++] };
    },
  };
}

describe('approval watcher (SSE + poll)', () => {
  beforeEach(() => { fe = makeFakeElectron(); });
  afterEach(() => cleanup(fe));

  it('parses an SSE created frame and emits pending approvals', async () => {
    const approval = {
      id: 'ap1', tenantId: 'local', toolName: 'shell.exec',
      argsRedacted: { cmd: 'rm -rf /' }, reason: 'dangerous', risk: 'CRITICAL',
      status: 'PENDING', createdAt: new Date().toISOString(),
    };
    const frame = `event: approval\ndata: ${JSON.stringify({ type: 'created', approval })}\n\n`;
    const enc = new TextEncoder();

    const fetchMock = vi.fn(async (url: string) => {
      if (String(url).includes('/api/stream/approvals')) {
        return { ok: true, status: 200, body: { getReader: () => readerFromChunks([enc.encode(frame)]) } };
      }
      // pendingApprovals endpoint → return the one approval so refresh surfaces it.
      return { ok: true, status: 200, json: async () => [approval] };
    });
    vi.stubGlobal('fetch', fetchMock as unknown as typeof fetch);

    const { ApprovalWatcher } = await import('../src/approvals.js');
    const watcher = new ApprovalWatcher();
    const seen: unknown[] = [];
    watcher.on('pending', (a) => seen.push(a));
    watcher.start();
    // Give the async fetch + poll a moment to process the frame + refresh.
    await new Promise((r) => setTimeout(r, 800));
    await watcher.stop();
    expect(seen.length).toBeGreaterThanOrEqual(1);
    const list = seen[0] as Array<{ id: string; toolName: string }>;
    expect(list[0].id).toBe('ap1');
    expect(list[0].toolName).toBe('shell.exec');
    vi.unstubAllGlobals();
  });

  it('reports nothing when the API is unreachable (no fake approvals)', async () => {
    const fetchMock = vi.fn(async () => { throw new Error('ECONNREFUSED'); });
    vi.stubGlobal('fetch', fetchMock as unknown as typeof fetch);
    const { ApprovalWatcher } = await import('../src/approvals.js');
    const watcher = new ApprovalWatcher();
    const seen: unknown[] = [];
    watcher.on('pending', (a) => seen.push(a));
    watcher.start();
    await new Promise((r) => setTimeout(r, 150));
    await watcher.stop();
    expect(seen.length).toBe(0);
    vi.unstubAllGlobals();
  });
});