/**
 * Approval event consumer.
 *
 * Subscribes to the API's SSE stream (`/api/stream/approvals`) and ALSO polls
 * `/api/approvals?status=PENDING` on a fallback timer. SSE is the fast path;
 * the poll is the safety net for when the stream drops or the desktop started
 * after an approval was already queued. Either way, the popup reflects real
 * pending approvals — nothing is fabricated.
 */
import { EventEmitter } from 'node:events';
import { localApi, type ApprovalRecord } from './api-client.js';

export class ApprovalWatcher extends EventEmitter {
  private stream: AbortController | null = null;
  private pollTimer: NodeJS.Timeout | null = null;
  private seen = new Set<string>();
  private running = false;

  start(): void {
    if (this.running) return;
    this.running = true;
    void this.connectStream();
    this.pollTimer = setInterval(() => void this.refresh(), 5000);
    // Initial fetch so approvals that existed before launch surface immediately.
    void this.refresh();
  }

  async stop(): Promise<void> {
    this.running = false;
    if (this.pollTimer) clearInterval(this.pollTimer);
    this.pollTimer = null;
    this.stream?.abort();
    this.stream = null;
  }

  private async connectStream(): Promise<void> {
    if (!this.running) return;
    const ctrl = new AbortController();
    this.stream = ctrl;
    try {
      const res = await fetch(`http://127.0.0.1:${Number(process.env.JAK_SHIELD_API_PORT ?? 4100)}/api/stream/approvals`, {
        signal: ctrl.signal,
        headers: { accept: 'text/event-stream' },
      });
      if (!res.ok || !res.body) throw new Error(`stream ${res.status}`);
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buf = '';
          for (;;) {
            const { value, done } = await reader.read();
            if (done) break;
            buf += decoder.decode(value, { stream: true });
          let idx: number;
          while ((idx = buf.indexOf('\n\n')) !== -1) {
            const frame = buf.slice(0, idx);
            buf = buf.slice(idx + 2);
            this.handleFrame(frame);
          }
        }
    } catch {
      // Network error / API not up yet — retry shortly.
    }
    if (this.running) setTimeout(() => void this.connectStream(), 3000);
  }

  private handleFrame(frame: string): void {
    const dataLine = frame.split('\n').find((l) => l.startsWith('data:'));
    if (!dataLine) return;
    try {
      const evt = JSON.parse(dataLine.slice(5).trim()) as { type: string; approval: ApprovalRecord };
      if (evt.type === 'created' && !this.seen.has(evt.approval.id)) {
        this.seen.add(evt.approval.id);
        void this.refresh();
      }
    } catch {
      // Ignore malformed frame.
    }
  }

  private async refresh(): Promise<void> {
    try {
      const pending = await localApi.pendingApprovals(50);
      // Re-add any that came back (decided ones are removed server-side).
      for (const p of pending) this.seen.add(p.id);
      if (pending.length > 0) this.emit('pending', pending);
    } catch {
      // API not reachable — no fake approvals, just silent until it's back.
    }
  }
}