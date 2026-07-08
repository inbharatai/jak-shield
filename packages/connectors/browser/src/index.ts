import { ToolRiskClass } from '@jak-shield/shared';
import type { ToolExecutionResult } from '@jak-shield/shared';
import { defineTool, registerConnectorTool, type ConnectorTool } from '@jak-shield/connectors-registry';
import { detectInjection } from '@jak-shield/prompt-shield';
import { fetchWithNetworkPolicy } from '@jak-shield/core';

const TIMEOUT_MS = Number(process.env.SHIELD_BROWSER_TIMEOUT_MS ?? 8_000);
const MAX_BYTES = Number(process.env.SHIELD_BROWSER_MAX_BYTES ?? 200_000);

const fetchTool: ConnectorTool = {
  metadata: defineTool('browser.fetch', 'Fetch a URL and return the response body (HTML/text). Output is scanned for injection.', ToolRiskClass.READ_ONLY, {
    type: 'object',
    properties: {
      url: { type: 'string' },
      headers: { type: 'object' },
    },
    required: ['url'],
  }),
  async execute(args): Promise<ToolExecutionResult> {
    const url = String(args['url'] ?? '');
    const headers = (args['headers'] ?? {}) as Record<string, string>;
    // P0-6 / P1-21: route through the SSRF network policy — loopback / private /
    // link-local / metadata hosts are blocked, redirects to them are blocked at
    // the hop, and the response is streamed with a byte cap (truncating beyond
    // MAX_BYTES) instead of buffering the whole body into an ArrayBuffer.
    const res = await fetchWithNetworkPolicy(url, { headers, maxBytes: MAX_BYTES, timeoutMs: TIMEOUT_MS });
    if (!res.success && res.status === 0) {
      return { success: false, error: res.error };
    }
    const inj = detectInjection(res.body, true);
    return {
      success: res.success,
      data: res.body,
      injectionDetectedInOutput: inj.detected,
      error: res.success ? undefined : res.error,
    };
  },
};

export function registerBrowserConnector(): void {
  registerConnectorTool(fetchTool);
}
