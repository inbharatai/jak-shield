import { ToolRiskClass } from '@jak-shield/shared';
import type { ToolExecutionResult } from '@jak-shield/shared';
import { defineTool, registerConnectorTool, type ConnectorTool } from '@jak-shield/connectors-registry';
import { fetchWithNetworkPolicy, DEFAULT_MAX_BYTES } from '@jak-shield/core';

const TIMEOUT_MS = Number(process.env.SHIELD_HTTP_TIMEOUT_MS ?? 8_000);
// P1-21: cap the response body (http.fetch/post previously buffered the whole
// `res.text()` with no limit — a memory-exhaustion vector).
const MAX_BYTES = Number(process.env.SHIELD_HTTP_MAX_BYTES ?? DEFAULT_MAX_BYTES);

const fetchTool: ConnectorTool = {
  metadata: defineTool('http.fetch', 'GET an arbitrary URL', ToolRiskClass.READ_ONLY, {
    type: 'object',
    properties: { url: { type: 'string' }, headers: { type: 'object' } },
    required: ['url'],
  }),
  async execute(args): Promise<ToolExecutionResult> {
    const url = String(args['url']);
    const headers = (args['headers'] ?? {}) as Record<string, string>;
    // P0-6 / P1-21: SSRF network policy (scheme/host/redirect guards) + capped body.
    const res = await fetchWithNetworkPolicy(url, { headers, maxBytes: MAX_BYTES, timeoutMs: TIMEOUT_MS });
    return { success: res.success, data: res.body, error: res.success ? undefined : res.error };
  },
};

const postTool: ConnectorTool = {
  metadata: defineTool('http.post', 'POST a JSON body to a URL (external side effect)', ToolRiskClass.EXTERNAL_SIDE_EFFECT, {
    type: 'object',
    properties: { url: { type: 'string' }, body: {}, headers: { type: 'object' } },
    required: ['url'],
  }),
  async execute(args): Promise<ToolExecutionResult> {
    const url = String(args['url']);
    const headers = { 'Content-Type': 'application/json', ...((args['headers'] ?? {}) as Record<string, string>) };
    const res = await fetchWithNetworkPolicy(url, {
      method: 'POST',
      headers,
      body: JSON.stringify(args['body'] ?? {}),
      maxBytes: MAX_BYTES,
      timeoutMs: TIMEOUT_MS,
    });
    return { success: res.success, data: res.body, error: res.success ? undefined : res.error };
  },
};

export function registerHttpConnector(): void {
  registerConnectorTool(fetchTool);
  registerConnectorTool(postTool);
}
