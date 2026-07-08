import { ToolRiskClass } from '@jak-shield/shared';
import type { ToolExecutionResult } from '@jak-shield/shared';
import { defineTool, registerConnectorTool, type ConnectorTool } from '@jak-shield/connectors-registry';
import { fetchWithNetworkPolicy, DEFAULT_MAX_BYTES } from '@jak-shield/core';

// P1-21: cap the response body and add a timeout (webhook.send previously had
// neither — bare `fetch` + unbounded `res.text()`).
const MAX_BYTES = Number(process.env.SHIELD_WEBHOOK_MAX_BYTES ?? DEFAULT_MAX_BYTES);
const TIMEOUT_MS = Number(process.env.SHIELD_WEBHOOK_TIMEOUT_MS ?? 8_000);

const sendWebhook: ConnectorTool = {
  metadata: defineTool('webhook.send', 'POST a JSON payload to an outgoing webhook', ToolRiskClass.EXTERNAL_SIDE_EFFECT, {
    type: 'object',
    properties: { url: { type: 'string' }, payload: {} },
    required: ['url'],
  }),
  async execute(args): Promise<ToolExecutionResult> {
    // P0-6 / P1-21: SSRF network policy (an outgoing webhook must not be
    // pointed at loopback / private / metadata hosts) + capped body + timeout.
    const res = await fetchWithNetworkPolicy(String(args['url']), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(args['payload'] ?? {}),
      maxBytes: MAX_BYTES,
      timeoutMs: TIMEOUT_MS,
    });
    return { success: res.success, data: res.body, error: res.success ? undefined : res.error };
  },
};

export function registerWebhookConnector(): void {
  registerConnectorTool(sendWebhook);
}
