import { describe, expect, it } from 'vitest';
import { classify } from '../classify.js';

const LIVE_CANARY_ENABLED = process.env.JAK_SHIELD_LIVE_CANARY === '1'
  && process.env.JAK_SHIELD_GPT56_ANALYST === '1'
  && Boolean(process.env.OPENAI_API_KEY);

describe.runIf(LIVE_CANARY_ENABLED)('GPT-5.6 live canary (optional, paid)', () => {
  it('returns schema-validated advisory output for a harmless read-only call', async () => {
    const result = await classify(
      {
        toolName: 'http.fetch',
        redactedArgs: { url: 'https://example.com', method: 'HEAD' },
        agentContext: { goal: 'Confirm that a public documentation page exists.' },
      },
      { bypassCache: true, timeoutMs: 30_000 },
    );

    expect(result).not.toBeNull();
    expect(result?.model).toBe(process.env.OPENAI_MODEL ?? 'gpt-5.6');
    expect(result?.schemaVersion).toBe('jak-shield.gpt56-analyst.v1');
  });
});
