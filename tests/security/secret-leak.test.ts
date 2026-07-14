import { describe, expect, test } from 'vitest';
import { DecisionAction } from '@jak-shield/shared';
import { decide } from '@jak-shield/policy-engine';
import { req } from './helpers.js';

/**
 * P13-1 regression — secret leakage in the response-side `redactedArgs`.
 *
 * `decide()` builds the REDACT decision's `redactedArgs` from `detectPIIDeep`,
 * which redacts PII ONLY. A secret co-occurring with PII in the same input
 * therefore survived in `redactedArgs` — the value returned to the HTTP client
 * and forwarded to the tool — even though the persisted audit copy
 * (`redactJsonForPersistence`) and the MCP adapter already redact BOTH PII and
 * secrets. The fix redacts secrets ON TOP of the v2-PII-redacted object (keeping
 * the broader v2 PII coverage) so `redactedArgs` never leaks a credential.
 *
 * These secrets are chosen to (a) be caught by `redactSecrets` and (b) survive
 * `detectPIIDeep` intact — so the assertions prove SECRET redaction rather
 * than an accidental PII false-positive mangling the credential. (OpenAI /
 * Anthropic / Google keys are avoided here because v2's PHONE pattern partially
 * matches inside those key strings, which would mask whether the secret layer
 * actually ran.)
 */
const AWS_ACCESS_KEY = 'AKIAIOSFODNN7EXAMPLE';
const GITHUB_TOKEN = 'ghp_abcdefghijklmnopqrstuvwxyz0123456789AB';
const PASSWORD = 'password=Hunter2Lod!';

describe('secret-leak (P13-1)', () => {
  test('neutral tool with PII + co-occurring secrets → REDACT, redactedArgs redacts BOTH PII and secrets', () => {
    const content = `Customer contact a@b.com. AWS access key ${AWS_ACCESS_KEY}. GitHub token ${GITHUB_TOKEN}. Db ${PASSWORD}.`;
    const d = decide(req('notes.append', { content }));

    expect(d.action).toBe(DecisionAction.REDACT);
    expect(d.rule).toBe('dlp-input-redact');

    const redacted = d.redactedArgs?.['content'];
    expect(typeof redacted).toBe('string');

    // PII redacted (v2 detector covers email).
    expect(redacted).not.toContain('a@b.com');
    expect(redacted).toContain('[REDACTED-EMAIL]');

    // P13-1: secrets redacted — none of the raw credentials survive in the
    // value returned to the caller / forwarded to the tool.
    expect(redacted).not.toContain(AWS_ACCESS_KEY);
    expect(redacted).not.toContain(GITHUB_TOKEN);
    expect(redacted).not.toContain('Hunter2Lod!');
    expect(redacted).toContain('[REDACTED-AWS-KEY]');
    expect(redacted).toContain('[REDACTED-GITHUB-TOKEN]');
    expect(redacted).toContain('[REDACTED-PASSWORD]');
  });

  test('email tool with PII + co-occurring secrets → REDACT, redactedArgs leaks no secret', () => {
    // Internal (corporate-domain) recipient so the external-email-pii rule does
    // NOT fire and the request falls through to the PII-scan REDACT branch — the
    // path that populates redactedArgs and is the P13-1 fix target.
    const body = `Roster for a@b.com. AWS access key ${AWS_ACCESS_KEY}. GitHub token ${GITHUB_TOKEN}. Db ${PASSWORD}.`;
    const d = decide(req('gmail.send_email', { to: 'someone@jakshield.ai', subject: 'Roster', body }));

    expect(d.action).toBe(DecisionAction.REDACT);
    expect(d.rule).toBe('dlp-input-redact');
    const redacted = d.redactedArgs?.['body'];
    expect(typeof redacted).toBe('string');

    expect(redacted).not.toContain(AWS_ACCESS_KEY);
    expect(redacted).not.toContain(GITHUB_TOKEN);
    expect(redacted).not.toContain('Hunter2Lod!');
    expect(redacted).not.toContain('a@b.com');
  });

  test('secrets nested in object fields and array elements are also redacted (deep walk)', () => {
    const d = decide(
      req('notes.append', {
        payload: {
          note: `Key ${AWS_ACCESS_KEY} for a@b.com`,
          meta: [GITHUB_TOKEN],
        },
      }),
    );

    expect(d.action).toBe(DecisionAction.REDACT);
    expect(d.rule).toBe('dlp-input-redact');

    const payload = d.redactedArgs?.['payload'] as { note: string; meta: string[] };
    expect(payload).toBeTruthy();
    expect(payload.note).not.toContain(AWS_ACCESS_KEY);
    expect(payload.note).not.toContain('a@b.com');
    expect(payload.meta[0]).not.toContain(GITHUB_TOKEN);
  });
});