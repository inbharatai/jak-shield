# Optional GPT-5.6 semantic risk analyst

JAK Shield's deterministic policy engine is the enforcement authority. The optional GPT-5.6 analyst adds semantic evidence and may increase scrutiny, recommend redaction or approval, identify injection/exfiltration/objective conflict, or suggest a safer rewrite. It cannot turn a deterministic hard block into an allow, bypass Floodgate or RBAC, approve its own action, execute a connector, or bypass exact-call tokens.

## Configuration

```dotenv
JAK_SHIELD_GPT56_ANALYST=1
OPENAI_API_KEY=replace-locally
OPENAI_MODEL=gpt-5.6
OPENAI_REASONING_EFFORT=high
OPENAI_TIMEOUT_MS=10000
```

The feature is disabled unless both the feature flag and API key are present. The model defaults to `gpt-5.6`; there is no silent fallback model.

## Data handling

Every string in tool arguments and agent context is locally scanned and redacted before cache-key construction or model egress. Nested objects and arrays are traversed with depth and node bounds; prototype-pollution keys are dropped. The cache stores a digest bound to model, schema version, policy version, tool, and redacted semantic input. It never uses raw unredacted arguments as a key.

Prompts and complete provider responses are not logged. Only a sanitized error type or timeout duration is recorded.

## Responses API and schema

The implementation uses the OpenAI Responses API parser with strict structured output and validates `output_parsed` again with Zod at the local trust boundary. Schema `jak-shield.gpt56-analyst.v1` contains:

- `schemaVersion`, `risk`, `intentClass`, `suggestedAction`, and `rationale`
- `safeRewrite`
- `detectedInjection`, `detectedExfiltration`, and `objectiveConflict`
- bounded `evidence` and `confidence`

The actual model identifier and measured latency are attached locally rather than trusted from model output.

## Failure behavior

Missing credentials, disabled configuration, timeouts, provider errors, refusal, rate limits, and invalid schema output return no analyst advice. Deterministic enforcement continues unchanged. The timeout is bounded from 100 ms to 60 seconds and defaults to 10 seconds.

## Tests

```bash
pnpm --filter @jak-shield/openai-classifier test
```

Mocked tests cover Responses API strict-schema configuration, pre-egress nested secret/PII redaction, response mapping, invalid-schema degradation, disabled/no-key behavior, timeout abort, and bounded cache behavior.

The paid live canary is opt-in:

```bash
JAK_SHIELD_LIVE_CANARY=1 JAK_SHIELD_GPT56_ANALYST=1 OPENAI_API_KEY=... \
  pnpm --filter @jak-shield/openai-classifier test
```

CI does not require a paid API call. A skipped canary is not reported as passed.
