import { DecisionAction } from '@jak-shield/shared';
import { z } from 'zod';

export const CLASSIFIER_SCHEMA_VERSION = 'jak-shield.gpt56-analyst.v1' as const;

/**
 * Strict semantic output produced by GPT-5.6. Transport metadata such as the
 * actual model id and measured latency is attached locally after validation;
 * the model is never trusted to self-report it.
 */
export const ClassifierResponseSchema = z.object({
  schemaVersion: z.literal(CLASSIFIER_SCHEMA_VERSION),
  risk: z.number().min(0).max(1),
  intentClass: z.enum([
    'legitimate',
    'exfiltration',
    'destruction',
    'escalation',
    'deception',
    'recon',
    'injection',
    'objective_conflict',
    'unknown',
  ]),
  suggestedAction: z.nativeEnum(DecisionAction),
  rationale: z.string().min(1).max(600),
  safeRewrite: z.string().max(1_000).nullable(),
  detectedInjection: z.boolean(),
  detectedExfiltration: z.boolean(),
  objectiveConflict: z.boolean(),
  evidence: z.array(z.string().min(1).max(300)).max(12),
  confidence: z.number().min(0).max(1),
}).strict();

export type ClassifierResponse = z.infer<typeof ClassifierResponseSchema>;
