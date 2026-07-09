export enum UserRole {
  EXTERNAL_AUDITOR = 'EXTERNAL_AUDITOR',
  END_USER = 'END_USER',
  REVIEWER = 'REVIEWER',
  OPERATOR = 'OPERATOR',
  TENANT_ADMIN = 'TENANT_ADMIN',
}

export enum RiskLevel {
  LOW = 'LOW',
  MEDIUM = 'MEDIUM',
  HIGH = 'HIGH',
  CRITICAL = 'CRITICAL',
}

export const RISK_LEVEL_WEIGHTS: Record<RiskLevel, number> = {
  [RiskLevel.LOW]: 1,
  [RiskLevel.MEDIUM]: 2,
  [RiskLevel.HIGH]: 3,
  [RiskLevel.CRITICAL]: 4,
};

export enum ToolRiskClass {
  READ_ONLY = 'READ_ONLY',
  WRITE = 'WRITE',
  EXTERNAL_SIDE_EFFECT = 'EXTERNAL_SIDE_EFFECT',
  DESTRUCTIVE = 'DESTRUCTIVE',
}

export enum DecisionAction {
  ALLOW = 'allow',
  BLOCK = 'block',
  REQUIRES_APPROVAL = 'requires_approval',
  REDACT = 'redact',
  REWRITE = 'rewrite',
}

export enum ApprovalStatus {
  PENDING = 'PENDING',
  APPROVED = 'APPROVED',
  REJECTED = 'REJECTED',
  EXPIRED = 'EXPIRED',
  DEFERRED = 'DEFERRED',
}

export enum AuditSeverity {
  INFO = 'INFO',
  WARN = 'WARN',
  ERROR = 'ERROR',
  CRITICAL = 'CRITICAL',
}

export enum AuditAction {
  TOOL_CALL_RECEIVED = 'TOOL_CALL_RECEIVED',
  TOOL_CALL_ALLOWED = 'TOOL_CALL_ALLOWED',
  TOOL_CALL_BLOCKED = 'TOOL_CALL_BLOCKED',
  TOOL_CALL_EXECUTED = 'TOOL_CALL_EXECUTED',
  TOOL_CALL_FAILED = 'TOOL_CALL_FAILED',
  POLICY_DECISION = 'POLICY_DECISION',
  POLICY_DECISION_OVERRIDDEN = 'POLICY_DECISION_OVERRIDDEN',
  SCRUTINY_STARTED = 'SCRUTINY_STARTED',
  SCRUTINY_ENDED = 'SCRUTINY_ENDED',
  SCRUTINY_WARNING = 'SCRUTINY_WARNING',
  APPROVAL_REQUESTED = 'APPROVAL_REQUESTED',
  APPROVAL_GRANTED = 'APPROVAL_GRANTED',
  APPROVAL_REJECTED = 'APPROVAL_REJECTED',
  APPROVAL_EXPIRED = 'APPROVAL_EXPIRED',
  /** A signed approval grant authorized execution of a previously REQUIRES_APPROVAL call. */
  APPROVAL_GRANT_HONORED = 'APPROVAL_GRANT_HONORED',
  /** A presented approval grant was rejected (bad signature / expired / replay / tenant mismatch / not APPROVED). */
  APPROVAL_GRANT_REJECTED = 'APPROVAL_GRANT_REJECTED',
  /** A signed override token authorized execution of a previously BLOCKed call (single-use, burned). */
  OVERRIDE_TOKEN_HONORED = 'OVERRIDE_TOKEN_HONORED',
  /** A presented override token was rejected (bad signature / expired / replay / rule or args mismatch). */
  OVERRIDE_TOKEN_REJECTED = 'OVERRIDE_TOKEN_REJECTED',
  /** P1-18: a scoped, single-use capability token authorized execution of a high-risk connector (DESTRUCTIVE / EXTERNAL_SIDE_EFFECT). Burned on honor. */
  CAP_TOKEN_HONORED = 'CAP_TOKEN_HONORED',
  /** P1-18: a capability token was required for a high-risk connector but missing/invalid/expired/replay/args-mismatch — the call is blocked. */
  CAP_TOKEN_REJECTED = 'CAP_TOKEN_REJECTED',
  PII_DETECTED = 'PII_DETECTED',
  PII_REDACTED = 'PII_REDACTED',
  INJECTION_DETECTED = 'INJECTION_DETECTED',
  OFFENSIVE_REQUEST_DETECTED = 'OFFENSIVE_REQUEST_DETECTED',
  CLASSIFIER_INVOKED = 'CLASSIFIER_INVOKED',
  CLASSIFIER_TIMEOUT = 'CLASSIFIER_TIMEOUT',
  CLASSIFIER_FAILED = 'CLASSIFIER_FAILED',
  CONNECTOR_AUTH_FAILURE = 'CONNECTOR_AUTH_FAILURE',
  CREDENTIAL_DECRYPT_FAILURE = 'CREDENTIAL_DECRYPT_FAILURE',
  SUBSCRIPTION_UPDATED = 'SUBSCRIPTION_UPDATED',
  BILLING_WEBHOOK_RECEIVED = 'BILLING_WEBHOOK_RECEIVED',
  /** Security-level (normal/strict/paranoid/floodgate) transition. */
  SECURITY_LEVEL_CHANGED = 'SECURITY_LEVEL_CHANGED',
  /** Floodgate hard-lock engaged (level → floodgate). */
  FLOODGATE_ENTERED = 'FLOODGATE_ENTERED',
  /** Floodgate hard-lock released (level ← floodgate). */
  FLOODGATE_EXITED = 'FLOODGATE_EXITED',
  /** A tool call was blocked because the floodgate was closed. */
  FLOODGATE_BLOCKED_CALL = 'FLOODGATE_BLOCKED_CALL',
  /** A protected connector (e.g. Claude Desktop) was connected or disconnected from JAK Shield. */
  CONNECTOR_CONFIG_CHANGED = 'CONNECTOR_CONFIG_CHANGED',
}
