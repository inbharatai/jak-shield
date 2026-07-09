import { createHash, randomBytes } from 'node:crypto';
import { getPrisma } from '@jak-shield/approval-gateway';
import { UserRole } from '@jak-shield/shared';

export type ApiKeyScope =
  | 'mcp:invoke'
  | 'tools:execute'
  | 'approvals:read'
  | 'approvals:decide'
  | 'audit:read'
  | 'connectors:manage'
  | 'admin';

export const ALL_SCOPES: ApiKeyScope[] = [
  'mcp:invoke',
  'tools:execute',
  'approvals:read',
  'approvals:decide',
  'audit:read',
  'connectors:manage',
  'admin',
];

/**
 * P0-5: derive the RBAC role from an API key's SCOPES so the MCP HTTP transport
 * sets the AUTHENTICATED role from the key instead of hardcoding OPERATOR for
 * every caller. The RBAC gate (`enforceToolRole` at server.ts:90) reads the
 * ambient role set by the transport; if every key is OPERATOR, the TENANT_ADMIN-
 * gated tools (issue_capability_token, reopen_floodgate) are unreachable even by
 * an admin key, and the role is not actually identity-derived.
 *
 * Mapping (highest wins):
 *   - `admin`               → TENANT_ADMIN (rank 4) — reaches admin-only tools.
 *   - `mcp:invoke` (no admin)→ OPERATOR (rank 3) — the normal invoke principal.
 *   - anything else          → END_USER (rank 1) — but a key without `mcp:invoke`
 *     is rejected at the scope gate (http.ts) before RBAC, so this is a safe
 *     floor that can never reach a privileged shield.* handler.
 *
 * Pure + deterministic so it is unit-testable without a database.
 */
export function roleFromScopes(scopes: ApiKeyScope[] | undefined | null): UserRole {
  const s = scopes ?? [];
  if (s.includes('admin')) return UserRole.TENANT_ADMIN;
  if (s.includes('mcp:invoke')) return UserRole.OPERATOR;
  return UserRole.END_USER;
}

const PREFIX = 'jks_';

export interface CreateApiKeyResult {
  id: string;
  name: string;
  /** Returned ONCE, never retrievable again. */
  key: string;
  prefix: string;
  scopes: ApiKeyScope[];
}

export async function createApiKey(input: {
  tenantId: string;
  name: string;
  scopes: ApiKeyScope[];
  createdBy?: string;
}): Promise<CreateApiKeyResult> {
  const raw = randomBytes(24).toString('base64url');
  const key = `${PREFIX}${raw}`;
  const keyHash = hashApiKey(key);
  const keyPrefix = key.slice(0, 12);

  const prisma = getPrisma();
  const created = await prisma.apiKey.create({
    data: {
      tenantId: input.tenantId,
      name: input.name,
      keyHash,
      keyPrefix,
      scopes: input.scopes,
      createdBy: input.createdBy,
    },
  });

  return {
    id: created.id,
    name: created.name,
    key,
    prefix: created.keyPrefix,
    scopes: created.scopes as ApiKeyScope[],
  };
}

export async function listApiKeys(tenantId: string) {
  const prisma = getPrisma();
  return prisma.apiKey.findMany({
    where: { tenantId },
    orderBy: { createdAt: 'desc' },
    select: {
      id: true,
      name: true,
      keyPrefix: true,
      scopes: true,
      createdAt: true,
      lastUsedAt: true,
      revokedAt: true,
      createdBy: true,
    },
  });
}

/**
 * Revoke an API key scoped to `tenantId` (P1-16). Previously this revoked by
 * global `id` alone — a tenant could revoke ANOTHER tenant's key by guessing
 * its id (IDOR). Now the update is constrained to the caller's tenant; a miss
 * (wrong id OR id belonging to another tenant) revokes nothing and returns
 * false so the route can 404.
 */
export async function revokeApiKey(id: string, tenantId: string): Promise<boolean> {
  const prisma = getPrisma();
  const result = await prisma.apiKey.updateMany({
    where: { id, tenantId },
    data: { revokedAt: new Date() },
  });
  return result.count > 0;
}

export interface ApiKeyValidation {
  valid: boolean;
  tenantId?: string;
  scopes?: ApiKeyScope[];
  apiKeyId?: string;
  /** P0-5: the RBAC role derived from the key's scopes (see `roleFromScopes`). */
  role?: UserRole;
}

export async function validateApiKey(rawKey: string): Promise<ApiKeyValidation> {
  if (!rawKey || !rawKey.startsWith(PREFIX)) return { valid: false };
  const keyHash = hashApiKey(rawKey);
  const prisma = getPrisma();
  const found = await prisma.apiKey.findUnique({ where: { keyHash } });
  if (!found || found.revokedAt) return { valid: false };
  // Touch lastUsedAt asynchronously; do not block the auth path.
  prisma.apiKey
    .update({ where: { id: found.id }, data: { lastUsedAt: new Date() } })
    .catch(() => {});
  const scopes = found.scopes as ApiKeyScope[];
  return {
    valid: true,
    tenantId: found.tenantId,
    scopes,
    apiKeyId: found.id,
    role: roleFromScopes(scopes),
  };
}

export function hasScope(scopes: ApiKeyScope[], required: ApiKeyScope): boolean {
  return scopes.includes('admin') || scopes.includes(required);
}

function hashApiKey(key: string): string {
  return createHash('sha256').update(key).digest('hex');
}
