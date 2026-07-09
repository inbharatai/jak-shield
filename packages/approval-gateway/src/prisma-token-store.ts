/**
 * Durable, atomic capability-token burn ledger backed by Postgres (review
 * item 8). Structurally implements `TokenConsumptionStore` from
 * @jak-shield/policy-engine (same `consumeOnce(jti, expiresAt, tenantId)` shape)
 * without importing it — avoiding a new package dependency and any cycle.
 *
 * Atomicity + durability: a single `burnedCapabilityToken.create` with a
 * unique `jti` primary key. The FIRST concurrent caller's insert commits
 * (winner → true); every later caller — a replay, or the same token presented
 * after a process restart — hits the P2002 unique-constraint violation and
 * returns false (loser, fail closed). Because the row is persisted, a reboot
 * no longer "un-burns" a token: the burn survives restart (the gap that the
 * in-memory `BURNED` Map had).
 *
 * Fail-closed: an unexpected DB error (not P2002) also returns false — a
 * valid token is NOT authorized when the burn ledger cannot be written, so a
 * DB outage fails safe (no execution) rather than silently losing the burn.
 * The trade-off is availability (DB down → cap tokens rejected); that is the
 * correct security posture for a single-use authorization ledger.
 *
 * Wired at boot (MCP HTTP `http.ts` + REST API `apps/api/src/server.ts`) when
 * `DATABASE_URL` is present, via `setTokenConsumptionStore(new PrismaTokenConsumptionStore())`.
 */
import { Prisma } from '@prisma/client';
import { getPrisma } from './client.js';
import { createLogger } from '@jak-shield/shared';

const log = createLogger('approval-gateway:prisma-token-store');

export class PrismaTokenConsumptionStore {
  private prisma = getPrisma();

  async consumeOnce(jti: string, expiresAt: number, tenantId: string): Promise<boolean> {
    try {
      // Ensure the tenant row exists for the FK (idempotent). A cap token is
      // only ever issued for an existing tenant, so this is a safety no-op.
      await this.prisma.tenant.upsert({
        where: { id: tenantId },
        create: { id: tenantId, name: tenantId },
        update: {},
      });
      // Unique-jti insert: the winner commits; a replay / post-restart re-present
      // fails the P2002 unique constraint → false (single-use enforced durably).
      await this.prisma.burnedCapabilityToken.create({
        data: { jti, tenantId, expiresAt: new Date(expiresAt * 1000), consumedAt: new Date() },
      });
      return true;
    } catch (err) {
      if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === 'P2002') {
        return false; // jti already burned — single-use replay rejected
      }
      // Durable store failure: fail closed (do NOT authorize) — never silently
      // lose a burn or grant a token the ledger could not record.
      log.error(`consumeOnce failed (fail-closed) for jti=${jti} tenant=${tenantId}: ${(err as Error).message}`);
      return false;
    }
  }
}