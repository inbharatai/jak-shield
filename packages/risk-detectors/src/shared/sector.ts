/**
 * Sector presets (Phase 3) — a higher-level deployment context that selects a
 * base policy mode, tightens thresholds + sensitivity for the regulatory frame,
 * and stamps every case with the sector's applicable compliance tags.
 *
 *   general    — no sector; balanced defaults, no extra compliance tags
 *   government — procurement-tight (anti-corruption / DPDP / GDPR frame)
 *   healthcare — HIPAA/GDPR/DPDP frame, high sensitivity, low block threshold
 *   education  — FERPA/DPDP frame, moderate tightening
 *   finance    — SOX/PCI-DSS/GDPR frame, high sensitivity, low block threshold
 *
 * A sector resolves to a `SectorPreset` (which extends `PolicyModeConfig` with a
 * `sector` label + `compliance` tags). `scan()` applies the sector preset when
 * `ScanOptions.sector` is set, else falls back to the process-wide cached sector
 * (`shield.set_sector`), else to the active policy mode. The active sector is
 * cached sync (mirroring policy mode) and write-throughs to the durable
 * `SettingsStore` (InMemory / JSON-file / Prisma) so it survives restarts.
 */
import type { Sector, SectorPreset } from './types.js';
import { ComplianceTag } from '@jak-shield/shared';
export type { Sector, SectorPreset } from './types.js';
import {
  getCurrentSector as getStoreSector,
  setCurrentSector as setStoreSector,
  loadTenantSector,
  saveTenantSector,
} from './store.js';

const SECTOR_PRESETS: Record<Sector, SectorPreset> = {
  general: {
    sector: 'general',
    mode: 'general',
    approvalThreshold: 0.7,
    blockThreshold: 0.9,
    sensitivity: 1.0,
    compliance: [],
    description: 'No sector — balanced defaults for everyday agent + content scanning.',
  },
  government: {
    sector: 'government',
    mode: 'procurement',
    approvalThreshold: 0.5,
    blockThreshold: 0.85,
    sensitivity: 1.2,
    compliance: [ComplianceTag.DPDP, ComplianceTag.GDPR],
    description: 'Government / public procurement — anti-corruption frame, tightened tender thresholds.',
  },
  healthcare: {
    sector: 'healthcare',
    mode: 'regulated',
    approvalThreshold: 0.5,
    blockThreshold: 0.8,
    sensitivity: 1.3,
    compliance: [ComplianceTag.HIPAA, ComplianceTag.GDPR, ComplianceTag.DPDP],
    description: 'Healthcare — HIPAA/GDPR/DPDP frame, high sensitivity, low block threshold.',
  },
  education: {
    sector: 'education',
    mode: 'regulated',
    approvalThreshold: 0.55,
    blockThreshold: 0.85,
    sensitivity: 1.15,
    compliance: [ComplianceTag.FERPA, ComplianceTag.DPDP],
    description: 'Education — FERPA/DPDP frame, moderate tightening for student-record exposure.',
  },
  finance: {
    sector: 'finance',
    mode: 'regulated',
    approvalThreshold: 0.5,
    blockThreshold: 0.8,
    sensitivity: 1.3,
    compliance: [ComplianceTag.SOX, ComplianceTag.PCI_DSS, ComplianceTag.GDPR],
    description: 'Finance — SOX/PCI-DSS/GDPR frame, high sensitivity, low block threshold.',
  },
};

export function resolveSectorPreset(sector: Sector): SectorPreset {
  return SECTOR_PRESETS[sector] ?? SECTOR_PRESETS.general;
}

export const SECTORS: Sector[] = ['general', 'government', 'healthcare', 'education', 'finance'];

/** Resolve the effective sector for a scan: explicit option > cached > general. */
export function effectiveSector(explicit?: Sector): Sector {
  if (explicit) return explicit;
  const cached = getStoreSector();
  return cached;
}

export { getCurrentSector } from './store.js';

/**
 * Set the active sector. Updates the sync cache + write-throughs to the durable
 * sink; returns the resolved preset (for the `shield.set_sector` tool contract).
 */
export function setCurrentSector(sector: Sector): SectorPreset {
  setStoreSector(sector);
  return resolveSectorPreset(sector);
}

/** Per-tenant sector read for the multi-tenant HTTP API (mirrors policy mode). */
export async function loadTenantSectorOpt(tenantId?: string): Promise<Sector> {
  return loadTenantSector(tenantId);
}

/** Per-tenant sector write for the multi-tenant HTTP API (mirrors policy mode). */
export async function saveTenantSectorOpt(sector: Sector, tenantId?: string): Promise<void> {
  return saveTenantSector(sector, tenantId);
}