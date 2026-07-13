import { describe, expect, test } from 'vitest';
import {
  allowsLocalManagementRoutes,
  assertDeploymentProfileReady,
  mustFailClosedOnHydration,
  resolveDeploymentProfile,
} from '../src/deployment-profile.js';

describe('deployment profiles', () => {
  test('infers desktop-local only for loopback plus optional auth', () => {
    expect(resolveDeploymentProfile({ SHIELD_API_HOST: '127.0.0.1', SHIELD_AUTH_OPTIONAL: '1' })).toBe('desktop-local');
    expect(resolveDeploymentProfile({ SHIELD_API_HOST: '::1', SHIELD_AUTH_OPTIONAL: '1' })).toBe('desktop-local');
  });

  test('infers hosted-multi-tenant for a non-loopback bind', () => {
    expect(resolveDeploymentProfile({ SHIELD_API_HOST: '0.0.0.0' })).toBe('hosted-multi-tenant');
    expect(resolveDeploymentProfile({ SHIELD_API_HOST: '10.0.0.5' })).toBe('hosted-multi-tenant');
  });

  test('rejects invalid explicit profiles', () => {
    expect(() => resolveDeploymentProfile({ SHIELD_DEPLOYMENT_PROFILE: 'unsafe' })).toThrow(/Invalid SHIELD_DEPLOYMENT_PROFILE/);
  });

  test('desktop-local refuses non-loopback exposure', () => {
    expect(() => assertDeploymentProfileReady('desktop-local', {
      SHIELD_API_HOST: '0.0.0.0',
      SHIELD_AUTH_OPTIONAL: '1',
    })).toThrow(/loopback/);
  });

  test('hosted profiles refuse optional authentication', () => {
    expect(() => assertDeploymentProfileReady('hosted-multi-tenant', {
      SHIELD_API_HOST: '0.0.0.0',
      SHIELD_AUTH_OPTIONAL: '1',
      DATABASE_URL: 'postgres://example',
    })).toThrow(/cannot use SHIELD_AUTH_OPTIONAL/);
  });

  test('hosted multi-tenant requires durable database state', () => {
    expect(() => assertDeploymentProfileReady('hosted-multi-tenant', {
      SHIELD_API_HOST: '0.0.0.0',
    })).toThrow(/requires DATABASE_URL/);
  });

  test('self-hosted single-tenant fails closed without a durable audit sink (no silent ConsoleAuditSink)', () => {
    // Neither DATABASE_URL (PrismaAuditSink) nor JAK_SHIELD_DATA_DIR
    // (JsonFileAuditSink) is set → getAuditLogger() would fall back to the
    // non-durable ConsoleAuditSink. A self-hosted server must not start in
    // that state — audit events would be stdout-only, lost on restart.
    expect(() => assertDeploymentProfileReady('self-hosted-single-tenant', {
      SHIELD_API_HOST: '127.0.0.1',
    })).toThrow(/durable audit sink/);
  });

  test('self-hosted single-tenant with JAK_SHIELD_DATA_DIR is ready (durable file audit sink)', () => {
    expect(() => assertDeploymentProfileReady('self-hosted-single-tenant', {
      SHIELD_API_HOST: '127.0.0.1',
      JAK_SHIELD_DATA_DIR: '/var/lib/jak-shield',
    })).not.toThrow();
  });

  test('self-hosted single-tenant may opt into console audit with a log aggregator', () => {
    // An operator who captures stdout via Loki/CloudWatch/… may waive
    // DURABILITY (not integrity — the per-entry HMAC chain still detects
    // tampering) with SHIELD_ALLOW_CONSOLE_AUDIT=1.
    expect(() => assertDeploymentProfileReady('self-hosted-single-tenant', {
      SHIELD_API_HOST: '127.0.0.1',
      SHIELD_ALLOW_CONSOLE_AUDIT: '1',
    })).not.toThrow();
  });

  test('desktop-local may run without a durable audit sink (ephemeral local audit on the user machine)', () => {
    expect(() => assertDeploymentProfileReady('desktop-local', {
      SHIELD_API_HOST: '127.0.0.1',
      SHIELD_AUTH_OPTIONAL: '1',
    })).not.toThrow();
  });

  test('only hosted multi-tenant fails closed on hydration', () => {
    expect(mustFailClosedOnHydration('hosted-multi-tenant')).toBe(true);
    expect(mustFailClosedOnHydration('desktop-local')).toBe(false);
    expect(mustFailClosedOnHydration('self-hosted-single-tenant')).toBe(false);
  });

  test('local management routes are desktop-only', () => {
    expect(allowsLocalManagementRoutes('desktop-local')).toBe(true);
    expect(allowsLocalManagementRoutes('self-hosted-single-tenant')).toBe(false);
    expect(allowsLocalManagementRoutes('hosted-multi-tenant')).toBe(false);
  });
});
