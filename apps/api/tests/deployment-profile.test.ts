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
