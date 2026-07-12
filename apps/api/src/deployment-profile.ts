export const DEPLOYMENT_PROFILES = [
  'desktop-local',
  'self-hosted-single-tenant',
  'hosted-multi-tenant',
] as const;

export type DeploymentProfile = (typeof DEPLOYMENT_PROFILES)[number];

type Env = Record<string, string | undefined>;

function isLoopbackHost(host: string): boolean {
  const normalized = host.trim().toLowerCase();
  return normalized === '127.0.0.1' || normalized === 'localhost' || normalized === '::1' || normalized === '[::1]';
}

export function resolveDeploymentProfile(env: Env = process.env): DeploymentProfile {
  const explicit = env.SHIELD_DEPLOYMENT_PROFILE;
  if (explicit) {
    if ((DEPLOYMENT_PROFILES as readonly string[]).includes(explicit)) {
      return explicit as DeploymentProfile;
    }
    throw new Error(`Invalid SHIELD_DEPLOYMENT_PROFILE: ${explicit}`);
  }

  const host = env.SHIELD_API_HOST ?? '127.0.0.1';
  if (!isLoopbackHost(host)) return 'hosted-multi-tenant';
  if (env.SHIELD_AUTH_OPTIONAL === '1') return 'desktop-local';
  return 'self-hosted-single-tenant';
}

export function assertDeploymentProfileReady(profile: DeploymentProfile, env: Env = process.env): void {
  const host = env.SHIELD_API_HOST ?? '127.0.0.1';

  if (profile === 'desktop-local') {
    if (!isLoopbackHost(host)) {
      throw new Error('desktop-local profile must bind only to a loopback host');
    }
    return;
  }

  if (env.SHIELD_AUTH_OPTIONAL === '1') {
    throw new Error(`${profile} profile cannot use SHIELD_AUTH_OPTIONAL=1`);
  }

  if (profile === 'hosted-multi-tenant' && !env.DATABASE_URL) {
    throw new Error('hosted-multi-tenant profile requires DATABASE_URL for durable tenant state and replay protection');
  }
}

export function mustFailClosedOnHydration(profile: DeploymentProfile): boolean {
  return profile === 'hosted-multi-tenant';
}

export function allowsLocalManagementRoutes(profile: DeploymentProfile): boolean {
  return profile === 'desktop-local';
}
