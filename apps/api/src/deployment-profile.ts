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

  // A non-desktop profile must not silently fall back to the non-durable
  // ConsoleAuditSink. `getAuditLogger()` selects PrismaAuditSink when
  // DATABASE_URL is set, JsonFileAuditSink when JAK_SHIELD_DATA_DIR is set,
  // and OTHERWISE ConsoleAuditSink (audit events to stdout only — non-durable,
  // lost on restart, mixed into console). A self-hosted or hosted server with
  // NEITHER durable-sink env set would run with non-durable audit and never
  // tell the operator. Fail closed at boot: require a durable sink.
  // (desktop-local already returned above; hosted-multi-tenant already
  // required DATABASE_URL, so this guard meaningfully fires for
  // self-hosted-single-tenant.) A self-hosted operator who captures stdout via
  // an external log aggregator (Loki/CloudWatch/…) may opt in with
  // SHIELD_ALLOW_CONSOLE_AUDIT=1 — the per-entry HMAC chain still detects
  // tampering; the opt-in waives DURABILITY, not integrity.
  if (!env.DATABASE_URL && !env.JAK_SHIELD_DATA_DIR && env.SHIELD_ALLOW_CONSOLE_AUDIT !== '1') {
    throw new Error(
      `${profile} profile requires a durable audit sink: set DATABASE_URL or JAK_SHIELD_DATA_DIR, or SHIELD_ALLOW_CONSOLE_AUDIT=1 if a log aggregator captures stdout`,
    );
  }
}

export function mustFailClosedOnHydration(profile: DeploymentProfile): boolean {
  return profile === 'hosted-multi-tenant';
}

export function allowsLocalManagementRoutes(profile: DeploymentProfile): boolean {
  return profile === 'desktop-local';
}
