import { createHash } from 'node:crypto';
import { ToolRiskClass } from '@jak-shield/shared';
import type { ToolExecutionResult } from '@jak-shield/shared';
import { ConnectorNotConfiguredError, getActiveTenantId, getConnectorCredential } from '@jak-shield/core';
import { defineTool, registerConnectorTool, type ConnectorTool } from '@jak-shield/connectors-registry';

const TOKEN_URL = 'https://oauth2.googleapis.com/token';
const DRIVE_API = 'https://www.googleapis.com/drive/v3';

interface GDriveConfig {
  clientId: string;
  clientSecret: string;
  refreshToken: string;
}

function getConfig(): GDriveConfig {
  // P0-8: per-tenant credential runtime (async-scoped); falls back to process.env.
  const cfg = {
    clientId: getConnectorCredential('GMAIL_CLIENT_ID') ?? '',
    clientSecret: getConnectorCredential('GMAIL_CLIENT_SECRET') ?? '',
    refreshToken: getConnectorCredential('GDRIVE_REFRESH_TOKEN') ?? getConnectorCredential('GMAIL_REFRESH_TOKEN') ?? '',
  };
  const missing: string[] = [];
  if (!cfg.clientId) missing.push('GMAIL_CLIENT_ID');
  if (!cfg.clientSecret) missing.push('GMAIL_CLIENT_SECRET');
  if (!cfg.refreshToken) missing.push('GDRIVE_REFRESH_TOKEN');
  if (missing.length) throw new ConnectorNotConfiguredError('gdrive', missing);
  return cfg;
}

// Per-tenant OAuth access-token cache (review item 1). The old module-global
// `token` was keyed on nothing tenant-specific, so tenant B could receive
// tenant A's cached access token. Now keyed by tenant + hash(clientId+refreshToken),
// and the lookup happens AFTER getConfig() so the key reflects the credentials
// in use (rotation invalidates the prior entry).
const tokenCache = new Map<string, { value: string; expiresAt: number }>();

function tokenCacheKey(c: GDriveConfig): string {
  const tenantId = getActiveTenantId() ?? 'local';
  const credHash = createHash('sha256').update(`${c.clientId}:${c.refreshToken}`).digest('hex').slice(0, 8);
  return `${tenantId}:gdrive:${credHash}`;
}

async function getToken(): Promise<string> {
  const c = getConfig();
  const key = tokenCacheKey(c);
  const cached = tokenCache.get(key);
  if (cached && cached.expiresAt > Date.now() + 30_000) return cached.value;
  const res = await fetch(TOKEN_URL, {
    method: 'POST',
    body: new URLSearchParams({
      client_id: c.clientId,
      client_secret: c.clientSecret,
      refresh_token: c.refreshToken,
      grant_type: 'refresh_token',
    }),
  });
  if (!res.ok) throw new Error(`gdrive token refresh failed: ${res.status}`);
  const j = (await res.json()) as { access_token: string; expires_in: number };
  tokenCache.set(key, { value: j.access_token, expiresAt: Date.now() + j.expires_in * 1000 });
  return j.access_token;
}

const listTool: ConnectorTool = {
  metadata: defineTool('gdrive.list', 'List files on Google Drive', ToolRiskClass.READ_ONLY, {
    type: 'object',
    properties: { q: { type: 'string' }, pageSize: { type: 'number', default: 20 } },
  }),
  async execute(args): Promise<ToolExecutionResult> {
    try {
      const t = await getToken();
      const qs = new URLSearchParams({ pageSize: String(args['pageSize'] ?? 20) });
      if (args['q']) qs.set('q', String(args['q']));
      const res = await fetch(`${DRIVE_API}/files?${qs}`, { headers: { Authorization: `Bearer ${t}` } });
      if (!res.ok) return { success: false, error: `gdrive list failed: ${res.status}` };
      return { success: true, data: JSON.stringify(await res.json()) };
    } catch (err) {
      return { success: false, error: (err as Error).message };
    }
  },
};

export function registerGDriveConnector(): void {
  registerConnectorTool(listTool);
}
