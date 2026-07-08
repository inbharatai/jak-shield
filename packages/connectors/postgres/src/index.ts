import { Pool } from 'pg';
import { ToolRiskClass } from '@jak-shield/shared';
import type { ToolExecutionResult } from '@jak-shield/shared';
import { ConnectorNotConfiguredError, getConnectorCredential } from '@jak-shield/core';
import { defineTool, registerConnectorTool, type ConnectorTool } from '@jak-shield/connectors-registry';

// P0-8: pools are cached per connection string so concurrent tenants — each
// resolving their own PG_QUERY_URL via the async-scoped credential runtime —
// do not share (or reuse) each other's connections. DATABASE_URL is the app's
// own Prisma DB and stays a process.env fallback (not a tenant secret).
const pools = new Map<string, Pool>();
function getPool(): Pool {
  const url = getConnectorCredential('PG_QUERY_URL') ?? process.env.DATABASE_URL;
  if (!url) throw new ConnectorNotConfiguredError('postgres', ['PG_QUERY_URL or DATABASE_URL']);
  const existing = pools.get(url);
  if (existing) return existing;
  const p = new Pool({ connectionString: url, max: 5 });
  pools.set(url, p);
  return p;
}

const queryTool: ConnectorTool = {
  metadata: defineTool('postgres.query', 'Run a parameterized SQL query against Postgres', ToolRiskClass.WRITE, {
    type: 'object',
    properties: {
      sql: { type: 'string' },
      params: { type: 'array' },
    },
    required: ['sql'],
  }),
  async execute(args): Promise<ToolExecutionResult> {
    try {
      const sql = String(args['sql'] ?? '');
      const params = Array.isArray(args['params']) ? (args['params'] as unknown[]) : [];
      const r = await getPool().query(sql, params);
      return { success: true, data: JSON.stringify({ rowCount: r.rowCount, rows: r.rows }) };
    } catch (err) {
      return { success: false, error: (err as Error).message };
    }
  },
};

export function registerPostgresConnector(): void {
  registerConnectorTool(queryTool);
}
