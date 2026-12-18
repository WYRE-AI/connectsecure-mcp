/**
 * ConnectSecure v1 tools (design-docs/connectsecure-cybercns.md §3.4).
 * Scan-credential endpoints are excluded.
 *
 * Tiers (hand-classified 2026-12-18; Cloudflare Workers AI Clef was not
 * callable in this environment — no Workers AI credentials):
 * - read: non-sensitive reads
 * - admin: writes, and reads that return sensitive customer asset/vuln detail
 * - destructive: irreversible ops (also admin-class; default off via
 *   CONNECTSECURE_ENABLE_DESTRUCTIVE)
 */
import { connectSecureDelete, connectSecureGet, connectSecurePost } from '../client.js';
import { MAX_LIMIT } from '../config.js';
import { ArgumentError, type ToolTier } from '../types.js';
import type { ToolArgs, ToolDef } from './types.js';

const LIST_PROPS = {
  condition: { type: 'string', description: 'Optional ConnectSecure query condition.' },
  skip: { type: 'integer', minimum: 0, description: 'Number of records to skip (default 0).' },
  limit: {
    type: 'integer',
    minimum: 1,
    maximum: MAX_LIMIT,
    description: `Maximum records to return (1-${MAX_LIMIT}; larger values are capped).`,
  },
  order_by: { type: 'string', description: 'Optional ConnectSecure order_by expression.' },
} as const;

function listQuery(args: ToolArgs): Record<string, string | number | undefined> {
  const limitRaw = args.limit;
  let limit: number | undefined;
  if (limitRaw !== undefined && limitRaw !== null && limitRaw !== '') {
    const n = typeof limitRaw === 'number' ? limitRaw : Number.parseInt(String(limitRaw), 10);
    if (!Number.isFinite(n) || n < 1) throw new ArgumentError('limit must be a positive integer.');
    limit = Math.min(Math.floor(n), MAX_LIMIT);
  }
  const skipRaw = args.skip;
  let skip: number | undefined;
  if (skipRaw !== undefined && skipRaw !== null && skipRaw !== '') {
    const n = typeof skipRaw === 'number' ? skipRaw : Number.parseInt(String(skipRaw), 10);
    if (!Number.isFinite(n) || n < 0) throw new ArgumentError('skip must be a non-negative integer.');
    skip = Math.floor(n);
  }
  return {
    condition: typeof args.condition === 'string' ? args.condition : undefined,
    order_by: typeof args.order_by === 'string' ? args.order_by : undefined,
    skip,
    limit,
  };
}

function requireId(args: ToolArgs, name = 'id'): string {
  const value = args[name];
  if (value === undefined || value === null || String(value).trim() === '') {
    throw new ArgumentError(`${name} is required.`);
  }
  const id = String(value).trim();
  if (id === '.' || id === '..' || id.includes('/') || id.includes('\\')) {
    throw new ArgumentError(`${name} is not a valid identifier.`);
  }
  return id;
}

function listTool(name: string, description: string, path: string, tier: 'read' | 'admin'): ToolDef {
  return {
    tier,
    tool: {
      name,
      description,
      inputSchema: { type: 'object', properties: { ...LIST_PROPS }, additionalProperties: false },
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    handler: (args) => connectSecureGet(path, listQuery(args)),
  };
}

function getByIdTool(name: string, description: string, pathPrefix: string, tier: 'read' | 'admin'): ToolDef {
  return {
    tier,
    tool: {
      name,
      description,
      inputSchema: {
        type: 'object',
        properties: { id: { type: 'string', description: 'Resource id.' } },
        required: ['id'],
        additionalProperties: false,
      },
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    handler: (args) => connectSecureGet(`${pathPrefix}/${encodeURIComponent(requireId(args))}`),
  };
}

function adminWriteTool(name: string, description: string, path: string): ToolDef {
  return {
    tier: 'admin',
    tool: {
      name,
      description,
      inputSchema: {
        type: 'object',
        properties: {
          body: { type: 'object', description: 'JSON body sent to ConnectSecure.', additionalProperties: true },
        },
        additionalProperties: false,
      },
      annotations: { readOnlyHint: false, destructiveHint: false },
    },
    handler: (args) => {
      const body = args.body;
      if (body !== undefined && (typeof body !== 'object' || body === null || Array.isArray(body))) {
        throw new ArgumentError('body must be a JSON object.');
      }
      return connectSecurePost(path, body ?? {});
    },
  };
}

function deleteByIdTool(name: string, description: string, pathPrefix: string): ToolDef {
  return {
    tier: 'destructive',
    tool: {
      name,
      description,
      inputSchema: {
        type: 'object',
        properties: { id: { type: 'string', description: 'Resource id to delete.' } },
        required: ['id'],
        additionalProperties: false,
      },
      annotations: { readOnlyHint: false, destructiveHint: true },
    },
    handler: (args) => connectSecureDelete(`${pathPrefix}/${encodeURIComponent(requireId(args))}`),
  };
}

function destructivePostTool(name: string, description: string, path: string): ToolDef {
  return {
    tier: 'destructive',
    tool: {
      name,
      description,
      inputSchema: {
        type: 'object',
        properties: {
          body: { type: 'object', description: 'JSON body sent to ConnectSecure.', additionalProperties: true },
        },
        additionalProperties: false,
      },
      annotations: { readOnlyHint: false, destructiveHint: true },
    },
    handler: (args) => {
      const body = args.body;
      if (body !== undefined && (typeof body !== 'object' || body === null || Array.isArray(body))) {
        throw new ArgumentError('body must be a JSON object.');
      }
      return connectSecurePost(path, body ?? {});
    },
  };
}

export const ALL_TOOL_DEFS: readonly ToolDef[] = [
  // ---- read (non-sensitive) ----
  listTool('connectsecure_list_companies', 'List ConnectSecure companies.', '/r/company/companies', 'read'),
  getByIdTool('connectsecure_get_company', 'Get one ConnectSecure company by id.', '/r/company/companies', 'read'),
  listTool('connectsecure_list_company_stats', 'List ConnectSecure company stats.', '/r/company/company_stats', 'read'),
  listTool('connectsecure_list_agents', 'List ConnectSecure agents.', '/r/company/agents', 'read'),
  getByIdTool('connectsecure_get_agent', 'Get one ConnectSecure agent by id.', '/r/company/agents', 'read'),
  listTool('connectsecure_query_asset_stats', 'Query ConnectSecure asset stats report (aggregates).', '/r/report_queries/asset_stats', 'read'),
  listTool('connectsecure_query_problems_summary', 'Query ConnectSecure problems summary report.', '/r/report_queries/problems_summary', 'read'),
  listTool('connectsecure_query_risk_score', 'Query ConnectSecure risk score report.', '/r/report_queries/risk_score', 'read'),

  // ---- admin reads (customer asset / vulnerability detail) ----
  listTool('connectsecure_list_asset_view', 'List ConnectSecure asset view rows.', '/r/asset/asset_view', 'admin'),
  getByIdTool('connectsecure_get_asset_view', 'Get one ConnectSecure asset view row by id.', '/r/asset/asset_view', 'admin'),
  listTool('connectsecure_query_assets', 'Query ConnectSecure assets report.', '/r/report_queries/assets', 'admin'),
  listTool(
    'connectsecure_query_vulnerabilities_details',
    'Query ConnectSecure vulnerability details report.',
    '/r/report_queries/vulnerabilities_details',
    'admin',
  ),
  listTool(
    'connectsecure_query_asset_wise_vulnerabilities',
    'Query ConnectSecure asset-wise vulnerabilities report.',
    '/r/report_queries/asset_wise_vulnerabilities',
    'admin',
  ),
  listTool(
    'connectsecure_query_sw_problems_remediations',
    'Query ConnectSecure software problems and remediations view.',
    '/r/report_queries/sw_problems_remediations_view',
    'admin',
  ),

  // ---- admin writes ----
  adminWriteTool('connectsecure_save_company', 'Create or update a ConnectSecure company.', '/w/company/companies'),
  adminWriteTool('connectsecure_save_discovery_settings', 'Save ConnectSecure discovery settings (scan targeting).', '/w/company/discovery_settings'),
  adminWriteTool('connectsecure_save_scheduler', 'Save a ConnectSecure scan schedule.', '/w/company/scheduler'),
  adminWriteTool('connectsecure_external_scan', 'Trigger a ConnectSecure external scan.', '/w/company/external_scan'),
  adminWriteTool(
    'connectsecure_save_suppress_vulnerability',
    'Create or update a ConnectSecure vulnerability suppression.',
    '/w/asset/suppress_vulnerability',
  ),

  // ---- destructive (default off behind CONNECTSECURE_ENABLE_DESTRUCTIVE) ----
  deleteByIdTool(
    'connectsecure_delete_company',
    'Delete a ConnectSecure company. This is destructive and cannot be undone from Conduit.',
    '/d/company/companies',
  ),
  deleteByIdTool(
    'connectsecure_delete_suppress_vulnerability',
    'Delete a ConnectSecure vulnerability suppression. This is destructive and cannot be undone from Conduit.',
    '/d/asset/suppress_vulnerability',
  ),
  destructivePostTool(
    'connectsecure_reset_agents',
    'Reset ConnectSecure agents. This is destructive and cannot be undone from Conduit.',
    '/w/company/reset_agents',
  ),
  destructivePostTool(
    'connectsecure_remove_schedule',
    'Remove a ConnectSecure scan schedule. This is destructive and cannot be undone from Conduit.',
    '/w/company/remove_schedule',
  ),
];

/** Stable name → tier map for tests and docs. Every shipped tool must appear. */
export const TOOL_TIER_MAP: Readonly<Record<string, ToolTier>> = Object.freeze(
  Object.fromEntries(ALL_TOOL_DEFS.map((d) => [d.tool.name, d.tier])) as Record<string, ToolTier>,
);

/** Tools that store scan credentials — deliberately excluded from tools/list. */
export const EXCLUDED_SENSITIVE = [
  'connectsecure_list_credentials',
  'connectsecure_save_credentials',
  'connectsecure_delete_credentials',
  'connectsecure_list_discovery_credentials',
] as const;
