import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as dns from 'node:dns';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { clearAuthCache } from '../auth-cache.js';
import { runWithCredentials } from '../client.js';
import { clearSecretLiterals } from '../redact.js';
import { ALL_TOOL_DEFS, EXCLUDED_SENSITIVE, TOOL_TIER_MAP } from '../tools/catalog.js';
import { buildToolset, resetToolsets } from '../tools/index.js';
import type { ToolTier } from '../types.js';
import { authorizeOk, CREDS, jsonResponse, mockUpstream, textOf } from './helpers.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '../..');

/** Expected hand-classified tiers (must match README + tiers JSON). */
const EXPECTED_TIERS: Readonly<Record<string, ToolTier>> = {
  connectsecure_list_companies: 'read',
  connectsecure_get_company: 'read',
  connectsecure_list_company_stats: 'read',
  connectsecure_list_agents: 'read',
  connectsecure_get_agent: 'read',
  connectsecure_query_asset_stats: 'read',
  connectsecure_query_problems_summary: 'read',
  connectsecure_query_risk_score: 'read',
  connectsecure_list_asset_view: 'admin',
  connectsecure_get_asset_view: 'admin',
  connectsecure_query_assets: 'admin',
  connectsecure_query_vulnerabilities_details: 'admin',
  connectsecure_query_asset_wise_vulnerabilities: 'admin',
  connectsecure_query_sw_problems_remediations: 'admin',
  connectsecure_save_company: 'admin',
  connectsecure_save_discovery_settings: 'admin',
  connectsecure_save_scheduler: 'admin',
  connectsecure_external_scan: 'admin',
  connectsecure_save_suppress_vulnerability: 'admin',
  connectsecure_delete_company: 'destructive',
  connectsecure_delete_suppress_vulnerability: 'destructive',
  connectsecure_reset_agents: 'destructive',
  connectsecure_remove_schedule: 'destructive',
};

beforeEach(() => {
  clearAuthCache();
  clearSecretLiterals();
  resetToolsets();
  vi.spyOn(dns.promises, 'resolve4').mockResolvedValue(['8.8.8.8']);
  vi.spyOn(dns.promises, 'resolve6').mockRejectedValue(Object.assign(new Error('ENODATA'), { code: 'ENODATA' }));
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  clearAuthCache();
  resetToolsets();
});

describe('tool catalog', () => {
  it('exposes the v1 read + admin set by default (destructive off)', () => {
    const toolset = buildToolset(new Set(['read', 'admin']));
    const names = toolset.tools.map((t) => t.name);
    expect(names).toContain('connectsecure_list_companies');
    expect(names).toContain('connectsecure_query_risk_score');
    expect(names).toContain('connectsecure_list_asset_view');
    expect(names).toContain('connectsecure_save_company');
    expect(names).not.toContain('connectsecure_delete_company');
    for (const excluded of EXCLUDED_SENSITIVE) {
      expect(names).not.toContain(excluded);
      expect(ALL_TOOL_DEFS.some((d) => d.tool.name === excluded)).toBe(false);
    }
  });

  it('enables destructive tools only when that tier is selected', () => {
    const toolset = buildToolset(new Set(['read', 'admin', 'destructive']));
    expect(toolset.tools.some((t) => t.name === 'connectsecure_delete_company')).toBe(true);
    expect(toolset.tools.some((t) => t.name === 'connectsecure_reset_agents')).toBe(true);
  });

  it('assigns every tool an explicit read|admin|destructive tier', () => {
    for (const def of ALL_TOOL_DEFS) {
      expect(['read', 'admin', 'destructive']).toContain(def.tier);
    }
  });

  it('TOOL_TIER_MAP matches catalog defs and expected hand classification', () => {
    expect(Object.keys(TOOL_TIER_MAP).sort()).toEqual(Object.keys(EXPECTED_TIERS).sort());
    for (const [name, tier] of Object.entries(EXPECTED_TIERS)) {
      expect(TOOL_TIER_MAP[name]).toBe(tier);
    }
    for (const def of ALL_TOOL_DEFS) {
      expect(TOOL_TIER_MAP[def.tool.name]).toBe(def.tier);
    }
  });

  it('tiers JSON matches TOOL_TIER_MAP', () => {
    const raw = JSON.parse(readFileSync(join(ROOT, 'tiers/connectsecure-tool-tiers.json'), 'utf8')) as {
      tools: Array<{ name: string; tier: string }>;
    };
    const fromFile = Object.fromEntries(raw.tools.map((t) => [t.name, t.tier]));
    expect(fromFile).toEqual(EXPECTED_TIERS);
    expect(fromFile).toEqual(TOOL_TIER_MAP);
  });

  it('lists companies through the mocked upstream', async () => {
    mockUpstream([
      authorizeOk(),
      (call) => {
        if (call.url.pathname === '/r/company/companies') {
          return jsonResponse({ data: [{ id: 'c1', name: 'Acme' }] });
        }
        return undefined;
      },
    ]);
    const toolset = buildToolset(new Set(['read']));
    const result = await runWithCredentials(CREDS, () => toolset.dispatch('connectsecure_list_companies', { limit: 1 }));
    expect(result.isError).toBeFalsy();
    expect(textOf(result)).toContain('Acme');
  });

  it('caps limit at 100', async () => {
    const { calls } = mockUpstream([
      authorizeOk(),
      () => jsonResponse({ data: [] }),
    ]);
    const toolset = buildToolset(new Set(['read']));
    await runWithCredentials(CREDS, () => toolset.dispatch('connectsecure_list_companies', { limit: 500 }));
    const api = calls.find((c) => c.url.pathname === '/r/company/companies');
    expect(api?.url.searchParams.get('limit')).toBe('100');
  });
});
