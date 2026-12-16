import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as dns from 'node:dns';
import { clearAuthCache } from '../auth-cache.js';
import { runWithCredentials } from '../client.js';
import { clearSecretLiterals } from '../redact.js';
import { ALL_TOOL_DEFS, EXCLUDED_SENSITIVE } from '../tools/catalog.js';
import { buildToolset, resetToolsets } from '../tools/index.js';
import { authorizeOk, CREDS, jsonResponse, mockUpstream, textOf } from './helpers.js';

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
  it('exposes the v1 read + write set by default (destructive off)', () => {
    const toolset = buildToolset(new Set(['read', 'write']));
    const names = toolset.tools.map((t) => t.name);
    expect(names).toContain('connectsecure_list_companies');
    expect(names).toContain('connectsecure_query_risk_score');
    expect(names).toContain('connectsecure_save_company');
    expect(names).not.toContain('connectsecure_delete_company');
    for (const excluded of EXCLUDED_SENSITIVE) {
      expect(names).not.toContain(excluded);
      expect(ALL_TOOL_DEFS.some((d) => d.tool.name === excluded)).toBe(false);
    }
  });

  it('enables destructive tools only when that tier is selected', () => {
    const toolset = buildToolset(new Set(['read', 'write', 'destructive']));
    expect(toolset.tools.some((t) => t.name === 'connectsecure_delete_company')).toBe(true);
    expect(toolset.tools.some((t) => t.name === 'connectsecure_reset_agents')).toBe(true);
  });

  it('never assigns admin as an operational tier', () => {
    for (const def of ALL_TOOL_DEFS) {
      expect(['read', 'write', 'destructive']).toContain(def.tier);
    }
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
