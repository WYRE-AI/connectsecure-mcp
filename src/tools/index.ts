import type { Tool } from '@modelcontextprotocol/sdk/types.js';
import { resolveCredentials } from '../client.js';
import { MAX_RESPONSE_CHARS, parseToolTiers, TOOL_TIERS_ENV, type ToolTier } from '../config.js';
import { redactUnknown, withRequestSecrets } from '../redact.js';
import {
  ArgumentError,
  ConnectSecureApiError,
  ConnectSecureAuthError,
  CredentialError,
  PodUrlError,
} from '../types.js';
import { logger } from '../utils/logger.js';
import { ALL_TOOL_DEFS } from './catalog.js';
import type { CallToolResult, ToolArgs, ToolDef } from './types.js';

export { ALL_TOOL_DEFS, TOOL_TIER_MAP, EXCLUDED_SENSITIVE } from './catalog.js';

export interface Toolset {
  tiers: ReadonlySet<ToolTier>;
  tools: Tool[];
  dispatch: (name: string, args: unknown) => Promise<CallToolResult>;
}

function errorResult(message: string): CallToolResult {
  return { content: [{ type: 'text', text: `Error: ${message}` }], isError: true };
}

export function pickDeclaredArgs(tool: Tool, args: unknown): ToolArgs {
  const declared = Object.keys(tool.inputSchema.properties ?? {});
  const source = args && typeof args === 'object' && !Array.isArray(args) ? (args as ToolArgs) : {};
  const out: ToolArgs = {};
  for (const key of declared) {
    if (Object.prototype.hasOwnProperty.call(source, key)) out[key] = source[key];
  }
  return out;
}

function isKnownError(err: unknown): err is Error {
  return (
    err instanceof ArgumentError ||
    err instanceof CredentialError ||
    err instanceof PodUrlError ||
    err instanceof ConnectSecureApiError ||
    err instanceof ConnectSecureAuthError
  );
}

function describeError(err: unknown): string {
  if (isKnownError(err)) return err.message;
  return 'Unexpected internal error while calling ConnectSecure.';
}

export function buildToolset(tiers: ReadonlySet<ToolTier>, defs: readonly ToolDef[] = ALL_TOOL_DEFS): Toolset {
  const enabled = defs.filter((d) => tiers.has(d.tier));
  const byName = new Map(enabled.map((d) => [d.tool.name, d]));
  const tools = enabled.map((d) => d.tool);

  async function dispatch(name: string, rawArgs: unknown): Promise<CallToolResult> {
    const def = byName.get(name);
    if (!def || !tiers.has(def.tier)) {
      if (ALL_TOOL_DEFS.some((d) => d.tool.name === name && d.tier === 'destructive')) {
        return errorResult(
          `${name} is disabled. Set CONNECTSECURE_ENABLE_DESTRUCTIVE=true to enable destructive ConnectSecure tools.`,
        );
      }
      return errorResult(`Unknown tool: ${name}`);
    }

    const started = Date.now();
    const execute = async (): Promise<CallToolResult> => {
      try {
        resolveCredentials();
        const value = await def.handler(pickDeclaredArgs(def.tool, rawArgs));
        logger.info('Tool call succeeded', { tool: name, ms: Date.now() - started });
        return { content: [{ type: 'text', text: redactUnknown(value, MAX_RESPONSE_CHARS) }] };
      } catch (err) {
        logger.warn('Tool call failed', {
          tool: name,
          ms: Date.now() - started,
          status: err instanceof ConnectSecureApiError ? err.status : undefined,
          errorType: err instanceof Error ? err.constructor.name : typeof err,
        });
        if (!isKnownError(err)) {
          logger.error('Unexpected tool error', { tool: name, error: redactUnknown(String(err), 500) });
        }
        return errorResult(redactUnknown(describeError(err), 4000));
      }
    };
    return withRequestSecrets(execute);
  }

  return { tiers, tools, dispatch };
}

let defaultToolset: Toolset | undefined;
const toolsetCache = new Map<string, Toolset>();

export function getDefaultToolset(): Toolset {
  defaultToolset ??= buildToolset(parseToolTiers(process.env[TOOL_TIERS_ENV]));
  return defaultToolset;
}

export function toolsetForTiers(requested: ReadonlySet<ToolTier>): Toolset {
  const base = getDefaultToolset();
  const tiers = [...base.tiers].filter((t) => requested.has(t));
  if (tiers.length === base.tiers.size) return base;
  const key = tiers.slice().sort().join(',');
  let toolset = toolsetCache.get(key);
  if (!toolset) {
    toolset = buildToolset(new Set(tiers));
    toolsetCache.set(key, toolset);
  }
  return toolset;
}

/** Test-only. */
export function resetToolsets(): void {
  defaultToolset = undefined;
  toolsetCache.clear();
}
