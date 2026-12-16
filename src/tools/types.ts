import type { Tool } from '@modelcontextprotocol/sdk/types.js';
import type { ToolTier } from '../types.js';

export type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';

export type ToolArgs = Record<string, unknown>;

export interface ToolDef {
  /** Operational tier for annotations / ENABLE_DESTRUCTIVE. Jev classification is recorded separately. */
  tier: ToolTier;
  tool: Tool;
  handler: (args: ToolArgs) => Promise<unknown>;
}
