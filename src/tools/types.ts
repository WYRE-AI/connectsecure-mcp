import type { Tool } from '@modelcontextprotocol/sdk/types.js';
import type { ToolTier } from '../types.js';

export type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';

export type ToolArgs = Record<string, unknown>;

export interface ToolDef {
  /** Explicit access tier. Every tool must set this; never infer admin. */
  tier: ToolTier;
  tool: Tool;
  handler: (args: ToolArgs) => Promise<unknown>;
}
