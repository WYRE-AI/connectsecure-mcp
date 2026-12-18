import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { createServer } from './server.js';
import { getDefaultToolset } from './tools/index.js';
import { logger } from './utils/logger.js';

getDefaultToolset();
const server = createServer();
const transport = new StdioServerTransport();
await server.connect(transport);
logger.info('ConnectSecure MCP server started (stdio)');
