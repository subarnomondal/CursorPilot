import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import * as readline from 'readline';

interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: number | string | null;
  method: string;
  params?: Record<string, unknown>;
}

function send(msg: unknown): void {
  process.stdout.write(JSON.stringify(msg) + '\n');
}

function getLogDir(): string {
  if (process.platform === 'win32') {
    return path.join(process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming'), 'CursorPilot', 'logs');
  }
  if (process.platform === 'darwin') {
    return path.join(os.homedir(), 'Library', 'Application Support', 'CursorPilot', 'logs');
  }
  return path.join(os.homedir(), '.config', 'CursorPilot', 'logs');
}

const TOOLS = [
  {
    name: 'inspect_security_headers',
    description: 'Passively inspect HTTP security headers (CSP, HSTS, X-Frame-Options, etc.) and CORS on an authorized URL.',
    inputSchema: {
      type: 'object',
      properties: { url: { type: 'string', description: 'Target HTTP/HTTPS URL' } },
      required: ['url'],
    },
  },
  {
    name: 'check_exposed_paths',
    description: 'Non-destructively check standard/config paths (robots.txt, sitemap.xml, security.txt, .env, .git/HEAD) via HEAD requests.',
    inputSchema: {
      type: 'object',
      properties: { url: { type: 'string', description: 'Base URL (origin)' } },
      required: ['url'],
    },
  },
  {
    name: 'read_recent_logs',
    description: 'Read recent CursorPilot error and test logs from disk.',
    inputSchema: {
      type: 'object',
      properties: { date: { type: 'string', description: 'Optional YYYY-MM-DD (defaults to today)' } },
    },
  },
];

async function callTool(name: string, args: Record<string, unknown>): Promise<string> {
  if (name === 'inspect_security_headers') {
    const url = String(args.url || '');
    const res = await fetch(url, { method: 'GET', signal: AbortSignal.timeout(8000) });
    const required = [
      'content-security-policy',
      'strict-transport-security',
      'x-frame-options',
      'x-content-type-options',
      'referrer-policy',
      'permissions-policy',
    ];
    const missing = required.filter((h) => !res.headers.get(h));
    const acao = res.headers.get('access-control-allow-origin');
    return JSON.stringify({ url, status: res.status, missingHeaders: missing, corsAllowOrigin: acao }, null, 2);
  }

  if (name === 'check_exposed_paths') {
    const origin = new URL(String(args.url || '')).origin;
    const paths = ['/robots.txt', '/sitemap.xml', '/.well-known/security.txt', '/.env', '/.git/HEAD'];
    const results: Record<string, number | string> = {};
    for (const p of paths) {
      try {
        const res = await fetch(origin + p, { method: 'HEAD', signal: AbortSignal.timeout(5000) });
        results[p] = res.status;
      } catch (err) {
        results[p] = (err as Error).message;
      }
    }
    return JSON.stringify({ origin, results }, null, 2);
  }

  if (name === 'read_recent_logs') {
    const dateStr = typeof args.date === 'string' && args.date ? args.date : new Date().toISOString().slice(0, 10);
    const filePath = path.join(getLogDir(), `${dateStr}.jsonl`);
    if (!fs.existsSync(filePath)) return `No logs found for ${dateStr}.`;
    const lines = fs.readFileSync(filePath, 'utf-8').split('\n').filter(Boolean).slice(-50);
    return lines.join('\n');
  }

  throw new Error(`Unknown tool: ${name}`);
}

const rl = readline.createInterface({ input: process.stdin, terminal: false });
rl.on('line', async (line) => {
  if (!line.trim()) return;
  let req: JsonRpcRequest;
  try {
    req = JSON.parse(line) as JsonRpcRequest;
  } catch {
    return;
  }

  if (req.id === undefined || req.id === null) return; // notification

  try {
    if (req.method === 'initialize') {
      send({
        jsonrpc: '2.0',
        id: req.id,
        result: {
          protocolVersion: '2024-11-05',
          capabilities: { tools: {} },
          serverInfo: { name: 'cursorpilot-mcp', version: '1.0.0' },
        },
      });
    } else if (req.method === 'tools/list') {
      send({ jsonrpc: '2.0', id: req.id, result: { tools: TOOLS } });
    } else if (req.method === 'tools/call') {
      const params = (req.params || {}) as { name?: string; arguments?: Record<string, unknown> };
      const text = await callTool(String(params.name || ''), params.arguments || {});
      send({
        jsonrpc: '2.0',
        id: req.id,
        result: { content: [{ type: 'text', text }] },
      });
    } else {
      send({ jsonrpc: '2.0', id: req.id, error: { code: -32601, message: `Method not found: ${req.method}` } });
    }
  } catch (err) {
    send({ jsonrpc: '2.0', id: req.id, error: { code: -32000, message: (err as Error).message } });
  }
});
