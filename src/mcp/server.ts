import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import * as readline from 'readline';
import {
  analyzeCspAndHeaders,
  checkCorsReflection,
  checkExposedPathsSmart,
  checkTlsCertificate,
  scanJsForSaasRisks,
} from '../agent/securityChecks';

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
    description: 'Passively inspect HTTP security headers (deep CSP, HSTS, COOP/COEP, X-Frame-Options, etc.) on an authorized URL.',
    inputSchema: {
      type: 'object',
      properties: { url: { type: 'string', description: 'Target HTTP/HTTPS URL' } },
      required: ['url'],
    },
  },
  {
    name: 'check_csp_deep',
    description: 'Analyze Content-Security-Policy strength (unsafe-inline, unsafe-eval, wildcards, frame-ancestors) and security headers.',
    inputSchema: {
      type: 'object',
      properties: { url: { type: 'string', description: 'Target HTTP/HTTPS URL' } },
      required: ['url'],
    },
  },
  {
    name: 'check_tls_certificate',
    description: 'Passively inspect TLS protocol version, certificate validity, issuer, and expiry date.',
    inputSchema: {
      type: 'object',
      properties: { url: { type: 'string', description: 'Target HTTPS URL' } },
      required: ['url'],
    },
  },
  {
    name: 'check_cors_reflection',
    description: 'Passively check whether an endpoint reflects arbitrary Origin headers with or without credentials.',
    inputSchema: {
      type: 'object',
      properties: { url: { type: 'string', description: 'Target HTTP/HTTPS URL' } },
      required: ['url'],
    },
  },
  {
    name: 'scan_saas_bundle',
    description: 'Passively scan a SaaS URL for CSP/headers, rate-limit headers on /api/* routes, redacted AI/Stripe/cloud secrets, exposed service_role/weak JWT metadata, Supabase/Firebase RLS reminders, and risky JS sinks.',
    inputSchema: {
      type: 'object',
      properties: { url: { type: 'string', description: 'Target HTTP/HTTPS URL' } },
      required: ['url'],
    },
  },
  {
    name: 'check_exposed_paths',
    description: 'SPA-aware, non-destructive check of exposed config files (.env, .git/HEAD, .DS_Store, OpenAPI specs) without logging secret contents.',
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
  if (name === 'inspect_security_headers' || name === 'check_csp_deep') {
    const url = String(args.url || '');
    const res = await fetch(url, { method: 'GET', signal: AbortSignal.timeout(8000) });
    const analysis = analyzeCspAndHeaders(url, res.headers, false);
    return JSON.stringify({ url, status: res.status, ...analysis }, null, 2);
  }

  if (name === 'check_tls_certificate') {
    const url = String(args.url || '');
    return JSON.stringify(await checkTlsCertificate(url), null, 2);
  }

  if (name === 'check_cors_reflection') {
    const url = String(args.url || '');
    return JSON.stringify(await checkCorsReflection(url), null, 2);
  }

  if (name === 'scan_saas_bundle') {
    const url = String(args.url || '');
    const res = await fetch(url, { method: 'GET', signal: AbortSignal.timeout(8000) });
    const html = (await res.text()).slice(0, 250 * 1024);
    const hdr = analyzeCspAndHeaders(url, res.headers, /type=["']password["']/i.test(html));
    const findings = [...hdr.findings, ...scanJsForSaasRisks(html, url, { isHtml: true })];
    const origin = new URL(url).origin;
    const srcRe = /<script[^>]+src=["']([^"']+)["']/gi;
    const scripts: string[] = [];
    let m: RegExpExecArray | null;
    while ((m = srcRe.exec(html)) !== null && scripts.length < 12) {
      try {
        const u = new URL(m[1], url);
        if (u.origin === origin) scripts.push(u.toString());
      } catch {}
    }
    for (const sUrl of scripts) {
      try {
        const sr = await fetch(sUrl, { method: 'GET', signal: AbortSignal.timeout(5000) });
        if (sr.ok) findings.push(...scanJsForSaasRisks((await sr.text()).slice(0, 1024 * 1024), sUrl));
      } catch {}
    }
    return JSON.stringify({ url, status: res.status, scriptsScanned: scripts.length, findings }, null, 2);
  }

  if (name === 'check_exposed_paths') {
    const url = String(args.url || '');
    return JSON.stringify(await checkExposedPathsSmart(url), null, 2);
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
