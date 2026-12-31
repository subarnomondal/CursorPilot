const assert = require('assert');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const { app, BrowserWindow } = require('electron');

const ROOT = path.resolve(__dirname, '..');
const checks = require(path.join(ROOT, 'dist', 'agent', 'securityChecks.js'));
const { ErrorLogger } = require(path.join(ROOT, 'dist', 'agent', 'errorLogger.js'));
const { runFullSecurityScan } = require(path.join(ROOT, 'dist', 'agent', 'securityTools.js'));
const { parseAndValidateAction } = require(path.join(ROOT, 'dist', 'agent', 'loop.js'));

function startServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

function closeServer(server) {
  return new Promise((resolve) => server.close(() => resolve()));
}

async function testMcpServer(baseUrl) {
  const mcpPath = path.join(ROOT, 'dist', 'mcp', 'server.js');
  const child = spawn(process.execPath, [mcpPath], {
    env: { ...process.env, ELECTRON_RUN_AS_NODE: '1' },
    stdio: ['pipe', 'pipe', 'pipe'],
  });

  const responses = [];
  let buf = '';
  child.stdout.on('data', (chunk) => {
    buf += chunk.toString();
    const lines = buf.split('\n');
    buf = lines.pop() || '';
    for (const line of lines) {
      if (line.trim()) responses.push(JSON.parse(line));
    }
  });

  const rpc = (msg) =>
    new Promise((resolve, reject) => {
      const targetId = msg.id;
      const timer = setTimeout(() => reject(new Error(`MCP timeout for id=${targetId}`)), 8000);
      const check = () => {
        const hit = responses.find((r) => r.id === targetId);
        if (hit) {
          clearTimeout(timer);
          resolve(hit);
        } else {
          setTimeout(check, 25);
        }
      };
      child.stdin.write(JSON.stringify(msg) + '\n');
      check();
    });

  try {
    const init = await rpc({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
    assert.strictEqual(init.result.serverInfo.name, 'cursorpilot-mcp');

    const list = await rpc({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
    const names = list.result.tools.map((t) => t.name);
    assert(names.includes('check_csp_deep'), 'MCP missing check_csp_deep');
    assert(names.includes('check_tls_certificate'), 'MCP missing check_tls_certificate');
    assert(names.includes('check_cors_reflection'), 'MCP missing check_cors_reflection');
    assert(names.includes('check_exposed_paths'), 'MCP missing check_exposed_paths');
    assert(names.includes('scan_saas_bundle'), 'MCP missing scan_saas_bundle');

    const cspRes = await rpc({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: { name: 'check_csp_deep', arguments: { url: baseUrl } },
    });
    const cspPayload = JSON.parse(cspRes.result.content[0].text);
    assert(Array.isArray(cspPayload.findings) && cspPayload.findings.length > 0, 'MCP check_csp_deep returned no findings');

    const corsRes = await rpc({
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: { name: 'check_cors_reflection', arguments: { url: baseUrl + '/cors-bad' } },
    });
    const corsPayload = JSON.parse(corsRes.result.content[0].text);
    assert(
      corsPayload.findings.some((f) => f.id === 'CORS_ORIGIN_REFLECTION_CREDS' && f.severity === 'high'),
      'MCP check_cors_reflection did not flag reflected Origin + credentials'
    );

    const saasRes = await rpc({
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: { name: 'scan_saas_bundle', arguments: { url: baseUrl + '/saas-leak' } },
    });
    const saasPayload = JSON.parse(saasRes.result.content[0].text);
    const saasIds = new Set(saasPayload.findings.map((f) => f.id));
    assert(saasIds.has('SECRET_STRIPE_LIVE_SECRET_KEY'), 'MCP scan_saas_bundle missing Stripe key detection');
    assert(saasIds.has('JWT_SERVICE_ROLE_EXPOSED'), 'MCP scan_saas_bundle missing service_role JWT detection');
    assert(saasIds.has('LEFTOVER_HTML_COMMENT'), 'MCP scan_saas_bundle missing HTML comment detection');
  } finally {
    child.kill();
  }
}

app.whenReady().then(async () => {
  const servers = [];
  let win;
  const fakeAwsKey = 'AKIAIOSFODNN7EXAMPLE';
  const fakeEnvSecret = 'DB_PASSWORD=supersecretvalue987654';

  try {
    // 1. Deep CSP & Headers unit check
    const headers = new Headers({
      'content-security-policy': "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; frame-ancestors 'none'",
      'strict-transport-security': 'max-age=60',
    });
    const hdrRes = checks.analyzeCspAndHeaders('https://example.com', headers, true);
    const hdrIds = new Set(hdrRes.findings.map((f) => f.id));
    assert(hdrIds.has('CSP_UNSAFE_SCRIPT'), 'Should flag unsafe-inline/unsafe-eval');
    const cspUnsafe = hdrRes.findings.find((f) => f.id === 'CSP_UNSAFE_SCRIPT');
    assert(cspUnsafe.title.includes("'unsafe-inline'") && cspUnsafe.title.includes("'unsafe-eval'"), 'Both unsafe directives must be named');
    assert(hdrIds.has('HSTS_WEAK'), 'Should flag weak HSTS');
    assert(hdrIds.has('HEADER_MISSING_COOP_COEP'), 'Should flag missing COOP/COEP/CORP');
    assert(hdrIds.has('HEADER_AUTH_CACHEABLE'), 'Should flag cacheable password page');
    assert(!hdrIds.has('HEADER_MISSING_CLICKJACK'), 'frame-ancestors none should suppress missing XFO/clickjacking false positive');

    // 2. Score capping, bounds, and A-F grading
    const repeatedLow = Array.from({ length: 20 }, () => ({
      id: 'SUPPLY_CHAIN_MISSING_SRI',
      category: 'Supply Chain',
      severity: 'low',
      title: 'Missing SRI',
      whyItMatters: 'test',
      target: 'https://example.com',
      evidence: 'x',
      remediation: 'y',
    }));
    assert.deepStrictEqual(checks.scoreReport(repeatedLow), { score: 97, grade: 'A' });
    const huge = ['A', 'B', 'C', 'D', 'E'].map((id) => ({ ...repeatedLow[0], id, severity: 'critical' }));
    assert.deepStrictEqual(checks.scoreReport(huge), { score: 0, grade: 'F' });

    // 3. Redaction helper & secret scan
    assert.strictEqual(checks.redactSecret(fakeAwsKey), 'AKIA****');
    const secHits = checks.scanTextForRedactedSecrets(`const k = "${fakeAwsKey}";`, 'https://example.com/app.js');
    assert.strictEqual(secHits.length, 1);
    assert(secHits[0].evidence.includes('AKIA****'));
    assert(!JSON.stringify(secHits).includes(fakeAwsKey), 'Full fake key must never appear');

    // 4. Local server with vulnerable CORS, SPA fallback .env, and DOM/supply-chain page
    const badSrv = await startServer((req, res) => {
      if (req.url === '/cors-bad') {
        const origin = req.headers.origin || '*';
        res.writeHead(200, {
          'Content-Type': 'application/json',
          'Access-Control-Allow-Origin': origin,
          'Access-Control-Allow-Credentials': 'true',
        });
        res.end('{"ok":true}');
        return;
      }
      if (req.url === '/.env') {
        // SPA soft-200 HTML fallback should be ignored
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end('<!DOCTYPE html><html><body>SPA index.html</body></html>');
        return;
      }
      if (req.url === '/app.js') {
        res.writeHead(200, { 'Content-Type': 'application/javascript' });
        res.end(`window.jQuery = { fn: { jquery: '2.1.4' } }; // ${fakeAwsKey}\n//# sourceMappingURL=/app.js.map`);
        return;
      }
      if (req.url === '/app.js.map') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"version":3}');
        return;
      }
      if (req.url === '/about') {
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end('<!DOCTYPE html><html><body><h1>About</h1></body></html>');
        return;
      }
      if (req.url === '/api/private') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"user":"super-private-body-marker"}');
        return;
      }
      if (req.url === '/saas-leak') {
        const b64 = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
        const fakeSvcJwt = `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64({ role: 'service_role' })}.sigPart12345`;
        const fakeStripe = ['sk', 'live', 'TESTONLYDUMMY0123456789abcd'].join('_');
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end(`<!DOCTYPE html><html><body><!-- TODO: remove admin debug key --><script>
          const stripeKey = "${fakeStripe}";
          const svc = "${fakeSvcJwt}";
        </script></body></html>`);
        return;
      }
      if (req.url === '/config.json') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"apiBase":"https://internal.example"}');
        return;
      }
      if (req.url === '/env.js') {
        res.writeHead(200, { 'Content-Type': 'application/javascript' });
        res.end('window.__ENV = { APP_NAME: "Demo" };');
        return;
      }
      res.writeHead(200, {
        'Content-Type': 'text/html',
        'Content-Security-Policy': "default-src 'self' 'unsafe-inline'",
      });
      res.end(`<!DOCTYPE html><html><head>
        <script src="/app.js"></script>
        <script src="https://cdn.example.invalid/lib.js"></script>
      </head><body>
        <a href="/about">About</a>
        <iframe src="https://embed.example.invalid/frame"></iframe>
        <form method="POST" action="/submit"><input type="password" name="pw"></form>
      </body></html>`);
    });
    servers.push(badSrv.server);

    // Real .env server (non-HTML, KEY=VALUE signature)
    const envSrv = await startServer((req, res) => {
      if (req.url === '/.env') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end(`${fakeEnvSecret}\n`);
        return;
      }
      res.writeHead(404);
      res.end();
    });
    servers.push(envSrv.server);

    // Test CORS reflection
    const corsRes = await checks.checkCorsReflection(badSrv.baseUrl + '/cors-bad');
    assert(corsRes.findings.some((f) => f.id === 'CORS_ORIGIN_REFLECTION_CREDS' && f.severity === 'high'));

    // Test SPA soft-200 .env ignored vs real .env caught without leaking contents
    const spaEnv = await checks.checkExposedPathsSmart(badSrv.baseUrl);
    assert(!spaEnv.findings.some((f) => f.id === 'EXPOSED___ENV'), 'SPA HTML fallback on /.env must be ignored');

    const realEnv = await checks.checkExposedPathsSmart(envSrv.baseUrl);
    assert(realEnv.findings.some((f) => f.id === 'EXPOSED___ENV' && f.severity === 'critical'), 'Real /.env must be flagged critical');
    assert(!JSON.stringify(realEnv).includes('supersecretvalue987654'), '.env secret contents must never be logged');

    // Test TLS check skips/handles non-HTTPS gracefully
    const tlsHttp = await checks.checkTlsCertificate('http://example.com');
    assert(tlsHttp.findings.some((f) => f.id === 'TLS_NOT_HTTPS'), 'http:// non-local should flag TLS_NOT_HTTPS');

    // Test full Electron scan end-to-end
    const logger = new ErrorLogger();
    logger.clearLogs();
    win = new BrowserWindow({ show: false, webPreferences: { sandbox: true, contextIsolation: true } });
    await win.loadURL(badSrv.baseUrl);

    const report = await runFullSecurityScan(win.webContents, logger, { maxPages: 2 });
    const ids = new Set(report.findings.map((f) => f.id));
    assert(ids.has('SUPPLY_CHAIN_MISSING_SRI'), 'Missing SRI should be flagged');
    assert(ids.has('DOM_IFRAME_NO_SANDBOX'), 'Unsandboxed iframe should be flagged');
    assert(ids.has('EXPOSED_SOURCE_MAP'), 'Exposed .js.map should be flagged');
    assert(ids.has('OUTDATED_LIB_JQUERY'), 'Outdated jQuery 2.1.4 should be flagged');
    assert(ids.has('SECRET_AWS_ACCESS_KEY'), 'Fake AWS key pattern should be flagged');
    assert(!JSON.stringify(report).includes(fakeAwsKey), 'Full fake AWS key must never appear in report');
    assert(report.pagesScanned.length === 2, `Expected 2 pages scanned, got ${report.pagesScanned.length}`);
    assert(report.score >= 0 && report.score <= 100);
    assert(['A', 'B', 'C', 'D', 'F'].includes(report.grade));

    // Test AbortController cancellation
    const abortCtrl = new AbortController();
    abortCtrl.abort();
    await assert.rejects(
      () => runFullSecurityScan(win.webContents, logger, { maxPages: 1, signal: abortCtrl.signal }),
      /cancelled/i
    );

    // 7. SARIF v2.1.0 validity
    const sarif = JSON.parse(logger.exportScanReport(report, 'sarif'));
    assert.strictEqual(sarif.version, '2.1.0');
    assert(sarif.runs[0].results.length > 0, 'SARIF results must be non-empty');
    assert(sarif.runs[0].tool.driver.rules.length > 0, 'SARIF rules must be non-empty');
    assert(!JSON.stringify(sarif).includes(fakeAwsKey), 'SARIF must not leak raw secret');

    // 8. HTML report XSS escaping
    const xssPayload = '<script>alert(1)</script>';
    const xssReport = {
      ...report,
      findings: [
        {
          id: 'XSS_TEST',
          category: 'DOM',
          severity: 'high',
          title: xssPayload,
          whyItMatters: 'test',
          target: 'https://example.com',
          evidence: xssPayload,
          remediation: xssPayload,
        },
      ],
    };
    const html = logger.exportScanReport(xssReport, 'html');
    assert(!html.includes(xssPayload), 'Raw <script> tag must be escaped in HTML report');
    assert(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'), 'Escaped <script> must appear');

    // 9. New loop actions parse & developerMode IPC guard exists in source
    assert.deepStrictEqual(parseAndValidateAction('{"action":"check_tls"}'), { action: 'check_tls' });
    assert.deepStrictEqual(parseAndValidateAction('{"action":"check_cors"}'), { action: 'check_cors' });
    assert.deepStrictEqual(parseAndValidateAction('{"action":"check_supply_chain"}'), { action: 'check_supply_chain' });
    const mainSrc = fs.readFileSync(path.join(ROOT, 'src', 'main', 'index.ts'), 'utf-8').replace(/\r\n/g, '\n');
    const securityHandlers = mainSrc.split("'security:run-scan'")[1] || '';
    assert(securityHandlers.includes('requireDeveloperMode()'), 'security:run-scan must guard developerMode');
    assert(mainSrc.includes("ipcMain.handle('security:stop-scan'"), 'security:stop-scan missing');
    assert(mainSrc.includes("'security:export-report'"), 'security:export-report missing');
    const loopSrc = fs.readFileSync(path.join(ROOT, 'src', 'agent', 'loop.ts'), 'utf-8');
    for (const act of ['check_tls', 'check_cors', 'check_supply_chain']) {
      assert(loopSrc.includes(`'${act}'`), `loop.ts missing ${act}`);
    }

    // 9b. Expert SaaS / AI / exposed-string checks (all synthetic dummy values, strictly redacted)
    const b64 = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
    const dummyDbUri = 'postgres://admin:S3cr3tP4ssDummy99@db.example.invalid:5432/app';
    const dummyStripe = ['sk', 'live', 'TESTONLYDUMMY0123456789abcd'].join('_');
    const dummyAnth = ['sk', 'ant', 'TESTONLYDUMMY0123456789abcdefgh'].join('-');
    const dummyOr = ['sk', 'or', 'v1', 'TESTONLYDUMMY0123456789abcdef'].join('-');
    const dummyGroq = ['gsk', 'TESTONLYDUMMY0123456789abcdefgh'].join('_');
    const dummyUnknown = 'customWebhookSecret = "qZ9xK2mP7vR4tL8nB5cW3jF6hD1sG0yA"';
    const dummySvcJwt = `${b64({ alg: 'HS256' })}.${b64({ role: 'service_role' })}.sigPart12345`;
    const dummyNoneJwt = `${b64({ alg: 'none' })}.${b64({ sub: 'u1' })}.sigPart12345`;
    const dummyLongJwt = `${b64({ alg: 'HS256' })}.${b64({ iat: 1000, exp: 1000 + 90 * 86400 })}.sigPart12345`;
    const saasBlob = [
      dummyDbUri,
      dummyStripe,
      dummyAnth,
      dummyOr,
      dummyGroq,
      dummyUnknown,
      dummySvcJwt,
      dummyNoneJwt,
      dummyLongJwt,
      'const db = "https://xyz.supabase.co"; const fb = "https://demo.firebaseio.com";',
      'const bad = process.env.NEXT_PUBLIC_DB_PASSWORD; const bad2 = import.meta.env.VITE_SERVICE_ROLE_KEY;',
      'window.addEventListener("message", (e) => { console.log(e.data); });',
      'const x = eval("1+1"); const u = "http://localhost:3000/api";',
      'Traceback (most recent call last): File "app.py"',
    ].join('\n');
    const saasFindings = checks.scanJsForSaasRisks(saasBlob, 'https://prod.example.com/bundle.js', { isLiveRemote: true });
    const sfIds = new Set(saasFindings.map((f) => f.id));
    for (const expectedId of [
      'SECRET_DATABASE_CONNECTION_STRING',
      'SECRET_STRIPE_LIVE_SECRET_KEY',
      'SECRET_ANTHROPIC_API_KEY',
      'SECRET_OPENROUTER_API_KEY',
      'SECRET_GROQ_API_KEY',
      'EXPOSED_PUBLIC_ENV_SECRET_NAME',
      'EXPOSED_HIGH_ENTROPY_ASSIGNMENT',
      'JWT_SERVICE_ROLE_EXPOSED',
      'JWT_ALG_NONE',
      'JWT_NO_EXP',
      'JWT_LONG_TTL',
      'SAAS_SUPABASE_RLS_CHECK',
      'SAAS_FIREBASE_RULES_CHECK',
      'SAAS_POSTMESSAGE_NO_ORIGIN',
      'SAAS_RISKY_JS_SINK',
      'LEFTOVER_LOCALHOST_URL',
      'LEAKED_STACK_TRACE',
    ]) {
      assert(sfIds.has(expectedId), `Missing SaaS finding: ${expectedId}`);
    }
    const sfJson = JSON.stringify(saasFindings);
    for (const rawSecret of ['S3cr3tP4ssDummy99', dummyStripe, dummyAnth, dummyOr, dummyGroq, 'qZ9xK2mP7vR4tL8nB5cW3jF6hD1sG0yA', dummySvcJwt, dummyNoneJwt]) {
      assert(!sfJson.includes(rawSecret), `Raw dummy secret leaked in scanJsForSaasRisks: ${rawSecret.slice(0, 10)}`);
    }

    // HTML comment detection
    const htmlCommentHits = checks.scanJsForSaasRisks('<!-- TODO: staging password -->', 'https://prod.example.com', { isHtml: true });
    assert(htmlCommentHits.some((f) => f.id === 'LEFTOVER_HTML_COMMENT'));

    // /api/* rate-limit header rule fires on /api/* and NOT on /
    const apiHdr = checks.analyzeCspAndHeaders('https://prod.example.com/api/chat', new Headers(), false);
    assert(apiHdr.findings.some((f) => f.id === 'SAAS_API_NO_RATELIMIT_HEADER'));
    const rootHdr = checks.analyzeCspAndHeaders('https://prod.example.com/', new Headers(), false);
    assert(!rootHdr.findings.some((f) => f.id === 'SAAS_API_NO_RATELIMIT_HEADER'));

    // /config.json & /env.js SPA-safe exposure check
    assert(spaEnv.findings.some((f) => f.id === 'EXPOSED__CONFIG_JSON'), '/config.json must be flagged');
    assert(spaEnv.findings.some((f) => f.id === 'EXPOSED__ENV_JS'), '/env.js must be flagged');

    // Cookie-less unauthenticated /api/private GET check (never logs response body)
    const apiGuardRes = await checks.checkUnauthApiEndpoints(badSrv.baseUrl, ['/api/private']);
    assert(apiGuardRes.findings.some((f) => f.id === 'SAAS_API_UNAUTH_200'));
    assert(!JSON.stringify(apiGuardRes).includes('super-private-body-marker'), 'API response body must never be logged');

    // Local project folder pre-launch scan (temp git repo: skips node_modules, catches 5 backend bugs + deleted key in git history)
    const { execFileSync } = require('child_process');
    const tmpProj = fs.mkdtempSync(path.join(os.tmpdir(), 'cp-local-scan-'));
    try {
      fs.mkdirSync(path.join(tmpProj, 'node_modules', 'pkg'), { recursive: true });
      fs.mkdirSync(path.join(tmpProj, 'app', 'api', 'billing'), { recursive: true });
      fs.mkdirSync(path.join(tmpProj, 'app', 'api', 'items'), { recursive: true });
      fs.writeFileSync(path.join(tmpProj, 'node_modules', 'pkg', 'index.js'), `const k = "${dummyStripe}";`);
      fs.writeFileSync(path.join(tmpProj, 'app.js'), `const k = "${dummyAnth}"; const el = dangerouslySetInnerHTML;`);
      fs.writeFileSync(path.join(tmpProj, 'package.json'), JSON.stringify({ name: 'fixture', version: '1.0.0' }));
      fs.writeFileSync(path.join(tmpProj, 'package-lock.json'), JSON.stringify({ name: 'fixture', version: '1.0.0', lockfileVersion: 3, packages: { '': { name: 'fixture', version: '1.0.0' } } }));
      fs.writeFileSync(path.join(tmpProj, 'app', 'api', 'items', 'route.ts'), `
        import { exec } from 'child_process';
        import fs from 'fs';
        export async function POST(req) {
          const rows = await db.query(\`SELECT * FROM items WHERE id = \${req.id}\`);
          exec(\`ls \${req.query.dir}\`);
          return fs.readFileSync(req.query.file);
        }
      `);
      fs.writeFileSync(path.join(tmpProj, 'app', 'api', 'billing', 'webhook.ts'), `
        import Stripe from 'stripe';
        export async function POST(req) {
          const event = req.body; // checkout.session.completed without signature verify
          return event;
        }
      `);
      // Create a git repo, commit a fake Stripe key & .env, then delete the key in commit #2
      execFileSync('git', ['init', '-q'], { cwd: tmpProj });
      execFileSync('git', ['config', 'user.email', 'test@example.invalid'], { cwd: tmpProj });
      execFileSync('git', ['config', 'user.name', 'Test'], { cwd: tmpProj });
      fs.writeFileSync(path.join(tmpProj, 'old.js'), `const old = "${dummyStripe}";`);
      fs.writeFileSync(path.join(tmpProj, '.env'), `OPENAI_API_KEY=${dummyOr}\n`);
      execFileSync('git', ['add', 'old.js', '.env'], { cwd: tmpProj });
      execFileSync('git', ['commit', '-qm', 'add secret'], { cwd: tmpProj });
      fs.rmSync(path.join(tmpProj, 'old.js'));
      execFileSync('git', ['rm', '-q', 'old.js'], { cwd: tmpProj });
      execFileSync('git', ['commit', '-qm', 'delete secret'], { cwd: tmpProj });

      const localReport = await checks.scanLocalProjectFolder(tmpProj);
      const localIds = new Set(localReport.findings.map((f) => f.id));
      assert(localIds.has('LOCAL_MISSING_GITIGNORE'), 'Missing .gitignore must be flagged');
      assert(localIds.has('SECRET_ANTHROPIC_API_KEY'), 'Hardcoded dummy Anthropic key in app.js must be flagged');
      assert(!localIds.has('SECRET_STRIPE_LIVE_SECRET_KEY'), 'node_modules must be skipped (Stripe only in git history)');
      assert(localIds.has('GIT_TRACKED_ENV_FILE'), 'Git-tracked .env must be flagged critical');
      assert(localIds.has('GIT_HISTORY_SECRET_STRIPE_LIVE_SECRET_KEY'), 'Deleted Stripe key in Git history must be caught');
      assert(localIds.has('SAST_SQL_INJECTION'), 'SQL injection template interpolation must be caught');
      assert(localIds.has('SAST_STRIPE_WEBHOOK_NO_SIG'), 'Stripe webhook missing constructEvent must be caught');
      assert(localIds.has('SAST_ROUTE_NO_AUTH'), 'Unauthenticated POST route must be caught');
      assert(localIds.has('SAST_COMMAND_EXEC_INPUT'), 'exec() with dynamic input must be caught');
      assert(localIds.has('SAST_PATH_TRAVERSAL'), 'fs.readFileSync(req.query.file) must be caught');
      assert(localIds.has('SAAS_RISKY_JS_SINK'), 'Risky JS sink must be flagged');
      const localJson = JSON.stringify(localReport);
      for (const s of [dummyAnth, dummyStripe, dummyOr]) {
        assert(!localJson.includes(s), `Full dummy key leaked in local scan report: ${s.slice(0, 8)}`);
      }
    } finally {
      fs.rmSync(tmpProj, { recursive: true, force: true });
    }

    // 10. MCP stdio parity
    await testMcpServer(badSrv.baseUrl);

    console.log(`PASS security-suite: score=${report.score} (${report.grade}), findings=${report.findings.length}, pages=${report.pagesScanned.length}, sarif=${sarif.runs[0].results.length}`);
    logger.clearLogs();
  } finally {
    win?.destroy();
    await Promise.all(servers.map(closeServer));
  }
  app.quit();
}).catch((err) => {
  console.error('FAIL security-suite:', err);
  app.exit(1);
});
