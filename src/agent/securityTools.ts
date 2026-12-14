import { WebContents } from 'electron';
import { ensureDebuggerAttached } from './cdp';
import { ErrorLogger } from './errorLogger';

async function evalPage<T>(wc: WebContents, expr: string): Promise<T> {
  ensureDebuggerAttached(wc);
  const res = await wc.debugger.sendCommand('Runtime.evaluate', {
    expression: expr,
    returnByValue: true,
    awaitPromise: true,
  });
  return res.result?.value as T;
}

export async function checkSecurityHeaders(wc: WebContents, logger: ErrorLogger): Promise<string> {
  const siteUrl = wc.getURL();
  if (!/^https?:\/\//i.test(siteUrl)) {
    return 'Security headers check skipped (not an HTTP/HTTPS page).';
  }

  const res = await fetch(siteUrl, { method: 'GET', signal: AbortSignal.timeout(8000) });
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
  const acac = res.headers.get('access-control-allow-credentials');
  const corsIssue = acao === '*' && acac === 'true';

  if (missing.length > 0) {
    logger.addEntry({
      siteUrl,
      type: 'security.headers',
      severity: 'warning',
      message: `Missing security headers: ${missing.join(', ')}`,
    });
  }
  if (corsIssue) {
    logger.addEntry({
      siteUrl,
      type: 'security.cors',
      severity: 'error',
      message: 'Permissive CORS: Access-Control-Allow-Origin: * with Allow-Credentials: true',
    });
  }

  return [
    `Security Headers on ${siteUrl}:`,
    missing.length ? `- Missing: ${missing.join(', ')}` : '- All key security headers present.',
    corsIssue ? '- CORS WARNING: Wildcard origin with credentials enabled.' : '- CORS: OK',
  ].join('\n');
}

export async function checkCookies(wc: WebContents, logger: ErrorLogger): Promise<string> {
  const siteUrl = wc.getURL();
  ensureDebuggerAttached(wc);
  const { cookies } = (await wc.debugger.sendCommand('Network.getCookies', {
    urls: [siteUrl],
  })) as {
    cookies: Array<{
      name: string;
      domain: string;
      secure: boolean;
      httpOnly: boolean;
      sameSite?: string;
    }>;
  };

  if (!cookies || cookies.length === 0) {
    return 'No cookies set for this URL.';
  }

  const issues: string[] = [];
  for (const c of cookies) {
    const flags: string[] = [];
    if (!c.httpOnly) flags.push('missing HttpOnly');
    if (!c.secure && siteUrl.startsWith('https://')) flags.push('missing Secure');
    if (!c.sameSite || c.sameSite === 'None') flags.push(`SameSite=${c.sameSite || 'unset'}`);
    if (flags.length > 0) {
      issues.push(`${c.name} (${c.domain}): ${flags.join(', ')}`);
    }
  }

  if (issues.length > 0) {
    logger.addEntry({
      siteUrl,
      type: 'security.cookies',
      severity: 'warning',
      message: `${issues.length}/${cookies.length} cookie(s) have weak flags`,
      details: issues.slice(0, 15).join('\n'),
    });
  }

  return `Cookies (${cookies.length} total, ${issues.length} with weak flags):\n${issues.slice(0, 10).join('\n') || 'All cookies properly flagged.'}`;
}

export async function checkAuthPosture(wc: WebContents, logger: ErrorLogger): Promise<string> {
  const siteUrl = wc.getURL();
  const audit = await evalPage<{
    isHttp: boolean;
    passwordForms: number;
    formsMissingCsrf: number;
    tokenKeysInStorage: string[];
  }>(
    wc,
    `(() => {
      const isHttp = location.protocol === 'http:' && location.hostname !== 'localhost' && location.hostname !== '127.0.0.1';
      const forms = Array.from(document.querySelectorAll('form'));
      const passwordForms = forms.filter(f => f.querySelector('input[type="password"]')).length;
      const formsMissingCsrf = forms.filter(f => {
        const method = (f.getAttribute('method') || 'get').toLowerCase();
        if (method !== 'post') return false;
        return !f.querySelector('input[name*="csrf" i], input[name*="token" i], input[name="_token"]');
      }).length;
      const tokenKeys = [];
      const tokenRe = /(token|jwt|auth|session|secret|api_?key)/i;
      for (const store of [localStorage, sessionStorage]) {
        for (let i = 0; i < store.length; i++) {
          const k = store.key(i);
          if (k && tokenRe.test(k)) tokenKeys.push(k);
        }
      }
      return { isHttp, passwordForms, formsMissingCsrf, tokenKeysInStorage: tokenKeys.slice(0, 15) };
    })()`
  );

  const findings: string[] = [];
  if (audit.isHttp && audit.passwordForms > 0) {
    findings.push('CRITICAL: Password form served over unencrypted HTTP.');
    logger.addEntry({ siteUrl, type: 'security.auth_http', severity: 'error', message: findings[findings.length - 1] });
  }
  if (audit.formsMissingCsrf > 0) {
    findings.push(`${audit.formsMissingCsrf} POST form(s) have no obvious hidden CSRF token field.`);
    logger.addEntry({ siteUrl, type: 'security.csrf', severity: 'warning', message: findings[findings.length - 1] });
  }
  if (audit.tokenKeysInStorage.length > 0) {
    findings.push(`Auth/token keys in WebStorage (XSS-accessible): ${audit.tokenKeysInStorage.join(', ')}`);
    logger.addEntry({ siteUrl, type: 'security.storage_tokens', severity: 'warning', message: findings[findings.length - 1] });
  }

  return findings.length ? `Auth Posture Findings:\n- ${findings.join('\n- ')}` : 'Auth Posture: no obvious client-side issues.';
}

export async function inspectDevTools(wc: WebContents): Promise<string> {
  const snap = await evalPage<{
    readyState: string;
    scripts: number;
    stylesheets: number;
    localStorageKeys: string[];
    sessionStorageKeys: string[];
    title: string;
  }>(
    wc,
    `(() => ({
      readyState: document.readyState,
      scripts: document.scripts.length,
      stylesheets: document.styleSheets.length,
      localStorageKeys: Object.keys(localStorage).slice(0, 20),
      sessionStorageKeys: Object.keys(sessionStorage).slice(0, 20),
      title: document.title
    }))()`
  );

  return [
    `DevTools Snapshot (${wc.getURL()}):`,
    `- Title: ${snap.title} | readyState: ${snap.readyState}`,
    `- Scripts: ${snap.scripts} | Stylesheets: ${snap.stylesheets}`,
    `- localStorage keys (${snap.localStorageKeys.length}): ${snap.localStorageKeys.join(', ') || '(none)'}`,
    `- sessionStorage keys (${snap.sessionStorageKeys.length}): ${snap.sessionStorageKeys.join(', ') || '(none)'}`,
  ].join('\n');
}

export async function checkDomSecurity(wc: WebContents, logger: ErrorLogger): Promise<string> {
  const siteUrl = wc.getURL();
  const res = await evalPage<{ unsafeBlank: number; inlineHandlers: number; mixedContent: number }>(
    wc,
    `(() => {
      const unsafeBlank = Array.from(document.querySelectorAll('a[target="_blank"]'))
        .filter(a => !/(noopener|noreferrer)/i.test(a.getAttribute('rel') || '')).length;
      const inlineHandlers = document.querySelectorAll('[onclick],[onerror],[onload],[onmouseover]').length;
      const isHttps = location.protocol === 'https:';
      const mixedContent = isHttps
        ? Array.from(document.querySelectorAll('script[src^="http://"],img[src^="http://"],iframe[src^="http://"]')).length
        : 0;
      return { unsafeBlank, inlineHandlers, mixedContent };
    })()`
  );

  if (res.unsafeBlank > 0 || res.inlineHandlers > 0 || res.mixedContent > 0) {
    logger.addEntry({
      siteUrl,
      type: 'security.dom',
      severity: res.mixedContent > 0 ? 'error' : 'warning',
      message: `DOM Security: ${res.unsafeBlank} unsafe target=_blank, ${res.inlineHandlers} inline handlers, ${res.mixedContent} mixed-content refs`,
    });
  }

  return `DOM Security: unsafeBlank=${res.unsafeBlank}, inlineHandlers=${res.inlineHandlers}, mixedContent=${res.mixedContent}`;
}

export async function checkTechStack(wc: WebContents, logger: ErrorLogger): Promise<string> {
  const siteUrl = wc.getURL();
  const info = await evalPage<{
    generator: string;
    frameworks: string[];
    endpoints: string[];
  }>(
    wc,
    `(() => {
      const gen = document.querySelector('meta[name="generator"]')?.getAttribute('content') || '';
      const fw = [];
      if (window.__NEXT_DATA__ || document.getElementById('__next')) fw.push('Next.js');
      if (window.__NUXT__ || document.getElementById('__nuxt')) fw.push('Nuxt.js');
      if (document.querySelector('[data-reactroot], [data-reactid]') || window.React) fw.push('React');
      if (window.Vue || document.querySelector('[data-v-]')) fw.push('Vue.js');
      if (window.ng || document.querySelector('[ng-version]')) fw.push('Angular');
      if (window.jQuery) fw.push('jQuery ' + (window.jQuery.fn?.jquery || ''));
      const endpoints = Array.from(new Set(
        Array.from(document.querySelectorAll('a[href]'))
          .map(a => { try { return new URL(a.href).pathname; } catch { return ''; } })
          .filter(Boolean)
      )).slice(0, 20);
      return { generator: gen, frameworks: fw, endpoints };
    })()`
  );

  let serverHeader = '';
  let poweredBy = '';
  if (/^https?:\/\//i.test(siteUrl)) {
    try {
      const res = await fetch(siteUrl, { method: 'HEAD', signal: AbortSignal.timeout(5000) });
      serverHeader = res.headers.get('server') || '';
      poweredBy = res.headers.get('x-powered-by') || '';
      if (poweredBy || serverHeader) {
        logger.addEntry({
          siteUrl,
          type: 'security.info_disclosure',
          severity: 'info',
          message: `Server/Tech headers exposed: ${[serverHeader, poweredBy].filter(Boolean).join(', ')}`,
        });
      }
    } catch {
      // Ignore
    }
  }

  return [
    `Tech Stack & Recon (${siteUrl}):`,
    `- Frameworks: ${info.frameworks.join(', ') || 'None detected'}`,
    info.generator ? `- Meta Generator: ${info.generator}` : '',
    serverHeader || poweredBy ? `- Headers: Server=${serverHeader || 'hidden'}, X-Powered-By=${poweredBy || 'hidden'}` : '',
    `- Sample Endpoints (${info.endpoints.length}): ${info.endpoints.join(', ') || '(none)'}`,
  ]
    .filter(Boolean)
    .join('\n');
}

export async function checkExposedPaths(wc: WebContents, logger: ErrorLogger): Promise<string> {
  const siteUrl = wc.getURL();
  let origin = '';
  try {
    origin = new URL(siteUrl).origin;
  } catch {
    return 'Invalid URL for exposed path check.';
  }

  const paths = ['/robots.txt', '/sitemap.xml', '/.well-known/security.txt', '/.env', '/.git/HEAD'];
  const found: string[] = [];

  for (const p of paths) {
    try {
      const res = await fetch(origin + p, { method: 'HEAD', signal: AbortSignal.timeout(5000) });
      if (res.status === 200) {
        found.push(`${p} (200 OK)`);
        if (p === '/.env' || p === '/.git/HEAD') {
          logger.addEntry({
            siteUrl: origin + p,
            type: 'security.exposed_file',
            severity: 'error',
            message: `Sensitive file publicly accessible: ${p} (HTTP 200)`,
          });
        }
      }
    } catch {
      // Ignore network timeouts
    }
  }

  return found.length ? `Accessible standard/config paths:\n- ${found.join('\n- ')}` : 'No standard/sensitive paths returned 200 OK.';
}
