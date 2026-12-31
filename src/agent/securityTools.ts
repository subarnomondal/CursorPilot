import { WebContents } from 'electron';
import { ensureDebuggerAttached, waitIfLoading } from './cdp';
import { ErrorLogger } from './errorLogger';
import {
  analyzeCspAndHeaders,
  checkCorsReflection,
  checkExposedPathsSmart,
  checkHttpToHttpsRedirect,
  checkLibraryVersions,
  checkTlsCertificate,
  checkUnauthApiEndpoints,
  evaluateJwtMeta,
  FindingSeverity,
  scanJsForSaasRisks,
  scanTextForRedactedSecrets,
  scoreReport,
  SecurityFinding,
  SecurityScanReport,
} from './securityChecks';

async function evalPage<T>(wc: WebContents, expr: string): Promise<T> {
  ensureDebuggerAttached(wc);
  const res = await wc.debugger.sendCommand('Runtime.evaluate', {
    expression: expr,
    returnByValue: true,
    awaitPromise: true,
  });
  return res.result?.value as T;
}

function logFinding(logger: ErrorLogger, f: SecurityFinding): void {
  const sev = f.severity === 'critical' || f.severity === 'high' ? 'error' : f.severity === 'medium' || f.severity === 'low' ? 'warning' : 'info';
  logger.addEntry({
    siteUrl: f.target,
    type: `security.${f.category.toLowerCase().replace(/\s+/g, '_')}`,
    severity: sev,
    message: `[${f.severity.toUpperCase()}] ${f.title}`,
    details: `${f.evidence}\nWhy: ${f.whyItMatters}\nFix: ${f.remediation}`,
  });
}

export async function checkSecurityHeaders(wc: WebContents, logger: ErrorLogger): Promise<string> {
  const siteUrl = wc.getURL();
  if (!/^https?:\/\//i.test(siteUrl)) return 'Security headers check skipped (not an HTTP/HTTPS page).';
  const hasPasswordForm = await evalPage<boolean>(wc, `Boolean(document.querySelector('input[type="password"]'))`).catch(() => false);
  const res = await fetch(siteUrl, { method: 'GET', signal: AbortSignal.timeout(8000) });
  const { findings, passed } = analyzeCspAndHeaders(siteUrl, res.headers, hasPasswordForm);
  findings.forEach((f) => logFinding(logger, f));
  return [
    `Security Headers & CSP on ${siteUrl}:`,
    findings.length ? findings.map((f) => `- [${f.severity.toUpperCase()}] ${f.title}`).join('\n') : '- All key security headers look strong.',
    passed.length ? `- Passed: ${passed.join(', ')}` : '',
  ].filter(Boolean).join('\n');
}

export async function checkTls(wc: WebContents, logger: ErrorLogger): Promise<string> {
  const siteUrl = wc.getURL();
  const res = await checkTlsCertificate(siteUrl);
  res.findings.forEach((f) => logFinding(logger, f));
  return res.summary;
}

export async function checkCors(wc: WebContents, logger: ErrorLogger): Promise<string> {
  const siteUrl = wc.getURL();
  const res = await checkCorsReflection(siteUrl);
  res.findings.forEach((f) => logFinding(logger, f));
  return res.summary;
}

export async function checkCookies(wc: WebContents, logger: ErrorLogger): Promise<string> {
  const res = await collectCookieFindings(wc);
  res.findings.forEach((f) => logFinding(logger, f));
  return res.summary;
}

async function collectCookieFindings(wc: WebContents): Promise<{ findings: SecurityFinding[]; passed: string[]; summary: string }> {
  const siteUrl = wc.getURL();
  ensureDebuggerAttached(wc);
  const { cookies } = (await wc.debugger.sendCommand('Network.getCookies', { urls: [siteUrl] })) as {
    cookies: Array<{ name: string; domain: string; secure: boolean; httpOnly: boolean; sameSite?: string; path?: string; expires?: number }>;
  };
  if (!cookies || cookies.length === 0) return { findings: [], passed: ['No insecure cookies set'], summary: 'No cookies set for this URL.' };

  const findings: SecurityFinding[] = [];
  const isHttps = siteUrl.startsWith('https://');
  const weak: string[] = [];

  for (const c of cookies) {
    const flags: string[] = [];
    if (!c.httpOnly) flags.push('missing HttpOnly');
    if (!c.secure && isHttps) flags.push('missing Secure');
    if (!c.sameSite || c.sameSite === 'None') flags.push(`SameSite=${c.sameSite || 'unset'}`);
    if (c.name.startsWith('__Host-') && (!c.secure || c.path !== '/')) {
      flags.push('__Host- prefix requires Secure + Path=/');
    }
    if (c.name.startsWith('__Secure-') && !c.secure) {
      flags.push('__Secure- prefix requires Secure');
    }
    if (flags.length > 0) weak.push(`${c.name} (${c.domain}): ${flags.join(', ')}`);
  }

  if (weak.length > 0) {
    findings.push({
      id: 'COOKIES_WEAK_FLAGS',
      category: 'Cookies',
      severity: weak.some((w) => w.includes('missing Secure')) ? 'medium' : 'low',
      owasp: 'A07:2021 Identification and Authentication Failures',
      title: `${weak.length}/${cookies.length} cookie(s) have weak security flags`,
      whyItMatters: 'Missing HttpOnly, Secure, or SameSite flags make session cookies easier to steal via scripts, network snooping, or CSRF.',
      target: siteUrl,
      evidence: weak.slice(0, 10).join('; '),
      remediation: 'Set `HttpOnly; Secure; SameSite=Lax` (or `Strict`) on session and authentication cookies.',
    });
  }
  return {
    findings,
    passed: weak.length === 0 ? ['All cookies properly flagged'] : [],
    summary: `Cookies (${cookies.length} total, ${weak.length} with weak flags):\n${weak.slice(0, 10).join('\n') || 'All cookies properly flagged.'}`,
  };
}

export async function checkAuthPosture(wc: WebContents, logger: ErrorLogger): Promise<string> {
  const res = await collectAuthFindings(wc);
  res.findings.forEach((f) => logFinding(logger, f));
  return res.summary;
}

async function collectAuthFindings(wc: WebContents): Promise<{ findings: SecurityFinding[]; passed: string[]; summary: string }> {
  const siteUrl = wc.getURL();
  const audit = await evalPage<{
    isHttp: boolean;
    passwordForms: number;
    formsMissingCsrf: number;
    crossOriginForms: string[];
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
      const crossOriginForms = forms
        .map(f => { try { const a = f.getAttribute('action'); if (!a) return ''; const u = new URL(a, location.href); return u.origin !== location.origin ? u.origin : ''; } catch { return ''; } })
        .filter(Boolean).slice(0, 5);
      const tokenKeys = [];
      const tokenRe = /(token|jwt|auth|session|secret|api_?key)/i;
      for (const store of [localStorage, sessionStorage]) {
        for (let i = 0; i < store.length; i++) {
          const k = store.key(i);
          if (k && tokenRe.test(k)) tokenKeys.push(k);
        }
      }
      return { isHttp, passwordForms, formsMissingCsrf, crossOriginForms, tokenKeysInStorage: tokenKeys.slice(0, 15) };
    })()`
  );

  const findings: SecurityFinding[] = [];
  if (audit.isHttp && audit.passwordForms > 0) {
    findings.push({
      id: 'AUTH_HTTP_PASSWORD_FORM',
      category: 'Auth',
      severity: 'critical',
      owasp: 'A02:2021 Cryptographic Failures',
      title: 'Password form served over unencrypted HTTP',
      whyItMatters: 'User passwords typed into this form travel in plain text across the network.',
      target: siteUrl,
      evidence: `${audit.passwordForms} password form(s) on HTTP`,
      remediation: 'Serve the login page exclusively over HTTPS with HSTS enabled.',
    });
  }
  if (audit.formsMissingCsrf > 0) {
    findings.push({
      id: 'AUTH_POST_NO_CSRF_FIELD',
      category: 'Auth',
      severity: 'low',
      owasp: 'A01:2021 Broken Access Control',
      title: `${audit.formsMissingCsrf} POST form(s) have no hidden CSRF token field`,
      whyItMatters: 'If your backend relies on cookies without SameSite=Lax/Strict or CSRF tokens, malicious sites could submit forms for logged-in users.',
      target: siteUrl,
      evidence: `${audit.formsMissingCsrf} POST form(s) without obvious csrf/token input`,
      remediation: 'Verify CSRF protection (server-side CSRF token or `SameSite=Lax`/`Strict` session cookies + Origin header checks).',
    });
  }
  if (audit.crossOriginForms.length > 0) {
    findings.push({
      id: 'AUTH_CROSS_ORIGIN_FORM',
      category: 'Auth',
      severity: 'info',
      owasp: 'A01:2021 Broken Access Control',
      title: 'Form submits data to another domain',
      whyItMatters: 'Confirm the external endpoint is an intentional trusted provider (like Stripe or Formspree).',
      target: siteUrl,
      evidence: `Form target(s): ${audit.crossOriginForms.join(', ')}`,
      remediation: 'Review external form actions and ensure all submit over HTTPS.',
    });
  }
  if (audit.tokenKeysInStorage.length > 0) {
    findings.push({
      id: 'AUTH_TOKENS_WEBSTORAGE',
      category: 'Auth',
      severity: 'medium',
      owasp: 'A07:2021 Identification and Authentication Failures',
      title: 'Auth/token keys stored in WebStorage (localStorage/sessionStorage)',
      whyItMatters: 'Any JavaScript running on your page (including an XSS bug or compromised script) can read WebStorage tokens.',
      target: siteUrl,
      evidence: `Key names: ${audit.tokenKeysInStorage.join(', ')}`,
      remediation: 'Prefer `HttpOnly; Secure; SameSite=Lax` cookies for session tokens instead of `localStorage`.',
    });
  }

  return {
    findings,
    passed: findings.length === 0 ? ['No obvious client-side auth issues'] : [],
    summary: findings.length ? `Auth Posture:\n${findings.map((f) => `- [${f.severity.toUpperCase()}] ${f.title}`).join('\n')}` : 'Auth Posture: no obvious client-side issues.',
  };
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
  const res = await collectDomAndSupplyChain(wc);
  res.findings.forEach((f) => logFinding(logger, f));
  return res.summary;
}

export async function collectDomAndSupplyChain(
  wc: WebContents
): Promise<{ findings: SecurityFinding[]; passed: string[]; summary: string; libs: Record<string, string>; links: string[]; hasPasswordForm: boolean }> {
  const siteUrl = wc.getURL();
  const origin = (() => { try { return new URL(siteUrl).origin; } catch { return ''; } })();

  const snap = await evalPage<{
    unsafeBlank: number;
    inlineHandlers: number;
    mixedContent: number;
    missingSri: string[];
    unsandboxedIframes: string[];
    sameOriginScripts: string[];
    inlineScripts: string[];
    libs: Record<string, string>;
    internalLinks: string[];
    hasPasswordForm: boolean;
    redirectParams: string[];
    jwtMeta: Array<{ store: string; key: string; alg?: string; role?: string; exp?: number; iat?: number }>;
    nextDataSnippet: string;
    nextDataSecretKeys: string[];
    htmlSnippet: string;
  }>(
    wc,
    `(() => {
      const unsafeBlank = Array.from(document.querySelectorAll('a[target="_blank"]'))
        .filter(a => !/(noopener|noreferrer)/i.test(a.getAttribute('rel') || '')).length;
      const inlineHandlers = document.querySelectorAll('[onclick],[onerror],[onload],[onmouseover]').length;
      const isHttps = location.protocol === 'https:';
      const mixedContent = isHttps
        ? Array.from(document.querySelectorAll('script[src^="http://"],img[src^="http://"],iframe[src^="http://"],link[href^="http://"]')).length
        : 0;

      const missingSri = [];
      for (const el of document.querySelectorAll('script[src], link[rel="stylesheet"][href]')) {
        const raw = el.getAttribute('src') || el.getAttribute('href') || '';
        try {
          const u = new URL(raw, location.href);
          if (u.origin !== location.origin && !el.getAttribute('integrity')) {
            missingSri.push(u.hostname + u.pathname.slice(0, 35));
          }
        } catch {}
      }

      const unsandboxedIframes = [];
      for (const f of document.querySelectorAll('iframe[src]')) {
        try {
          const u = new URL(f.getAttribute('src'), location.href);
          if (u.origin !== location.origin && !f.hasAttribute('sandbox')) {
            unsandboxedIframes.push(u.hostname);
          }
        } catch {}
      }

      const sameOriginScripts = Array.from(document.querySelectorAll('script[src]'))
        .map(s => { try { const u = new URL(s.src, location.href); return u.origin === location.origin ? u.toString() : ''; } catch { return ''; } })
        .filter(Boolean).slice(0, 12);

      const inlineScripts = Array.from(document.querySelectorAll('script:not([src])'))
        .map(s => (s.textContent || '').slice(0, 40000))
        .filter(Boolean).slice(0, 10);

      const libs = {};
      if (window.jQuery && window.jQuery.fn?.jquery) libs.jQuery = String(window.jQuery.fn.jquery);
      if (window.angular && window.angular.version?.full) libs.AngularJS = String(window.angular.version.full);
      if (window._ && window._.VERSION) libs.Lodash = String(window._.VERSION);
      if (window.moment && window.moment.version) libs.Moment = String(window.moment.version);
      for (const s of document.querySelectorAll('script[src]')) {
        const src = s.getAttribute('src') || '';
        const bm = src.match(/bootstrap[^/]*?(\\d+\\.\\d+(?:\\.\\d+)?)/i);
        if (bm && !libs.Bootstrap) libs.Bootstrap = bm[1];
      }

      const internalLinks = Array.from(new Set(
        Array.from(document.querySelectorAll('a[href]'))
          .map(a => {
            try {
              const u = new URL(a.href, location.href);
              if (u.origin === location.origin && /^https?:$/.test(u.protocol)) {
                u.hash = '';
                return u.toString();
              }
            } catch {}
            return '';
          })
          .filter(Boolean)
      )).slice(0, 20);

      const redirKeys = ['redirect', 'next', 'returnurl', 'return_url', 'continue', 'goto', 'dest', 'url'];
      const qp = new URLSearchParams(location.search);
      const redirectParams = Array.from(qp.keys()).filter(k => redirKeys.includes(k.toLowerCase()));

      // Locally decode JWT metadata from WebStorage — NEVER return the raw token string!
      const jwtMeta = [];
      const decSeg = (seg) => JSON.parse(atob(seg.replace(/-/g, '+').replace(/_/g, '/')));
      for (const [storeName, store] of [['localStorage', localStorage], ['sessionStorage', sessionStorage]]) {
        for (let i = 0; i < store.length && jwtMeta.length < 8; i++) {
          const k = store.key(i);
          if (!k) continue;
          const v = store.getItem(k) || '';
          const m = v.match(/eyJ[A-Za-z0-9_-]{8,}\\.eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]*/);
          if (!m) continue;
          try {
            const parts = m[0].split('.');
            const h = decSeg(parts[0]);
            const p = decSeg(parts[1]);
            jwtMeta.push({
              store: storeName,
              key: k,
              alg: typeof h.alg === 'string' ? h.alg : undefined,
              role: typeof p.role === 'string' ? p.role : undefined,
              exp: typeof p.exp === 'number' ? p.exp : undefined,
              iat: typeof p.iat === 'number' ? p.iat : undefined,
            });
          } catch {}
        }
      }

      const ndEl = document.getElementById('__NEXT_DATA__');
      const nextDataSnippet = ndEl ? (ndEl.textContent || '').slice(0, 100000) : '';
      const nextDataSecretKeys = [];
      if (nextDataSnippet) {
        const keyRe = /"(service_?role|serviceRole|api_?secret|secret_?key|private_?key|db_?password|database_?url)"\s*:/gi;
        let km;
        while ((km = keyRe.exec(nextDataSnippet)) !== null && nextDataSecretKeys.length < 6) {
          nextDataSecretKeys.push(km[1]);
        }
      }

      return {
        unsafeBlank,
        inlineHandlers,
        mixedContent,
        missingSri: Array.from(new Set(missingSri)).slice(0, 8),
        unsandboxedIframes: Array.from(new Set(unsandboxedIframes)).slice(0, 5),
        sameOriginScripts,
        inlineScripts,
        libs,
        internalLinks,
        hasPasswordForm: Boolean(document.querySelector('input[type="password"]')),
        redirectParams,
        jwtMeta,
        nextDataSnippet,
        nextDataSecretKeys: Array.from(new Set(nextDataSecretKeys)),
        htmlSnippet: (document.documentElement?.outerHTML || '').slice(0, 250 * 1024),
      };
    })()`
  );

  const findings: SecurityFinding[] = [];
  const passed: string[] = [];

  if (snap.mixedContent > 0) {
    findings.push({
      id: 'DOM_MIXED_CONTENT',
      category: 'DOM',
      severity: 'high',
      owasp: 'A02:2021 Cryptographic Failures',
      title: `${snap.mixedContent} mixed-content HTTP resource(s) on HTTPS page`,
      whyItMatters: 'Loading scripts or media over plain HTTP inside an HTTPS page breaks encryption and lets attackers tamper with them.',
      target: siteUrl,
      evidence: `${snap.mixedContent} http:// subresource reference(s)`,
      remediation: 'Change all `http://` script, image, stylesheet, and iframe URLs to `https://` or relative paths.',
    });
  } else if (siteUrl.startsWith('https://')) {
    passed.push('No mixed content');
  }

  if (snap.unsafeBlank > 0) {
    findings.push({
      id: 'DOM_UNSAFE_BLANK',
      category: 'DOM',
      severity: 'low',
      owasp: 'A05:2021 Security Misconfiguration',
      title: `${snap.unsafeBlank} target="_blank" link(s) missing rel="noopener noreferrer"`,
      whyItMatters: 'Older browsers let newly opened tabs access `window.opener`; adding `noopener` prevents reverse-tabnabbing.',
      target: siteUrl,
      evidence: `${snap.unsafeBlank} link(s)`,
      remediation: 'Add `rel="noopener noreferrer"` to external links that open in a new tab.',
    });
  }

  if (snap.inlineHandlers > 0) {
    findings.push({
      id: 'DOM_INLINE_HANDLERS',
      category: 'DOM',
      severity: 'low',
      owasp: 'A03:2021 Injection',
      title: `${snap.inlineHandlers} inline event handler attribute(s) found`,
      whyItMatters: 'Inline `onclick`/`onerror` handlers prevent enabling a strict Content-Security-Policy against XSS.',
      target: siteUrl,
      evidence: `${snap.inlineHandlers} element(s) with inline on* handlers`,
      remediation: 'Move event logic into external JS files using `addEventListener(...)`.',
    });
  }

  if (snap.missingSri.length > 0) {
    findings.push({
      id: 'SUPPLY_CHAIN_MISSING_SRI',
      category: 'Supply Chain',
      severity: 'low',
      owasp: 'A08:2021 Software and Data Integrity Failures',
      title: `${snap.missingSri.length} third-party script/stylesheet(s) missing integrity (SRI)`,
      whyItMatters: 'If a third-party CDN is compromised, Subresource Integrity makes browsers block the tampered file automatically.',
      target: siteUrl,
      evidence: snap.missingSri.slice(0, 5).join(', '),
      remediation: 'Add `integrity="sha384-..." crossorigin="anonymous"` to CDN `<script>` and `<link>` tags, or self-host them.',
    });
  }

  if (snap.unsandboxedIframes.length > 0) {
    findings.push({
      id: 'DOM_IFRAME_NO_SANDBOX',
      category: 'DOM',
      severity: 'low',
      owasp: 'A05:2021 Security Misconfiguration',
      title: `${snap.unsandboxedIframes.length} third-party iframe(s) missing sandbox attribute`,
      whyItMatters: 'Adding `sandbox` restricts what embedded third-party frames are allowed to do inside your page.',
      target: siteUrl,
      evidence: snap.unsandboxedIframes.join(', '),
      remediation: 'Add minimal `sandbox="allow-scripts allow-same-origin"` permissions needed by the embed.',
    });
  }

  if (snap.redirectParams.length > 0) {
    findings.push({
      id: 'INFO_REDIRECT_PARAMS',
      category: 'Auth',
      severity: 'info',
      owasp: 'A01:2021 Broken Access Control',
      title: `URL uses redirect-style query parameter(s): ${snap.redirectParams.join(', ')}`,
      whyItMatters: 'If your backend redirects directly to user-supplied URLs without checking the domain, attackers can craft phishing links.',
      target: siteUrl,
      evidence: `Query param(s): ${snap.redirectParams.join(', ')}`,
      remediation: 'Allow only relative paths (starting with `/` and not `//`) or an explicit allowlist of domains when redirecting.',
    });
  }

  // Check JWT hygiene from WebStorage (metadata only, raw tokens never leave the page).
  for (const jm of snap.jwtMeta) {
    findings.push(...evaluateJwtMeta(jm, siteUrl, `${jm.store}["${jm.key}"]`));
  }

  // Check Next.js __NEXT_DATA__ for secret-named props and redacted secret values.
  if (snap.nextDataSecretKeys.length > 0) {
    findings.push({
      id: 'SAAS_NEXT_DATA_SECRET_KEYS',
      category: 'Exposure',
      severity: 'high',
      owasp: 'A02:2021 Cryptographic Failures',
      title: `Sensitive-looking key(s) serialized in __NEXT_DATA__: ${snap.nextDataSecretKeys.join(', ')}`,
      whyItMatters: 'Anything returned from `getServerSideProps` or serialized into `__NEXT_DATA__` is visible to every visitor in View Source.',
      target: siteUrl,
      evidence: `Key name(s): ${snap.nextDataSecretKeys.join(', ')} (values NOT logged)`,
      remediation: 'Never pass secrets, DB URLs, or private tokens as React/Next.js page props; keep them strictly in server-only code.',
    });
  }
  if (snap.nextDataSnippet) {
    findings.push(...scanTextForRedactedSecrets(snap.nextDataSnippet, `${siteUrl}#__NEXT_DATA__`));
  }
  if (snap.htmlSnippet) {
    findings.push(...scanJsForSaasRisks(snap.htmlSnippet, siteUrl, { isHtml: true }));
  }

  // Scan inline scripts for redacted secrets, exposed JWT roles, RLS/rules reminders, and risky sinks.
  snap.inlineScripts.forEach((txt, i) => {
    findings.push(...scanJsForSaasRisks(txt, `${siteUrl}#inline-script-${i + 1}`));
  });

  // Check up to 12 same-origin scripts for source maps, redacted secrets, and SaaS hygiene (capped 1 MB each)
  if (origin) {
    for (const sUrl of snap.sameOriginScripts) {
      try {
        const res = await fetch(sUrl, { method: 'GET', signal: AbortSignal.timeout(5000) });
        if (!res.ok) continue;
        const body = (await res.text()).slice(0, 1024 * 1024);
        findings.push(...scanJsForSaasRisks(body, sUrl));

        const smMatch = body.match(/\/\/# sourceMappingURL=([^\s]+)/);
        if (smMatch) {
          const mapUrl = new URL(smMatch[1], sUrl).toString();
          if (mapUrl.startsWith(origin)) {
            const mh = await fetch(mapUrl, { method: 'HEAD', signal: AbortSignal.timeout(4000) }).catch(() => null);
            if (mh && mh.status === 200) {
              findings.push({
                id: 'EXPOSED_SOURCE_MAP',
                category: 'Exposure',
                severity: 'low',
                owasp: 'A05:2021 Security Misconfiguration',
                title: 'Public JavaScript source map (.js.map) exposed',
                whyItMatters: 'Source maps let anyone view your original unminified source code and internal comments in DevTools.',
                target: mapUrl,
                evidence: `HTTP 200 on ${mapUrl}`,
                remediation: 'Disable production source maps in your bundler (`sourcemap: false` in Vite) or upload them only to Sentry/monitoring privately.',
              });
            }
          }
        }
      } catch {
        // Ignore script fetch errors
      }
    }
  }

  findings.push(...checkLibraryVersions(snap.libs, siteUrl));
  if (!findings.some((f) => f.id.startsWith('SECRET_'))) passed.push('No hardcoded secret patterns found in scanned JS');

  return {
    findings,
    passed,
    summary: findings.length
      ? `DOM & Supply Chain (${findings.length} finding(s)):\n${findings.map((f) => `- [${f.severity.toUpperCase()}] ${f.title}`).join('\n')}`
      : 'DOM & Supply Chain: no obvious issues found.',
    libs: snap.libs,
    links: snap.internalLinks,
    hasPasswordForm: snap.hasPasswordForm,
  };
}

export async function checkTechStack(wc: WebContents, logger: ErrorLogger): Promise<string> {
  const siteUrl = wc.getURL();
  const info = await evalPage<{ generator: string; frameworks: string[]; endpoints: string[] }>(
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
  ].filter(Boolean).join('\n');
}

export async function checkExposedPaths(wc: WebContents, logger: ErrorLogger): Promise<string> {
  const res = await checkExposedPathsSmart(wc.getURL());
  res.findings.forEach((f) => logFinding(logger, f));
  return res.summary;
}

export async function checkSaasPosture(wc: WebContents, logger: ErrorLogger, apiPaths?: string[]): Promise<string> {
  const siteUrl = wc.getURL();
  const domRes = await collectDomAndSupplyChain(wc);
  const findings = [...domRes.findings];
  if (apiPaths && apiPaths.length > 0 && /^https?:\/\//i.test(siteUrl)) {
    const apiRes = await checkUnauthApiEndpoints(siteUrl, apiPaths);
    findings.push(...apiRes.findings);
  }
  findings.forEach((f) => logFinding(logger, f));
  return findings.length
    ? `SaaS & Exposed-String Posture (${findings.length} finding(s)):\n${findings.map((f) => `- [${f.severity.toUpperCase()}] ${f.title}`).join('\n')}`
    : 'SaaS & Exposed-String Posture: no obvious issues found.';
}

export async function runFullSecurityScan(
  wc: WebContents,
  logger: ErrorLogger,
  options: {
    maxPages?: number;
    apiPaths?: string[];
    signal?: AbortSignal;
    onProgress?: (text: string, done: number, total: number) => void;
  } = {}
): Promise<SecurityScanReport> {
  const startUrl = wc.getURL();
  const maxPages = Math.max(1, Math.min(options.maxPages ?? 8, 10));
  const findings: SecurityFinding[] = [];
  const passedSet = new Set<string>();
  const pagesScanned: string[] = [];

  const checkAbort = () => {
    if (options.signal?.aborted) throw new Error('Scan cancelled by user.');
  };

  const totalSteps = 5 + Math.max(0, maxPages - 1);
  let step = 0;
  const tick = (text: string) => {
    step++;
    options.onProgress?.(text, Math.min(step, totalSteps), totalSteps);
  };

  // 1. DOM & Supply Chain on starting page (also discovers internal same-origin links)
  checkAbort();
  tick('Scanning DOM, scripts, SRI, source maps, and secret hygiene...');
  const domRes = await collectDomAndSupplyChain(wc);
  findings.push(...domRes.findings);
  domRes.passed.forEach((p) => passedSet.add(p));
  pagesScanned.push(startUrl);

  // 2. Headers, Deep CSP, HSTS, COOP/COEP, HTTP->HTTPS redirect
  checkAbort();
  tick('Checking security headers, CSP strength, HSTS, and HTTPS redirects...');
  if (/^https?:\/\//i.test(startUrl)) {
    try {
      const res = await fetch(startUrl, { method: 'GET', signal: AbortSignal.timeout(8000) });
      const hdr = analyzeCspAndHeaders(startUrl, res.headers, domRes.hasPasswordForm);
      findings.push(...hdr.findings);
      hdr.passed.forEach((p) => passedSet.add(p));
    } catch {
      // Ignore transient fetch failure
    }
    const redir = await checkHttpToHttpsRedirect(startUrl);
    findings.push(...redir.findings);
    redir.passed.forEach((p) => passedSet.add(p));
  }

  // 3. TLS certificate & protocol
  checkAbort();
  tick('Inspecting TLS certificate and protocol...');
  const tlsRes = await checkTlsCertificate(startUrl);
  findings.push(...tlsRes.findings);
  tlsRes.passed.forEach((p) => passedSet.add(p));

  // 4. Safe CORS reflection & cookies & auth posture
  checkAbort();
  tick('Testing CORS origin reflection, cookies, and auth posture...');
  const [corsRes, cookieRes, authRes] = await Promise.all([
    checkCorsReflection(startUrl),
    collectCookieFindings(wc),
    collectAuthFindings(wc),
  ]);
  for (const r of [corsRes, cookieRes, authRes]) {
    findings.push(...r.findings);
    r.passed.forEach((p) => passedSet.add(p));
  }

  // 5. SPA-aware exposed paths & optional unauthenticated API guard checks
  checkAbort();
  tick('Checking exposed dotfiles, config files, and API specs (SPA-aware)...');
  const expRes = await checkExposedPathsSmart(startUrl);
  findings.push(...expRes.findings);
  expRes.passed.forEach((p) => passedSet.add(p));
  if (options.apiPaths && options.apiPaths.length > 0 && /^https?:\/\//i.test(startUrl)) {
    checkAbort();
    tick('Checking user-supplied /api/* routes (cookie-less GET)...');
    const apiRes = await checkUnauthApiEndpoints(startUrl, options.apiPaths);
    findings.push(...apiRes.findings);
    apiRes.passed.forEach((p) => passedSet.add(p));
  }

  // 6. Optional bounded same-origin crawl (skip when maxPages === 1)
  if (maxPages > 1 && domRes.links.length > 0 && /^https?:\/\//i.test(startUrl)) {
    const startNorm = startUrl.replace(/\/+$/, '');
    const extras = domRes.links.filter((l) => l.replace(/\/+$/, '') !== startNorm).slice(0, maxPages - 1);
    for (const nextUrl of extras) {
      checkAbort();
      tick(`Auditing internal page ${nextUrl}...`);
      try {
        await wc.loadURL(nextUrl);
        await waitIfLoading(wc, 250, 3000);
        const pDom = await collectDomAndSupplyChain(wc);
        const pAuth = await collectAuthFindings(wc);
        findings.push(...pDom.findings, ...pAuth.findings);
        pagesScanned.push(nextUrl);
      } catch {
        // Skip unreachable internal page
      }
    }
    // Return tab cleanly back to start URL
    if (!wc.isDestroyed() && wc.getURL() !== startUrl) {
      await wc.loadURL(startUrl).catch(() => {});
    }
  }

  // Deduplicate by id + target
  const seen = new Set<string>();
  const deduped: SecurityFinding[] = [];
  const sevRank: Record<FindingSeverity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  for (const f of findings) {
    const key = `${f.id}|${f.target}`;
    if (seen.has(key)) continue;
    seen.add(key);
    deduped.push(f);
  }
  deduped.sort((a, b) => sevRank[a.severity] - sevRank[b.severity]);
  deduped.forEach((f) => logFinding(logger, f));

  const { score, grade } = scoreReport(deduped);
  return {
    url: startUrl,
    scannedAt: new Date().toISOString(),
    pagesScanned,
    score,
    grade,
    findings: deduped,
    passedChecks: Array.from(passedSet),
  };
}
