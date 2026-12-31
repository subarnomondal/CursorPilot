import { execFile } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import * as tls from 'tls';

export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface SecurityFinding {
  id: string;
  category: 'Headers' | 'TLS' | 'CORS' | 'Cookies' | 'DOM' | 'Supply Chain' | 'Exposure' | 'Auth';
  severity: FindingSeverity;
  owasp?: string;
  title: string;
  whyItMatters: string;
  target: string;
  evidence: string;
  remediation: string;
}

export interface SecurityScanReport {
  url: string;
  scannedAt: string;
  pagesScanned: string[];
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  findings: SecurityFinding[];
  passedChecks: string[];
}

export const COVERAGE_DISCLAIMER =
  'Passive scan covers common misconfigurations (headers, TLS, cookies, CORS, exposed files, outdated JS, frontend secrets). It cannot verify server-side code, databases, or business-logic flaws — pair with `npm audit` and server code review.';

const SEVERITY_DEDUCTION: Record<FindingSeverity, number> = {
  critical: 25,
  high: 15,
  medium: 7,
  low: 3,
  info: 0,
};

export function scoreReport(findings: SecurityFinding[]): { score: number; grade: SecurityScanReport['grade'] } {
  // Deduct once per unique finding ID so repeated issues (e.g. 20 missing SRI tags) don't distort the grade.
  const worstById = new Map<string, FindingSeverity>();
  const rank: Record<FindingSeverity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
  for (const f of findings) {
    const prev = worstById.get(f.id);
    if (!prev || rank[f.severity] > rank[prev]) {
      worstById.set(f.id, f.severity);
    }
  }
  let score = 100;
  for (const sev of worstById.values()) {
    score -= SEVERITY_DEDUCTION[sev];
  }
  score = Math.max(0, Math.min(100, score));
  const grade: SecurityScanReport['grade'] =
    score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
  return { score, grade };
}

export function redactSecret(value: string): string {
  const s = value.trim();
  const dbMatch = s.match(/^([a-z][a-z0-9+.-]*:\/\/)/i);
  if (dbMatch) return `${dbMatch[1]}****`;
  if (s.startsWith('-----BEGIN')) return `${s.slice(0, 22)}****`;
  return `${s.slice(0, 4)}****`;
}

export function isLocalUrl(rawUrl: string): boolean {
  try {
    const host = new URL(rawUrl).hostname.toLowerCase();
    return host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]';
  } catch {
    return false;
  }
}

function getHeader(headers: Headers | Record<string, string | undefined>, name: string): string {
  if (headers instanceof Headers) return headers.get(name) || '';
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target && v) return v;
  }
  return '';
}

function parseCspDirectives(csp: string): Map<string, string[]> {
  const map = new Map<string, string[]>();
  for (const part of csp.split(';')) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (!tokens.length) continue;
    const key = tokens[0].toLowerCase();
    map.set(key, tokens.slice(1).map((t) => t.toLowerCase()));
  }
  return map;
}

export function analyzeCspAndHeaders(
  siteUrl: string,
  headers: Headers | Record<string, string | undefined>,
  hasPasswordForm = false
): { findings: SecurityFinding[]; passed: string[] } {
  const findings: SecurityFinding[] = [];
  const passed: string[] = [];
  const isHttps = /^https:\/\//i.test(siteUrl);

  const csp = getHeader(headers, 'content-security-policy');
  const hsts = getHeader(headers, 'strict-transport-security');
  const xfo = getHeader(headers, 'x-frame-options');
  const xcto = getHeader(headers, 'x-content-type-options');
  const refPol = getHeader(headers, 'referrer-policy');
  const permPol = getHeader(headers, 'permissions-policy');
  const coop = getHeader(headers, 'cross-origin-opener-policy');
  const coep = getHeader(headers, 'cross-origin-embedder-policy');
  const corp = getHeader(headers, 'cross-origin-resource-policy');
  const cacheCtl = getHeader(headers, 'cache-control');
  const server = getHeader(headers, 'server');
  const poweredBy = getHeader(headers, 'x-powered-by');

  const cspDirs = csp ? parseCspDirectives(csp) : new Map<string, string[]>();
  const scriptSrc = cspDirs.get('script-src') || cspDirs.get('default-src') || [];
  const frameAncestors = cspDirs.get('frame-ancestors');

  if (!csp) {
    findings.push({
      id: 'HEADER_MISSING_CSP',
      category: 'Headers',
      severity: 'medium',
      owasp: 'A05:2021 Security Misconfiguration',
      title: 'Missing Content-Security-Policy (CSP)',
      whyItMatters: 'Without CSP, injected scripts from a bug or compromised widget can run freely inside your visitors\' browsers.',
      target: siteUrl,
      evidence: 'Header not set',
      remediation:
        'Start in Report-Only, then enforce.\nExpress: app.use(helmet.contentSecurityPolicy({ directives: { defaultSrc: ["\'self\'"], scriptSrc: ["\'self\'"], objectSrc: ["\'none\'"], frameAncestors: ["\'none\'"] } }))\nNginx: add_header Content-Security-Policy "default-src \'self\'; object-src \'none\'; frame-ancestors \'none\';" always;',
    });
  } else {
    if (scriptSrc.includes("'unsafe-inline'") || scriptSrc.includes("'unsafe-eval'")) {
      const bad = ["'unsafe-inline'", "'unsafe-eval'"].filter((x) => scriptSrc.includes(x)).join(', ');
      findings.push({
        id: 'CSP_UNSAFE_SCRIPT',
        category: 'Headers',
        severity: 'medium',
        owasp: 'A05:2021 Security Misconfiguration',
        title: `Weak CSP script-src allows ${bad}`,
        whyItMatters: 'Allowing inline or eval scripts weakens CSP protection against Cross-Site Scripting (XSS).',
        target: siteUrl,
        evidence: `script-src/default-src: ${scriptSrc.join(' ').slice(0, 120)}`,
        remediation: 'Replace inline scripts with external files or use per-request nonces/hashes, and remove \'unsafe-eval\'.',
      });
    }
    if (scriptSrc.includes('*') || scriptSrc.includes('data:')) {
      findings.push({
        id: 'CSP_WILDCARD_SCRIPT',
        category: 'Headers',
        severity: 'medium',
        owasp: 'A05:2021 Security Misconfiguration',
        title: 'CSP allows wildcard (*) or data: scripts',
        whyItMatters: 'Any external host or data URI can serve JavaScript to your users.',
        target: siteUrl,
        evidence: `script-src/default-src: ${scriptSrc.join(' ').slice(0, 120)}`,
        remediation: 'List only the exact trusted domains your app loads scripts from.',
      });
    }
    if (!cspDirs.has('object-src')) {
      findings.push({
        id: 'CSP_MISSING_OBJECT_SRC',
        category: 'Headers',
        severity: 'low',
        owasp: 'A05:2021 Security Misconfiguration',
        title: 'CSP missing object-src \'none\'',
        whyItMatters: 'Legacy plugin/object embeds can bypass strict script policies if not blocked.',
        target: siteUrl,
        evidence: 'No object-src directive in CSP',
        remediation: "Add `object-src 'none';` to your Content-Security-Policy header.",
      });
    }
    if (!findings.some((f) => f.id.startsWith('CSP_'))) passed.push('Strict CSP configured');
  }

  if (isHttps) {
    if (!hsts) {
      findings.push({
        id: 'HEADER_MISSING_HSTS',
        category: 'Headers',
        severity: 'medium',
        owasp: 'A02:2021 Cryptographic Failures',
        title: 'Missing Strict-Transport-Security (HSTS)',
        whyItMatters: 'Without HSTS, attackers on public Wi-Fi could try to downgrade a visitor from HTTPS to plain HTTP.',
        target: siteUrl,
        evidence: 'Header not set',
        remediation:
          'Nginx: add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;\nVercel (vercel.json): { "key": "Strict-Transport-Security", "value": "max-age=31536000; includeSubDomains" }',
      });
    } else {
      const m = hsts.match(/max-age\s*=\s*(\d+)/i);
      const maxAge = m ? parseInt(m[1], 10) : 0;
      if (maxAge < 31536000 || !/includeSubDomains/i.test(hsts)) {
        findings.push({
          id: 'HSTS_WEAK',
          category: 'Headers',
          severity: 'low',
          owasp: 'A02:2021 Cryptographic Failures',
          title: 'HSTS policy could be stronger',
          whyItMatters: 'Short max-age or missing includeSubDomains leaves brief windows or subdomains unprotected from downgrade.',
          target: siteUrl,
          evidence: `Strict-Transport-Security: ${hsts.slice(0, 100)}`,
          remediation: 'Set `Strict-Transport-Security: max-age=31536000; includeSubDomains` once all subdomains support HTTPS.',
        });
      } else {
        passed.push('Strong HSTS header');
      }
    }
  }

  if (!xfo && !frameAncestors) {
    findings.push({
      id: 'HEADER_MISSING_CLICKJACK',
      category: 'Headers',
      severity: 'medium',
      owasp: 'A05:2021 Security Misconfiguration',
      title: 'Missing clickjacking protection (X-Frame-Options / frame-ancestors)',
      whyItMatters: 'Other websites could embed your site inside an invisible frame to trick users into clicking buttons they did not mean to press.',
      target: siteUrl,
      evidence: 'Neither X-Frame-Options nor CSP frame-ancestors is set',
      remediation:
        'Nginx: add_header X-Frame-Options "DENY" always;\nOr add `frame-ancestors \'none\';` to your CSP header (or `\'self\'` if you embed your own pages).',
    });
  } else {
    passed.push('Clickjacking protection set');
  }

  if (xcto.toLowerCase() !== 'nosniff') {
    findings.push({
      id: 'HEADER_MISSING_XCTO',
      category: 'Headers',
      severity: 'low',
      owasp: 'A05:2021 Security Misconfiguration',
      title: 'Missing X-Content-Type-Options: nosniff',
      whyItMatters: 'Prevents browsers from guessing file types and accidentally executing an uploaded text/image file as JavaScript.',
      target: siteUrl,
      evidence: xcto ? `Value: ${xcto}` : 'Header not set',
      remediation: 'Add header: `X-Content-Type-Options: nosniff` (Express: `helmet.noSniff()`).',
    });
  } else {
    passed.push('X-Content-Type-Options: nosniff');
  }

  if (!refPol) {
    findings.push({
      id: 'HEADER_MISSING_REFERRER',
      category: 'Headers',
      severity: 'low',
      owasp: 'A05:2021 Security Misconfiguration',
      title: 'Missing Referrer-Policy header',
      whyItMatters: 'Prevents full page URLs (which might contain IDs or tokens) from leaking to third-party sites when users click outbound links.',
      target: siteUrl,
      evidence: 'Header not set',
      remediation: 'Add header: `Referrer-Policy: strict-origin-when-cross-origin`.',
    });
  } else {
    passed.push('Referrer-Policy set');
  }

  if (!permPol) {
    findings.push({
      id: 'HEADER_MISSING_PERMISSIONS',
      category: 'Headers',
      severity: 'info',
      owasp: 'A05:2021 Security Misconfiguration',
      title: 'Missing Permissions-Policy header',
      whyItMatters: 'Lets you explicitly disable browser features your site never needs (camera, microphone, geolocation).',
      target: siteUrl,
      evidence: 'Header not set',
      remediation: 'Add header: `Permissions-Policy: camera=(), microphone=(), geolocation=()`.',
    });
  }

  if (!coop || !coep || !corp) {
    const missingIso = [!coop && 'COOP', !coep && 'COEP', !corp && 'CORP'].filter(Boolean).join(', ');
    findings.push({
      id: 'HEADER_MISSING_COOP_COEP',
      category: 'Headers',
      severity: 'info',
      owasp: 'A05:2021 Security Misconfiguration',
      title: `Cross-origin isolation headers not set (${missingIso})`,
      whyItMatters: 'Adding COOP/CORP helps isolate your site\'s browser window from malicious tabs and unauthorized cross-site reads.',
      target: siteUrl,
      evidence: `Missing: ${missingIso}`,
      remediation: 'Consider `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Resource-Policy: same-origin` if you don\'t rely on third-party popups/embeds.',
    });
  }

  if (hasPasswordForm && !/no-store/i.test(cacheCtl)) {
    findings.push({
      id: 'HEADER_AUTH_CACHEABLE',
      category: 'Auth',
      severity: 'low',
      owasp: 'A07:2021 Identification and Authentication Failures',
      title: 'Login/password page missing Cache-Control: no-store',
      whyItMatters: 'Shared browsers or proxies should not cache sensitive authentication pages.',
      target: siteUrl,
      evidence: cacheCtl ? `Cache-Control: ${cacheCtl}` : 'Header not set',
      remediation: 'Set `Cache-Control: no-store` on login, account, and checkout responses.',
    });
  }

  if (server || poweredBy) {
    findings.push({
      id: 'INFO_SERVER_BANNER',
      category: 'Headers',
      severity: 'info',
      owasp: 'A05:2021 Security Misconfiguration',
      title: 'Server technology headers exposed',
      whyItMatters: 'Advertising exact server/framework versions makes it easier for automated scanners to target known flaws.',
      target: siteUrl,
      evidence: [server && `Server: ${server}`, poweredBy && `X-Powered-By: ${poweredBy}`].filter(Boolean).join(', '),
      remediation: 'Express: `app.disable("x-powered-by")`. Nginx: `server_tokens off;`.',
    });
  }

  // Only flag missing rate-limit headers on API-like routes to avoid noise on static marketing pages.
  if (/\/api(?:\/|$)/i.test(siteUrl)) {
    const hasRateLimit = ['ratelimit-limit', 'x-ratelimit-limit', 'ratelimit-remaining', 'x-ratelimit-remaining'].some(
      (h) => Boolean(getHeader(headers, h))
    );
    if (!hasRateLimit) {
      findings.push({
        id: 'SAAS_API_NO_RATELIMIT_HEADER',
        category: 'Headers',
        severity: 'info',
        owasp: 'A04:2021 Insecure Design',
        title: 'API endpoint does not advertise rate-limit headers',
        whyItMatters: 'For SaaS and AI-powered endpoints, missing rate limits can let abusive traffic run up huge LLM/cloud bills or slow down your app.',
        target: siteUrl,
        evidence: 'No RateLimit-Limit / X-RateLimit-Limit header seen',
        remediation: 'Enforce per-user/IP rate limits and spend caps on `/api/*` routes (e.g., Upstash Ratelimit, express-rate-limit, or Cloudflare Rate Limiting).',
      });
    }
  }

  return { findings, passed };
}

export async function checkHttpToHttpsRedirect(siteUrl: string): Promise<{ findings: SecurityFinding[]; passed: string[] }> {
  const findings: SecurityFinding[] = [];
  const passed: string[] = [];
  if (isLocalUrl(siteUrl)) return { findings, passed };
  let httpUrl = '';
  try {
    const u = new URL(siteUrl);
    if (u.protocol === 'http:') httpUrl = u.toString();
    else {
      u.protocol = 'http:';
      u.port = '';
      httpUrl = u.toString();
    }
  } catch {
    return { findings, passed };
  }
  try {
    const res = await fetch(httpUrl, { method: 'HEAD', redirect: 'manual', signal: AbortSignal.timeout(5000) });
    const loc = res.headers.get('location') || '';
    if (res.status >= 300 && res.status < 400 && loc.toLowerCase().startsWith('https://')) {
      passed.push('HTTP redirects to HTTPS');
    } else if (res.status === 200) {
      findings.push({
        id: 'HTTP_NO_HTTPS_REDIRECT',
        category: 'TLS',
        severity: 'high',
        owasp: 'A02:2021 Cryptographic Failures',
        title: 'Site responds over unencrypted HTTP without redirecting to HTTPS',
        whyItMatters: 'Visitors who type your domain without `https://` may send passwords or cookies in plain text.',
        target: httpUrl,
        evidence: `HTTP ${res.status} on ${httpUrl}`,
        remediation: 'Enable "Force HTTPS" in your host (Vercel/Cloudflare/Netlify) or redirect port 80 -> 443 with HTTP 301 in Nginx.',
      });
    }
  } catch {
    // Port 80 closed/unreachable is safe (no plain HTTP served)
  }
  return { findings, passed };
}

export async function checkTlsCertificate(siteUrl: string): Promise<{ findings: SecurityFinding[]; passed: string[]; summary: string }> {
  const findings: SecurityFinding[] = [];
  const passed: string[] = [];
  let parsed: URL;
  try {
    parsed = new URL(siteUrl);
  } catch {
    return { findings, passed, summary: 'Invalid URL for TLS check.' };
  }
  if (parsed.protocol !== 'https:') {
    if (!isLocalUrl(siteUrl)) {
      findings.push({
        id: 'TLS_NOT_HTTPS',
        category: 'TLS',
        severity: 'high',
        owasp: 'A02:2021 Cryptographic Failures',
        title: 'Website is using HTTP instead of HTTPS',
        whyItMatters: 'Traffic between visitors and your site is unencrypted and can be read or modified on public networks.',
        target: siteUrl,
        evidence: `Protocol: ${parsed.protocol}`,
        remediation: 'Enable a free HTTPS certificate (Let\'s Encrypt / Cloudflare / Vercel / Netlify automatic TLS).',
      });
    }
    return { findings, passed, summary: `TLS skipped (${parsed.protocol}).` };
  }

  const host = parsed.hostname;
  const port = parsed.port ? parseInt(parsed.port, 10) : 443;

  return new Promise((resolve) => {
    let settled = false;
    const finish = (summary: string) => {
      if (settled) return;
      settled = true;
      resolve({ findings, passed, summary });
    };

    const socket = tls.connect(
      { host, port, servername: host, rejectUnauthorized: false, timeout: 5000 },
      () => {
        try {
          const proto = socket.getProtocol() || 'unknown';
          const cert = socket.getPeerCertificate();
          const authorized = socket.authorized;
          const authErr = socket.authorizationError ? String(socket.authorizationError) : '';
          socket.end();

          if (!authorized) {
            findings.push({
              id: 'TLS_INVALID_CERT',
              category: 'TLS',
              severity: 'high',
              owasp: 'A02:2021 Cryptographic Failures',
              title: 'TLS certificate is not trusted',
              whyItMatters: 'Browsers show scary security warnings and may block visitors from opening your site.',
              target: `${host}:${port}`,
              evidence: authErr || 'Unauthorized certificate',
              remediation: 'Install a valid certificate from Let\'s Encrypt / your hosting provider matching your exact domain name.',
            });
          } else {
            passed.push(`Trusted TLS certificate (${proto})`);
          }

          if (/^TLSv1(\.0|\.1)?$/i.test(proto) || /SSL/i.test(proto)) {
            findings.push({
              id: 'TLS_OLD_PROTOCOL',
              category: 'TLS',
              severity: 'high',
              owasp: 'A02:2021 Cryptographic Failures',
              title: `Deprecated TLS version negotiated (${proto})`,
              whyItMatters: 'TLS 1.0 and 1.1 have known cryptographic weaknesses and are deprecated by all major browsers.',
              target: `${host}:${port}`,
              evidence: `Negotiated: ${proto}`,
              remediation: 'Configure your server/CDN to allow only TLSv1.2 and TLSv1.3.',
            });
          }

          let expiryLine = '';
          if (cert && cert.valid_to) {
            const daysLeft = Math.floor((new Date(cert.valid_to).getTime() - Date.now()) / 86400000);
            expiryLine = `expires in ${daysLeft}d (${cert.valid_to})`;
            if (daysLeft < 0) {
              findings.push({
                id: 'TLS_CERT_EXPIRED',
                category: 'TLS',
                severity: 'critical',
                owasp: 'A02:2021 Cryptographic Failures',
                title: 'TLS certificate has expired',
                whyItMatters: 'Visitors will be blocked by browser warnings and cannot securely connect.',
                target: `${host}:${port}`,
                evidence: `Expired ${Math.abs(daysLeft)} day(s) ago (${cert.valid_to})`,
                remediation: 'Renew your TLS certificate immediately and enable auto-renewal.',
              });
            } else if (daysLeft < 30) {
              findings.push({
                id: 'TLS_CERT_EXPIRING',
                category: 'TLS',
                severity: 'medium',
                owasp: 'A02:2021 Cryptographic Failures',
                title: `TLS certificate expires soon (${daysLeft} days)`,
                whyItMatters: 'If renewal fails, your site will show browser security errors to every visitor.',
                target: `${host}:${port}`,
                evidence: `Valid until: ${cert.valid_to}`,
                remediation: 'Verify Certbot / hosting auto-renewal is working properly.',
              });
            }
          }
          const issuer = cert?.issuer?.O || cert?.issuer?.CN || 'Unknown';
          finish(`TLS on ${host}:${port}: ${proto}, issuer="${issuer}", authorized=${authorized}${expiryLine ? `, ${expiryLine}` : ''}`);
        } catch (err) {
          socket.destroy();
          finish(`TLS inspection error: ${(err as Error).message}`);
        }
      }
    );

    socket.setTimeout(5000, () => {
      socket.destroy();
      finish(`TLS check timed out on ${host}:${port}.`);
    });
    socket.on('error', (err) => {
      finish(`TLS check error on ${host}:${port}: ${err.message}`);
    });
  });
}

export async function checkCorsReflection(siteUrl: string): Promise<{ findings: SecurityFinding[]; passed: string[]; summary: string }> {
  const findings: SecurityFinding[] = [];
  const passed: string[] = [];
  if (!/^https?:\/\//i.test(siteUrl)) {
    return { findings, passed, summary: 'CORS check skipped (not HTTP/HTTPS).' };
  }
  const probeOrigin = 'https://cursorpilot-cors-check.invalid';
  try {
    const res = await fetch(siteUrl, {
      method: 'GET',
      headers: { Origin: probeOrigin },
      signal: AbortSignal.timeout(7000),
    });
    const acao = (res.headers.get('access-control-allow-origin') || '').trim();
    const acac = (res.headers.get('access-control-allow-credentials') || '').trim().toLowerCase() === 'true';

    if (acao === probeOrigin && acac) {
      findings.push({
        id: 'CORS_ORIGIN_REFLECTION_CREDS',
        category: 'CORS',
        severity: 'high',
        owasp: 'A01:2021 Broken Access Control',
        title: 'CORS reflects any Origin with credentials enabled',
        whyItMatters: 'A malicious website could make logged-in requests to your site on behalf of your users and read the response.',
        target: siteUrl,
        evidence: `ACAO echoed ${probeOrigin} with Allow-Credentials: true`,
        remediation: 'Never echo the request Origin header directly. Validate against an explicit allowlist of your own trusted domains.',
      });
    } else if (acao === '*' && acac) {
      findings.push({
        id: 'CORS_WILDCARD_CREDS',
        category: 'CORS',
        severity: 'high',
        owasp: 'A01:2021 Broken Access Control',
        title: 'Permissive CORS: wildcard (*) with credentials',
        whyItMatters: 'Overly broad CORS rules weaken browser same-origin protection on authenticated endpoints.',
        target: siteUrl,
        evidence: 'ACAO: *, Allow-Credentials: true',
        remediation: 'Replace `*` with your exact frontend domain(s) when credentials are allowed.',
      });
    } else if (acao === probeOrigin) {
      findings.push({
        id: 'CORS_ORIGIN_REFLECTION',
        category: 'CORS',
        severity: 'medium',
        owasp: 'A05:2021 Security Misconfiguration',
        title: 'CORS reflects arbitrary Origin header',
        whyItMatters: 'Any third-party site can read responses from this URL; confirm it holds only intentionally public data.',
        target: siteUrl,
        evidence: `ACAO echoed ${probeOrigin} (credentials not enabled)`,
        remediation: 'Restrict `Access-Control-Allow-Origin` to explicit trusted domains unless this endpoint is intentionally public.',
      });
    } else {
      passed.push('CORS origin check passed');
    }
    return { findings, passed, summary: `CORS check on ${siteUrl}: ACAO="${acao || 'none'}", ACAC=${acac}` };
  } catch (err) {
    return { findings, passed, summary: `CORS check skipped: ${(err as Error).message}` };
  }
}

const EXPOSURE_PATHS: Array<{ path: string; sensitive: boolean; title: string; why: string; fix: string; sig?: RegExp }> = [
  {
    path: '/.env',
    sensitive: true,
    title: 'Publicly accessible .env file',
    why: '.env files commonly store database passwords, JWT secrets, and API keys — anyone on the internet could read them.',
    fix: 'Block dotfiles in Nginx (`location ~ /\\. { deny all; }`), remove `.env` from your public/build folder, and rotate any exposed keys immediately.',
    sig: /^[A-Z0-9_]{2,}\s*=/m,
  },
  {
    path: '/.env.local',
    sensitive: true,
    title: 'Publicly accessible .env.local file',
    why: 'Local env files in Next.js/Vite apps frequently hold database URLs, Supabase service keys, and AI API keys.',
    fix: 'Remove `.env.local` from static hosting/build output, block dotfiles on your server, and rotate any exposed keys immediately.',
    sig: /^[A-Z0-9_]{2,}\s*=/m,
  },
  {
    path: '/.env.production',
    sensitive: true,
    title: 'Publicly accessible .env.production file',
    why: 'Production env files expose live SaaS secrets, Stripe keys, and database credentials to anyone who requests the URL.',
    fix: 'Block dotfiles (`location ~ /\\. { deny all; }`), deploy only compiled build output, and rotate exposed keys immediately.',
    sig: /^[A-Z0-9_]{2,}\s*=/m,
  },
  {
    path: '/package.json',
    sensitive: false,
    title: 'Public package.json exposes dependency versions',
    why: 'Reveals exact backend/frontend package names and versions, making it easier for attackers to spot outdated dependencies.',
    fix: 'Serve only your `dist/` or `public/` folder instead of the project root, or block `/package.json` in your web server.',
    sig: /"(?:dependencies|devDependencies)"\s*:/,
  },
  {
    path: '/actuator/env',
    sensitive: true,
    title: 'Public Spring Boot /actuator/env endpoint',
    why: 'Exposes server environment variables and configuration keys.',
    fix: 'Disable `/actuator/env` in production (`management.endpoints.web.exposure.include=health`).',
    sig: /"propertySources"\s*:/i,
  },
  {
    path: '/phpinfo.php',
    sensitive: true,
    title: 'Public phpinfo.php debug page',
    why: 'Discloses PHP configuration, server paths, and often environment secrets.',
    fix: 'Delete `phpinfo.php` from production immediately.',
    sig: /phpinfo\(\)|PHP Version/i,
  },
  {
    path: '/config.json',
    sensitive: true,
    title: 'Public /config.json configuration file',
    why: 'Runtime config files occasionally expose internal URLs, feature flags, or API credentials.',
    fix: 'Confirm `/config.json` contains only intentionally public settings and move any secrets to server-only env vars.',
    sig: /^\s*\{[\s\S]{0,200}"[A-Za-z0-9_]+":/,
  },
  {
    path: '/env.js',
    sensitive: true,
    title: 'Public /env.js runtime environment file',
    why: 'Runtime env scripts are downloaded by every visitor — any secret accidentally added here is publicly exposed.',
    fix: 'Keep only public non-secret values (like app name/public URL) in `/env.js` and store secrets strictly on the backend.',
    sig: /(?:window\.__?ENV|ENV\s*=|process\.env)/i,
  },
  {
    path: '/.git/HEAD',
    sensitive: true,
    title: 'Publicly accessible .git directory',
    why: 'Exposing `.git` can let someone reconstruct your entire source code and commit history.',
    fix: 'Block `/.git` at the web server (`location ~ /\\.git { deny all; }`) and deploy only built static assets, never the repo root.',
    sig: /^ref:\s+refs\/|^[0-9a-f]{40}\b/im,
  },
  {
    path: '/.DS_Store',
    sensitive: true,
    title: 'Exposed .DS_Store metadata file',
    why: 'Reveals directory and filenames inside your hosted folder.',
    fix: 'Delete `.DS_Store` from deployment output and block dotfiles on the server.',
    sig: /Bud1/,
  },
  {
    path: '/server-status',
    sensitive: true,
    title: 'Public Apache server-status endpoint',
    why: 'Shows live server requests, URLs, and visitor IP addresses.',
    fix: 'Restrict `/server-status` to `127.0.0.1` or disable `mod_status` in production.',
    sig: /Apache Server Status/i,
  },
  {
    path: '/openapi.json',
    sensitive: false,
    title: 'Public OpenAPI specification found',
    why: 'Lists every API endpoint and parameter — fine for public APIs, risky if meant to be internal only.',
    fix: 'Require authentication or disable API docs in production if your API is private.',
    sig: /"openapi"\s*:/i,
  },
  {
    path: '/swagger.json',
    sensitive: false,
    title: 'Public Swagger API specification found',
    why: 'Documents all backend endpoints — verify it is intended to be publicly browsable.',
    fix: 'Disable or password-protect Swagger in production for private apps.',
    sig: /"swagger"\s*:/i,
  },
  {
    path: '/crossdomain.xml',
    sensitive: false,
    title: 'Legacy crossdomain.xml present',
    why: 'Old Flash policy file; overly permissive rules are unnecessary today.',
    fix: 'Remove `/crossdomain.xml` if unused.',
  },
  { path: '/robots.txt', sensitive: false, title: 'robots.txt', why: '', fix: '' },
  { path: '/sitemap.xml', sensitive: false, title: 'sitemap.xml', why: '', fix: '' },
  { path: '/.well-known/security.txt', sensitive: false, title: 'security.txt', why: '', fix: '' },
];

export async function checkExposedPathsSmart(siteUrl: string): Promise<{ findings: SecurityFinding[]; passed: string[]; summary: string }> {
  const findings: SecurityFinding[] = [];
  const passed: string[] = [];
  let origin = '';
  try {
    origin = new URL(siteUrl).origin;
  } catch {
    return { findings, passed, summary: 'Invalid URL for exposed path check.' };
  }

  const infoFound: string[] = [];
  for (const item of EXPOSURE_PATHS) {
    try {
      const head = await fetch(origin + item.path, { method: 'HEAD', redirect: 'manual', signal: AbortSignal.timeout(4500) });
      if (head.status !== 200) continue;

      const ct = (head.headers.get('content-type') || '').toLowerCase();
      // For info-only standard files, just list them.
      if (!item.why) {
        infoFound.push(item.path);
        continue;
      }

      // Guard against SPA fallback soft-200 pages returning index.html for every missing path.
      if (item.sig) {
        if (ct.includes('text/html') && item.path !== '/server-status') {
          continue;
        }
        const peekRes = await fetch(origin + item.path, {
          method: 'GET',
          headers: { Range: 'bytes=0-255' },
          redirect: 'manual',
          signal: AbortSignal.timeout(4500),
        });
        const peekText = (await peekRes.text()).slice(0, 256);
        if (!item.sig.test(peekText)) {
          continue;
        }
      }

      findings.push({
        id: `EXPOSED_${item.path.replace(/[^a-z0-9]/gi, '_').toUpperCase()}`,
        category: 'Exposure',
        severity: item.sensitive ? 'critical' : 'info',
        owasp: 'A05:2021 Security Misconfiguration',
        title: item.title,
        whyItMatters: item.why,
        target: origin + item.path,
        evidence: `HTTP 200 (${ct || 'unknown type'}, signature confirmed — contents NOT logged)`,
        remediation: item.fix,
      });
    } catch {
      // Ignore unreachable paths
    }
  }

  if (!findings.some((f) => f.severity === 'critical')) {
    passed.push('No sensitive dotfiles (.env/.git/.DS_Store) exposed');
  }
  const summaryLines = [
    ...findings.map((f) => `- [${f.severity.toUpperCase()}] ${f.target}`),
    ...(infoFound.length ? [`- Standard files present: ${infoFound.join(', ')}`] : []),
  ];
  return {
    findings,
    passed,
    summary: summaryLines.length ? `Exposed/Standard Paths:\n${summaryLines.join('\n')}` : 'No sensitive or standard paths exposed.',
  };
}

export const SECRET_PATTERNS: Array<{ name: string; re: RegExp }> = [
  { name: 'Database Connection String', re: /\b(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|redis):\/\/[^'"\s:]*:[^'"\s@]+@[^'"\s]+/i },
  { name: 'AWS Access Key', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { name: 'Google API Key', re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { name: 'GitHub Token', re: /\b(?:gh[pousr]_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{40,})\b/ },
  { name: 'GitLab Token', re: /\bglpat-[0-9A-Za-z_-]{20,}\b/ },
  { name: 'Stripe Live Secret Key', re: /\b(?:sk_live|rk_live)_[0-9A-Za-z]{20,}\b/ },
  { name: 'Stripe Webhook Secret', re: /\bwhsec_[0-9A-Za-z]{20,}\b/ },
  { name: 'Anthropic API Key', re: /\bsk-ant-[0-9A-Za-z_-]{20,}\b/ },
  { name: 'OpenAI Project Key', re: /\bsk-proj-[0-9A-Za-z_-]{20,}\b/ },
  { name: 'OpenRouter API Key', re: /\bsk-or-v1-[0-9A-Za-z]{20,}\b/ },
  { name: 'Groq API Key', re: /\bgsk_[0-9A-Za-z]{20,}\b/ },
  { name: 'Supabase Management Token', re: /\bsbp_[0-9A-Za-z]{20,}\b/ },
  { name: 'npm Token', re: /\bnpm_[0-9A-Za-z]{20,}\b/ },
  { name: 'SendGrid API Key', re: /\bSG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{16,}\b/ },
  { name: 'Slack Token', re: /\bxox[baprs]-[0-9A-Za-z-]{16,}\b/ },
  { name: 'HuggingFace Token', re: /\bhf_[0-9A-Za-z]{20,}\b/ },
  { name: 'Resend API Key', re: /\bre_[0-9A-Za-z_]{20,}\b/ },
  { name: 'OpenAI/Anthropic-style Secret Key', re: /\bsk-[A-Za-z0-9_-]{32,}\b/ },
  { name: 'Private Key Block', re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
];

function shannonEntropy(str: string): number {
  const counts = new Map<string, number>();
  for (const ch of str) counts.set(ch, (counts.get(ch) || 0) + 1);
  let ent = 0;
  for (const n of counts.values()) {
    const p = n / str.length;
    ent -= p * Math.log2(p);
  }
  return ent;
}

const PLACEHOLDER_RE = /(?:your[-_]|example|placeholder|changeme|dummy|sample|process\.env|import\.meta|xxx|\*\*\*|<[^>]+>|\$\{|^[0-9a-f]{8}-[0-9a-f]{4}-|^https?:\/\/)/i;

export function evaluateJwtMeta(
  meta: { alg?: string; role?: string; exp?: number; iat?: number },
  target: string,
  sourceLabel = 'frontend token'
): SecurityFinding[] {
  const out: SecurityFinding[] = [];
  const alg = String(meta.alg || '').toLowerCase();
  if (alg === 'none') {
    out.push({
      id: 'JWT_ALG_NONE',
      category: 'Auth',
      severity: 'critical',
      owasp: 'A07:2021 Identification and Authentication Failures',
      title: `Unsigned JWT (alg: "none") found in ${sourceLabel}`,
      whyItMatters: 'An unsigned token can be forged by anyone to impersonate another user or admin if your backend accepts it.',
      target,
      evidence: `Decoded JWT header alg="none" (token NOT logged)`,
      remediation: 'Reject `alg: "none"` on your backend and pin an explicit signing algorithm (e.g., `HS256` or `RS256`).',
    });
  }
  if (String(meta.role || '').toLowerCase() === 'service_role') {
    out.push({
      id: 'JWT_SERVICE_ROLE_EXPOSED',
      category: 'Exposure',
      severity: 'critical',
      owasp: 'A02:2021 Cryptographic Failures',
      title: `Privileged service_role JWT exposed in ${sourceLabel}`,
      whyItMatters: 'A Supabase/backend `service_role` key bypasses Row-Level Security (RLS) and gives anyone full read/write/delete access to your entire database.',
      target,
      evidence: `Decoded JWT payload role="service_role" (token NOT logged)`,
      remediation: 'Remove the `service_role` key from client code / `NEXT_PUBLIC_*` / `VITE_*` immediately, move it to server-only env vars, and rotate it right away.',
    });
  }
  if (meta.exp === undefined) {
    out.push({
      id: 'JWT_NO_EXP',
      category: 'Auth',
      severity: 'medium',
      owasp: 'A07:2021 Identification and Authentication Failures',
      title: `JWT without expiration (exp) claim in ${sourceLabel}`,
      whyItMatters: 'A token that never expires stays valid forever if leaked or stolen.',
      target,
      evidence: 'Decoded JWT payload has no `exp` field (token NOT logged)',
      remediation: 'Always set short token expirations (`exp`), e.g. 15–60 minutes for access tokens with refresh rotation.',
    });
  } else if (typeof meta.iat === 'number' && meta.exp - meta.iat > 30 * 86400) {
    const days = Math.round((meta.exp - meta.iat) / 86400);
    out.push({
      id: 'JWT_LONG_TTL',
      category: 'Auth',
      severity: 'low',
      owasp: 'A07:2021 Identification and Authentication Failures',
      title: `Long-lived JWT (~${days} days) in ${sourceLabel}`,
      whyItMatters: 'Long expiration windows increase damage if a user token is ever exposed.',
      target,
      evidence: `exp - iat ≈ ${days} days (token NOT logged)`,
      remediation: 'Use short-lived access tokens (15–60 min) paired with revocable refresh tokens or HttpOnly sessions.',
    });
  }
  return out;
}

function decodeJwtMetaLocal(token: string): { alg?: string; role?: string; exp?: number; iat?: number } | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    const dec = (seg: string) => JSON.parse(Buffer.from(seg.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf-8')) as Record<string, unknown>;
    const h = dec(parts[0]);
    const p = dec(parts[1]);
    return {
      alg: typeof h.alg === 'string' ? h.alg : undefined,
      role: typeof p.role === 'string' ? p.role : undefined,
      exp: typeof p.exp === 'number' ? p.exp : undefined,
      iat: typeof p.iat === 'number' ? p.iat : undefined,
    };
  } catch {
    return null;
  }
}

export function scanJsForSaasRisks(
  text: string,
  target: string,
  opts: { isHtml?: boolean; isLiveRemote?: boolean } = {}
): SecurityFinding[] {
  const out: SecurityFinding[] = [...scanTextForRedactedSecrets(text, target)];

  // Passively decode up to 5 JWT-shaped literals in already-fetched JS (never log raw tokens).
  const jwtMatches = Array.from(new Set(text.match(/\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g) || [])).slice(0, 5);
  for (const tok of jwtMatches) {
    const meta = decodeJwtMetaLocal(tok);
    if (meta) out.push(...evaluateJwtMeta(meta, target, 'frontend JS'));
  }

  // Flag misnamed public frontend env variables that look like secrets (name ONLY, never value).
  const pubEnvNames = Array.from(
    new Set(
      (text.match(/\b(?:NEXT_PUBLIC|VITE|REACT_APP)_[A-Z0-9_]*(?:SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|DATABASE_URL|API_SECRET|AUTH_SECRET)[A-Z0-9_]*\b/g) || []).slice(0, 8)
    )
  );
  if (pubEnvNames.length > 0) {
    out.push({
      id: 'EXPOSED_PUBLIC_ENV_SECRET_NAME',
      category: 'Exposure',
      severity: 'high',
      owasp: 'A02:2021 Cryptographic Failures',
      title: `Secret-like variable exposed via public frontend env prefix (${pubEnvNames[0]})`,
      whyItMatters: 'Variables prefixed with NEXT_PUBLIC_, VITE_, or REACT_APP_ are compiled straight into browser code so anyone can read them.',
      target,
      evidence: `Variable name(s): ${pubEnvNames.join(', ')} (values NOT logged)`,
      remediation: 'Remove the public prefix, keep this variable server-only, and rotate the credential if it was ever deployed.',
    });
  }

  // Generic hardcoded secret assignment + high-entropy unknown token detector (strictly redacted).
  const assignRe = /\b([A-Za-z0-9_]*(?:api[_-]?key|client[_-]?secret|jwt[_-]?secret|webhook[_-]?secret|signing[_-]?secret|auth[_-]?token|db[_-]?password|passwd|secret)[A-Za-z0-9_]*)\s*[:=]\s*['"]([^'"\r\n]{16,120})['"]/gi;
  let am: RegExpExecArray | null;
  let genericHits = 0;
  while ((am = assignRe.exec(text)) !== null && genericHits < 3) {
    const varName = am[1];
    const val = am[2].trim();
    if (PLACEHOLDER_RE.test(val) || /\s/.test(val)) continue;
    const ent = shannonEntropy(val);
    if (val.length >= 24 && ent >= 3.8) {
      genericHits++;
      out.push({
        id: 'EXPOSED_HIGH_ENTROPY_ASSIGNMENT',
        category: 'Exposure',
        severity: 'medium',
        owasp: 'A02:2021 Cryptographic Failures',
        title: `Possible hardcoded secret assigned to "${varName}"`,
        whyItMatters: 'High-entropy strings assigned to secret/key/token names may be real credentials — even from providers without a standard key prefix.',
        target,
        evidence: `${varName} = ${redactSecret(val)} (len=${val.length}, entropy=${ent.toFixed(1)})`,
        remediation: 'Verify whether this is a real secret; if so, move it to server-only env vars and rotate it.',
      });
    }
  }

  // Production leftover & debug-leak strings.
  const isRemote = opts.isLiveRemote ?? (/^https?:\/\//i.test(target) && !isLocalUrl(target));
  if (isRemote && /\bhttp:\/\/(?:localhost|127\.0\.0\.1)(?::\d+)?/i.test(text)) {
    out.push({
      id: 'LEFTOVER_LOCALHOST_URL',
      category: 'Exposure',
      severity: 'low',
      owasp: 'A05:2021 Security Misconfiguration',
      title: 'Hardcoded localhost URL found in live site code',
      whyItMatters: 'Dev URLs left in production can break features or reveal internal port/endpoint layouts.',
      target,
      evidence: 'http://localhost or http://127.0.0.1 reference present',
      remediation: 'Replace hardcoded localhost URLs with environment-configured production URLs.',
    });
  }

  const traceMatch = text.match(/(?:Traceback \(most recent call last\):|SQLSTATE\[\w+\]|PrismaClientKnownRequestError|\bat Object\.<anonymous>)/);
  if (traceMatch) {
    out.push({
      id: 'LEAKED_STACK_TRACE',
      category: 'Exposure',
      severity: 'medium',
      owasp: 'A05:2021 Security Misconfiguration',
      title: 'Server stack trace or database error leaked in response',
      whyItMatters: 'Internal error traces expose file paths, SQL/ORM details, and library versions useful to attackers.',
      target,
      evidence: `Matched marker: ${traceMatch[0]}`,
      remediation: 'Return generic error messages in production (`NODE_ENV=production`) and log full stack traces server-side only.',
    });
  }

  if (opts.isHtml) {
    const commentRe = /<!--([\s\S]*?)-->/g;
    const hitWords = new Set<string>();
    let cm: RegExpExecArray | null;
    while ((cm = commentRe.exec(text)) !== null) {
      const body = cm[1];
      const kw = body.match(/\b(TODO|FIXME|password|secret|admin|staging|internal)\b/i);
      if (kw) hitWords.add(kw[1].toUpperCase());
    }
    if (hitWords.size > 0) {
      out.push({
        id: 'LEFTOVER_HTML_COMMENT',
        category: 'Exposure',
        severity: 'info',
        owasp: 'A05:2021 Security Misconfiguration',
        title: 'Internal/sensitive marker found in HTML comment',
        whyItMatters: 'HTML comments are sent to every browser in View Source — developers sometimes forget staging notes or credentials inside them.',
        target,
        evidence: `Marker keyword(s): ${Array.from(hitWords).join(', ')} (comment text NOT logged)`,
        remediation: 'Strip dev comments from production HTML builds and review them for accidental notes or secrets.',
      });
    }
  }

  if (/\.supabase\.co\b/i.test(text)) {
    out.push({
      id: 'SAAS_SUPABASE_RLS_CHECK',
      category: 'Auth',
      severity: 'info',
      owasp: 'A01:2021 Broken Access Control',
      title: 'Supabase project detected — verify Row-Level Security (RLS)',
      whyItMatters: 'An exposed Supabase anon key is normal, but if RLS is disabled on any table, anyone can read or modify user data.',
      target,
      evidence: 'Reference to *.supabase.co found in frontend code',
      remediation: 'In Supabase Dashboard -> Authentication -> Policies, confirm RLS is ON for every table and never expose `service_role` in client code.',
    });
  }

  if (/(?:firebaseio\.com|firebasestorage\.app)/i.test(text)) {
    out.push({
      id: 'SAAS_FIREBASE_RULES_CHECK',
      category: 'Auth',
      severity: 'info',
      owasp: 'A01:2021 Broken Access Control',
      title: 'Firebase backend detected — verify Security Rules',
      whyItMatters: 'Public Firebase client configs are normal, but test-mode rules (`allow read, write: if true;`) leave the entire database open.',
      target,
      evidence: 'Reference to firebaseio.com / firebasestorage.app found',
      remediation: 'Check Firestore/Storage Security Rules in Firebase Console and enforce `request.auth != null` plus per-user ownership checks.',
    });
  }

  // Heuristic: postMessage listener without an `.origin` check nearby.
  const msgIdx = text.search(/addEventListener\s*\(\s*['"]message['"]/);
  if (msgIdx !== -1 && !/\.origin\b/.test(text.slice(msgIdx, msgIdx + 450))) {
    out.push({
      id: 'SAAS_POSTMESSAGE_NO_ORIGIN',
      category: 'DOM',
      severity: 'low',
      owasp: 'A01:2021 Broken Access Control',
      title: 'postMessage listener may be missing origin check',
      whyItMatters: 'Without checking `event.origin`, another website or iframe could send spoofed messages into your app.',
      target,
      evidence: 'addEventListener("message", ...) without nearby .origin check',
      remediation: 'Start every message handler with `if (event.origin !== "https://your-trusted-domain.com") return;`.',
    });
  }

  const sinkHit = text.match(/\b(?:dangerouslySetInnerHTML|eval\s*\(|new\s+Function\s*\()/);
  if (sinkHit) {
    out.push({
      id: 'SAAS_RISKY_JS_SINK',
      category: 'DOM',
      severity: 'low',
      owasp: 'A03:2021 Injection',
      title: `Risky JS sink detected in frontend code (${sinkHit[0].replace(/\s*\($/, '')})`,
      whyItMatters: 'AI-generated code often uses `dangerouslySetInnerHTML` or `eval` — if untrusted/LLM output reaches it, attackers can run scripts (XSS).',
      target,
      evidence: `Pattern matched: ${sinkHit[0]}`,
      remediation: 'Avoid `eval`/`new Function`, prefer React JSX text escaping, or sanitize HTML strictly with DOMPurify before rendering.',
    });
  }

  return out;
}

export function scanTextForRedactedSecrets(
  text: string,
  target: string
): SecurityFinding[] {
  const out: SecurityFinding[] = [];
  for (const pat of SECRET_PATTERNS) {
    const m = text.match(pat.re);
    if (m) {
      out.push({
        id: `SECRET_${pat.name.replace(/[^a-z0-9]/gi, '_').toUpperCase()}`,
        category: 'Exposure',
        severity: 'high',
        owasp: 'A02:2021 Cryptographic Failures',
        title: `Possible ${pat.name} visible in frontend code`,
        whyItMatters: 'Anyone using browser DevTools can copy API keys embedded in frontend JavaScript and run up charges or access your accounts.',
        target,
        evidence: `Redacted match: ${redactSecret(m[0])}`,
        remediation: 'Move secret keys to your backend server / environment variables (`.env`), call third-party APIs from the server, and rotate this key immediately.',
      });
    }
  }
  return out;
}

export function checkLibraryVersions(libs: Record<string, string>, siteUrl: string): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const parseMajorMinor = (v: string) => {
    const m = v.match(/^(\d+)(?:\.(\d+))?/);
    return m ? { major: parseInt(m[1], 10), minor: parseInt(m[2] || '0', 10) } : null;
  };
  for (const [name, ver] of Object.entries(libs)) {
    const parsed = parseMajorMinor(ver);
    if (!parsed) continue;
    const lower = name.toLowerCase();
    let issue: { severity: FindingSeverity; reason: string; fix: string } | null = null;
    if (lower === 'jquery' && (parsed.major < 3 || (parsed.major === 3 && parsed.minor < 5))) {
      issue = { severity: 'medium', reason: `jQuery ${ver} is outdated (< 3.5) and has known XSS advisories.`, fix: 'Upgrade to jQuery 3.7+ or replace with native DOM APIs.' };
    } else if (lower === 'angularjs' && parsed.major === 1) {
      issue = { severity: 'high', reason: `AngularJS ${ver} reached End-of-Life and no longer receives security fixes.`, fix: 'Migrate to modern Angular, React, or Vue.' };
    } else if (lower === 'lodash' && parsed.major === 4 && parsed.minor < 17) {
      issue = { severity: 'medium', reason: `Lodash ${ver} (< 4.17.21) has known prototype-pollution advisories.`, fix: 'Upgrade to `lodash@4.17.21+` or native JS methods.' };
    } else if (lower === 'bootstrap' && parsed.major < 4) {
      issue = { severity: 'low', reason: `Bootstrap ${ver} is outdated and lacks modern XSS fixes in tooltips/popovers.`, fix: 'Upgrade to Bootstrap 5.x.' };
    } else if (lower === 'moment' && parsed.major === 2 && parsed.minor < 29) {
      issue = { severity: 'low', reason: `Moment.js ${ver} (< 2.29.4) is outdated and in maintenance mode.`, fix: 'Upgrade to 2.29.4+ or migrate to `dayjs` / `Intl.DateTimeFormat`.' };
    }
    if (issue) {
      findings.push({
        id: `OUTDATED_LIB_${lower.toUpperCase()}`,
        category: 'Supply Chain',
        severity: issue.severity,
        owasp: 'A06:2021 Vulnerable and Outdated Components',
        title: `Outdated frontend library: ${name} ${ver}`,
        whyItMatters: issue.reason,
        target: siteUrl,
        evidence: `${name} v${ver} detected`,
        remediation: issue.fix,
      });
    }
  }
  return findings;
}

export async function checkUnauthApiEndpoints(
  baseUrl: string,
  rawPaths: string[]
): Promise<{ findings: SecurityFinding[]; passed: string[]; summary: string }> {
  const findings: SecurityFinding[] = [];
  const passed: string[] = [];
  let origin = '';
  try {
    origin = new URL(baseUrl).origin;
  } catch {
    return { findings, passed, summary: 'Invalid base URL for API guard check.' };
  }

  const paths = Array.from(new Set(rawPaths.map((p) => p.trim()).filter(Boolean))).slice(0, 5);
  if (paths.length === 0) return { findings, passed, summary: 'No API paths provided.' };

  const lines: string[] = [];
  for (const p of paths) {
    let targetUrl = '';
    try {
      const u = new URL(p, origin);
      if (u.origin !== origin) {
        lines.push(`- Skipped cross-origin path: ${p}`);
        continue;
      }
      targetUrl = u.toString();
    } catch {
      continue;
    }

    try {
      // Strictly read-only, cookie-less GET — never sends credentials or logs response bodies.
      const res = await fetch(targetUrl, {
        method: 'GET',
        credentials: 'omit',
        redirect: 'manual',
        signal: AbortSignal.timeout(5000),
      });
      const ct = (res.headers.get('content-type') || '').toLowerCase();
      lines.push(`- ${targetUrl} -> HTTP ${res.status} (${ct.split(';')[0] || 'unknown'})`);

      if (res.status === 200 && ct.includes('application/json')) {
        findings.push({
          id: 'SAAS_API_UNAUTH_200',
          category: 'Auth',
          severity: 'medium',
          owasp: 'A01:2021 Broken Access Control',
          title: `API route returned HTTP 200 JSON without cookies/auth (${new URL(targetUrl).pathname})`,
          whyItMatters: 'If this endpoint is supposed to be private (user data, billing, admin, AI chat), anyone on the internet may be able to call it without signing in.',
          target: targetUrl,
          evidence: `Cookie-less GET returned HTTP 200 ${ct.split(';')[0]} (body NOT logged)`,
          remediation: 'Confirm this route is intentionally public; otherwise require server-side auth middleware returning `401 Unauthorized`.',
        });
      } else if (res.status === 401 || res.status === 403) {
        passed.push(`${new URL(targetUrl).pathname} requires authentication (${res.status})`);
      }

      if (!/no-store/i.test(res.headers.get('cache-control') || '')) {
        findings.push({
          id: 'SAAS_API_NO_CACHE_NOSTORE',
          category: 'Headers',
          severity: 'low',
          owasp: 'A05:2021 Security Misconfiguration',
          title: `API endpoint missing Cache-Control: no-store (${new URL(targetUrl).pathname})`,
          whyItMatters: 'Shared proxies or browsers could cache sensitive API responses.',
          target: targetUrl,
          evidence: `Cache-Control: ${res.headers.get('cache-control') || 'unset'}`,
          remediation: 'Set `Cache-Control: no-store` on authenticated or user-specific API responses.',
        });
      }

      const hasRl = ['ratelimit-limit', 'x-ratelimit-limit', 'ratelimit-remaining', 'x-ratelimit-remaining'].some((h) =>
        Boolean(res.headers.get(h))
      );
      if (!hasRl) {
        findings.push({
          id: 'SAAS_API_NO_RATELIMIT_HEADER',
          category: 'Headers',
          severity: 'info',
          owasp: 'A04:2021 Insecure Design',
          title: `API endpoint does not advertise rate-limit headers (${new URL(targetUrl).pathname})`,
          whyItMatters: 'Missing rate limits on SaaS/AI routes can let bots drain API credits or overwhelm your backend.',
          target: targetUrl,
          evidence: 'No RateLimit-Limit / X-RateLimit-Limit header seen',
          remediation: 'Add per-user/IP rate limiting and spend caps on API and AI endpoints.',
        });
      }
    } catch (err) {
      lines.push(`- ${targetUrl} -> ${(err as Error).message}`);
    }
  }
  return { findings, passed, summary: `Unauthenticated API Check:\n${lines.join('\n')}` };
}

const LOCAL_SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', 'out', 'vendor', 'coverage']);
const LOCAL_SCAN_EXTS = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.json', '.html', '.htm', '.vue', '.svelte', '.py', '.php']);

function scanBackendCodeFile(content: string, rel: string): SecurityFinding[] {
  const out: SecurityFinding[] = [];
  const norm = rel.replace(/\\/g, '/');

  // 1. SQL injection risk patterns (interpolated/concatenated queries or Prisma *Unsafe)
  const sqlInterp =
    /\b(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(\s*`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{/i.test(content) ||
    /\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\n'"`]{0,100}['"]\s*\+\s*(?:req\.|params\.|query\.|body\.|user|input|id\b)/i.test(content) ||
    /\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(/.test(content);
  if (sqlInterp) {
    out.push({
      id: 'SAST_SQL_INJECTION',
      category: 'Auth',
      severity: 'high',
      owasp: 'A03:2021 Injection',
      title: `Possible SQL injection pattern in ${norm}`,
      whyItMatters: 'Gluing user input straight into SQL strings lets attackers bypass login, steal all rows, or wipe your database.',
      target: rel,
      evidence: 'Dynamic string interpolation/concatenation inside SQL query or *$RawUnsafe call',
      remediation: 'Use parameterized queries (`$1`, `?`), ORM query builders, or Prisma tagged template `$queryRaw` — never concatenate user input into SQL.',
    });
  }

  // 2. Stripe webhook missing signature verification (`constructEvent`)
  const isStripeWebhook =
    /stripe/i.test(content) &&
    (/webhook/i.test(norm) || /stripe-signature|checkout\.session\.completed|invoice\.paid/i.test(content));
  if (isStripeWebhook && !/\bconstructEvent\s*\(/.test(content)) {
    out.push({
      id: 'SAST_STRIPE_WEBHOOK_NO_SIG',
      category: 'Auth',
      severity: 'critical',
      owasp: 'A08:2021 Software and Data Integrity Failures',
      title: `Stripe webhook may be missing signature verification (${norm})`,
      whyItMatters: 'Without `constructEvent`, anyone can send a fake POST saying they paid and unlock paid plans for free.',
      target: rel,
      evidence: 'Stripe webhook references found without `constructEvent(` in file',
      remediation: 'Read the raw request body and call `stripe.webhooks.constructEvent(rawBody, sig, process.env.STRIPE_WEBHOOK_SECRET)` before updating billing state.',
    });
  }

  // 3. Mutating API route missing obvious auth/session guard
  const isRouteFile =
    /(?:^|\/)(?:api|routes|controllers)\//i.test(norm) ||
    /(?:^|\/)route\.[jt]sx?$/i.test(norm) ||
    /\b(?:app|router)\.(?:post|put|patch|delete)\s*\(/i.test(content);
  const isPublicRoute = /(?:login|signin|sign-in|signup|sign-up|register|auth|webhook|health|contact|forgot|reset|verify|callback|logout)/i.test(norm);
  const hasMutatingHandler =
    /\bexport\s+(?:async\s+)?function\s+(?:POST|PUT|PATCH|DELETE)\b/.test(content) ||
    /\b(?:app|router)\.(?:post|put|patch|delete)\s*\(/i.test(content);
  const hasAuthGuard =
    /\b(?:getSession|getServerSession|requireAuth|verifyToken|jwt\.verify|getUser|currentUser|isAuthenticated|authenticate|protect|constructEvent|supabase\.auth|clerk)\b/i.test(content) ||
    /\bauth\s*\(/.test(content) ||
    /['"](?:authorization|x-api-key)['"]/i.test(content);
  if (isRouteFile && !isPublicRoute && hasMutatingHandler && !hasAuthGuard) {
    out.push({
      id: 'SAST_ROUTE_NO_AUTH',
      category: 'Auth',
      severity: 'medium',
      owasp: 'A01:2021 Broken Access Control',
      title: `Mutating API route may be missing a login/auth check (${norm})`,
      whyItMatters: 'If middleware does not guard this route, anyone can modify or delete data without signing in.',
      target: rel,
      evidence: 'POST/PUT/PATCH/DELETE handler found without common session/auth guard identifier',
      remediation: 'Verify the logged-in user and resource ownership at the top of the handler (return `401` if unauthenticated, `403` if not owner).',
    });
  }

  // 4. Unsafe shell command execution with dynamic input
  const hasCmdInjection =
    /\bexec(?:Sync)?\s*\(\s*`[^`]*\$\{/.test(content) ||
    /\bexec(?:Sync)?\s*\([^,\n]*\+\s*(?:req\.|body\.|query\.|params\.|user|input)/i.test(content);
  if (hasCmdInjection) {
    out.push({
      id: 'SAST_COMMAND_EXEC_INPUT',
      category: 'DOM',
      severity: 'high',
      owasp: 'A03:2021 Injection',
      title: `Unsafe shell command execution with dynamic input (${norm})`,
      whyItMatters: 'Passing user text into `exec(...)` can let attackers run arbitrary commands on your server (RCE).',
      target: rel,
      evidence: '`exec`/`execSync` called with string interpolation or request input',
      remediation: 'Avoid shell execution or switch to `execFile(cmd, [arg1, arg2])` with strict allowlist validation.',
    });
  }

  // 5. Path traversal risk when reading/writing files from request input
  const hasPathInput =
    /\b(?:readFile|readFileSync|writeFile|writeFileSync|unlink|unlinkSync|sendFile)\s*\([^)\n]*req\.(?:query|params|body)/i.test(content) ||
    /\bpath\.join\s*\([^)\n]*req\.(?:query|params|body)/i.test(content);
  const hasPathGuard = /\bpath\.basename\s*\(|\.startsWith\s*\(|\bpath\.resolve\s*\(/.test(content);
  if (hasPathInput && !hasPathGuard) {
    out.push({
      id: 'SAST_PATH_TRAVERSAL',
      category: 'Exposure',
      severity: 'medium',
      owasp: 'A01:2021 Broken Access Control',
      title: `Possible path traversal in file access (${norm})`,
      whyItMatters: 'Passing `req.query`/`req.params` directly into `fs`/`path.join` lets attackers try `../../.env` to read server files.',
      target: rel,
      evidence: 'Request input passed to file/path API without `path.basename` or root `startsWith` check',
      remediation: 'Sanitize filenames with `path.basename(...)` and confirm `resolved.startsWith(ALLOWED_ROOT + path.sep)` before reading or writing.',
    });
  }

  return out;
}

async function scanGitHistorySecrets(rootDir: string): Promise<{ findings: SecurityFinding[]; passed: string[] }> {
  const findings: SecurityFinding[] = [];
  const passed: string[] = [];
  if (!fs.existsSync(path.join(rootDir, '.git'))) return { findings, passed };

  const runGit = (args: string[], maxBuffer = 2 * 1024 * 1024) =>
    new Promise<string>((resolve) => {
      try {
        execFile('git', args, { cwd: rootDir, timeout: 15000, maxBuffer, windowsHide: true }, (_err, stdout) => {
          resolve(stdout || '');
        });
      } catch {
        resolve('');
      }
    });

  // Check if any real .env* file is actively tracked by Git
  const trackedRaw = await runGit(['ls-files', '--', '.env', '.env.*'], 256 * 1024);
  const trackedEnvs = trackedRaw
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter((f) => f && !/^\.env\.(?:example|sample|template)$/i.test(path.basename(f)));
  if (trackedEnvs.length > 0) {
    findings.push({
      id: 'GIT_TRACKED_ENV_FILE',
      category: 'Exposure',
      severity: 'critical',
      owasp: 'A02:2021 Cryptographic Failures',
      title: `.env file is actively tracked by Git (${trackedEnvs.join(', ')})`,
      whyItMatters: 'Even if listed in `.gitignore` later, already-tracked `.env` files keep uploading secrets on every commit.',
      target: trackedEnvs.join(', '),
      evidence: `Tracked by git ls-files: ${trackedEnvs.join(', ')}`,
      remediation: 'Run `git rm --cached <file>`, rotate every secret inside it immediately, and scrub it from history with `git filter-repo`.',
    });
  }

  // Scan recent 30 commits for secrets that were added (even if deleted in later commits!)
  const diff = await runGit(['log', '-p', '-n', '30', '--no-color', '--unified=0']);
  const addedLines = diff
    .split(/\r?\n/)
    .filter((l) => l.startsWith('+') && !l.startsWith('+++ '))
    .map((l) => l.slice(1))
    .join('\n');
  const histHits = scanTextForRedactedSecrets(addedLines, 'git-history (last 30 commits)');
  if (histHits.length > 0) {
    for (const h of histHits) {
      findings.push({
        ...h,
        id: `GIT_HISTORY_${h.id}`,
        severity: 'critical',
        title: `Secret found in Git history (may still be exposed even if deleted): ${h.title.replace(/^Possible /, '')}`,
        whyItMatters: 'Deleting a key from your latest file does NOT delete it from past Git commits — anyone cloning the repo can recover it.',
        remediation: 'Rotate/revoke this key immediately, then rewrite history with `git filter-repo` or BFG Repo-Cleaner before force-pushing.',
      });
    }
  } else {
    passed.push('No secret patterns found in last 30 Git commits');
  }

  return { findings, passed };
}

export async function scanLocalProjectFolder(rootDir: string): Promise<SecurityScanReport> {
  const findings: SecurityFinding[] = [];
  const passed: string[] = [];
  const pagesScanned: string[] = [rootDir];

  // 1. Check .gitignore protects .env files
  const gitignorePath = path.join(rootDir, '.gitignore');
  if (!fs.existsSync(gitignorePath)) {
    findings.push({
      id: 'LOCAL_MISSING_GITIGNORE',
      category: 'Exposure',
      severity: 'medium',
      owasp: 'A05:2021 Security Misconfiguration',
      title: 'Missing .gitignore file in project root',
      whyItMatters: 'Without .gitignore, it is easy to accidentally commit `.env` secrets or `node_modules` to GitHub.',
      target: rootDir,
      evidence: 'No .gitignore found',
      remediation: 'Create `.gitignore` and include `.env`, `.env.*`, `node_modules/`, and build folders.',
    });
  } else {
    const gi = fs.readFileSync(gitignorePath, 'utf-8');
    if (!/(^|\n)\s*\.env\b/m.test(gi)) {
      findings.push({
        id: 'LOCAL_GITIGNORE_NO_ENV',
        category: 'Exposure',
        severity: 'high',
        owasp: 'A02:2021 Cryptographic Failures',
        title: '.gitignore does not ignore .env files',
        whyItMatters: 'Your API keys and database passwords could be accidentally pushed to a public GitHub repo.',
        target: gitignorePath,
        evidence: 'No `.env` entry matched in .gitignore',
        remediation: 'Add `.env` and `.env.*` (plus `!.env.example` if desired) to `.gitignore`.',
      });
    } else {
      passed.push('.gitignore protects .env files');
    }
  }

  // 2. Walk up to 200 source files (<= 200 KB each), skipping deps/build dirs
  const queue: string[] = [rootDir];
  let scannedCount = 0;
  while (queue.length > 0 && scannedCount < 200) {
    const dir = queue.shift()!;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const ent of entries) {
      if (scannedCount >= 200) break;
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        if (!LOCAL_SKIP_DIRS.has(ent.name)) queue.push(full);
        continue;
      }
      if (!ent.isFile()) continue;

      const rel = path.relative(rootDir, full);
      let stat: fs.Stats;
      try {
        stat = fs.statSync(full);
      } catch {
        continue;
      }
      if (stat.size > 200 * 1024) continue;

      // Warn on non-example .env files containing real key patterns (redacted ONLY)
      if (/^\.env(?:\.(?!example|sample|template)[A-Za-z0-9_-]+)?$/i.test(ent.name)) {
        try {
          const envTxt = fs.readFileSync(full, 'utf-8');
          const hits = scanTextForRedactedSecrets(envTxt, rel);
          if (hits.length > 0) {
            findings.push({
              id: 'LOCAL_ENV_FILE_PRESENT',
              category: 'Exposure',
              severity: 'info',
              owasp: 'A02:2021 Cryptographic Failures',
              title: `Local env file "${rel}" holds ${hits.length} secret pattern(s) — ensure it is never committed`,
              whyItMatters: 'Keeping secrets in `.env` locally is normal, as long as Git ignores the file and it is never bundled into `public/` or `dist/`.',
              target: rel,
              evidence: hits.map((h) => h.evidence).join('; '),
              remediation: 'Confirm `git ls-files .env*` returns nothing and keep secrets strictly out of `public/` / `NEXT_PUBLIC_*` / `VITE_*`.',
            });
          }
        } catch {}
        continue;
      }

      const ext = path.extname(ent.name).toLowerCase();
      if (!LOCAL_SCAN_EXTS.has(ext)) continue;
      scannedCount++;
      try {
        const content = fs.readFileSync(full, 'utf-8');
        findings.push(
          ...scanJsForSaasRisks(content, rel, {
            isHtml: ext === '.html' || ext === '.htm',
            isLiveRemote: false,
          })
        );
        if (ext !== '.json' && ext !== '.html' && ext !== '.htm') {
          findings.push(...scanBackendCodeFile(content, rel));
        }
      } catch {}
    }
  }
  passed.push(`Scanned ${scannedCount} local source file(s) (zero uploads)`);

  // 2b. Scan Git tracked .env files & recent commit history for deleted-but-exposed secrets
  const gitRes = await scanGitHistorySecrets(rootDir);
  findings.push(...gitRes.findings);
  gitRes.passed.forEach((p) => passed.push(p));

  // 3. Optional local `npm audit --json --omit=dev` when package-lock.json exists
  if (fs.existsSync(path.join(rootDir, 'package-lock.json'))) {
    await new Promise<void>((resolve) => {
      // Node 20.12+/22+ (Electron 35) rejects direct execFile('npm.cmd') with EINVAL (CVE-2024-27980).
      const bin = process.platform === 'win32' ? 'cmd.exe' : 'npm';
      const args =
        process.platform === 'win32'
          ? ['/d', '/s', '/c', 'npm.cmd', 'audit', '--json', '--omit=dev']
          : ['audit', '--json', '--omit=dev'];
      try {
        execFile(
          bin,
          args,
          { cwd: rootDir, timeout: 25000, windowsHide: true, maxBuffer: 4 * 1024 * 1024 },
          (_err, stdout) => {
            try {
              const parsed = JSON.parse(stdout || '{}') as {
                metadata?: { vulnerabilities?: { critical?: number; high?: number; moderate?: number } };
              };
              const v = parsed.metadata?.vulnerabilities || {};
              const crit = v.critical || 0;
              const high = v.high || 0;
              if (crit > 0 || high > 0) {
                findings.push({
                  id: 'LOCAL_NPM_AUDIT_VULNS',
                  category: 'Supply Chain',
                  severity: crit > 0 ? 'high' : 'medium',
                  owasp: 'A06:2021 Vulnerable and Outdated Components',
                  title: `npm audit found ${crit} critical and ${high} high dependency issue(s)`,
                  whyItMatters: 'Known vulnerabilities in production npm packages can be targeted automatically once your app is public.',
                  target: path.join(rootDir, 'package-lock.json'),
                  evidence: `critical=${crit}, high=${high}, moderate=${v.moderate || 0}`,
                  remediation: 'Run `npm audit` in your project folder and apply safe upgrades with `npm audit fix` (review breaking changes before `--force`).',
                });
              } else {
                passed.push('npm audit (--omit=dev) reported 0 critical/high vulnerabilities');
              }
            } catch {
              // Skip gracefully if offline or npm unavailable
            }
            resolve();
          }
        );
      } catch {
        resolve();
      }
    });
  }

  // Deduplicate & sort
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
  const { score, grade } = scoreReport(deduped);
  return {
    url: `local:${path.basename(rootDir)}`,
    scannedAt: new Date().toISOString(),
    pagesScanned,
    score,
    grade,
    findings: deduped,
    passedChecks: passed,
  };
}
