# CursorPilot — Complete Feature Guide (`v1.S.3` / `1.0.4`)

**CursorPilot** is an AI-powered Chromium desktop browser with a visible AI cursor, offline voice control, parallel multi-tab automation, website QA testing, and strictly passive defensive security auditing — built by **Subarno Mondal (RIVU)**.

- **GitHub:** https://github.com/subarnomondal/CursorPilot
- **Portfolio:** https://subarno-portfolio.vercel.app
- **Tech Stack:** Electron 35 · TypeScript 5.7 · Chrome DevTools Protocol (CDP) · Bundled `whisper.cpp` · Zero runtime npm dependencies
- **License:** [MIT License](LICENSE) (installer adds 18+ & authorized-use terms in [installer-license.txt](installer-license.txt))

---

## 1. Autonomous Browser Engine (No Screenshots)
- **Live DOM control via CDP (`webContents.debugger`):** No screenshot tokens or slow vision calls.
- **Deep element discovery:** Inspects normal DOM, **open Shadow DOM**, and **same-origin `<iframe>`s** via in-memory `window.__cpEls` tracking.
- **Occlusion awareness:** Uses `elementFromPoint` to detect popups, modals, or cookie banners blocking buttons before clicking.
- **Visible AI cursor:** Smooth easing animation (`850ms`) with click ripple and action label so you can watch every step live.
- **Supported browser actions:** `goto`, `back`, `click`, `type` (optional Enter submit), `select` (dropdowns), `press_key` (`Escape`, `Enter`, `Space`, `ArrowDown`, etc.), `scroll`, `wait`, `done`.
- **Reliability guards:** SPA DOM-settle waiting, duplicate-`goto` skipping, compressed step history (`220` chars older / `1,800` chars latest), and `A → B → A → B` ping-pong loop detection.
- **Site Lock:** Toggle **Stay on this website** to keep the AI locked to one domain (and its subdomains). Supports `localhost` and live `http://` / `https://` sites.
- **Sensitive-action prompts:** Asks your permission before interacting with sensitive fields (passwords, payments, destructive actions) or running beyond `Max Steps`.

---

## 2. Parallel Multi-Tab & Cross-Tab Tasks
- **Run 2+ tabs at once:** Each tab has its own independent agent runner, chat pane, Website link, Site Lock toggle, **Stop** button, and pulsing cyan indicator dot while running.
- **Cross-tab workflow:** Agents can open a second tab (`new_tab`), fetch info, store it in a shared scratchpad (`save_note`), switch (`switch_tab`), close it (`close_tab`), and apply those notes back in Tab 1.
- **Background execution:** `backgroundThrottling: false` keeps background tab tasks moving, with desktop notifications when a background task finishes.

---

## 3. Offline Voice Control (Bundled Whisper)
- **100% local & free:** Ships bundled **`whisper.cpp` (`ggml-base-q5_1.bin`, multilingual)** right inside the Windows installer — **no API key and no internet needed**.
- **Mic smart-selection:** Automatically skips loopback devices (e.g., `Stereo Mix`, `What U Hear`) when a real microphone is present.
- **Spoken URL cleanup:** Normalizes phrases like `"youtube dot com"` → `youtube.com` and strips silence markers (`[BLANK_AUDIO]`, `[MUSIC]`).
- **Privacy:** Temporary WAV files are deleted immediately after transcription.
- **Optional extras:** Toggle **Auto-run voice commands** and **Speak final answers aloud** (offline `speechSynthesis`) in **Settings → General**.

---

## 4. AI Providers & Automatic Failover
All **7 options** work for free (API keys are encrypted locally via OS `safeStorage` DPAPI and preserved across updates/uninstalls):

| Provider | Default Model | Get Key |
| :--- | :--- | :--- |
| **OpenRouter** | `google/gemma-4-31b-it:free` *(auto-discovers other `:free` models)* | https://openrouter.ai/keys |
| **Groq** | `llama-3.1-8b-instant` *(fast; lower free-tier TPM limit)* | https://console.groq.com/keys |
| **Google Gemini** | `gemini-2.0-flash` *(large context window)* | https://aistudio.google.com/apikey |
| **NVIDIA NIM** | `meta/llama-3.3-70b-instruct` | https://build.nvidia.com/ |
| **Cerebras** | `llama-3.3-70b` | https://cloud.cerebras.ai/ |
| **Mistral** | `mistral-small-latest` | https://console.mistral.ai/api-keys |
| **Local LLM** | `llama3.2` *(Ollama / LM Studio — unlimited, no key)* | `http://localhost:11434/v1/chat/completions` |

- **Tagged multi-key rotation:** Add multiple keys per provider (e.g., `Work`, `Personal`).
- **Smart recovery:** Auto-discovers live `/models` on `429`, retries with `Retry-After` countdowns (`5–45s`), and fails over across models/keys/providers on `429`, `413` (request too large), `404`, and `400` without overwriting your primary model selection.
- **Compact AI summaries:** `AI Summary & Fixes` sends a compact bullet summary (top 12 findings, max `3,200` chars) and skips duplicate logs to stay within free-tier token limits.

---

## 5. Privacy, Zero-Leak Profile & UI
- **Settings → Profile:** Optional name, email, phone, and form-filling notes encrypted locally with OS `safeStorage` — never sent to the developer.
- **Zero-leak placeholder mode:** *Off by default.* When enabled, the AI sees only placeholders (`{{USER_NAME}}`, `{{USER_EMAIL}}`, `{{USER_PHONE}}`, `{{USER_NOTES}}`); real values are substituted strictly on your PC when typing into forms, and echoed values are masked before prompts leave your machine.
- **First-launch Welcome popup:** Quick intro + optional personalization (respects "Don't show again").
- **Clean session reset:** **Clear** / `/clear` resets chat, attached Website link, and Site Lock cleanly.
- **Resizable Obsidian Telemetry UI:** Drag the divider (double-click to reset) down to `280px` sidebar width, plus built-in update checker supporting both numeric semver and custom release tags.

---

## 6. Website QA Testing & Always-On Error Logger
- **Always-on CDP logger:** Captures console errors/warnings, uncaught JS exceptions, `4xx`/`5xx` network failures, CSP violations, and browser notices into `%APPDATA%\CursorPilot\logs\<YYYY-MM-DD>.jsonl`.
- **Errors tab:** Search bar, severity filter (`All`, `Errors`, `Warnings`, `Info`), per-site grouping, click-to-expand details, **Clear Logs**, **Copy**, and exports: **JSON**, **Markdown**, **HTML** (XSS-escaped), and **SARIF** *(Dev/Tester Mode)*.
- **One-click `Test Site` QA crawl:** Runs `get_errors`, `check_links`, `check_images`, `check_forms`, `check_performance`, `check_accessibility`, and `check_responsive` across same-origin pages and produces a plain-English report.

---

## 7. Defensive Security Audit Suite *(Developer / Tester Mode Only)*
Hidden by default for regular users. Enable via the installer role selector or **Settings → General → Developer / Tester Mode**. Strictly enforced in **renderer UI, main-process IPC (`requireDeveloperMode()`), and agent loop**, with a **one-time per-origin authorization prompt** for non-`localhost` sites.

All checks are **passive, read-only, non-destructive, and redact matched secrets/tokens** (`sk_l****`, `postgres://****`, `AKIA****`).

### A. Live Website Audit (`Security Audit`, `/security`, `/saas`, `/bounty`)
Works on **any website** (portfolio, client site, e-commerce, landing page, SaaS, or `localhost`) — does **not** touch local files:
- **Scan limits:** Default **`8` pages** (max `10`), up to **`12` same-origin JS bundles per page** (`1 MB` each), **`250 KB`** HTML snapshot.
- **Headers & Deep CSP:** Missing CSP, `'unsafe-inline'`, `'unsafe-eval'`, wildcard/`data:` scripts, missing `object-src 'none'`, HSTS strength, clickjacking (`frame-ancestors` suppresses missing `X-Frame-Options` false positive), `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, COOP/COEP/CORP, `Cache-Control: no-store` on password pages, server banner exposure, HTTP→HTTPS redirect check.
- **TLS & CORS:** Certificate trust, expiry (`<30d` / expired), issuer, deprecated TLS 1.0/1.1, non-HTTPS warning, and safe CORS origin-reflection + `Allow-Credentials` check.
- **Cookies & Auth Posture:** Missing `HttpOnly`/`Secure`/`SameSite`, `__Host-`/`__Secure-` prefix rules, HTTP password forms, POST forms without CSRF fields, cross-origin form targets, auth keys in WebStorage, redirect query parameters.
- **DOM, Supply Chain & Frontend Hygiene:** Mixed content, unsafe `target="_blank"`, inline event handlers, missing SRI on CDN assets, unsandboxed third-party iframes, exposed `.js.map` source maps, outdated libraries (`jQuery`, `AngularJS`, `Lodash`, `Bootstrap`, `Moment`), `postMessage` missing `.origin`, risky JS sinks (`dangerouslySetInnerHTML`, `eval`, `new Function`).
- **SPA-Aware Exposed Paths:** `/.env`, `/.env.local`, `/.env.production`, `/.git/HEAD`, `/.DS_Store`, `/server-status`, `/package.json`, `/config.json`, `/env.js`, `/actuator/env`, `/phpinfo.php`, `/openapi.json`, `/swagger.json`, `/crossdomain.xml`, plus standard `robots.txt`, `sitemap.xml`, `security.txt`. Ignores `200 text/html` SPA fallbacks and verifies a 256-byte range signature without logging file contents.
- **Expert Exposed-String & Secret Detection (strictly redacted):**
  - DB connection strings (`postgres://`, `postgresql://`, `mongodb+srv://`, `mysql://`, `redis://`).
  - Cloud/AI/payment keys (`AKIA`/`ASIA`, `AIza`, `gh*`/`github_pat_`, `glpat-`, `sk_live_`/`rk_live_`/`whsec_`, `sk-ant-`, `sk-proj-`, `sk-or-v1-`, `gsk_`, `sbp_`, `npm_`, `SG.`, `xox*-`, `hf_`, `re_`, `sk-*`, PEM private key blocks).
  - Misnamed public env vars (`NEXT_PUBLIC_*`, `VITE_*`, `REACT_APP_*` with `SECRET`/`PRIVATE`/`SERVICE_ROLE`/`PASSWORD`/`DATABASE_URL` — variable name only).
  - Generic high-entropy unknown secret assignments (length `>= 24`, Shannon entropy `>= 3.8`, placeholders skipped).
  - Local JWT metadata decode (`alg: "none"`, `role: "service_role"`, missing `exp`, TTL `> 30d` — raw tokens never leave the tab).
  - Supabase RLS & Firebase Security Rules reminders, Next.js `__NEXT_DATA__` secret-key names & redacted secrets, leftover `localhost` URLs on live sites, leaked stack traces/SQL errors, HTML comment markers (text never logged).
- **Optional cookie-less `/api/*` check (`/saas /api/me /api/billing`):** Sends one read-only, credential-less `GET` per user-listed same-origin path (max `5`, body never logged) to flag `200 JSON` responses missing auth challenges, missing `Cache-Control: no-store`, or missing `RateLimit-*` headers.
- **Output:** Interactive `A–F` (`0–100`, capped once per unique finding ID) card in chat with plain-English `whyItMatters`, OWASP tag, copy-paste remediation snippets, honest coverage disclaimer, **AI Summary & Fixes** (1 LLM call), **Export MD**, **Export HTML** (XSS-escaped), and **Export SARIF v2.1.0**.
- **`/bounty`:** Runs the deterministic passive scan first, then makes 1 LLM call to format a responsible-disclosure Bug Bounty report.

### B. Local Pre-Launch Folder Scan (`Scan Folder` / `/scan-local`)
Optional **100% local, read-only** check on your **source code folder** (never `.exe` or `.apk`, never edits/deletes/uploads code; `npm audit` sends only dependency names/versions if `package-lock.json` exists):
- **Limits:** Up to `200` source files (`<= 200 KB` each, skipping `node_modules`, `.git`, `dist`, `build`, `.next`, `out`, `vendor`, `coverage`) + last `30` Git commits.
- **Checks:** `.gitignore` protecting `.env*`, Git-tracked `.env` files, deleted secrets stuck in Git history, local `.env*` secret pattern warnings (redacted), all secret/JWT/sink checks above, **`npm audit --json --omit=dev`** (Windows `cmd.exe /d /s /c npm.cmd` safe), plus **5 backend SAST checks**:
  1. SQL injection patterns (interpolated/concatenated SQL or Prisma `$queryRawUnsafe`/`$executeRawUnsafe`).
  2. Stripe webhooks missing `constructEvent(...)` signature verification.
  3. Mutating `POST`/`PUT`/`PATCH`/`DELETE` API routes missing obvious auth/session guards.
  4. Unsafe `exec` / `execSync` shell calls with dynamic/request input.
  5. File/path calls taking `req.query`/`req.params`/`req.body` without `path.basename` / root prefix checks.

---

## 8. Slash Commands
Type `/` in the chat input to open the autocomplete palette:

| Command | Mode | Description |
| :--- | :--- | :--- |
| `/chat <question>` | All | Chat directly with your active AI model (no browser automation) |
| `/error [question]` | All | Analyze recent browser/network error logs and suggest fixes |
| `/test [notes]` | All | Crawl same-domain pages and run QA checks |
| `/open <url>` | All | Open a URL in the active tab |
| `/tab [url]` | All | Open a new browser tab |
| `/inspect` | All | Open Chrome DevTools |
| `/clear` | All | Clear chat, attached URL, and Site Lock |
| `/faq` | All | Show built-in capabilities & FAQ reply (no LLM call) |
| `/help` | All | List available slash commands |
| `/security [notes]` | Dev/Tester | One-click passive live website Security Audit |
| `/saas [/api/path...]` | Dev/Tester | Passive website/SaaS leak audit + optional cookie-less `/api/*` `GET` checks |
| `/scan-local` | Dev/Tester | Read-only local source-folder pre-launch security scan |
| `/bounty [notes]` | Dev/Tester | Passive scan + 1-call responsible-disclosure Bug Bounty report |
| `/mcp [headers\|paths\|logs] [url]` | Dev/Tester | Run local MCP-style checks directly in chat |

---

## 9. Stdio MCP Server (`npm run mcp`)
Shares the exact pure-Node check engine (`src/agent/securityChecks.ts`) with zero duplicated logic:

| MCP Tool | Purpose |
| :--- | :--- |
| `inspect_security_headers` | Deep CSP, HSTS, COOP/COEP/CORP, clickjacking, and header analysis |
| `check_csp_deep` | Detailed CSP strength audit |
| `check_tls_certificate` | TLS protocol, certificate trust, issuer, and expiry check |
| `check_cors_reflection` | Safe arbitrary `Origin` reflection & credentials check |
| `scan_saas_bundle` | Passive HTML + up to `12` same-origin JS bundles (`1 MB` each) leak/JWT/sink scan |
| `check_exposed_paths` | SPA-aware sensitive/config file check (no secret contents logged) |
| `read_recent_logs` | Read recent CursorPilot `.jsonl` logs from disk |

---

## 10. Honest Limitations
- **Browser automation:** Does not solve CAPTCHAs, read cross-origin `<iframe>`s, or click purely visual `<canvas>` UIs.
- **Security auditing is a first-line checker, not a human pentest:** It does not launch active exploit payloads (SQLi/XSS/SSRF/RCE), test business-logic / multi-user IDOR bugs (e.g., User A viewing User B's invoice), or inspect private cloud/database dashboards (Supabase RLS, Firebase Rules, IAM).
- **Unsigned installer:** Windows SmartScreen may show *"Unknown publisher"* — users click **More info → Run anyway** (verify release SHA-256 checksums).
- **Scan caps:** Live scans check up to `8` default pages (`10` max) and `12` JS bundles/page (`1 MB` each); local folder scans check up to `200` files (`<= 200 KB`) and `30` Git commits.
