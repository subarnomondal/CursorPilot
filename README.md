<div align="center">
  <img src="assets/logo-animated.svg" alt="CursorPilot Logo" width="96" height="96" />
  <h1>CursorPilot</h1>
  <p><strong>Autonomous AI Chromium Browser, QA &amp; Defensive Security Workbench</strong></p>

  <p>
    <img src="https://img.shields.io/badge/Version-v1.S.3-0ea5e9?style=flat-square" alt="Version v1.S.3" />
    <img src="https://img.shields.io/badge/Electron-35-0ea5e9?style=flat-square&logo=electron&logoColor=white" alt="Electron" />
    <img src="https://img.shields.io/badge/TypeScript-5.7-3178c6?style=flat-square&logo=typescript&logoColor=white" alt="TypeScript" />
    <img src="https://img.shields.io/badge/CDP-No%20Screenshots-18181f?style=flat-square" alt="CDP" />
    <img src="https://img.shields.io/badge/MCP-Ready-22c55e?style=flat-square" alt="MCP" />
  </p>

  <p>Built by <a href="https://subarno-portfolio.vercel.app"><strong>Subarno &quot;Rivu&quot; Mondal</strong></a> (<code>Hiyoku016</code>) &#183; B.Tech CSE (AI/ML), IEM Kolkata &#183; <a href="https://github.com/subarnomondal">GitHub</a></p>
</div>

---

## Demo

<video src="assets/demo.mp4" controls width="100%"></video>

[Watch Demo Video](assets/demo.mp4)

---

## Why CursorPilot?

CursorPilot pairs a **live Chromium browser** with a **resizable AI Copilot sidebar** and a **visible AI cursor** (`850ms` smooth easing + click ripple) so you can watch every step in real time—or run full QA & defensive security audits with one click.

- **Zero Screenshots Needed:** Inspects the live DOM via Chrome DevTools Protocol (`webContents.debugger`) — including **open Shadow DOM**, **same-origin `<iframe>`s**, **`elementFromPoint` occlusion detection** (spots popups/cookie banners covering buttons), `back` / `select` / `press_key` actions, SPA DOM settling, `localhost` support, and `A → B → A → B` loop detection.
- **Parallel Multi-Tab & Cross-Tab Tasks:** Run independent AI tasks in **2+ tabs simultaneously** (each with its own chat, Website link, Stop button, and live pulsing indicator dot). Agents can also open a second tab, save fetched data with **`save_note`**, close the tab, and apply the notes back in Tab 1.
- **Offline Voice Control (Bundled Whisper — No API Key Needed):** Inline SVG mic button beside **Run** ships with offline **`whisper.cpp` (`ggml-base-q5_1.bin`, multilingual)** right inside the installer `.exe` — 100% local, zero API key, zero internet required. Automatically skips loopback devices (e.g., `Stereo Mix`), normalizes spoken URLs, and supports optional auto-run & offline `speechSynthesis` voice replies.
- **Developer / Tester Mode & 18+ Terms:** Installer lets users pick **Regular User** or **Developer / Tester** (hiding **Security Audit**, `/security`, `/bounty`, `/mcp`, and AI security tools for non-developers; toggle anytime in **Settings → General**) and includes an **18+ age confirmation** and updated Terms of Use (`installer-license.txt`).
- **6 Cloud Providers + Local LLM:** Supports OpenRouter, Groq, NVIDIA NIM, Google Gemini, Cerebras, Mistral, and **Local LLMs (Ollama / LM Studio)** — with same-key `/models` discovery on `429`, automatic failover to other saved providers, `Retry-After`-aware countdowns, compressed history tokens, duplicate-`goto` skipping, tagged multi-key rotation, and OS `safeStorage` encryption preserved across updates and uninstalls.
- **Clean Session Reset:** **Clear Chat** / `/clear` also clears the attached Website link and Site Lock, stale links are no longer restored across restarts, and bare domains in prompts (like `youtube.com`) cleanly override old unlocked links.
- **Always-On Error Logger:** Captures console errors, JS exceptions, `4xx`/`5xx` network failures, CSP violations, and slow/large resources to `userData/logs/<date>.jsonl`, with plain-English labeling and XSS-safe HTML/Markdown/JSON exports.
- **Update Checker:** Checks GitHub Releases on launch and notifies older versions (supports both numeric semver and custom tags for future releases).

---

## Supported AI Providers

| Provider | Default Model | Get Free Key |
| :--- | :--- | :--- |
| **OpenRouter** | `google/gemma-4-31b-it:free` | [openrouter.ai/keys](https://openrouter.ai/keys) |
| **Groq** | `llama-3.1-8b-instant` | [console.groq.com/keys](https://console.groq.com/keys) |
| **NVIDIA NIM** | `meta/llama-3.3-70b-instruct` | [build.nvidia.com](https://build.nvidia.com/) |
| **Google Gemini** | `gemini-2.0-flash` | [aistudio.google.com/apikey](https://aistudio.google.com/apikey) |
| **Cerebras** | `llama-3.3-70b` | [cloud.cerebras.ai](https://cloud.cerebras.ai/) |
| **Mistral** | `mistral-small-latest` | [console.mistral.ai/api-keys](https://console.mistral.ai/api-keys) |
| **Local LLM** | `llama3.2` (Ollama / LM Studio) | `http://localhost:11434/v1/chat/completions` |

---

## `/` Slash Commands

Type `/` in the chat box to open the command palette (`Tab` or click to autocomplete):

| Command | Action |
| :--- | :--- |
| `/chat <question>` | Chat directly with your active AI model (no browser automation) |
| `/error [question]` | Analyze recent browser & network error logs and suggest fixes |
| `/test [notes]` | Crawl same-domain pages and run QA checks (`links`, `images`, `a11y`, `perf`, `responsive`) |
| `/security [notes]` | *(Dev / Tester Mode)* One-click passive Security Audit (CSP, HSTS, COOP/COEP, TLS, CORS, cookies, auth, DOM/SRI, secret & DB URI redaction, JWT metadata, SPA-aware exposed paths, outdated JS, `0–100` score & `A–F` grade, Markdown/HTML/SARIF v2.1.0 export) |
| `/saas [/api/path...]` | *(Dev / Tester Mode)* Passive SaaS & exposed-string scan (AI/Stripe/cloud keys, `NEXT_PUBLIC_`/`VITE_` leaks, high-entropy unknown secrets, stack traces, Supabase/Firebase reminders) plus optional cookie-less `GET` check on your `/api/*` routes |
| `/scan-local` | *(Dev / Tester Mode)* Read-only local pre-launch scan of a project folder (`.gitignore`, Git-tracked `.env` & last-30-commit secret history, SQLi/Stripe-webhook/auth-route/`exec`/path-traversal SAST, hardcoded keys, `npm audit --omit=dev` — zero uploads) |
| `/bounty [notes]` | *(Dev / Tester Mode)* Run non-destructive authorized Bug Bounty report workflow |
| `/open <url>` | Navigate the active tab to `<url>` (supports `localhost`) |
| `/tab [url]` | Open a new browser tab |
| `/inspect` | Open Chrome DevTools |
| `/mcp [headers\|paths\|logs] [url]` | *(Dev / Tester Mode)* Run local MCP tools directly in chat |
| `/clear` | Clear chat messages |
| `/help` | List all slash commands |

---

## Quick Start

```bash
npm install
npm run dev
```

On first launch, open **Settings → API Keys**, pick a provider, and add one or more API keys.

### Windows Installer & SmartScreen Notice

Download **`CursorPilot.Setup.v1.S.1.exe`** from the [latest GitHub Release](https://github.com/subarnomondal/CursorPilot/releases/latest). Because CursorPilot is an unsigned, free open-source build, Windows SmartScreen may show **"Unknown publisher"** — click **More info → Run anyway** to install.

Verify your download (`v1.S.1` / `v1.0.2`, SHA-256):

```text
6B60F33F2908E6BA4C169E4C7A5CC09C7244686B72D4C82637B0F0C1B06E5CFE
```

```powershell
Get-FileHash ".\CursorPilot.Setup.v1.S.1.exe" -Algorithm SHA256
```

---

## FAQ

**What tasks can CursorPilot do?**
- **Everyday browsing:** Open sites, search YouTube/Google, read articles, summarize live pages, fill forms, pick dropdown options, press keyboard keys, and navigate back/forward with a visible AI cursor.
- **Multi-tab workflows:** Run different tasks in 2+ tabs at the same time — or ask it to open another website in a second tab, save info (`save_note`), close it, and paste/apply that info back in Tab 1.
- **Website QA & debugging:** Crawl pages on your site or `localhost`, catch console/JS/`4xx`/`5xx` errors, check broken links/images, accessibility, performance, and responsive layouts, then export reports (JSON / Markdown / HTML).
- **Authorized security testing *(Developer / Tester Mode)*:** Check security headers, cookies, auth posture, CORS, DOM risks, and exposed paths, or generate a non-destructive bug bounty report (`/bounty`).
- **Voice commands & direct chat:** Click the mic icon to speak commands offline, or use `/chat` and `/error` to talk directly without browser automation.

**Does it cost money or need a paid API key?**
No. CursorPilot is free and works with free-tier keys from OpenRouter, Groq, NVIDIA NIM, Google Gemini, Cerebras, or Mistral — or **no API key at all** using a local model (Ollama / LM Studio).

**Does voice control need an API key or internet?**
No. Offline **`whisper.cpp` (`ggml-base-q5_1.bin`)** is bundled right inside the Windows installer, so voice commands work locally with zero keys and zero audio uploads.

**Why did Windows show "Unknown publisher" when I downloaded the `.exe`?**
Because CursorPilot is an unsigned free open-source build. Click **More info → Run anyway** (you can verify the SHA-256 hash above).

**Will updating or uninstalling delete my saved API keys?**
No. Keys stay encrypted locally in `%APPDATA%\CursorPilot` via OS `safeStorage` and remain intact unless you delete that folder manually.

**What happened to Security Audit / `/security` / `/bounty`?**
They are hidden by default for regular users. Pick **Developer / Tester** during installation or enable **Developer / Tester Mode** anytime in **Settings → General**.

**What can CursorPilot *not* do?**
It does not solve CAPTCHAs, read cross-origin `iframe`s, or click visual-only `<canvas>` UIs — and it always asks before sensitive actions (passwords, payments, account deletion).

---

## Packaging & MCP Server

- **Windows One-Click Installer:** Double-click `deploy.bat` (cleans old builds, embeds `assets/icon.ico`, outputs `dist\CursorPilot Setup v1.S.3.exe`).
- **CLI Build:** `npm run package`
- **Stdio MCP Server:** `npm run mcp` (exposes `inspect_security_headers`, `check_csp_deep`, `check_tls_certificate`, `check_cors_reflection`, `scan_saas_bundle`, `check_exposed_paths`, `read_recent_logs`).

---

> **Safety:** Only test websites you own or have explicit permission to test. CursorPilot prompts for confirmation before sensitive actions (passwords, payments, form submissions, or destructive actions).

## License

CursorPilot is licensed under the **[MIT License](LICENSE)**.

---

<p align="center">
  Built by <a href="https://subarno-portfolio.vercel.app"><strong>Subarno "Rivu" Mondal</strong></a> (<code>Hiyoku016</code>) · <a href="https://github.com/subarnomondal">github.com/subarnomondal</a>
</p>
