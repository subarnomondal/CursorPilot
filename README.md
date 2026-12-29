<div align="center">
  <img src="assets/logo-animated.svg" alt="CursorPilot Logo" width="96" height="96" />
  <h1>CursorPilot</h1>
  <p><strong>Autonomous AI Chromium Browser, QA &amp; Defensive Security Workbench</strong></p>

  <p>
    <img src="https://img.shields.io/badge/Version-v1.S.1-0ea5e9?style=flat-square" alt="Version v1.S.1" />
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

CursorPilot pairs a **live Chromium browser** with a **resizable AI Copilot sidebar** and a **visible AI cursor** (`600ms` smooth easing + click ripple) so you can watch every step in real time—or run full QA & defensive security audits with one click.

- **Zero Screenshots Needed:** Inspects the live DOM & accessibility tree via Chrome DevTools Protocol (`webContents.debugger`) — with `localhost` support, smart element labels/states, inner scroll-container handling, repeating-action detection, and open-tab awareness.
- **Offline Voice Control (Bundled Whisper — No API Key Needed):** Inline SVG mic button beside **Run** ships with offline **`whisper.cpp` (`ggml-base-q5_1.bin`, multilingual)** right inside the installer `.exe` — 100% local, zero API key, zero internet required. Automatically skips loopback devices (e.g., `Stereo Mix`), normalizes spoken URLs, and supports optional auto-run & offline `speechSynthesis` voice replies.
- **Developer / Tester Mode:** Installer asks **"Are you a developer or tester?"** and hides **Security Audit**, `/security`, `/bounty`, `/mcp`, and AI security tools for regular users (toggle anytime in **Settings → General**).
- **Multi-Tab Background Playback:** Keep YouTube or a dashboard open in Tab 1 while the AI researches or audits Tab 2.
- **6 Cloud Providers + Local LLM:** Supports OpenRouter, Groq, NVIDIA NIM, Google Gemini, Cerebras, Mistral, and **Local LLMs (Ollama / LM Studio)**—with per-provider fallback models, tagged multi-key rotation on `429`, and OS `safeStorage` encryption preserved across updates and uninstalls.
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
| `/security [notes]` | *(Dev / Tester Mode)* Run 7-stage Automated Vulnerability Assessment (`check_tech_stack`, `headers`, `cookies`, `auth`, `DOM`, `exposed paths`, CVSS & remediation) |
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

## Packaging & MCP Server

- **Windows One-Click Installer:** Double-click `deploy.bat` (cleans old builds, embeds `assets/icon.ico`, outputs `dist\CursorPilot Setup v1.S.1.exe`).
- **CLI Build:** `npm run package`
- **Stdio MCP Server:** `npm run mcp` (exposes `inspect_security_headers`, `check_exposed_paths`, `read_recent_logs`).

---

> **Safety:** Only test websites you own or have explicit permission to test. CursorPilot prompts for confirmation before sensitive actions (passwords, payments, form submissions, or destructive actions).

---

<p align="center">
  Built by <a href="https://subarno-portfolio.vercel.app"><strong>Subarno "Rivu" Mondal</strong></a> (<code>Hiyoku016</code>) · <a href="https://github.com/subarnomondal">github.com/subarnomondal</a>
</p>
