<div align="center">
  <img src="assets/icon.png" alt="CursorPilot Logo" width="96" height="96" />
  <h1>CursorPilot</h1>
  <p><strong>Autonomous AI Chromium Browser, QA &amp; Defensive Security Workbench</strong></p>

  <p>
    <img src="https://img.shields.io/badge/Electron-35-0ea5e9?style=flat-square&logo=electron&logoColor=white" alt="Electron" />
    <img src="https://img.shields.io/badge/TypeScript-5.7-3178c6?style=flat-square&logo=typescript&logoColor=white" alt="TypeScript" />
    <img src="https://img.shields.io/badge/CDP-No%20Screenshots-18181f?style=flat-square" alt="CDP" />
    <img src="https://img.shields.io/badge/MCP-Ready-22c55e?style=flat-square" alt="MCP" />
  </p>
</div>

---

## Demo

<!-- Drag & drop your screen recording (.mp4 or .gif) into README.md on GitHub to embed it here -->
![CursorPilot Demo](assets/demo.gif)

---

## Why CursorPilot?

CursorPilot pairs a **live Chromium browser** with a **resizable AI Copilot sidebar** and a **visible AI cursor** (`600ms` smooth easing + click ripple) so you can watch every step in real time—or run full QA & defensive security audits with one click.

- **Zero Screenshots Needed:** Inspects the live DOM & accessibility tree via Chrome DevTools Protocol (`webContents.debugger`).
- **Multi-Tab Background Playback:** Keep YouTube or a dashboard open in Tab 1 while the AI researches or audits Tab 2.
- **6 Cloud Providers + Local LLM:** Supports OpenRouter, Groq, NVIDIA NIM, Google Gemini, Cerebras, Mistral, and **Local LLMs (Ollama / LM Studio)**—with per-provider fallback models, tagged multi-key rotation on `429`, and OS `safeStorage` encryption.
- **Always-On Error Logger:** Captures console errors, JS exceptions, `4xx`/`5xx` network failures, CSP violations, and slow/large resources to `userData/logs/<date>.jsonl`.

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
| `/security [notes]` | Run 7-stage Automated Vulnerability Assessment (`check_tech_stack`, `headers`, `cookies`, `auth`, `DOM`, `exposed paths`, CVSS & remediation) |
| `/open <url>` | Navigate the active tab to `<url>` |
| `/tab [url]` | Open a new browser tab |
| `/inspect` | Open Chrome DevTools |
| `/mcp [headers\|paths\|logs] [url]` | Run local MCP tools directly in chat |
| `/clear` | Clear chat messages |
| `/help` | List all slash commands |

---

## Quick Start

```bash
npm install
npm run dev
```

On first launch, open **Settings → API Keys**, pick a provider, and add one or more API keys.

---

## Packaging & MCP Server

- **Windows One-Click Installer:** Double-click `deploy.bat` (cleans old builds, embeds `assets/icon.ico`, outputs `dist\CursorPilot Setup 1.0.1.exe`).
- **CLI Build:** `npm run package`
- **Stdio MCP Server:** `npm run mcp` (exposes `inspect_security_headers`, `check_exposed_paths`, `read_recent_logs`).

---

> **Safety:** Only test websites you own or have explicit permission to test. CursorPilot prompts for confirmation before sensitive actions (passwords, payments, form submissions, or destructive actions).
