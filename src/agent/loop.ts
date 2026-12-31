import { WebContents } from 'electron';
import { AppSettings, ProviderId } from '../main/settings';
import {
  getElementCenter,
  moveCursorAndClick,
  navigateTo,
  observePage,
  pressKey,
  scrollPage,
  selectOption,
  typeText,
  waitForDomSettle,
  waitForLoad,
  waitIfLoading,
} from './cdp';
import { ErrorLogger } from './errorLogger';
import {
  checkAccessibility,
  checkForms,
  checkImages,
  checkLinks,
  checkPerformance,
  checkResponsive,
} from './testingTools';
import {
  checkAuthPosture,
  checkCookies,
  checkCors,
  checkDomSecurity,
  checkExposedPaths,
  checkSaasPosture,
  checkSecurityHeaders,
  checkTechStack,
  checkTls,
  inspectDevTools,
} from './securityTools';

export type AgentAction =
  | { action: 'goto'; url: string }
  | { action: 'back' }
  | { action: 'new_tab'; url: string }
  | { action: 'switch_tab'; index: number }
  | { action: 'close_tab'; index?: number }
  | { action: 'save_note'; text: string }
  | { action: 'click'; id: number }
  | { action: 'type'; id: number; text: string; submit: boolean }
  | { action: 'select'; id: number; value: string }
  | { action: 'press_key'; key: string }
  | { action: 'scroll'; direction: 'up' | 'down' }
  | { action: 'wait' }
  | { action: 'done'; answer: string }
  | { action: 'get_errors' }
  | { action: 'check_links' }
  | { action: 'check_images' }
  | { action: 'check_forms' }
  | { action: 'check_performance' }
  | { action: 'check_accessibility' }
  | { action: 'check_responsive'; widths?: number[] }
  | { action: 'check_security_headers' }
  | { action: 'check_tls' }
  | { action: 'check_cors' }
  | { action: 'check_supply_chain' }
  | { action: 'check_saas_posture' }
  | { action: 'check_cookies' }
  | { action: 'check_auth' }
  | { action: 'inspect_devtools' }
  | { action: 'check_dom_security' }
  | { action: 'check_exposed_paths' }
  | { action: 'check_tech_stack' }
  | { action: 'report'; summary: string };

export interface AgentCallbacks {
  onStep: (text: string) => void;
  onDone: (answer: string) => void;
  onError: (message: string) => void;
  confirmSensitive: (description: string) => Promise<boolean>;
  getTabs?: () => Array<{ index: number; title: string; active: boolean }>;
  onNewTab?: (url: string) => Promise<void>;
  onSwitchTab?: (index: number) => void;
  onCloseTab?: (index?: number) => void;
}

const BASE_SYSTEM_PROMPT = `You are CursorPilot, a fast web automation agent.
Reply ONLY with one compact JSON object (no markdown, no prose):
{"action":"goto","url":"https://..."}
{"action":"back"}
{"action":"new_tab","url":"https://..."}
{"action":"switch_tab","index":1}
{"action":"close_tab","index":2}
{"action":"save_note","text":"fetched info"}
{"action":"click","id":N}
{"action":"type","id":N,"text":"...","submit":true}
{"action":"select","id":N,"value":"option"}
{"action":"press_key","key":"Escape"}
{"action":"scroll","direction":"down"}
{"action":"wait"}
{"action":"done","answer":"..."}

Rules:
- Never repeat completed steps. Never revisit Starting URL if already past it.
- To fetch data from another site without losing this tab: new_tab -> save_note -> close_tab -> apply Saved Notes here.
- Use exact [id] from Interactive Elements. Use "press_key" (Escape/Space/Enter/ArrowDown) or "back" instead of guessing URLs.
- Answer strictly from Visible Page Text on the live page (never guess from memory).
- Reply with "done" as soon as the goal is satisfied.`;

const QA_TOOLS_PROMPT = `
Audit actions (also valid JSON):
{"action":"get_errors"} | {"action":"check_links"} | {"action":"check_images"} | {"action":"check_forms"} | {"action":"check_performance"} | {"action":"check_accessibility"} | {"action":"check_responsive","widths":[375,768,1280]} | {"action":"report","summary":"..."}`;

const SECURITY_TOOLS_PROMPT = `
Security actions (also valid JSON):
{"action":"check_security_headers"} | {"action":"check_tls"} | {"action":"check_cors"} | {"action":"check_supply_chain"} | {"action":"check_saas_posture"} | {"action":"check_cookies"} | {"action":"check_auth"} | {"action":"inspect_devtools"} | {"action":"check_dom_security"} | {"action":"check_exposed_paths"} | {"action":"check_tech_stack"}`;

const SECURITY_ACTIONS = new Set([
  'check_security_headers',
  'check_tls',
  'check_cors',
  'check_supply_chain',
  'check_saas_posture',
  'check_cookies',
  'check_auth',
  'inspect_devtools',
  'check_dom_security',
  'check_exposed_paths',
  'check_tech_stack',
]);

export function parseAndValidateAction(raw: string): AgentAction {
  const cleaned = raw
    .trim()
    .replace(/^```(?:json)?\s*/i, '')
    .replace(/\s*```$/, '')
    .trim();

  const match = cleaned.match(/\{[\s\S]*\}/);
  if (!match) {
    throw new Error('Response did not contain a JSON object.');
  }

  // Repair trailing commas emitted by smaller/free models.
  const repaired = match[0].replace(/,\s*([}\]])/g, '$1');
  const obj = JSON.parse(repaired) as Record<string, unknown>;
  const rawAction = typeof obj.action === 'string' ? obj.action.trim().toLowerCase() : obj.action;
  const action = rawAction === 'finish' ? 'done' : rawAction;
  const toInt = (v: unknown): number | null => {
    if (typeof v === 'number' && Number.isInteger(v)) return v;
    if (typeof v === 'string' && /^\d+$/.test(v.trim())) return parseInt(v.trim(), 10);
    return null;
  };
  const toBool = (v: unknown): boolean => {
    if (typeof v === 'boolean') return v;
    if (typeof v === 'string') return v.trim().toLowerCase() === 'true';
    return Boolean(v);
  };

  switch (action) {
    case 'goto':
      if (typeof obj.url !== 'string' || !obj.url.trim()) {
        throw new Error('"goto" requires a non-empty string "url".');
      }
      return { action: 'goto', url: obj.url.trim() };
    case 'back':
      return { action: 'back' };
    case 'select': {
      const id = toInt(obj.id);
      const val = obj.value ?? obj.option;
      if (id === null || typeof val !== 'string' || !val.trim()) {
        throw new Error('"select" requires integer "id" and string "value".');
      }
      return { action: 'select', id, value: val.trim() };
    }
    case 'press_key':
      if (typeof obj.key !== 'string' || !obj.key.trim()) {
        throw new Error('"press_key" requires string "key".');
      }
      return { action: 'press_key', key: obj.key.trim() };
    case 'new_tab':
      if (typeof obj.url !== 'string' || !obj.url.trim()) {
        throw new Error('"new_tab" requires a non-empty string "url".');
      }
      return { action: 'new_tab', url: obj.url.trim() };
    case 'switch_tab': {
      const idx = toInt(obj.index);
      if (idx === null) {
        throw new Error('"switch_tab" requires integer "index".');
      }
      return { action: 'switch_tab', index: idx };
    }
    case 'close_tab': {
      const idx = toInt(obj.index);
      return { action: 'close_tab', index: idx ?? undefined };
    }
    case 'save_note': {
      const text = obj.text ?? obj.note ?? obj.value;
      if (typeof text !== 'string' || !text.trim()) {
        throw new Error('"save_note" requires non-empty string "text".');
      }
      return { action: 'save_note', text: text.trim().slice(0, 600) };
    }
    case 'click': {
      const id = toInt(obj.id);
      if (id === null) {
        throw new Error('"click" requires an integer "id".');
      }
      return { action: 'click', id };
    }
    case 'type': {
      const id = toInt(obj.id);
      if (id === null || typeof obj.text !== 'string') {
        throw new Error('"type" requires integer "id" and string "text".');
      }
      return { action: 'type', id, text: obj.text, submit: toBool(obj.submit) };
    }
    case 'scroll':
      if (obj.direction !== 'up' && obj.direction !== 'down') {
        throw new Error('"scroll" requires "direction" to be "up" or "down".');
      }
      return { action: 'scroll', direction: obj.direction };
    case 'wait':
      return { action: 'wait' };
    case 'done': {
      const ans = obj.answer ?? obj.summary ?? obj.text;
      if (typeof ans !== 'string') {
        throw new Error('"done" requires string "answer".');
      }
      return { action: 'done', answer: ans };
    }
    case 'get_errors':
    case 'check_links':
    case 'check_images':
    case 'check_forms':
    case 'check_performance':
    case 'check_accessibility':
    case 'check_security_headers':
    case 'check_tls':
    case 'check_cors':
    case 'check_supply_chain':
    case 'check_saas_posture':
    case 'check_cookies':
    case 'check_auth':
    case 'inspect_devtools':
    case 'check_dom_security':
    case 'check_exposed_paths':
    case 'check_tech_stack':
      return { action };
    case 'check_responsive':
      return {
        action: 'check_responsive',
        widths: Array.isArray(obj.widths) ? obj.widths.filter((w): w is number => typeof w === 'number') : undefined,
      };
    case 'report':
      if (typeof obj.summary !== 'string') {
        throw new Error('"report" requires string "summary".');
      }
      return { action: 'report', summary: obj.summary };
    default:
      throw new Error(`Unknown action "${String(action)}".`);
  }
}

const PROVIDER_ENDPOINTS: Record<ProviderId, string> = {
  openrouter: 'https://openrouter.ai/api/v1/chat/completions',
  groq: 'https://api.groq.com/openai/v1/chat/completions',
  nvidia: 'https://integrate.api.nvidia.com/v1/chat/completions',
  gemini: 'https://generativelanguage.googleapis.com/v1beta/openai/chat/completions',
  cerebras: 'https://api.cerebras.ai/v1/chat/completions',
  mistral: 'https://api.mistral.ai/v1/chat/completions',
  local: 'http://localhost:11434/v1/chat/completions',
};

const FALLBACK_MODELS_BY_PROVIDER: Record<ProviderId, string[]> = {
  openrouter: [
    'google/gemma-4-31b-it:free',
    'google/gemma-4-26b-a4b-it:free',
    'nvidia/nemotron-3.5-lightning:free',
    'nvidia/nemotron-3-ultra-550b-a55b:free',
    'nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free',
  ],
  groq: ['llama-3.1-8b-instant', 'meta-llama/llama-4-scout-17b-16e-instruct', 'qwen/qwen3-32b'],
  nvidia: ['meta/llama-3.3-70b-instruct', 'meta/llama-3.1-8b-instruct'],
  gemini: ['gemini-2.0-flash', 'gemini-1.5-flash'],
  cerebras: ['llama-3.3-70b', 'llama3.1-8b'],
  mistral: ['mistral-small-latest', 'open-mistral-nemo'],
  local: [],
};

const DEAD_MODELS = new Set<string>();

async function fetchLiveModels(endpoint: string, apiKey: string, signal: AbortSignal): Promise<string[]> {
  try {
    const modelsUrl = endpoint.replace(/\/chat\/completions\/?$/, '/models');
    const res = await fetch(modelsUrl, {
      headers: { Authorization: `Bearer ${apiKey}` },
      signal,
    });
    if (!res.ok) return [];
    const data = (await res.json()) as { data?: Array<{ id?: string }> };
    const skipRe = /(whisper|tts|orpheus|guard|embed|moderation|audio|vision-preview|safeguard)/i;
    const isOpenRouter = endpoint.includes('openrouter.ai');
    return (data.data || [])
      .filter((m) => m.id && !skipRe.test(m.id) && (!isOpenRouter || m.id.endsWith(':free')))
      .map((m) => m.id as string)
      .slice(0, 6);
  } catch {
    return [];
  }
}

async function callLLM(
  settings: AppSettings,
  messages: Array<{ role: 'system' | 'user' | 'assistant'; content: string }>,
  signal: AbortSignal,
  onFallback?: (msg: string) => void
): Promise<string> {
  const isLocal = settings.provider === 'local';
  const primaryKeys = isLocal
    ? ['local']
    : settings.apiKeys?.length
      ? settings.apiKeys
      : settings.apiKey
        ? [settings.apiKey]
        : [];
  const otherProviders: ProviderId[] = isLocal
    ? []
    : (['openrouter', 'groq', 'nvidia', 'gemini', 'cerebras', 'mistral'] as ProviderId[]).filter(
        (p) => p !== settings.provider && (settings.keysByProvider?.[p]?.length || 0) > 0
      );
  const candidateProviders: Array<{ provider: ProviderId; keys: string[] }> = [
    ...(primaryKeys.length ? [{ provider: settings.provider, keys: primaryKeys }] : []),
    ...otherProviders.map((p) => ({ provider: p, keys: settings.keysByProvider[p] })),
  ];
  if (candidateProviders.length === 0) {
    throw new Error('No API key configured. Please add at least one key in Settings.');
  }

  let lastError: Error | null = null;
  let sawRateLimit = false;
  let retryWaitSec = 15;

  for (let round = 0; round < 2; round++) {
    if (round > 0 && sawRateLimit) {
      const waitSec = Math.max(5, Math.min(45, Math.ceil(retryWaitSec)));
      for (let sec = waitSec; sec > 0; sec--) {
        if (signal.aborted) break;
        onFallback?.(`Rate limit (429) — retrying in ${sec}s...`);
        await sleep(1000);
      }
      sawRateLimit = false;
    }

    for (const cand of candidateProviders) {
      const prov = cand.provider;
      const keys = cand.keys;
      const provIsLocal = prov === 'local';
      const endpoint = provIsLocal
        ? settings.localEndpoint || PROVIDER_ENDPOINTS.local
        : PROVIDER_ENDPOINTS[prov] || PROVIDER_ENDPOINTS.openrouter;
      const fallbacks = FALLBACK_MODELS_BY_PROVIDER[prov] || [];
      const seedModels =
        prov === settings.provider
          ? [settings.modelId, ...fallbacks.filter((m) => m !== settings.modelId)]
          : [...fallbacks];
      let models = seedModels.filter((m) => !DEAD_MODELS.has(`${prov}:${m}`));
      let discoveredLive = false;

      if (prov !== settings.provider) {
        onFallback?.(`Rate limit on ${settings.provider} — switching to saved ${prov} key...`);
      }

      for (let kIdx = 0; kIdx < keys.length; kIdx++) {
        const apiKey = keys[kIdx];
        if (models.length === 0 && !provIsLocal) {
          discoveredLive = true;
          models = (await fetchLiveModels(endpoint, apiKey, signal)).filter(
            (m) => !DEAD_MODELS.has(`${prov}:${m}`)
          );
        }
        for (let mIdx = 0; mIdx < models.length; mIdx++) {
          const model = models[mIdx];
          const timeoutController = new AbortController();
          const timeout = setTimeout(() => timeoutController.abort(), 30000);
          const combinedSignal = AbortSignal.any([signal, timeoutController.signal]);

          try {
            const headers: Record<string, string> = {
              'Content-Type': 'application/json',
              Authorization: `Bearer ${apiKey}`,
            };
            if (prov === 'openrouter') {
              headers['HTTP-Referer'] = 'https://cursorpilot.local';
              headers['X-Title'] = 'CursorPilot';
            }

            const res = await fetch(endpoint, {
              method: 'POST',
              headers,
              body: JSON.stringify({ model, messages, temperature: 0.1 }),
              signal: combinedSignal,
            });

            if (!res.ok) {
              if (res.status === 401) {
                if (kIdx < keys.length - 1) {
                  onFallback?.(`Key #${kIdx + 1} unauthorized (401), trying Key #${kIdx + 2}...`);
                  break;
                }
                lastError = new Error(`Invalid ${prov} API key (401). Please check your key in Settings.`);
                if (prov === settings.provider && candidateProviders.length === 1) throw lastError;
                break;
              }
              if (res.status === 429 || res.status === 413 || res.status === 404 || res.status === 400) {
                lastError = new Error(`${prov} error (${res.status}) on ${model}`);
                if (res.status === 429) {
                  sawRateLimit = true;
                  const ra = Number(res.headers.get('retry-after'));
                  if (Number.isFinite(ra) && ra > 0) retryWaitSec = Math.max(retryWaitSec, ra);
                } else if (res.status !== 413) {
                  DEAD_MODELS.add(`${prov}:${model}`);
                }
                if (mIdx < models.length - 1) {
                  onFallback?.(`Model ${model} returned ${res.status}, switching to ${models[mIdx + 1]}...`);
                  if (res.status === 429) await sleep(1200);
                  continue;
                }
                if (!discoveredLive && !provIsLocal) {
                  discoveredLive = true;
                  const liveModels = await fetchLiveModels(endpoint, apiKey, combinedSignal);
                  const fresh = liveModels.filter((m) => !models.includes(m) && !DEAD_MODELS.has(`${prov}:${m}`));
                  if (fresh.length > 0) {
                    onFallback?.(`Auto-discovered available model: ${fresh[0]}...`);
                    models.push(...fresh);
                    continue;
                  }
                }
                if (kIdx < keys.length - 1) {
                  onFallback?.(`Key #${kIdx + 1} hit ${res.status}, rotating to Key #${kIdx + 2}...`);
                  await sleep(800);
                  break;
                }
                break;
              }
              const errText = await res.text().catch(() => '');
              throw new Error(`${prov} error (${res.status}): ${errText.slice(0, 160) || res.statusText}`);
            }

            const data = (await res.json()) as {
              choices?: Array<{ message?: { content?: string } }>;
            };
            const content = data.choices?.[0]?.message?.content;
            if (!content) {
              if (mIdx < models.length - 1) {
                onFallback?.(`Model ${model} returned empty response, switching to ${models[mIdx + 1]}...`);
                continue;
              }
              lastError = new Error(`${prov} returned an empty response.`);
              break;
            }
            if (prov === settings.provider) {
              settings.modelId = model; // Cache working model for subsequent steps
            }
            return content;
          } catch (err) {
            if (timeoutController.signal.aborted && !signal.aborted) {
              lastError = new Error(`${prov} request timed out after 30s.`);
              continue;
            }
            throw err;
          } finally {
            clearTimeout(timeout);
          }
        }
      }
    }
  } // end cooldown round

  if (sawRateLimit) {
    throw new Error(`Rate limit reached (429) on ${settings.provider}. Wait a moment or switch provider in Settings.`);
  }
  throw lastError || new Error('All API keys and fallback models failed.');
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export interface AgentRunOptions {
  goal: string;
  startUrl?: string;
  siteLock?: boolean;
}

export async function chatDirect(
  prompt: string,
  settings: AppSettings,
  recentLogs: Array<{ severity: string; type: string; siteUrl: string; message: string; details?: string }> = []
): Promise<string> {
  const controller = new AbortController();
  const safePrompt = prompt.slice(0, 6000);
  const skipLogs = /\b(?:passive security findings|Bug Bounty Report)\b/i.test(safePrompt);
  const logContext = !skipLogs && recentLogs.length
    ? `\n\nRecent Browser Error/Network Logs:\n${recentLogs
        .slice(-8)
        .map((l) => `- [${l.severity.toUpperCase()}] ${l.type} (${l.siteUrl}): ${l.message.slice(0, 120)}${l.details ? ` | ${l.details.slice(0, 80)}` : ''}`)
        .join('\n')
        .slice(0, 1500)}`
    : '';

  return callLLM(
    settings,
    [
      {
        role: 'system',
        content:
          'You are CursorPilot (built by Subarno Mondal / RIVU), an autonomous AI Chromium browser with a visible cursor, parallel multi-tab tasks, cross-tab save_note, offline whisper.cpp voice control (no API key needed), QA error logging, optional Developer/Tester security audits, and a stdio MCP server. Answer clearly and concisely. Use the provided browser error logs when relevant.',
      },
      { role: 'user', content: safePrompt + logContext },
    ],
    controller.signal
  );
}

export class AgentRunner {
  private abortController: AbortController | null = null;
  private sessionMemory: string[] = [];

  stop(): void {
    this.abortController?.abort();
  }

  private remember(goal: string, outcome: string): void {
    this.sessionMemory.push(`Goal: ${goal.slice(0, 120)} -> Result: ${outcome.slice(0, 200)}`);
    if (this.sessionMemory.length > 5) {
      this.sessionMemory.shift();
    }
  }

  async run(
    options: AgentRunOptions,
    getWc: WebContents | (() => WebContents),
    settings: AppSettings,
    callbacks: AgentCallbacks,
    errorLogger?: ErrorLogger
  ): Promise<void> {
    const resolveWc = () => (typeof getWc === 'function' ? getWc() : getWc);
    const { goal, startUrl, siteLock } = options;
    let allowedDomain: string | undefined;
    if (siteLock && startUrl) {
      try {
        allowedDomain = new URL(startUrl).hostname.toLowerCase();
      } catch {
        allowedDomain = undefined;
      }
    }

    this.abortController = new AbortController();
    const { signal } = this.abortController;
    const history: string[] = [];
    const notes: string[] = [];
    const recentPairs: string[] = [];
    let repeatHint = '';

    const isAuditGoal = /\b(test|audit|security|check_[a-z]+|errors|broken|accessibility|performance|responsive|cookie|header|report)\b/i.test(goal);
    // Keep real profile values strictly local: expose only placeholder names to the LLM,
    // substitute locally on typeText/onDone, and mask echoed values before sending prompts.
    const profileEntries: Array<[string, string]> = settings.userProfile?.shareWithAI
      ? ([
          ['{{USER_NAME}}', settings.userProfile.name],
          ['{{USER_EMAIL}}', settings.userProfile.email],
          ['{{USER_PHONE}}', settings.userProfile.phone],
          ['{{USER_NOTES}}', settings.userProfile.notes],
        ] as Array<[string, string]>).filter(([, v]) => Boolean(v && v.trim()))
      : [];
    const resolvePlaceholders = (text: string): string =>
      profileEntries.reduce((acc, [tok, val]) => acc.split(tok).join(val), text);
    const maskEntries = profileEntries
      .filter(([, v]) => v.trim().length >= 3)
      .sort((a, b) => b[1].length - a[1].length);
    const maskProfile = (text: string): string =>
      maskEntries.reduce((acc, [tok, val]) => {
        const escaped = val.trim().replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        return acc.replace(new RegExp(escaped, 'gi'), tok);
      }, text);
    const profileLine = profileEntries.length
      ? `User Profile placeholders (real values are filled locally and never sent to you): ${profileEntries.map(([tok]) => tok).join(', ')}`
      : '';
    const systemPrompt = [
      BASE_SYSTEM_PROMPT,
      isAuditGoal ? QA_TOOLS_PROMPT : '',
      isAuditGoal && settings.developerMode ? SECURITY_TOOLS_PROMPT : '',
      profileLine,
      startUrl ? `Starting URL: ${startUrl}` : '',
      allowedDomain ? `SITE LOCK: Stay on ${allowedDomain} (and subdomains). Never navigate elsewhere.` : '',
    ]
      .filter(Boolean)
      .join('\n');

    const isAllowedUrl = (rawUrl: string): boolean => {
      if (!allowedDomain) return true;
      const normalized = /^https?:\/\//i.test(rawUrl) ? rawUrl : `https://${rawUrl}`;
      try {
        const targetHost = new URL(normalized).hostname.toLowerCase();
        return Boolean(targetHost && (targetHost === allowedDomain || targetHost.endsWith('.' + allowedDomain)));
      } catch {
        return false;
      }
    };

    try {
      let maxSteps = settings.maxSteps;
      for (let step = 1; ; step++) {
        if (step > maxSteps) {
          const more = await callbacks.confirmSensitive(
            `Reached ${maxSteps} steps without finishing. Continue for 10 more steps?`
          );
          if (signal.aborted) {
            callbacks.onStep('Stopped by user.');
            return;
          }
          if (more) {
            maxSteps += 10;
            callbacks.onStep(`Continuing for 10 more steps (limit: ${maxSteps})...`);
          } else {
            callbacks.onDone(`Stopped at ${maxSteps} steps.`);
            return;
          }
        }
        errorLogger?.setCurrentStep(step);
        if (signal.aborted) {
          callbacks.onStep('Stopped by user.');
          return;
        }

        const wc = resolveWc();
        // 1. OBSERVE
        const obs = await observePage(wc);
        const pageSig = `${obs.url}|${obs.title}|${obs.scrollPercent}`;
        const openTabs = callbacks.getTabs?.() || [];
        const tabsLine = openTabs.length > 1
          ? `Open Tabs: ${openTabs.map((t) => `[${t.index}]${t.active ? '*' : ''} ${t.title.slice(0, 28)}`).join(' | ')}`
          : '';
        const recentHistory = history
          .slice(-8)
          .map((h, i, arr) => (i === arr.length - 1 ? h.slice(0, 1800) : h.slice(0, 220)));
        const userPrompt = maskProfile([
          `Goal: ${goal}`,
          `Current Page: "${obs.title}" (${obs.url}) | Scroll: ${obs.scrollPercent}%${obs.hasMoreBelow ? ' (more content below)' : ' (end of page)'}`,
          tabsLine,
          obs.pageText ? `Visible Page Text:\n${obs.pageText}` : '',
          notes.length ? `Saved Notes (preserved across tabs):\n${notes.map((n) => `- ${n}`).join('\n')}` : '',
          this.sessionMemory.length ? `Previous Tasks in Session:\n${this.sessionMemory.join('\n')}` : '',
          recentHistory.length
            ? `Completed Steps (DO NOT repeat these):\n${recentHistory.join('\n')}`
            : 'Completed Steps: (none)',
          repeatHint,
          `Interactive Elements (${obs.elements.length}):\n${obs.formattedList || '(none)'}`,
        ]
          .filter(Boolean)
          .join('\n\n'));
        repeatHint = '';

        // 2. DECIDE (with 1 retry on invalid JSON)
        const messages: Array<{ role: 'system' | 'user' | 'assistant'; content: string }> = [
          { role: 'system', content: systemPrompt },
          { role: 'user', content: userPrompt },
        ];

        let raw = await callLLM(settings, messages, signal, callbacks.onStep);
        let action: AgentAction;
        try {
          action = parseAndValidateAction(raw);
        } catch (parseErr) {
          messages.push({ role: 'assistant', content: raw });
          messages.push({
            role: 'user',
            content: `Invalid JSON: ${(parseErr as Error).message}. Reply ONLY with a valid JSON action object.`,
          });
          raw = await callLLM(settings, messages, signal, callbacks.onStep);
          action = parseAndValidateAction(raw);
        }

        if (signal.aborted) return;

        // Detect stuck/repeating or A->B->A->B ping-pong loops on recent page states.
        const actionSig = JSON.stringify(action);
        const pair = `${actionSig}@${pageSig}`;
        if (action.action !== 'wait' && action.action !== 'scroll') {
          if (recentPairs.includes(pair)) {
            repeatHint = `Note: You already tried ${actionSig} on this page state recently. Pick a different element, press Escape, go back, scroll, or reply with "done".`;
          }
          recentPairs.push(pair);
          if (recentPairs.length > 6) recentPairs.shift();
        }

        // 3. ACT
        if (!settings.developerMode && SECURITY_ACTIONS.has(action.action)) {
          callbacks.onStep(`Step ${step}: Security tool disabled (Developer / Tester Mode is off).`);
          history.push(`${action.action} skipped (Developer / Tester Mode is off)`);
          continue;
        }
        if (action.action === 'done') {
          this.remember(maskProfile(goal), maskProfile(action.answer));
          callbacks.onDone(resolvePlaceholders(action.answer));
          return;
        }
        if (action.action === 'report') {
          this.remember(maskProfile(goal), maskProfile(action.summary));
          callbacks.onDone(resolvePlaceholders(action.summary));
          return;
        }

        if (action.action === 'get_errors' && errorLogger) {
          const recent = errorLogger.getRecentForUrl(obs.url, 15);
          const summary = recent.length
            ? recent.map((e) => `[${e.severity}] ${e.type}: ${e.message}`).join('\n').slice(0, 3000)
            : 'No errors recorded for this page.';
          callbacks.onStep(`Step ${step}: Checked page errors (${recent.length} found).`);
          history.push(`get_errors -> ${summary}`);
          continue;
        }
        if (action.action === 'check_links' && errorLogger) {
          callbacks.onStep(`Step ${step}: Checking links...`);
          const res = await checkLinks(wc, errorLogger);
          history.push(`check_links -> ${res.slice(0, 3000)}`);
          continue;
        }
        if (action.action === 'check_images' && errorLogger) {
          callbacks.onStep(`Step ${step}: Checking images...`);
          const res = await checkImages(wc, errorLogger);
          history.push(`check_images -> ${res.slice(0, 3000)}`);
          continue;
        }
        if (action.action === 'check_forms' && errorLogger) {
          callbacks.onStep(`Step ${step}: Checking forms...`);
          const res = await checkForms(wc, errorLogger, callbacks.confirmSensitive);
          history.push(`check_forms -> ${res.slice(0, 3000)}`);
          continue;
        }
        if (action.action === 'check_performance' && errorLogger) {
          callbacks.onStep(`Step ${step}: Checking performance...`);
          const res = await checkPerformance(wc, errorLogger);
          history.push(`check_performance -> ${res.slice(0, 3000)}`);
          continue;
        }
        if (action.action === 'check_accessibility' && errorLogger) {
          callbacks.onStep(`Step ${step}: Checking accessibility...`);
          const res = await checkAccessibility(wc, errorLogger);
          history.push(`check_accessibility -> ${res.slice(0, 3000)}`);
          continue;
        }
        if (action.action === 'check_responsive' && errorLogger) {
          callbacks.onStep(`Step ${step}: Checking responsive layout...`);
          const res = await checkResponsive(wc, errorLogger, action.widths);
          history.push(`check_responsive -> ${res.slice(0, 3000)}`);
          continue;
        }
        if (action.action === 'check_security_headers' && errorLogger) {
          callbacks.onStep(`Step ${step}: Checking security headers & CORS...`);
          const res = await checkSecurityHeaders(wc, errorLogger);
          history.push(`check_security_headers -> ${res.slice(0, 3000)}`);
          continue;
        }
        if (action.action === 'check_tls' && errorLogger) {
          callbacks.onStep(`Step ${step}: Checking TLS certificate & protocol...`);
          const res = await checkTls(wc, errorLogger);
          history.push(`check_tls -> ${res.slice(0, 3000)}`);
          continue;
        }
        if (action.action === 'check_cors' && errorLogger) {
          callbacks.onStep(`Step ${step}: Checking CORS origin reflection...`);
          const res = await checkCors(wc, errorLogger);
          history.push(`check_cors -> ${res.slice(0, 3000)}`);
          continue;
        }
        if (action.action === 'check_supply_chain' && errorLogger) {
          callbacks.onStep(`Step ${step}: Checking SRI, source maps, secret hygiene, and library versions...`);
          const res = await checkDomSecurity(wc, errorLogger);
          history.push(`check_supply_chain -> ${res.slice(0, 3000)}`);
          continue;
        }
        if (action.action === 'check_saas_posture' && errorLogger) {
          callbacks.onStep(`Step ${step}: Checking SaaS secrets, JWT metadata, and exposed strings...`);
          const res = await checkSaasPosture(wc, errorLogger);
          history.push(`check_saas_posture -> ${res.slice(0, 3000)}`);
          continue;
        }
        if (action.action === 'check_cookies' && errorLogger) {
          callbacks.onStep(`Step ${step}: Checking cookie security flags...`);
          const res = await checkCookies(wc, errorLogger);
          history.push(`check_cookies -> ${res.slice(0, 3000)}`);
          continue;
        }
        if (action.action === 'check_auth' && errorLogger) {
          callbacks.onStep(`Step ${step}: Auditing auth posture...`);
          const res = await checkAuthPosture(wc, errorLogger);
          history.push(`check_auth -> ${res.slice(0, 3000)}`);
          continue;
        }
        if (action.action === 'inspect_devtools') {
          callbacks.onStep(`Step ${step}: Inspecting DevTools storage & DOM...`);
          const res = await inspectDevTools(wc);
          history.push(`inspect_devtools -> ${res.slice(0, 3000)}`);
          continue;
        }
        if (action.action === 'check_dom_security' && errorLogger) {
          callbacks.onStep(`Step ${step}: Checking DOM security...`);
          const res = await checkDomSecurity(wc, errorLogger);
          history.push(`check_dom_security -> ${res.slice(0, 3000)}`);
          continue;
        }
        if (action.action === 'check_exposed_paths' && errorLogger) {
          callbacks.onStep(`Step ${step}: Checking exposed config paths...`);
          const res = await checkExposedPaths(wc, errorLogger);
          history.push(`check_exposed_paths -> ${res.slice(0, 3000)}`);
          continue;
        }
        if (action.action === 'check_tech_stack' && errorLogger) {
          callbacks.onStep(`Step ${step}: Running reconnaissance (tech stack & endpoints)...`);
          const res = await checkTechStack(wc, errorLogger);
          history.push(`check_tech_stack -> ${res.slice(0, 3000)}`);
          continue;
        }

        if (action.action === 'new_tab') {
          if (!isAllowedUrl(action.url)) {
            const msg = `Blocked new tab to ${action.url} (Site Lock: stay on ${allowedDomain}).`;
            callbacks.onStep(`Step ${step}: ${msg}`);
            history.push(msg);
            continue;
          }
          callbacks.onStep(`Step ${step}: Opening new tab ${action.url}...`);
          history.push(`new_tab ${action.url}`);
          await callbacks.onNewTab?.(action.url);
          continue;
        }
        if (action.action === 'switch_tab') {
          if (action.index < 1 || action.index > openTabs.length) {
            history.push(`switch_tab ${action.index} failed: only ${openTabs.length} tab(s) open.`);
            continue;
          }
          callbacks.onStep(`Step ${step}: Switching to tab #${action.index}...`);
          history.push(`switch_tab ${action.index}`);
          callbacks.onSwitchTab?.(action.index);
          await sleep(400);
          continue;
        }
        if (action.action === 'close_tab') {
          callbacks.onStep(`Step ${step}: Closing tab...`);
          history.push(`close_tab`);
          callbacks.onCloseTab?.(action.index);
          await sleep(300);
          continue;
        }
        if (action.action === 'save_note') {
          notes.push(action.text);
          if (notes.length > 6) notes.shift();
          callbacks.onStep(`Step ${step}: Saved note (${action.text.slice(0, 60)}).`);
          history.push(`save_note "${action.text.slice(0, 80)}"`);
          continue;
        }

        if (action.action === 'back') {
          if (wc.navigationHistory.canGoBack()) {
            callbacks.onStep(`Step ${step}: Going back...`);
            wc.navigationHistory.goBack();
            await waitIfLoading(wc, 300, 3500);
            history.push(`back -> ${wc.isDestroyed() ? obs.url : wc.getURL()}`);
          } else {
            callbacks.onStep(`Step ${step}: Cannot go back further.`);
            history.push('back (no previous page in history)');
          }
          continue;
        }
        if (action.action === 'press_key') {
          try {
            const sent = await pressKey(wc, action.key);
            callbacks.onStep(`Step ${step}: Pressed ${sent}.`);
            await sleep(250);
            history.push(`press_key ${sent}`);
          } catch (err) {
            history.push(`press_key failed: ${(err as Error).message}`);
          }
          continue;
        }
        if (action.action === 'select') {
          try {
            const picked = await selectOption(wc, action.id, action.value);
            callbacks.onStep(`Step ${step}: Selected "${picked}" in [${action.id}].`);
            await sleep(250);
            history.push(`select "${picked}" in [${action.id}]`);
          } catch (err) {
            history.push(`select [${action.id}] failed: ${(err as Error).message}`);
          }
          continue;
        }

        if (action.action === 'goto') {
          if (!isAllowedUrl(action.url)) {
            const msg = `Blocked navigation to ${action.url} (Site Lock: stay on ${allowedDomain}).`;
            callbacks.onStep(`Step ${step}: ${msg}`);
            history.push(msg);
            continue;
          }
          const normUrl = (u: string) => u.trim().replace(/\/+$/, '').toLowerCase();
          if (normUrl(action.url) === normUrl(obs.url)) {
            callbacks.onStep(`Step ${step}: Already on ${obs.url}, skipping reload.`);
            history.push(`goto ${action.url} (skipped: already on this page — choose a different action, click an element, scroll, or reply "done")`);
            repeatHint = `Note: You are already on ${obs.url}. Do NOT call "goto" with this URL again.`;
            continue;
          }
          callbacks.onStep(`Step ${step}: Navigating to ${action.url}...`);
          history.push(`goto ${action.url}`);
          const loadP = waitForLoad(wc, 4000);
          await navigateTo(wc, action.url);
          await loadP;
          await waitForDomSettle(wc, 1200);
          continue;
        }

        if (action.action === 'scroll') {
          callbacks.onStep(`Step ${step}: Scrolling ${action.direction}...`);
          history.push(`scroll ${action.direction}`);
          await scrollPage(wc, action.direction);
          await sleep(600);
          continue;
        }

        if (action.action === 'wait') {
          callbacks.onStep(`Step ${step}: Waiting for page...`);
          history.push('wait');
          await sleep(1500);
          continue;
        }

        if (action.action !== 'click' && action.action !== 'type') {
          continue;
        }

        // click or type
        const targetEl = obs.elements.find((e) => e.id === action.id);
        const label = targetEl ? `[${targetEl.id}] ${targetEl.name || targetEl.role}` : `[${action.id}]`;

        if (targetEl?.sensitive) {
          const ok = await callbacks.confirmSensitive(
            `The AI wants to ${action.action} on sensitive element ${label}. Allow?`
          );
          if (!ok) {
            callbacks.onStep(`Step ${step}: Sensitive action cancelled by user.`);
            return;
          }
        }

        const pos = await getElementCenter(wc, action.id);
        if (!pos) {
          callbacks.onStep(`Step ${step}: Element [${action.id}] not found, retrying...`);
          history.push(`failed to find [${action.id}]`);
          continue;
        }
        if (pos.occludedBy) {
          const msg = `Element [${action.id}] is covered by "${pos.occludedBy}" — press Escape, scroll, or close the overlay first.`;
          callbacks.onStep(`Step ${step}: ${msg}`);
          history.push(msg);
          repeatHint = `Note: ${msg}`;
          continue;
        }

        if (action.action === 'click') {
          callbacks.onStep(`Step ${step}: Clicking ${label}...`);
          const beforeUrl = obs.url;
          await moveCursorAndClick(wc, pos.x, pos.y, pos.rect, 'Clicking');
          await waitIfLoading(wc, 350, 3500);
          const afterUrl = wc.isDestroyed() ? beforeUrl : wc.getURL();
          history.push(
            afterUrl !== beforeUrl ? `click ${label} -> navigated to ${afterUrl}` : `click ${label}`
          );
        } else if (action.action === 'type') {
          callbacks.onStep(`Step ${step}: Typing into ${label}...`);
          await moveCursorAndClick(wc, pos.x, pos.y, pos.rect, 'Typing');
          await sleep(40);
          await typeText(wc, resolvePlaceholders(action.text), action.submit);
          if (action.submit) {
            await waitIfLoading(wc, 350, 3500);
          } else {
            await sleep(200);
          }
          const afterUrl = wc.isDestroyed() ? obs.url : wc.getURL();
          history.push(
            afterUrl !== obs.url
              ? `type "${action.text}" into ${label} (submit) -> navigated to ${afterUrl}`
              : `type "${action.text}" into ${label}${action.submit ? ' (submit)' : ''}`
          );
        }
      }
    } catch (err) {
      if (signal.aborted) {
        callbacks.onStep('Stopped by user.');
        return;
      }
      callbacks.onError((err as Error).message || 'Agent encountered an unexpected error.');
    } finally {
      errorLogger?.setCurrentStep(undefined);
    }
  }
}
