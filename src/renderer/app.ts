interface ErrorLogEntry {
  id: string;
  timestamp: string;
  siteUrl: string;
  type: string;
  severity: 'error' | 'warning' | 'info';
  message: string;
  details?: string;
  stepNumber?: number;
}

type ProviderId = 'openrouter' | 'groq' | 'nvidia' | 'gemini' | 'cerebras' | 'mistral' | 'local';

interface CursorPilotAPI {
  navigate: (url: string) => Promise<void>;
  goBack: () => Promise<void>;
  goForward: () => Promise<void>;
  reload: () => Promise<void>;
  openDevTools: () => Promise<void>;
  newTab: (url?: string) => Promise<number>;
  switchTab: (id: number) => Promise<void>;
  closeTab: (id: number) => Promise<void>;
  onTabsUpdated: (cb: (tabs: Array<{ id: number; title: string; url: string; active: boolean }>) => void) => void;
  setChatWidth: (width: number) => void;
  onUrlChange: (cb: (url: string) => void) => void;
  getSettings: () => Promise<{
    provider: ProviderId;
    apiKey: string;
    apiKeys: string[];
    keysByProvider?: Record<ProviderId, string[]>;
    localEndpoint?: string;
    modelId: string;
    maxSteps: number;
  }>;
  saveSettings: (s: {
    provider: ProviderId;
    apiKey: string;
    apiKeys: string[];
    keysByProvider?: Record<ProviderId, string[]>;
    localEndpoint?: string;
    modelId: string;
    maxSteps: number;
  }) => Promise<void>;
  startAgent: (payload: { goal: string; startUrl?: string; siteLock?: boolean; forceNavigate?: boolean }) => Promise<void>;
  stopAgent: () => Promise<void>;
  chatDirect: (prompt: string) => Promise<string>;
  onAgentStep: (cb: (text: string) => void) => void;
  onAgentDone: (cb: (answer: string) => void) => void;
  onAgentError: (cb: (msg: string) => void) => void;
  onConfirmSensitive: (cb: (req: { id: string; description: string }) => void) => void;
  respondConfirmSensitive: (id: string, allowed: boolean) => void;
  getLogs: () => Promise<ErrorLogEntry[]>;
  clearLogs: () => Promise<void>;
  exportLogs: (format: 'json' | 'markdown' | 'html') => Promise<string>;
  onLogEntry: (cb: (entry: ErrorLogEntry) => void) => void;
  onUpdateAvailable: (cb: (info: { version: string; url: string }) => void) => void;
  getVersion: () => Promise<string>;
}

const api = (window as unknown as { cursorPilot: CursorPilotAPI }).cursorPilot;

const urlInput = document.getElementById('url-input') as HTMLInputElement;
const tabStrip = document.getElementById('tab-strip') as HTMLDivElement;

api.onTabsUpdated((tabList) => {
  tabStrip.innerHTML = '';
  for (const t of tabList) {
    const el = document.createElement('div');
    el.className = `browser-tab${t.active ? ' active' : ''}`;
    el.title = t.url;

    const title = document.createElement('span');
    title.className = 'browser-tab-title';
    title.textContent = t.title || 'New Tab';
    el.appendChild(title);

    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'browser-tab-close';
    closeBtn.textContent = '×';
    closeBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      void api.closeTab(t.id);
    });
    el.appendChild(closeBtn);

    el.addEventListener('click', () => void api.switchTab(t.id));
    tabStrip.appendChild(el);
  }

  const addBtn = document.createElement('button');
  addBtn.type = 'button';
  addBtn.className = 'btn-icon';
  addBtn.style.width = '24px';
  addBtn.style.height = '24px';
  addBtn.textContent = '+';
  addBtn.title = 'New Tab';
  addBtn.addEventListener('click', () => void api.newTab());
  tabStrip.appendChild(addBtn);
});
const chatMessages = document.getElementById('chat-messages') as HTMLDivElement;
const stepLog = document.getElementById('step-log') as HTMLDivElement;
const chatForm = document.getElementById('chat-form') as HTMLFormElement;
const startUrlInput = document.getElementById('start-url-input') as HTMLInputElement;
const siteLockToggle = document.getElementById('site-lock-toggle') as HTMLInputElement;
const activeSiteEl = document.getElementById('active-site') as HTMLSpanElement;
const goalInput = document.getElementById('goal-input') as HTMLTextAreaElement;
const slashMenu = document.getElementById('slash-menu') as HTMLDivElement;
const btnSend = document.getElementById('btn-send') as HTMLButtonElement;
const btnStop = document.getElementById('btn-stop') as HTMLButtonElement;
const btnTestSite = document.getElementById('btn-test-site') as HTMLButtonElement;
const btnExtremeTest = document.getElementById('btn-extreme-test') as HTMLButtonElement;

const tabChat = document.getElementById('tab-chat') as HTMLButtonElement;
const tabErrors = document.getElementById('tab-errors') as HTMLButtonElement;
const chatPanel = document.getElementById('chat-panel') as HTMLDivElement;
const errorsPanel = document.getElementById('errors-panel') as HTMLDivElement;
const errorBadge = document.getElementById('error-badge') as HTMLSpanElement;
const errorsList = document.getElementById('errors-list') as HTMLDivElement;
const logSearch = document.getElementById('log-search') as HTMLInputElement;
const logSeverityFilter = document.getElementById('log-severity-filter') as HTMLSelectElement;

let allLogs: ErrorLogEntry[] = [];

const settingsModal = document.getElementById('settings-modal') as HTMLDivElement;
const onboardingHint = document.getElementById('onboarding-hint') as HTMLParagraphElement;
const inputProvider = document.getElementById('input-provider') as HTMLSelectElement;
const localUrlLabel = document.getElementById('local-url-label') as HTMLLabelElement;
const inputLocalUrl = document.getElementById('input-local-url') as HTMLInputElement;
const keyRowsEl = document.getElementById('key-rows') as HTMLDivElement;
const btnAddKey = document.getElementById('btn-add-key') as HTMLButtonElement;
const keyEditorTitle = document.getElementById('key-editor-title') as HTMLSpanElement;
const keyEditorLink = document.getElementById('key-editor-link') as HTMLAnchorElement;
const stabGeneral = document.getElementById('stab-general') as HTMLButtonElement;
const stabKeys = document.getElementById('stab-keys') as HTMLButtonElement;
const spageGeneral = document.getElementById('spage-general') as HTMLDivElement;
const spageKeys = document.getElementById('spage-keys') as HTMLDivElement;
const providerPills = document.getElementById('provider-pills') as HTMLDivElement;
const inputModelId = document.getElementById('input-model-id') as HTMLInputElement;
const inputMaxSteps = document.getElementById('input-max-steps') as HTMLInputElement;

const confirmModal = document.getElementById('confirm-modal') as HTMLDivElement;
const confirmText = document.getElementById('confirm-text') as HTMLParagraphElement;
const doneModal = document.getElementById('done-modal') as HTMLDivElement;
const doneSummary = document.getElementById('done-summary') as HTMLDivElement;
let pendingConfirmId: string | null = null;

document.getElementById('btn-done-ok')?.addEventListener('click', () => {
  doneModal.classList.add('hidden');
});
document.getElementById('btn-done-copy')?.addEventListener('click', async () => {
  await navigator.clipboard.writeText(doneSummary.textContent || '');
});

function appendMessage(kind: 'user' | 'assistant' | 'step' | 'error', text: string): void {
  const div = document.createElement('div');
  div.className = `msg ${kind}`;
  div.textContent = text;
  chatMessages.appendChild(div);
  chatMessages.scrollTop = chatMessages.scrollHeight;
}

function setRunning(running: boolean): void {
  btnSend.disabled = running;
  btnTestSite.disabled = running;
  btnExtremeTest.disabled = running;
  btnStop.disabled = !running;
}

function renderLogs(): void {
  const errCount = allLogs.filter((l) => l.severity === 'error').length;
  errorBadge.textContent = String(errCount);
  errorBadge.classList.toggle('hidden', errCount === 0);

  const q = logSearch.value.trim().toLowerCase();
  const sev = logSeverityFilter.value;
  const filtered = allLogs.filter((l) => {
    if (sev !== 'all' && l.severity !== sev) return false;
    if (q && !`${l.type} ${l.message} ${l.siteUrl}`.toLowerCase().includes(q)) return false;
    return true;
  });

  const groups = new Map<string, ErrorLogEntry[]>();
  for (const item of filtered) {
    let host = item.siteUrl;
    try {
      host = new URL(item.siteUrl).hostname || item.siteUrl;
    } catch {
      // keep raw
    }
    if (!groups.has(host)) groups.set(host, []);
    groups.get(host)!.push(item);
  }

  errorsList.innerHTML = '';
  for (const [host, items] of groups) {
    const title = document.createElement('div');
    title.className = 'error-group-title';
    title.textContent = `${host} (${items.length})`;
    errorsList.appendChild(title);

    for (const item of items.slice().reverse()) {
      const card = document.createElement('div');
      card.className = `error-item ${item.severity}`;
      const stepTag = item.stepNumber ? ` [Step ${item.stepNumber}]` : '';
      card.textContent = `[${item.type}]${stepTag} ${item.message}`;

      if (item.details || item.timestamp) {
        const details = document.createElement('div');
        details.className = 'error-details hidden';
        details.textContent = `${item.timestamp}\n${item.siteUrl}${item.details ? '\n' + item.details : ''}`;
        card.appendChild(details);
        card.addEventListener('click', () => details.classList.toggle('hidden'));
      }
      errorsList.appendChild(card);
    }
  }
}

tabChat.addEventListener('click', () => {
  tabChat.classList.add('active');
  tabErrors.classList.remove('active');
  chatPanel.classList.remove('hidden');
  errorsPanel.classList.add('hidden');
});
tabErrors.addEventListener('click', () => {
  tabErrors.classList.add('active');
  tabChat.classList.remove('active');
  errorsPanel.classList.remove('hidden');
  chatPanel.classList.add('hidden');
  renderLogs();
});

logSearch.addEventListener('input', renderLogs);
logSeverityFilter.addEventListener('change', renderLogs);

document.getElementById('btn-logs-clear')?.addEventListener('click', async () => {
  await api.clearLogs();
  allLogs = [];
  renderLogs();
});
document.getElementById('btn-logs-copy')?.addEventListener('click', async () => {
  const md = await api.exportLogs('markdown');
  await navigator.clipboard.writeText(md);
});

async function downloadExport(format: 'json' | 'markdown' | 'html', filename: string): Promise<void> {
  const content = await api.exportLogs(format);
  const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}
document.getElementById('btn-logs-json')?.addEventListener('click', () => void downloadExport('json', 'cursorpilot-logs.json'));
document.getElementById('btn-logs-md')?.addEventListener('click', () => void downloadExport('markdown', 'cursorpilot-report.md'));
document.getElementById('btn-logs-html')?.addEventListener('click', () => void downloadExport('html', 'cursorpilot-report.html'));

api.onLogEntry((entry) => {
  allLogs.push(entry);
  renderLogs();
});

api.onUpdateAvailable(({ version, url }) => {
  appendMessage('assistant', `New update available: CursorPilot v${version}! Download it at ${url}`);
});

// URL bar controls
document.getElementById('btn-back')?.addEventListener('click', () => api.goBack());
document.getElementById('btn-forward')?.addEventListener('click', () => api.goForward());
document.getElementById('btn-reload')?.addEventListener('click', () => api.reload());
document.getElementById('btn-inspect')?.addEventListener('click', () => api.openDevTools());
document.getElementById('btn-use-current')?.addEventListener('click', () => {
  const current = urlInput.value.trim();
  if (current) {
    startUrlInput.value = current;
    localStorage.setItem('cp_last_url', current);
    updateActiveSite(current);
  }
});

goalInput.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && !e.shiftKey) {
    e.preventDefault();
    chatForm.requestSubmit();
  }
});
urlInput.addEventListener('keydown', (e) => {
  if (e.key === 'Enter') {
    e.preventDefault();
    void api.navigate(urlInput.value.trim());
  }
});
function updateActiveSite(urlStr: string): void {
  try {
    const host = new URL(urlStr).hostname;
    activeSiteEl.textContent = host ? `Working on: ${host}` : '';
  } catch {
    activeSiteEl.textContent = '';
  }
}

function normalizeAndValidateUrl(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const withProto = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  try {
    const parsed = new URL(withProto);
    if (!parsed.hostname || (!parsed.hostname.includes('.') && parsed.hostname !== 'localhost')) return null;
    return parsed.toString();
  } catch {
    return null;
  }
}

api.onUrlChange((url) => {
  urlInput.value = url;
  updateActiveSite(url);
});

// Settings & first-run onboarding
const DEFAULT_MODELS: Record<ProviderId, string> = {
  openrouter: 'google/gemma-4-31b-it:free',
  groq: 'llama-3.1-8b-instant',
  nvidia: 'meta/llama-3.3-70b-instruct',
  gemini: 'gemini-2.0-flash',
  cerebras: 'llama-3.3-70b',
  mistral: 'mistral-small-latest',
  local: 'llama3.2',
};

const PROVIDER_META: Record<ProviderId, { label: string; url: string; placeholder: string }> = {
  openrouter: { label: 'OpenRouter Keys', url: 'https://openrouter.ai/keys', placeholder: 'Personal: sk-or-v1-... (one per line)' },
  groq: { label: 'Groq Keys', url: 'https://console.groq.com/keys', placeholder: 'Personal: gsk_... (one per line)' },
  nvidia: { label: 'NVIDIA NIM Keys', url: 'https://build.nvidia.com/', placeholder: 'Personal: nvapi-... (one per line)' },
  gemini: { label: 'Google Gemini Keys', url: 'https://aistudio.google.com/apikey', placeholder: 'Personal: AIza... (one per line)' },
  cerebras: { label: 'Cerebras Keys', url: 'https://cloud.cerebras.ai/', placeholder: 'Personal: csk-... (one per line)' },
  mistral: { label: 'Mistral Keys', url: 'https://console.mistral.ai/api-keys', placeholder: 'Personal: ... (one per line)' },
  local: { label: 'Local LLM', url: 'http://localhost:11434', placeholder: 'No API key required' },
};

type KeyEntry = { tag: string; key: string };

let draftKeysByProvider: Record<ProviderId, KeyEntry[]> = {
  openrouter: [],
  groq: [],
  nvidia: [],
  gemini: [],
  cerebras: [],
  mistral: [],
  local: [],
};
let editingKeyProvider: ProviderId = 'openrouter';

function renderKeyRows(): void {
  const list = draftKeysByProvider[editingKeyProvider];
  if (list.length === 0) {
    list.push({ tag: '', key: '' });
  }
  keyRowsEl.innerHTML = '';
  list.forEach((entry, idx) => {
    const row = document.createElement('div');
    row.className = 'key-row';

    const tagInput = document.createElement('input');
    tagInput.type = 'text';
    tagInput.className = 'key-tag-input';
    tagInput.placeholder = 'Tag (e.g. Work)';
    tagInput.value = entry.tag;
    tagInput.addEventListener('input', () => {
      entry.tag = tagInput.value;
    });

    const valInput = document.createElement('input');
    valInput.type = 'password';
    valInput.className = 'key-val-input';
    valInput.placeholder = PROVIDER_META[editingKeyProvider].placeholder;
    valInput.value = entry.key;
    valInput.addEventListener('input', () => {
      entry.key = valInput.value;
    });

    const delBtn = document.createElement('button');
    delBtn.type = 'button';
    delBtn.className = 'btn-danger btn-xs';
    delBtn.textContent = '×';
    delBtn.title = 'Remove key';
    delBtn.addEventListener('click', () => {
      list.splice(idx, 1);
      renderKeyRows();
    });

    row.append(tagInput, valInput, delBtn);
    keyRowsEl.appendChild(row);
  });
}

btnAddKey.addEventListener('click', () => {
  draftKeysByProvider[editingKeyProvider].push({ tag: '', key: '' });
  renderKeyRows();
});

keyEditorLink.addEventListener('click', (e) => {
  e.preventDefault();
  void api.navigate(keyEditorLink.href);
  settingsModal.classList.add('hidden');
});

function selectKeyProvider(p: ProviderId): void {
  editingKeyProvider = p;
  providerPills.querySelectorAll('.btn-pill').forEach((btn) => {
    btn.classList.toggle('active', (btn as HTMLElement).dataset.provider === p);
  });
  const meta = PROVIDER_META[p];
  keyEditorTitle.textContent = meta.label;
  keyEditorLink.href = meta.url;
  renderKeyRows();
}

providerPills.addEventListener('click', (e) => {
  const btn = (e.target as HTMLElement).closest<HTMLElement>('[data-provider]');
  if (btn?.dataset.provider) {
    selectKeyProvider(btn.dataset.provider as ProviderId);
  }
});

stabGeneral.addEventListener('click', () => {
  stabGeneral.classList.add('active');
  stabKeys.classList.remove('active');
  spageGeneral.classList.remove('hidden');
  spageKeys.classList.add('hidden');
});
stabKeys.addEventListener('click', () => {
  stabKeys.classList.add('active');
  stabGeneral.classList.remove('active');
  spageKeys.classList.remove('hidden');
  spageGeneral.classList.add('hidden');
});

inputProvider.addEventListener('change', () => {
  const p = inputProvider.value as ProviderId;
  inputModelId.value = DEFAULT_MODELS[p];
  localUrlLabel.classList.toggle('hidden', p !== 'local');
});

async function openSettings(isOnboarding = false): Promise<void> {
  const s = await api.getSettings();
  inputProvider.value = s.provider || 'openrouter';
  localUrlLabel.classList.toggle('hidden', inputProvider.value !== 'local');
  inputLocalUrl.value = s.localEndpoint || 'http://localhost:11434/v1/chat/completions';
  const toEntries = (arr?: string[]): KeyEntry[] =>
    (arr || []).map((k, i) => ({ tag: `Key ${i + 1}`, key: k }));
  draftKeysByProvider = {
    openrouter: toEntries(s.keysByProvider?.openrouter),
    groq: toEntries(s.keysByProvider?.groq),
    nvidia: toEntries(s.keysByProvider?.nvidia),
    gemini: toEntries(s.keysByProvider?.gemini),
    cerebras: toEntries(s.keysByProvider?.cerebras),
    mistral: toEntries(s.keysByProvider?.mistral),
    local: [],
  };
  editingKeyProvider = (s.provider || 'openrouter') as ProviderId;
  selectKeyProvider(editingKeyProvider);
  inputModelId.value = s.modelId;
  inputMaxSteps.value = String(s.maxSteps);
  onboardingHint.classList.toggle('hidden', !isOnboarding);
  settingsModal.classList.remove('hidden');
}

document.getElementById('btn-clear')?.addEventListener('click', () => {
  chatMessages.innerHTML = '';
  stepLog.textContent = 'Ready.';
});
document.getElementById('btn-settings')?.addEventListener('click', () => void openSettings(false));
document.getElementById('btn-cancel-settings')?.addEventListener('click', () => {
  settingsModal.classList.add('hidden');
});
document.getElementById('btn-save-settings')?.addEventListener('click', async () => {
  const provider = inputProvider.value as ProviderId;
  const extractKeys = (entries: KeyEntry[]) => entries.map((e) => e.key.trim()).filter(Boolean);

  const keysByProvider: Record<ProviderId, string[]> = {
    openrouter: extractKeys(draftKeysByProvider.openrouter),
    groq: extractKeys(draftKeysByProvider.groq),
    nvidia: extractKeys(draftKeysByProvider.nvidia),
    gemini: extractKeys(draftKeysByProvider.gemini),
    cerebras: extractKeys(draftKeysByProvider.cerebras),
    mistral: extractKeys(draftKeysByProvider.mistral),
    local: [],
  };
  const activeKeys = keysByProvider[provider];

  await api.saveSettings({
    provider,
    apiKey: activeKeys[0] || '',
    apiKeys: activeKeys,
    keysByProvider,
    localEndpoint: inputLocalUrl.value.trim() || 'http://localhost:11434/v1/chat/completions',
    modelId: inputModelId.value.trim() || DEFAULT_MODELS[provider],
    maxSteps: Number(inputMaxSteps.value) || 20,
  });
  settingsModal.classList.add('hidden');
});

// Sensitive action confirmation
api.onConfirmSensitive(({ id, description }) => {
  pendingConfirmId = id;
  confirmText.textContent = description;
  confirmModal.classList.remove('hidden');
});
document.getElementById('btn-confirm-allow')?.addEventListener('click', () => {
  if (pendingConfirmId) api.respondConfirmSensitive(pendingConfirmId, true);
  pendingConfirmId = null;
  confirmModal.classList.add('hidden');
});
document.getElementById('btn-confirm-deny')?.addEventListener('click', () => {
  if (pendingConfirmId) api.respondConfirmSensitive(pendingConfirmId, false);
  pendingConfirmId = null;
  confirmModal.classList.add('hidden');
});

// Agent events
let lastCountdownEl: HTMLDivElement | null = null;
let lastRunPayload: { goal: string; startUrl?: string; siteLock?: boolean; forceNavigate?: boolean } | null = null;

api.onAgentStep((text) => {
  stepLog.textContent = text;
  if (/^Rate limit \(429\) — retrying in \d+s/.test(text)) {
    if (!lastCountdownEl) {
      lastCountdownEl = document.createElement('div');
      lastCountdownEl.className = 'msg step';
      chatMessages.appendChild(lastCountdownEl);
    }
    lastCountdownEl.textContent = text;
    chatMessages.scrollTop = chatMessages.scrollHeight;
    return;
  }
  lastCountdownEl = null;
  appendMessage('step', text);
});
function playDoneChime(): void {
  try {
    const ctx = new AudioContext();
    const now = ctx.currentTime;
    [523.25, 659.25].forEach((freq, i) => {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = 'sine';
      osc.frequency.value = freq;
      gain.gain.setValueAtTime(0.12, now + i * 0.12);
      gain.gain.exponentialRampToValueAtTime(0.001, now + i * 0.12 + 0.25);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(now + i * 0.12);
      osc.stop(now + i * 0.12 + 0.26);
    });
  } catch {
    // Ignore audio errors
  }
}

api.onAgentDone((answer) => {
  stepLog.textContent = 'Done.';
  appendMessage('assistant', answer);
  setRunning(false);
  playDoneChime();

  doneSummary.textContent = answer || 'Task completed.';
  doneModal.classList.remove('hidden');

  if (!document.hasFocus() && 'Notification' in window && Notification.permission !== 'denied') {
    if (Notification.permission === 'granted') {
      new Notification('CursorPilot — Task Complete', { body: answer.slice(0, 140) });
    } else {
      void Notification.requestPermission().then((perm) => {
        if (perm === 'granted') {
          new Notification('CursorPilot — Task Complete', { body: answer.slice(0, 140) });
        }
      });
    }
  }
});
api.onAgentError((msg) => {
  lastCountdownEl = null;
  stepLog.textContent = 'Error.';
  const div = document.createElement('div');
  div.className = 'msg error';
  div.textContent = msg;
  if (lastRunPayload) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn-surface btn-xs';
    btn.style.marginTop = '6px';
    btn.style.display = 'block';
    btn.textContent = 'Continue';
    const payload = lastRunPayload;
    btn.addEventListener('click', async () => {
      btn.disabled = true;
      setRunning(true);
      stepLog.textContent = 'Continuing...';
      await api.startAgent({ ...payload, forceNavigate: false });
      setRunning(false);
    });
    div.appendChild(btn);
  }
  chatMessages.appendChild(div);
  chatMessages.scrollTop = chatMessages.scrollHeight;
  setRunning(false);
});

const SLASH_COMMANDS = [
  { cmd: '/chat', usage: '/chat <question>', desc: 'Chat directly with AI (no browser)' },
  { cmd: '/error', usage: '/error [question]', desc: 'Analyze recent error logs' },
  { cmd: '/test', usage: '/test [notes]', desc: 'Run Test Site QA crawl' },
  { cmd: '/security', usage: '/security [notes]', desc: 'Run Security Audit' },
  { cmd: '/bounty', usage: '/bounty [notes]', desc: 'Generate Bug Bounty report' },
  { cmd: '/open', usage: '/open <url>', desc: 'Open URL in current tab' },
  { cmd: '/tab', usage: '/tab [url]', desc: 'Open a new browser tab' },
  { cmd: '/inspect', usage: '/inspect', desc: 'Open Chrome DevTools' },
  { cmd: '/mcp', usage: '/mcp [headers|paths|logs] [url]', desc: 'Run local MCP tool' },
  { cmd: '/clear', usage: '/clear', desc: 'Clear chat messages' },
  { cmd: '/help', usage: '/help', desc: 'List all slash commands' },
];

function updateSlashMenu(): void {
  const val = goalInput.value;
  if (!val.startsWith('/') || val.includes(' ') || val.includes('\n')) {
    slashMenu.classList.add('hidden');
    return;
  }
  const q = val.toLowerCase();
  const matches = SLASH_COMMANDS.filter((c) => c.cmd.startsWith(q));
  if (matches.length === 0) {
    slashMenu.classList.add('hidden');
    return;
  }
  slashMenu.innerHTML = '';
  matches.forEach((m, i) => {
    const item = document.createElement('div');
    item.className = `slash-item${i === 0 ? ' active' : ''}`;
    item.innerHTML = `<span class="slash-cmd">${m.usage}</span><span class="slash-desc">${m.desc}</span>`;
    item.addEventListener('click', () => {
      goalInput.value = m.cmd + ' ';
      slashMenu.classList.add('hidden');
      goalInput.focus();
    });
    slashMenu.appendChild(item);
  });
  slashMenu.classList.remove('hidden');
}

goalInput.addEventListener('input', updateSlashMenu);
goalInput.addEventListener('keydown', (e) => {
  if (e.key === 'Tab' && !slashMenu.classList.contains('hidden')) {
    const first = slashMenu.querySelector('.slash-cmd')?.textContent?.split(' ')[0];
    if (first) {
      e.preventDefault();
      goalInput.value = first + ' ';
      slashMenu.classList.add('hidden');
    }
  } else if (e.key === 'Escape') {
    slashMenu.classList.add('hidden');
  }
});

chatForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  slashMenu.classList.add('hidden');
  const rawGoal = goalInput.value.trim();
  if (!rawGoal) return;

  if (/^\/help\b/i.test(rawGoal)) {
    goalInput.value = '';
    appendMessage('assistant', SLASH_COMMANDS.map((c) => `${c.usage} — ${c.desc}`).join('\n'));
    return;
  }
  if (/^\/clear\b/i.test(rawGoal)) {
    goalInput.value = '';
    chatMessages.innerHTML = '';
    stepLog.textContent = 'Ready.';
    return;
  }
  if (/^\/inspect\b/i.test(rawGoal)) {
    goalInput.value = '';
    void api.openDevTools();
    return;
  }
  if (/^\/mcp\b/i.test(rawGoal)) {
    const args = rawGoal.replace(/^\/mcp\s*/i, '').trim().split(/\s+/);
    const sub = (args[0] || 'logs').toLowerCase();
    const targetUrl = normalizeAndValidateUrl(args[1] || urlInput.value.trim() || '');
    goalInput.value = '';

    if (sub === 'headers' && targetUrl) {
      appendMessage('user', rawGoal);
      setRunning(true);
      await api.startAgent({
        goal: `Run check_security_headers on ${targetUrl} and report the result.`,
        startUrl: targetUrl,
        siteLock: true,
      });
      setRunning(false);
      return;
    }
    if (sub === 'paths' && targetUrl) {
      appendMessage('user', rawGoal);
      setRunning(true);
      await api.startAgent({
        goal: `Run check_exposed_paths on ${targetUrl} and report the result.`,
        startUrl: targetUrl,
        siteLock: true,
      });
      setRunning(false);
      return;
    }

    const md = await api.exportLogs('markdown');
    appendMessage('assistant', md.slice(0, 3000) || 'No MCP logs found.');
    return;
  }
  if (/^\/open\b/i.test(rawGoal)) {
    const target = rawGoal.replace(/^\/open\s*/i, '').trim();
    const valid = normalizeAndValidateUrl(target);
    if (!valid) {
      appendMessage('error', `Invalid URL: "${target}"`);
      return;
    }
    goalInput.value = '';
    void api.navigate(valid);
    return;
  }
  if (/^\/tab\b/i.test(rawGoal)) {
    const target = rawGoal.replace(/^\/tab\s*/i, '').trim();
    const valid = target ? normalizeAndValidateUrl(target) : undefined;
    if (target && !valid) {
      appendMessage('error', `Invalid URL: "${target}"`);
      return;
    }
    goalInput.value = '';
    void api.newTab(valid || undefined);
    return;
  }
  if (/^\/test\b/i.test(rawGoal)) {
    goalInput.value = rawGoal.replace(/^\/test\s*/i, '').trim();
    btnTestSite.click();
    return;
  }
  if (/^\/security\b/i.test(rawGoal)) {
    goalInput.value = rawGoal.replace(/^\/security\s*/i, '').trim();
    btnExtremeTest.click();
    return;
  }
  if (/^\/bounty\b/i.test(rawGoal)) {
    const fieldUrl = startUrlInput.value.trim() || urlInput.value.trim();
    const valid = normalizeAndValidateUrl(fieldUrl);
    if (!valid) {
      appendMessage('error', 'Please enter a valid Website link before running /bounty.');
      return;
    }
    const notes = rawGoal.replace(/^\/bounty\s*/i, '').trim();
    goalInput.value = '';
    startUrlInput.value = valid;
    siteLockToggle.checked = true;
    appendMessage('user', rawGoal);
    setRunning(true);
    stepLog.textContent = 'Running authorized Bug Bounty assessment...';
    await api.startAgent({
      goal: [
        `Authorized Bug Bounty Assessment on ${valid} (non-destructive, stay on same domain):`,
        '1. Run check_tech_stack, check_security_headers, check_cookies, check_auth, check_dom_security, check_exposed_paths, and get_errors.',
        notes ? `2. Scope notes: ${notes}` : '',
        '3. Finish with {"action":"report","summary":"..."} formatted as a Bug Bounty Report: Title, Severity & CVSS, Target/Endpoint, Safe Evidence, Steps to Reproduce (non-destructive), Impact, and Remediation.',
      ]
        .filter(Boolean)
        .join('\n'),
      startUrl: valid,
      siteLock: true,
    });
    setRunning(false);
    return;
  }

  if (/^\/(chat|error)\b/i.test(rawGoal)) {
    const isErrorCmd = /^\/error\b/i.test(rawGoal);
    const stripped = rawGoal.replace(/^\/(chat|error)\s*/i, '').trim();
    const msg = stripped || (isErrorCmd ? 'Explain the recent browser error logs and suggest fixes.' : '');
    if (!msg) return;
    goalInput.value = '';
    appendMessage('user', rawGoal);
    setRunning(true);
    stepLog.textContent = 'Chatting...';
    try {
      const reply = await api.chatDirect(msg);
      appendMessage('assistant', reply);
      stepLog.textContent = 'Ready.';
    } catch (err) {
      appendMessage('error', (err as Error).message || 'Chat failed.');
      stepLog.textContent = 'Error.';
    } finally {
      setRunning(false);
    }
    return;
  }

  let startUrl: string | undefined;
  let forceNavigate = false;
  let goal = rawGoal;

  const fieldUrl = startUrlInput.value.trim();
  if (fieldUrl) {
    const valid = normalizeAndValidateUrl(fieldUrl);
    if (!valid) {
      appendMessage('error', `Invalid website link: "${fieldUrl}". Please enter a valid URL like https://example.com.`);
      return;
    }
    startUrl = valid;
  } else {
    const urlMatch = rawGoal.match(/\b((?:https?:\/\/|www\.)[^\s]+)/i);
    if (urlMatch) {
      const cleanedUrl = urlMatch[1].replace(/[.,;:!?)]+$/, '');
      const valid = normalizeAndValidateUrl(cleanedUrl);
      if (!valid) {
        appendMessage('error', `Invalid URL in message: "${urlMatch[1]}".`);
        return;
      }
      startUrl = valid;
      forceNavigate = true;
      startUrlInput.value = valid;
      goal = rawGoal.replace(urlMatch[0], '').replace(/\s+/g, ' ').trim() || `Explore ${valid}`;
    }
  }

  if (startUrl) {
    localStorage.setItem('cp_last_url', startUrl);
    updateActiveSite(startUrl);
  }

  goalInput.value = '';
  appendMessage('user', rawGoal);
  setRunning(true);
  stepLog.textContent = 'Starting...';
  lastRunPayload = {
    goal,
    startUrl,
    siteLock: siteLockToggle.checked,
    forceNavigate,
  };
  await api.startAgent(lastRunPayload);
  setRunning(false);
});

btnStop.addEventListener('click', () => {
  void api.stopAgent();
  setRunning(false);
});

btnTestSite.addEventListener('click', async () => {
  const fieldUrl = startUrlInput.value.trim() || urlInput.value.trim();
  const valid = normalizeAndValidateUrl(fieldUrl);
  if (!valid) {
    appendMessage('error', 'Please enter a valid Website link (e.g. https://example.com) before testing.');
    return;
  }
  startUrlInput.value = valid;
  siteLockToggle.checked = true;
  localStorage.setItem('cp_last_url', valid);
  updateActiveSite(valid);

  const custom = goalInput.value.trim();
  const testGoal = [
    `Test this website (${valid}) thoroughly:`,
    '1. Crawl up to 10 internal pages on the same domain.',
    '2. On each page, run get_errors, check_links, check_images, check_performance, check_accessibility, and check_responsive.',
    custom ? `3. Also follow these custom test instructions: ${custom}` : '',
    '4. Finish with {"action":"report","summary":"..."} summarizing pages visited, errors by severity, broken links, accessibility issues, performance notes, and suggested fixes.',
  ]
    .filter(Boolean)
    .join('\n');

  goalInput.value = '';
  appendMessage('user', `[Test Mode] ${valid}${custom ? ` — ${custom}` : ''}`);
  setRunning(true);
  stepLog.textContent = 'Starting website test...';
  await api.startAgent({ goal: testGoal, startUrl: valid, siteLock: true });
  setRunning(false);
});

btnExtremeTest.addEventListener('click', async () => {
  const fieldUrl = startUrlInput.value.trim() || urlInput.value.trim();
  const valid = normalizeAndValidateUrl(fieldUrl);
  if (!valid) {
    appendMessage('error', 'Please enter a valid Website link (e.g. https://example.com) before running Extreme Security Test.');
    return;
  }
  startUrlInput.value = valid;
  siteLockToggle.checked = true;
  localStorage.setItem('cp_last_url', valid);
  updateActiveSite(valid);

  const custom = goalInput.value.trim();
  const extremeGoal = [
    `Authorized Automated Vulnerability Assessment of ${valid} (non-destructive, stay on same domain):`,
    '1. Reconnaissance: Run check_tech_stack and inspect_devtools to detect frameworks, server headers, and endpoints.',
    '2. Security Testing: Run check_security_headers, check_cookies, check_auth, check_dom_security, and check_exposed_paths.',
    '3. Browser & Network Analysis: Run get_errors and check_links; distinguish ordinary browser errors from security issues.',
    custom ? `4. Custom authorized scope: ${custom}` : '',
    '5. Finish with {"action":"report","summary":"..."} containing: Executive Summary, Target & Scope, Technologies Detected, Tests Performed, Confirmed vs. Potential Vulnerabilities (Critical/High/Medium/Low/Informational + CVSS if evidenced), Evidence & Affected Components, Remediation Examples, and Overall Assessment.',
  ]
    .filter(Boolean)
    .join('\n');

  goalInput.value = '';
  appendMessage('user', `[Extreme Security Test] ${valid}${custom ? ` — ${custom}` : ''}`);
  setRunning(true);
  stepLog.textContent = 'Starting extreme security & QA audit...';
  await api.startAgent({ goal: extremeGoal, startUrl: valid, siteLock: true });
  setRunning(false);
});

const paneResizer = document.getElementById('pane-resizer') as HTMLDivElement;

function applyChatWidth(width: number): void {
  const clamped = Math.max(280, Math.min(Math.round(width), window.innerWidth - 360));
  document.documentElement.style.setProperty('--chat-width', `${clamped}px`);
  api.setChatWidth(clamped);
}

const savedChatWidth = Number(localStorage.getItem('cp_chat_width'));
applyChatWidth(savedChatWidth > 0 ? savedChatWidth : 420);

let isResizing = false;
paneResizer.addEventListener('pointerdown', (e) => {
  isResizing = true;
  paneResizer.classList.add('dragging');
  paneResizer.setPointerCapture(e.pointerId);
});
paneResizer.addEventListener('pointermove', (e) => {
  if (!isResizing) return;
  applyChatWidth(window.innerWidth - e.clientX);
});
const stopResize = () => {
  if (!isResizing) return;
  isResizing = false;
  paneResizer.classList.remove('dragging');
  const current = parseInt(getComputedStyle(document.documentElement).getPropertyValue('--chat-width'), 10);
  if (current > 0) localStorage.setItem('cp_chat_width', String(current));
};
paneResizer.addEventListener('pointerup', stopResize);
paneResizer.addEventListener('pointercancel', stopResize);
paneResizer.addEventListener('dblclick', () => {
  applyChatWidth(420);
  localStorage.setItem('cp_chat_width', '420');
});
window.addEventListener('resize', () => {
  const current = parseInt(getComputedStyle(document.documentElement).getPropertyValue('--chat-width'), 10) || 420;
  applyChatWidth(current);
});

// First-run check & restore last used link
void (async () => {
  const ver = await api.getVersion();
  const verEl = document.getElementById('app-version');
  if (verEl && ver) verEl.textContent = `v${ver}`;
  allLogs = await api.getLogs();
  renderLogs();
  const lastUrl = localStorage.getItem('cp_last_url');
  if (lastUrl) {
    startUrlInput.value = lastUrl;
  }
  const s = await api.getSettings();
  if (!s.apiKeys?.length && !s.apiKey) {
    await openSettings(true);
  }
})();
