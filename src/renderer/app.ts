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

type FindingSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

interface SecurityFinding {
  id: string;
  category: string;
  severity: FindingSeverity;
  owasp?: string;
  title: string;
  whyItMatters: string;
  target: string;
  evidence: string;
  remediation: string;
}

interface SecurityScanReport {
  url: string;
  scannedAt: string;
  pagesScanned: string[];
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  findings: SecurityFinding[];
  passedChecks: string[];
}

const COVERAGE_DISCLAIMER =
  'Passive scan covers common misconfigurations (headers, TLS, cookies, CORS, exposed files, outdated JS, frontend secrets). It cannot verify server-side code, databases, or business-logic flaws — pair with `npm audit` and server code review.';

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
  onTabsUpdated: (cb: (tabs: Array<{ id: number; title: string; url: string; active: boolean; running?: boolean }>) => void) => void;
  setChatWidth: (width: number) => void;
  onUrlChange: (cb: (url: string) => void) => void;
  getSettings: () => Promise<{
    provider: ProviderId;
    apiKey: string;
    apiKeys: string[];
    keysByProvider?: Record<ProviderId, string[]>;
    keyTagsByProvider?: Record<ProviderId, string[]>;
    localEndpoint?: string;
    modelId: string;
    maxSteps: number;
    developerMode?: boolean;
    voiceAutoRun?: boolean;
    voiceSpeakReplies?: boolean;
    welcomeDismissed?: boolean;
    userProfile?: { name: string; email: string; phone: string; notes: string; shareWithAI: boolean };
  }>;
  saveSettings: (s: {
    provider: ProviderId;
    apiKey: string;
    apiKeys: string[];
    keysByProvider?: Record<ProviderId, string[]>;
    keyTagsByProvider?: Record<ProviderId, string[]>;
    localEndpoint?: string;
    modelId: string;
    maxSteps: number;
    developerMode?: boolean;
    voiceAutoRun?: boolean;
    voiceSpeakReplies?: boolean;
    welcomeDismissed?: boolean;
    userProfile?: { name: string; email: string; phone: string; notes: string; shareWithAI: boolean };
  }) => Promise<void>;
  startAgent: (payload: { goal: string; startUrl?: string; siteLock?: boolean; forceNavigate?: boolean; tabId?: number }) => Promise<void>;
  stopAgent: (tabId?: number) => Promise<void>;
  chatDirect: (prompt: string) => Promise<string>;
  transcribeAudio: (audioBytes: ArrayBuffer, mimeType: string) => Promise<string>;
  onAgentStep: (cb: (ev: { tabId: number; text: string }) => void) => void;
  onAgentDone: (cb: (ev: { tabId: number; answer: string }) => void) => void;
  onAgentError: (cb: (ev: { tabId: number; message: string }) => void) => void;
  onConfirmSensitive: (cb: (req: { id: string; description: string }) => void) => void;
  respondConfirmSensitive: (id: string, allowed: boolean) => void;
  getLogs: () => Promise<ErrorLogEntry[]>;
  clearLogs: () => Promise<void>;
  exportLogs: (format: 'json' | 'markdown' | 'html' | 'sarif') => Promise<string>;
  runSecurityScan: (payload: { tabId?: number; startUrl?: string; maxPages?: number; apiPaths?: string[] }) => Promise<SecurityScanReport>;
  scanLocalFolder: (tabId?: number) => Promise<SecurityScanReport | null>;
  stopSecurityScan: (tabId?: number) => Promise<void>;
  exportSecurityReport: (payload: { tabId?: number; format: 'json' | 'markdown' | 'html' | 'sarif' }) => Promise<string>;
  onSecurityProgress: (cb: (ev: { tabId: number; text: string; done: number; total: number }) => void) => void;
  onLogEntry: (cb: (entry: ErrorLogEntry) => void) => void;
  onUpdateAvailable: (cb: (info: { version: string; url: string }) => void) => void;
  getVersion: () => Promise<string>;
}

const api = (window as unknown as { cursorPilot: CursorPilotAPI }).cursorPilot;

const urlInput = document.getElementById('url-input') as HTMLInputElement;
const tabStrip = document.getElementById('tab-strip') as HTMLDivElement;

type RunPayload = { goal: string; startUrl?: string; siteLock?: boolean; forceNavigate?: boolean; tabId?: number };
interface TabChatState {
  container: HTMLDivElement;
  status: string;
  running: boolean;
  url: string;
  lock: boolean;
  lastCountdownEl: HTMLDivElement | null;
  lastRunPayload: RunPayload | null;
}

let activeTabId = 1;
const tabStates = new Map<number, TabChatState>();
const tabTitles = new Map<number, string>();

function getTabState(tabId: number): TabChatState {
  let state = tabStates.get(tabId);
  if (!state) {
    const container = document.createElement('div');
    container.className = `chat-tab-pane${tabId === activeTabId ? '' : ' hidden'}`;
    chatMessages.appendChild(container);
    state = { container, status: 'Ready.', running: false, url: '', lock: false, lastCountdownEl: null, lastRunPayload: null };
    tabStates.set(tabId, state);
  }
  return state;
}

function syncActiveTabUi(tabChanged = true): void {
  const active = getTabState(activeTabId);
  for (const [id, st] of tabStates) {
    st.container.classList.toggle('hidden', id !== activeTabId);
  }
  stepLog.textContent = active.status;
  if (tabChanged) {
    startUrlInput.value = active.url;
    siteLockToggle.checked = active.lock;
  }
  setRunning(active.running);
  chatMessages.scrollTop = chatMessages.scrollHeight;
}

api.onTabsUpdated((tabList) => {
  const liveIds = new Set(tabList.map((t) => t.id));
  for (const [id, st] of tabStates) {
    if (!liveIds.has(id)) {
      st.container.remove();
      tabStates.delete(id);
      tabTitles.delete(id);
    }
  }

  let tabChanged = false;
  tabStrip.innerHTML = '';
  for (const t of tabList) {
    tabTitles.set(t.id, t.title || 'New Tab');
    const st = getTabState(t.id);
    st.running = Boolean(t.running);
    if (t.active && t.id !== activeTabId) {
      const prev = tabStates.get(activeTabId);
      if (prev) {
        prev.url = startUrlInput.value;
        prev.lock = siteLockToggle.checked;
      }
      activeTabId = t.id;
      tabChanged = true;
    }

    const el = document.createElement('div');
    el.className = `browser-tab${t.active ? ' active' : ''}`;
    el.title = t.running ? `${t.url} (Running AI task)` : t.url;

    if (t.running) {
      const dot = document.createElement('span');
      dot.className = 'tab-running-dot';
      el.appendChild(dot);
    }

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

  syncActiveTabUi(tabChanged);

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
const btnVoice = document.getElementById('btn-voice') as HTMLButtonElement;
const iconMic = document.getElementById('icon-mic') as HTMLElement;
const iconStopRec = document.getElementById('icon-stop-rec') as HTMLElement;
const voiceTimer = document.getElementById('voice-timer') as HTMLSpanElement;
const btnStop = document.getElementById('btn-stop') as HTMLButtonElement;
const btnTestSite = document.getElementById('btn-test-site') as HTMLButtonElement;
const btnExtremeTest = document.getElementById('btn-extreme-test') as HTMLButtonElement;
const btnScanFolder = document.getElementById('btn-scan-folder') as HTMLButtonElement | null;
const btnLogsSarif = document.getElementById('btn-logs-sarif') as HTMLButtonElement | null;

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
const stabProfile = document.getElementById('stab-profile') as HTMLButtonElement;
const spageGeneral = document.getElementById('spage-general') as HTMLDivElement;
const spageKeys = document.getElementById('spage-keys') as HTMLDivElement;
const spageProfile = document.getElementById('spage-profile') as HTMLDivElement;
const providerPills = document.getElementById('provider-pills') as HTMLDivElement;
const inputModelId = document.getElementById('input-model-id') as HTMLInputElement;
const inputMaxSteps = document.getElementById('input-max-steps') as HTMLInputElement;
const inputDevMode = document.getElementById('input-dev-mode') as HTMLInputElement;
const inputVoiceAutoRun = document.getElementById('input-voice-autorun') as HTMLInputElement;
const inputVoiceSpeak = document.getElementById('input-voice-speak') as HTMLInputElement;
const inputProfileName = document.getElementById('input-profile-name') as HTMLInputElement;
const inputProfileEmail = document.getElementById('input-profile-email') as HTMLInputElement;
const inputProfilePhone = document.getElementById('input-profile-phone') as HTMLInputElement;
const inputProfileNotes = document.getElementById('input-profile-notes') as HTMLTextAreaElement;
const inputProfileShare = document.getElementById('input-profile-share') as HTMLInputElement;

const welcomeModal = document.getElementById('welcome-modal') as HTMLDivElement;
const welcomeTitle = document.getElementById('welcome-title') as HTMLHeadingElement;
const welcomeDevNote = document.getElementById('welcome-dev-note') as HTMLParagraphElement;
const chkWelcomeDismiss = document.getElementById('chk-welcome-dismiss') as HTMLInputElement;
let pendingOnboardingAfterWelcome = false;

const confirmModal = document.getElementById('confirm-modal') as HTMLDivElement;
const confirmText = document.getElementById('confirm-text') as HTMLParagraphElement;
const doneModal = document.getElementById('done-modal') as HTMLDivElement;
const doneSummary = document.getElementById('done-summary') as HTMLDivElement;
let pendingConfirmId: string | null = null;
let localConfirmResolver: ((allowed: boolean) => void) | null = null;
const authorizedOrigins = new Set<string>();
const scanningTabs = new Set<number>();
let developerMode = false;
let voiceAutoRun = false;
let voiceSpeakReplies = false;

function applyDeveloperMode(enabled: boolean): void {
  developerMode = enabled;
  btnExtremeTest.classList.toggle('hidden', !enabled);
  btnScanFolder?.classList.toggle('hidden', !enabled);
  btnLogsSarif?.classList.toggle('hidden', !enabled);
}

function isLocalHostUrl(urlStr: string): boolean {
  try {
    const h = new URL(urlStr).hostname.toLowerCase();
    return h === 'localhost' || h === '127.0.0.1' || h === '::1' || h === '[::1]';
  } catch {
    return false;
  }
}

function confirmLocal(description: string): Promise<boolean> {
  return new Promise((resolve) => {
    localConfirmResolver = resolve;
    confirmText.textContent = description;
    confirmModal.classList.remove('hidden');
  });
}

async function ensureScanAuthorized(urlStr: string): Promise<boolean> {
  if (isLocalHostUrl(urlStr)) return true;
  let origin = '';
  try {
    origin = new URL(urlStr).origin;
  } catch {
    return false;
  }
  if (authorizedOrigins.has(origin)) return true;
  const ok = await confirmLocal(
    `Confirm you own or have explicit written permission to run a passive security audit on ${origin}. (Read-only checks only; no exploit payloads.)`
  );
  if (ok) authorizedOrigins.add(origin);
  return ok;
}

document.getElementById('btn-done-ok')?.addEventListener('click', () => {
  doneModal.classList.add('hidden');
});
document.getElementById('btn-done-copy')?.addEventListener('click', async () => {
  await navigator.clipboard.writeText(doneSummary.textContent || '');
});

function appendMessage(kind: 'user' | 'assistant' | 'step' | 'error', text: string, tabId = activeTabId): void {
  const st = getTabState(tabId);
  const div = document.createElement('div');
  div.className = `msg ${kind}`;
  div.textContent = text;
  st.container.appendChild(div);
  if (tabId === activeTabId) {
    chatMessages.scrollTop = chatMessages.scrollHeight;
  }
}

function setRunning(running: boolean): void {
  btnSend.disabled = running;
  btnVoice.disabled = running;
  btnTestSite.disabled = running;
  btnExtremeTest.disabled = running;
  if (btnScanFolder) btnScanFolder.disabled = running;
  btnStop.disabled = !running;
}

function normalizeSpokenText(text: string): string {
  return text
    .replace(/\b([a-z0-9-]+)\s+dot\s+(com|org|net|io|dev|in|co|ai|gov|edu)\b/gi, '$1.$2')
    .replace(/\s+/g, ' ')
    .trim();
}

function encodeWav16k(chunks: Float32Array[], inputRate: number): ArrayBuffer {
  const totalLen = chunks.reduce((n, c) => n + c.length, 0);
  const targetRate = 16000;
  const ratio = inputRate / targetRate;
  const outLen = Math.max(1, Math.floor(totalLen / ratio));
  const merged = new Float32Array(totalLen);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.length;
  }
  const buf = new ArrayBuffer(44 + outLen * 2);
  const view = new DataView(buf);
  const writeStr = (pos: number, s: string) => {
    for (let i = 0; i < s.length; i++) view.setUint8(pos + i, s.charCodeAt(i));
  };
  writeStr(0, 'RIFF');
  view.setUint32(4, 36 + outLen * 2, true);
  writeStr(8, 'WAVE');
  writeStr(12, 'fmt ');
  view.setUint32(16, 16, true);
  view.setUint16(20, 1, true); // PCM
  view.setUint16(22, 1, true); // mono
  view.setUint32(24, targetRate, true);
  view.setUint32(28, targetRate * 2, true);
  view.setUint16(32, 2, true);
  view.setUint16(34, 16, true);
  writeStr(36, 'data');
  view.setUint32(40, outLen * 2, true);

  for (let i = 0; i < outLen; i++) {
    const start = Math.floor(i * ratio);
    const end = Math.min(totalLen, Math.max(start + 1, Math.floor((i + 1) * ratio)));
    let sum = 0;
    for (let j = start; j < end; j++) sum += merged[j];
    const sample = Math.max(-1, Math.min(1, sum / (end - start)));
    view.setInt16(44 + i * 2, sample < 0 ? sample * 0x8000 : sample * 0x7fff, true);
  }
  return buf;
}

// ponytail: ScriptProcessorNode keeps WAV capture in one file with zero AudioWorklet asset overhead; upgrade if Electron removes it.
let isRecordingVoice = false;
let activeStream: MediaStream | null = null;
let activeAudioCtx: AudioContext | null = null;
let activeProcessor: ScriptProcessorNode | null = null;
let activeSource: MediaStreamAudioSourceNode | null = null;
let activeChunks: Float32Array[] = [];
let activeSampleRate = 48000;
let recordTimerId: ReturnType<typeof setInterval> | null = null;
let recordStartMs = 0;

function resetVoiceUi(): void {
  isRecordingVoice = false;
  if (recordTimerId) {
    clearInterval(recordTimerId);
    recordTimerId = null;
  }
  btnVoice.classList.remove('recording');
  iconMic.classList.remove('hidden');
  iconStopRec.classList.add('hidden');
  voiceTimer.classList.add('hidden');
  voiceTimer.textContent = '0:00';
  activeProcessor?.disconnect();
  activeSource?.disconnect();
  void activeAudioCtx?.close().catch(() => {});
  activeStream?.getTracks().forEach((t) => t.stop());
  activeProcessor = null;
  activeSource = null;
  activeAudioCtx = null;
  activeStream = null;
}

async function stopVoiceRecording(): Promise<void> {
  if (!isRecordingVoice) return;
  const chunks = activeChunks;
  const sampleRate = activeSampleRate;
  activeChunks = [];
  resetVoiceUi();
  if (chunks.length === 0) return;

  btnVoice.disabled = true;
  stepLog.textContent = 'Transcribing voice...';
  try {
    let peak = 0;
    for (const c of chunks) {
      for (let i = 0; i < c.length; i++) {
        const a = Math.abs(c[i]);
        if (a > peak) peak = a;
      }
    }
    if (peak < 0.003) {
      stepLog.textContent = 'Mic was silent — check mic volume/mute.';
      return;
    }
    const wavBuf = encodeWav16k(chunks, sampleRate);
    const rawText = await api.transcribeAudio(wavBuf, 'audio/wav');
    const text = normalizeSpokenText(rawText);
    if (!text) {
      stepLog.textContent = 'No speech detected.';
      return;
    }
    goalInput.value = goalInput.value.trim() ? `${goalInput.value.trim()} ${text}` : text;
    goalInput.focus();
    stepLog.textContent = 'Voice ready.';
    if (voiceAutoRun) chatForm.requestSubmit();
  } catch (err) {
    appendMessage('error', (err as Error).message || 'Voice transcription failed.');
    stepLog.textContent = 'Voice error.';
  } finally {
    btnVoice.disabled = btnSend.disabled;
  }
}

async function openPreferredMicStream(): Promise<MediaStream> {
  const initial = await navigator.mediaDevices.getUserMedia({ audio: true });
  const label = initial.getAudioTracks()[0]?.label || '';
  const isLoopback = /stereo mix|what u hear|loopback|wave out/i.test(label);
  if (!isLoopback || !navigator.mediaDevices.enumerateDevices) {
    return initial;
  }
  const devices = await navigator.mediaDevices.enumerateDevices();
  const realMic = devices.find(
    (d) =>
      d.kind === 'audioinput' &&
      d.deviceId !== 'default' &&
      /microphone|mic\b/i.test(d.label) &&
      !/stereo mix|what u hear|loopback|wave out/i.test(d.label)
  );
  if (!realMic) return initial;
  initial.getTracks().forEach((t) => t.stop());
  return navigator.mediaDevices.getUserMedia({ audio: { deviceId: { exact: realMic.deviceId } } });
}

btnVoice.addEventListener('click', async () => {
  if (isRecordingVoice) {
    void stopVoiceRecording();
    return;
  }
  if (!navigator.mediaDevices?.getUserMedia) {
    appendMessage('error', 'Voice recording is not supported on this device.');
    return;
  }
  try {
    const stream = await openPreferredMicStream();
    const ctx = new AudioContext();
    if (ctx.state === 'suspended') await ctx.resume();
    const src = ctx.createMediaStreamSource(stream);
    const proc = ctx.createScriptProcessor(4096, 1, 1);
    const silent = ctx.createGain();
    silent.gain.value = 0;

    activeChunks = [];
    activeStream = stream;
    activeAudioCtx = ctx;
    activeSource = src;
    activeProcessor = proc;
    activeSampleRate = ctx.sampleRate || 48000;
    proc.onaudioprocess = (e) => {
      if (isRecordingVoice) activeChunks.push(new Float32Array(e.inputBuffer.getChannelData(0)));
    };
    src.connect(proc);
    proc.connect(silent);
    silent.connect(ctx.destination);

    isRecordingVoice = true;
    recordStartMs = Date.now();
    btnVoice.classList.add('recording');
    iconMic.classList.add('hidden');
    iconStopRec.classList.remove('hidden');
    voiceTimer.classList.remove('hidden');
    const micName = (stream.getAudioTracks()[0]?.label || 'Mic').replace(/\s*\(.*\)$/, '').slice(0, 24);
    stepLog.textContent = `Listening (${micName})... click stop or press Esc.`;
    recordTimerId = setInterval(() => {
      const secs = Math.floor((Date.now() - recordStartMs) / 1000);
      voiceTimer.textContent = `${Math.floor(secs / 60)}:${String(secs % 60).padStart(2, '0')}`;
    }, 500);
  } catch (err) {
    resetVoiceUi();
    appendMessage('error', `Microphone error: ${(err as Error).message || 'Permission denied.'}`);
  }
});

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && isRecordingVoice) {
    void stopVoiceRecording();
  }
});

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

function downloadText(content: string, filename: string): void {
  const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}

async function downloadExport(format: 'json' | 'markdown' | 'html' | 'sarif', filename: string): Promise<void> {
  downloadText(await api.exportLogs(format), filename);
}
document.getElementById('btn-logs-json')?.addEventListener('click', () => void downloadExport('json', 'cursorpilot-logs.json'));
document.getElementById('btn-logs-md')?.addEventListener('click', () => void downloadExport('markdown', 'cursorpilot-report.md'));
document.getElementById('btn-logs-html')?.addEventListener('click', () => void downloadExport('html', 'cursorpilot-report.html'));
btnLogsSarif?.addEventListener('click', () => void downloadExport('sarif', 'cursorpilot-logs.sarif'));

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
    getTabState(activeTabId).url = current;
    updateActiveSite(current);
  }
});
startUrlInput.addEventListener('input', () => {
  getTabState(activeTabId).url = startUrlInput.value;
  if (!startUrlInput.value.trim()) {
    updateActiveSite(urlInput.value);
  }
});
siteLockToggle.addEventListener('change', () => {
  getTabState(activeTabId).lock = siteLockToggle.checked;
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
    activeSiteEl.textContent = host || '';
    activeSiteEl.title = host ? `Working on: ${host}` : '';
  } catch {
    activeSiteEl.textContent = '';
    activeSiteEl.title = '';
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

function selectSettingsTab(tab: 'general' | 'keys' | 'profile'): void {
  stabGeneral.classList.toggle('active', tab === 'general');
  stabKeys.classList.toggle('active', tab === 'keys');
  stabProfile.classList.toggle('active', tab === 'profile');
  spageGeneral.classList.toggle('hidden', tab !== 'general');
  spageKeys.classList.toggle('hidden', tab !== 'keys');
  spageProfile.classList.toggle('hidden', tab !== 'profile');
}

stabGeneral.addEventListener('click', () => selectSettingsTab('general'));
stabKeys.addEventListener('click', () => selectSettingsTab('keys'));
stabProfile.addEventListener('click', () => selectSettingsTab('profile'));

inputProvider.addEventListener('change', () => {
  const p = inputProvider.value as ProviderId;
  inputModelId.value = DEFAULT_MODELS[p];
  localUrlLabel.classList.toggle('hidden', p !== 'local');
});

async function openSettings(isOnboarding = false, initialTab: 'general' | 'keys' | 'profile' = 'general'): Promise<void> {
  const s = await api.getSettings();
  inputProvider.value = s.provider || 'openrouter';
  localUrlLabel.classList.toggle('hidden', inputProvider.value !== 'local');
  inputLocalUrl.value = s.localEndpoint || 'http://localhost:11434/v1/chat/completions';
  const toEntries = (arr?: string[], tags?: string[]): KeyEntry[] =>
    (arr || []).map((k, i) => ({ tag: tags?.[i] ?? `Key ${i + 1}`, key: k }));
  draftKeysByProvider = {
    openrouter: toEntries(s.keysByProvider?.openrouter, s.keyTagsByProvider?.openrouter),
    groq: toEntries(s.keysByProvider?.groq, s.keyTagsByProvider?.groq),
    nvidia: toEntries(s.keysByProvider?.nvidia, s.keyTagsByProvider?.nvidia),
    gemini: toEntries(s.keysByProvider?.gemini, s.keyTagsByProvider?.gemini),
    cerebras: toEntries(s.keysByProvider?.cerebras, s.keyTagsByProvider?.cerebras),
    mistral: toEntries(s.keysByProvider?.mistral, s.keyTagsByProvider?.mistral),
    local: [],
  };
  editingKeyProvider = (s.provider || 'openrouter') as ProviderId;
  selectKeyProvider(editingKeyProvider);
  inputModelId.value = s.modelId;
  inputMaxSteps.value = String(s.maxSteps);
  inputDevMode.checked = Boolean(s.developerMode);
  inputVoiceAutoRun.checked = Boolean(s.voiceAutoRun);
  inputVoiceSpeak.checked = Boolean(s.voiceSpeakReplies);
  inputProfileName.value = s.userProfile?.name || '';
  inputProfileEmail.value = s.userProfile?.email || '';
  inputProfilePhone.value = s.userProfile?.phone || '';
  inputProfileNotes.value = s.userProfile?.notes || '';
  inputProfileShare.checked = Boolean(s.userProfile?.shareWithAI);
  selectSettingsTab(initialTab);
  onboardingHint.classList.toggle('hidden', !isOnboarding);
  settingsModal.classList.remove('hidden');
}

async function dismissWelcome(openProfile: boolean): Promise<void> {
  welcomeModal.classList.add('hidden');
  if (chkWelcomeDismiss.checked) {
    const s = await api.getSettings();
    await api.saveSettings({ ...s, welcomeDismissed: true });
  }
  const needOnboarding = pendingOnboardingAfterWelcome;
  pendingOnboardingAfterWelcome = false;
  if (openProfile) {
    await openSettings(needOnboarding, 'profile');
  } else if (needOnboarding) {
    await openSettings(true, 'keys');
  }
}

document.getElementById('btn-welcome-start')?.addEventListener('click', () => void dismissWelcome(false));
document.getElementById('btn-welcome-profile')?.addEventListener('click', () => void dismissWelcome(true));

function clearChatAndLink(): void {
  const st = getTabState(activeTabId);
  st.container.innerHTML = '';
  st.status = 'Ready.';
  st.lastCountdownEl = null;
  st.lastRunPayload = null;
  st.url = '';
  st.lock = false;
  stepLog.textContent = 'Ready.';
  startUrlInput.value = '';
  siteLockToggle.checked = false;
  localStorage.removeItem('cp_last_url');
  updateActiveSite(urlInput.value);
}

document.getElementById('btn-clear')?.addEventListener('click', clearChatAndLink);
document.getElementById('btn-settings')?.addEventListener('click', () => void openSettings(false));
document.getElementById('btn-cancel-settings')?.addEventListener('click', () => {
  settingsModal.classList.add('hidden');
});
document.getElementById('btn-save-settings')?.addEventListener('click', async () => {
  const provider = inputProvider.value as ProviderId;
  const extractEntries = (entries: KeyEntry[]) => {
    const valid = entries.map((e) => ({ tag: e.tag.trim(), key: e.key.trim() })).filter((e) => e.key);
    return { keys: valid.map((e) => e.key), tags: valid.map((e) => e.tag) };
  };

  const pairs = {
    openrouter: extractEntries(draftKeysByProvider.openrouter),
    groq: extractEntries(draftKeysByProvider.groq),
    nvidia: extractEntries(draftKeysByProvider.nvidia),
    gemini: extractEntries(draftKeysByProvider.gemini),
    cerebras: extractEntries(draftKeysByProvider.cerebras),
    mistral: extractEntries(draftKeysByProvider.mistral),
  };

  const keysByProvider: Record<ProviderId, string[]> = {
    openrouter: pairs.openrouter.keys,
    groq: pairs.groq.keys,
    nvidia: pairs.nvidia.keys,
    gemini: pairs.gemini.keys,
    cerebras: pairs.cerebras.keys,
    mistral: pairs.mistral.keys,
    local: [],
  };
  const keyTagsByProvider: Record<ProviderId, string[]> = {
    openrouter: pairs.openrouter.tags,
    groq: pairs.groq.tags,
    nvidia: pairs.nvidia.tags,
    gemini: pairs.gemini.tags,
    cerebras: pairs.cerebras.tags,
    mistral: pairs.mistral.tags,
    local: [],
  };
  const activeKeys = keysByProvider[provider];

  await api.saveSettings({
    provider,
    apiKey: activeKeys[0] || '',
    apiKeys: activeKeys,
    keysByProvider,
    keyTagsByProvider,
    localEndpoint: inputLocalUrl.value.trim() || 'http://localhost:11434/v1/chat/completions',
    modelId: inputModelId.value.trim() || DEFAULT_MODELS[provider],
    maxSteps: Number(inputMaxSteps.value) || 20,
    developerMode: inputDevMode.checked,
    voiceAutoRun: inputVoiceAutoRun.checked,
    voiceSpeakReplies: inputVoiceSpeak.checked,
    userProfile: {
      name: inputProfileName.value.trim(),
      email: inputProfileEmail.value.trim(),
      phone: inputProfilePhone.value.trim(),
      notes: inputProfileNotes.value.trim(),
      shareWithAI: inputProfileShare.checked,
    },
  });
  applyDeveloperMode(inputDevMode.checked);
  voiceAutoRun = inputVoiceAutoRun.checked;
  voiceSpeakReplies = inputVoiceSpeak.checked;
  settingsModal.classList.add('hidden');
});

// Sensitive action confirmation
api.onConfirmSensitive(({ id, description }) => {
  pendingConfirmId = id;
  confirmText.textContent = description;
  confirmModal.classList.remove('hidden');
});
document.getElementById('btn-confirm-allow')?.addEventListener('click', () => {
  if (localConfirmResolver) {
    const r = localConfirmResolver;
    localConfirmResolver = null;
    confirmModal.classList.add('hidden');
    r(true);
    return;
  }
  if (pendingConfirmId) api.respondConfirmSensitive(pendingConfirmId, true);
  pendingConfirmId = null;
  confirmModal.classList.add('hidden');
});
document.getElementById('btn-confirm-deny')?.addEventListener('click', () => {
  if (localConfirmResolver) {
    const r = localConfirmResolver;
    localConfirmResolver = null;
    confirmModal.classList.add('hidden');
    r(false);
    return;
  }
  if (pendingConfirmId) api.respondConfirmSensitive(pendingConfirmId, false);
  pendingConfirmId = null;
  confirmModal.classList.add('hidden');
});

// Agent events (routed per tab so multiple tabs run independently in parallel)
async function runAgentTask(payload: RunPayload, statusText: string): Promise<void> {
  const tabId = payload.tabId ?? activeTabId;
  const pinned: RunPayload = { ...payload, tabId };
  const st = getTabState(tabId);
  st.lastRunPayload = pinned;
  st.running = true;
  st.status = statusText;
  if (tabId === activeTabId) {
    setRunning(true);
    stepLog.textContent = statusText;
  }
  try {
    await api.startAgent(pinned);
  } finally {
    st.running = false;
    if (tabId === activeTabId) setRunning(false);
  }
}

api.onAgentStep(({ tabId, text }) => {
  const st = getTabState(tabId);
  st.status = text;
  if (tabId === activeTabId) stepLog.textContent = text;
  if (/^Rate limit \(429\) — retrying in \d+s/.test(text)) {
    if (!st.lastCountdownEl) {
      st.lastCountdownEl = document.createElement('div');
      st.lastCountdownEl.className = 'msg step';
      st.container.appendChild(st.lastCountdownEl);
    }
    st.lastCountdownEl.textContent = text;
    if (tabId === activeTabId) chatMessages.scrollTop = chatMessages.scrollHeight;
    return;
  }
  st.lastCountdownEl = null;
  appendMessage('step', text, tabId);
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

api.onAgentDone(({ tabId, answer }) => {
  const st = getTabState(tabId);
  st.status = 'Done.';
  st.running = false;
  appendMessage('assistant', answer, tabId);
  playDoneChime();

  if (voiceSpeakReplies && 'speechSynthesis' in window && answer) {
    try {
      window.speechSynthesis.cancel();
      window.speechSynthesis.speak(new SpeechSynthesisUtterance(answer.slice(0, 400)));
    } catch {
      // Ignore speech synthesis errors
    }
  }

  if (tabId === activeTabId) {
    stepLog.textContent = 'Done.';
    setRunning(false);
    doneSummary.textContent = answer || 'Task completed.';
    doneModal.classList.remove('hidden');
  }

  if ((tabId !== activeTabId || !document.hasFocus()) && 'Notification' in window && Notification.permission !== 'denied') {
    const tabTitle = tabTitles.get(tabId) || 'Background tab';
    const noteTitle = tabId !== activeTabId ? `CursorPilot — ${tabTitle} Done` : 'CursorPilot — Task Complete';
    if (Notification.permission === 'granted') {
      new Notification(noteTitle, { body: answer.slice(0, 140) });
    } else {
      void Notification.requestPermission().then((perm) => {
        if (perm === 'granted') {
          new Notification(noteTitle, { body: answer.slice(0, 140) });
        }
      });
    }
  }
});
api.onAgentError(({ tabId, message }) => {
  const st = getTabState(tabId);
  st.lastCountdownEl = null;
  st.status = 'Error.';
  st.running = false;
  if (tabId === activeTabId) {
    stepLog.textContent = 'Error.';
    setRunning(false);
  }
  const div = document.createElement('div');
  div.className = 'msg error';
  div.textContent = message;
  if (st.lastRunPayload) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn-surface btn-xs';
    btn.style.marginTop = '6px';
    btn.style.display = 'block';
    btn.textContent = 'Continue';
    const payload = st.lastRunPayload;
    btn.addEventListener('click', () => {
      btn.disabled = true;
      void runAgentTask({ ...payload, tabId, forceNavigate: false }, 'Continuing...');
    });
    div.appendChild(btn);
  }
  st.container.appendChild(div);
  if (tabId === activeTabId) chatMessages.scrollTop = chatMessages.scrollHeight;
});

const SLASH_COMMANDS = [
  { cmd: '/chat', usage: '/chat <question>', desc: 'Chat directly with AI (no browser)', devOnly: false },
  { cmd: '/error', usage: '/error [question]', desc: 'Analyze recent error logs', devOnly: false },
  { cmd: '/test', usage: '/test [notes]', desc: 'Run Test Site QA crawl', devOnly: false },
  { cmd: '/security', usage: '/security [notes]', desc: 'Run Security Audit', devOnly: true },
  { cmd: '/saas', usage: '/saas [/api/path...]', desc: 'Audit leaks, JWTs & optional /api/* auth guards', devOnly: true },
  { cmd: '/scan-local', usage: '/scan-local', desc: 'Scan a local project folder before deploying', devOnly: true },
  { cmd: '/bounty', usage: '/bounty [notes]', desc: 'Generate Bug Bounty report', devOnly: true },
  { cmd: '/open', usage: '/open <url>', desc: 'Open URL in current tab', devOnly: false },
  { cmd: '/tab', usage: '/tab [url]', desc: 'Open a new browser tab', devOnly: false },
  { cmd: '/inspect', usage: '/inspect', desc: 'Open Chrome DevTools', devOnly: false },
  { cmd: '/mcp', usage: '/mcp [headers|paths|logs] [url]', desc: 'Run local MCP tool', devOnly: true },
  { cmd: '/clear', usage: '/clear', desc: 'Clear chat messages', devOnly: false },
  { cmd: '/faq', usage: '/faq', desc: 'Show what CursorPilot can do', devOnly: false },
  { cmd: '/help', usage: '/help', desc: 'List all slash commands', devOnly: false },
];

function answerBuiltInFaq(raw: string): string | null {
  const q = raw.trim();
  const hasUrl = /(?:https?:\/\/|www\.|[a-z0-9-]+\.(?:com|org|net|io|dev|ai|in)\b)/i.test(q);
  if (hasUrl && !/^\/faq\b/i.test(q)) return null;

  const caps = [
    'CursorPilot can:',
    '- Browse & act: open websites, search, read pages, click (including Shadow DOM/iframes), fill forms, select dropdowns, press keys, and go back/forward.',
    '- Multi-tab tasks: run 2+ tabs simultaneously, or open a second tab, save_note, close it, and apply that info back in Tab 1.',
    '- Offline voice: click the mic icon (bundled local whisper.cpp — no API key or internet needed).',
    '- QA & debugging: Test Site crawls your site/localhost for errors, broken links, images, accessibility, performance, and exports reports.',
    developerMode
      ? '- Developer / Tester Mode: Security Audit, /security, /bounty, and /mcp are enabled.'
      : '- Security tools: hidden for regular users (turn on Developer / Tester Mode in Settings → General).',
    '- Direct chat: /chat <question> or /error to explain browser logs.',
    'Limits: does not solve CAPTCHAs, read cross-origin iframes, or click canvas-only UIs.',
  ].join('\n');

  if (/^\/faq\b/i.test(q) || /^(what\s+(can|tasks?\s+can|do)\s+(you|this\s+app|cursorpilot)\s+do|what\s+are\s+your\s+features)\??$/i.test(q)) {
    return caps;
  }
  if (/^(who\s+(made|built|created|developed)\s+(you|this|cursorpilot))\??$/i.test(q)) {
    return 'CursorPilot was built by Subarno Mondal (RIVU) — https://github.com/subarnomondal | https://subarno-portfolio.vercel.app';
  }
  if (/^(does\s+voice\s+need|is\s+voice\s+free|how\s+(do\s+i|to)\s+use\s+voice)\b/i.test(q)) {
    return 'Voice control is free and 100% offline using bundled whisper.cpp (no API key needed). Click the mic icon beside Run, speak, then click stop (or press Esc).';
  }
  if (/^(is\s+(this|cursorpilot)\s+free|do\s+i\s+need\s+(a\s+)?paid\s+key)\??$/i.test(q)) {
    return 'Yes, CursorPilot is free. Use free-tier keys from OpenRouter, Groq, NVIDIA NIM, Gemini, Cerebras, or Mistral — or no key at all with Ollama / LM Studio (Local LLM).';
  }
  if (/^(will\s+uninstalling|where\s+are\s+my\s+api\s+keys|do\s+my\s+keys\s+get\s+deleted)\b/i.test(q)) {
    return 'Your API keys are encrypted locally in %APPDATA%\\CursorPilot via OS safeStorage and stay intact across updates and uninstalls unless you delete that folder manually.';
  }
  if (/^(where\s+is\s+security|how\s+to\s+enable\s+(dev|developer|security))\b/i.test(q)) {
    return 'Open Settings → General and check "Developer / Tester Mode" to show Security Audit, /security, /bounty, and /mcp.';
  }
  return null;
}

function visibleSlashCommands() {
  return SLASH_COMMANDS.filter((c) => developerMode || !c.devOnly);
}

function updateSlashMenu(): void {
  const val = goalInput.value;
  if (!val.startsWith('/') || val.includes(' ') || val.includes('\n')) {
    slashMenu.classList.add('hidden');
    return;
  }
  const q = val.toLowerCase();
  const matches = visibleSlashCommands().filter((c) => c.cmd.startsWith(q));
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
    appendMessage('assistant', visibleSlashCommands().map((c) => `${c.usage} — ${c.desc}`).join('\n'));
    return;
  }
  const faqReply = answerBuiltInFaq(rawGoal);
  if (faqReply) {
    goalInput.value = '';
    appendMessage('user', rawGoal);
    appendMessage('assistant', faqReply);
    stepLog.textContent = 'Ready.';
    return;
  }
  if (/^\/clear\b/i.test(rawGoal)) {
    goalInput.value = '';
    clearChatAndLink();
    return;
  }
  if (/^\/inspect\b/i.test(rawGoal)) {
    goalInput.value = '';
    void api.openDevTools();
    return;
  }
  if (/^\/mcp\b/i.test(rawGoal)) {
    if (!developerMode) {
      goalInput.value = '';
      appendMessage('assistant', 'Developer / Tester tools are hidden. Turn on Developer / Tester Mode in Settings to use /mcp.');
      return;
    }
    const args = rawGoal.replace(/^\/mcp\s*/i, '').trim().split(/\s+/);
    const sub = (args[0] || 'logs').toLowerCase();
    const targetUrl = normalizeAndValidateUrl(args[1] || urlInput.value.trim() || '');
    goalInput.value = '';

    if (sub === 'headers' && targetUrl) {
      appendMessage('user', rawGoal);
      await runAgentTask(
        {
          goal: `Run check_security_headers on ${targetUrl} and report the result.`,
          startUrl: targetUrl,
          siteLock: true,
        },
        'Checking security headers...'
      );
      return;
    }
    if (sub === 'paths' && targetUrl) {
      appendMessage('user', rawGoal);
      await runAgentTask(
        {
          goal: `Run check_exposed_paths on ${targetUrl} and report the result.`,
          startUrl: targetUrl,
          siteLock: true,
        },
        'Checking exposed paths...'
      );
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
  if (/^\/saas\b/i.test(rawGoal)) {
    const rest = rawGoal.replace(/^\/saas\s*/i, '').trim();
    const apiPaths = rest.split(/[\s,]+/).filter((p) => p.startsWith('/'));
    const notes = rest.split(/\s+/).filter((p) => !p.startsWith('/')).join(' ');
    const fieldUrl = startUrlInput.value.trim() || urlInput.value.trim();
    goalInput.value = '';
    await executeSecurityAudit(fieldUrl, notes, false, apiPaths);
    return;
  }
  if (/^\/scan-local\b/i.test(rawGoal)) {
    goalInput.value = '';
    await executeLocalFolderScan();
    return;
  }
  if (/^\/bounty\b/i.test(rawGoal)) {
    const fieldUrl = startUrlInput.value.trim() || urlInput.value.trim();
    const notes = rawGoal.replace(/^\/bounty\s*/i, '').trim();
    goalInput.value = '';
    await executeSecurityAudit(fieldUrl, notes, true);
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
  const urlMatch = rawGoal.match(
    /(?:^|[\s("'])((?:https?:\/\/|www\.)[^\s]+|(?:[a-z0-9-]+\.)+(?:com|org|net|io|dev|ai|co|in|gov|edu|app|me|xyz|tv|gg|info|biz|uk|us|de|fr|jp|ly|so)(?:\/[^\s]*)?)/i
  );
  if (urlMatch && (!fieldUrl || !siteLockToggle.checked)) {
    const cleanedUrl = urlMatch[1].replace(/[.,;:!?)]+$/, '');
    const valid = normalizeAndValidateUrl(cleanedUrl);
    if (!valid) {
      appendMessage('error', `Invalid URL in message: "${urlMatch[1]}".`);
      return;
    }
    startUrl = valid;
    forceNavigate = true;
    startUrlInput.value = valid;
    goal = rawGoal.replace(urlMatch[1], '').replace(/\s+/g, ' ').trim() || `Explore ${valid}`;
  } else if (fieldUrl) {
    const valid = normalizeAndValidateUrl(fieldUrl);
    if (!valid) {
      appendMessage('error', `Invalid website link: "${fieldUrl}". Please enter a valid URL like https://example.com.`);
      return;
    }
    startUrl = valid;
  }

  if (startUrl) {
    getTabState(activeTabId).url = startUrl;
    updateActiveSite(startUrl);
  }

  goalInput.value = '';
  appendMessage('user', rawGoal, activeTabId);
  await runAgentTask(
    {
      goal,
      startUrl,
      siteLock: siteLockToggle.checked,
      forceNavigate,
      tabId: activeTabId,
    },
    'Starting...'
  );
});

btnStop.addEventListener('click', () => {
  const st = getTabState(activeTabId);
  st.running = false;
  if (scanningTabs.has(activeTabId)) {
    void api.stopSecurityScan(activeTabId);
  } else {
    void api.stopAgent(activeTabId);
  }
  setRunning(false);
});

api.onSecurityProgress(({ tabId, text, done, total }) => {
  const label = total > 0 ? `[${done}/${total}] ${text}` : text;
  const st = getTabState(tabId);
  st.status = label;
  if (tabId === activeTabId) stepLog.textContent = label;
});

function summarizeReportForAI(report: SecurityScanReport): string {
  const lines = [
    `Target: ${report.url} | Grade: ${report.grade} (${report.score}/100) | Pages: ${report.pagesScanned.length}`,
    `Findings (${report.findings.length} total, showing top ${Math.min(12, report.findings.length)}):`,
    ...report.findings.slice(0, 12).map((f) => {
      const ev = f.evidence.replace(/\s+/g, ' ').slice(0, 100);
      return `- [${f.severity.toUpperCase()}] ${f.title} (${f.target}) — ${ev}`;
    }),
  ];
  return lines.join('\n').slice(0, 3200);
}

function renderSecurityReportCard(report: SecurityScanReport, tabId: number): void {
  const st = getTabState(tabId);
  const card = document.createElement('div');
  card.className = 'security-card';

  const head = document.createElement('div');
  head.className = 'sec-head';
  const gradeEl = document.createElement('div');
  gradeEl.className = `sec-grade grade-${report.grade.toLowerCase()}`;
  gradeEl.textContent = report.grade;
  const titleWrap = document.createElement('div');
  titleWrap.className = 'sec-title-wrap';
  const title = document.createElement('div');
  title.className = 'sec-title';
  title.textContent = `Security Audit: ${report.score}/100`;
  const meta = document.createElement('div');
  meta.className = 'sec-meta';
  meta.textContent = `${report.url} · ${report.pagesScanned.length} page(s)`;
  meta.title = report.url;
  titleWrap.append(title, meta);
  head.append(gradeEl, titleWrap);
  card.appendChild(head);

  const counts: Record<FindingSeverity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  report.findings.forEach((f) => { counts[f.severity]++; });
  const countsRow = document.createElement('div');
  countsRow.className = 'sec-counts';
  (['critical', 'high', 'medium', 'low', 'info'] as FindingSeverity[]).forEach((sev) => {
    if (counts[sev] === 0 && sev !== 'info') return;
    const pill = document.createElement('span');
    pill.className = `sec-pill ${sev}`;
    pill.textContent = `${sev[0].toUpperCase()}${sev.slice(1)}: ${counts[sev]}`;
    countsRow.appendChild(pill);
  });
  card.appendChild(countsRow);

  const list = document.createElement('div');
  list.className = 'sec-findings';
  const shown = report.findings.slice(0, 12);
  if (shown.length === 0) {
    const ok = document.createElement('div');
    ok.className = 'sec-finding-head';
    ok.textContent = 'No issues found in passive checks.';
    list.appendChild(ok);
  } else {
    shown.forEach((f, idx) => {
      const row = document.createElement('div');
      row.className = `sec-finding ${f.severity}`;
      const fHead = document.createElement('div');
      fHead.className = 'sec-finding-head';
      fHead.textContent = `[${f.severity.toUpperCase()}] ${f.title}`;
      const fBody = document.createElement('div');
      fBody.className = `sec-finding-body${idx < 3 || f.severity === 'critical' || f.severity === 'high' ? '' : ' hidden'}`;

      const owasp = document.createElement('div');
      owasp.textContent = `${f.category}${f.owasp ? ` · ${f.owasp}` : ''} · ${f.target}`;
      const why = document.createElement('div');
      why.textContent = `Why it matters: ${f.whyItMatters}`;
      const ev = document.createElement('div');
      ev.textContent = `Evidence: ${f.evidence}`;
      const fix = document.createElement('pre');
      fix.className = 'sec-fix';
      fix.textContent = f.remediation;

      fBody.append(owasp, why, ev, fix);
      row.append(fHead, fBody);
      row.addEventListener('click', () => fBody.classList.toggle('hidden'));
      list.appendChild(row);
    });
  }
  card.appendChild(list);

  const actions = document.createElement('div');
  actions.className = 'sec-actions';
  const mkBtn = (label: string, onClick: () => void) => {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'btn-surface btn-xs';
    b.textContent = label;
    b.addEventListener('click', onClick);
    return b;
  };
  actions.append(
    mkBtn('AI Summary & Fixes', () => {
      void (async () => {
        stepLog.textContent = 'Asking AI to prioritize fixes...';
        try {
          const reply = await api.chatDirect(
            `Explain these passive security findings in plain English for a solo website owner, prioritized by urgency with concrete first steps:\n${summarizeReportForAI(report)}`
          );
          appendMessage('assistant', reply, tabId);
          stepLog.textContent = 'Ready.';
        } catch (err) {
          appendMessage('error', (err as Error).message || 'AI summary failed.', tabId);
          stepLog.textContent = 'Error.';
        }
      })();
    }),
    mkBtn('Export MD', () => {
      void api.exportSecurityReport({ tabId, format: 'markdown' })
        .then((txt) => downloadText(txt, 'cursorpilot-security-report.md'))
        .catch((err) => appendMessage('error', (err as Error).message, tabId));
    }),
    mkBtn('Export HTML', () => {
      void api.exportSecurityReport({ tabId, format: 'html' })
        .then((txt) => downloadText(txt, 'cursorpilot-security-report.html'))
        .catch((err) => appendMessage('error', (err as Error).message, tabId));
    }),
    mkBtn('Export SARIF', () => {
      void api.exportSecurityReport({ tabId, format: 'sarif' })
        .then((txt) => downloadText(txt, 'cursorpilot-security-report.sarif'))
        .catch((err) => appendMessage('error', (err as Error).message, tabId));
    })
  );
  card.appendChild(actions);

  const disc = document.createElement('div');
  disc.className = 'sec-disclaimer';
  disc.textContent = COVERAGE_DISCLAIMER;
  card.appendChild(disc);

  st.container.appendChild(card);
  if (tabId === activeTabId) chatMessages.scrollTop = chatMessages.scrollHeight;
}

async function executeLocalFolderScan(): Promise<void> {
  if (!developerMode) {
    appendMessage('assistant', 'Security tools are hidden. Turn on Developer / Tester Mode in Settings to use Scan Folder.');
    return;
  }
  const tabId = activeTabId;
  const st = getTabState(tabId);
  st.running = true;
  st.status = 'Waiting for project folder selection...';
  setRunning(true);
  stepLog.textContent = st.status;
  try {
    const report = await api.scanLocalFolder(tabId);
    if (!report) {
      st.status = 'Local scan cancelled.';
      if (tabId === activeTabId) stepLog.textContent = st.status;
      return;
    }
    appendMessage('user', `[Local Project Scan] ${report.pagesScanned[0] || report.url}`, tabId);
    renderSecurityReportCard(report, tabId);
    st.status = `Done. Grade ${report.grade} (${report.score}/100)`;
    if (tabId === activeTabId) stepLog.textContent = st.status;
  } catch (err) {
    appendMessage('error', (err as Error).message || 'Local folder scan failed.', tabId);
    st.status = 'Local scan error.';
    if (tabId === activeTabId) stepLog.textContent = st.status;
  } finally {
    st.running = false;
    if (tabId === activeTabId) setRunning(false);
  }
}

btnScanFolder?.addEventListener('click', () => {
  void executeLocalFolderScan();
});

async function executeSecurityAudit(rawUrl: string, customNotes: string, asBounty: boolean, apiPaths?: string[]): Promise<void> {
  if (!developerMode) {
    appendMessage('assistant', 'Security tools are hidden. Turn on Developer / Tester Mode in Settings to use Security Audit.');
    return;
  }
  const valid = normalizeAndValidateUrl(rawUrl);
  if (!valid) {
    appendMessage('error', `Please enter a valid Website link (e.g. https://example.com) before running ${asBounty ? '/bounty' : 'Security Audit'}.`);
    return;
  }
  if (!(await ensureScanAuthorized(valid))) {
    appendMessage('assistant', 'Security audit cancelled (authorization not confirmed).');
    return;
  }

  const tabId = activeTabId;
  const st = getTabState(tabId);
  startUrlInput.value = valid;
  siteLockToggle.checked = true;
  st.url = valid;
  st.lock = true;
  updateActiveSite(valid);

  appendMessage('user', `${asBounty ? '[Bug Bounty Audit]' : '[Security Audit]'} ${valid}${customNotes ? ` — ${customNotes}` : ''}`, tabId);
  scanningTabs.add(tabId);
  st.running = true;
  st.status = 'Starting passive security scan...';
  setRunning(true);
  stepLog.textContent = st.status;
  try {
    const report = await api.runSecurityScan({ tabId, startUrl: valid, maxPages: 8, apiPaths });
    renderSecurityReportCard(report, tabId);
    st.status = `Done. Grade ${report.grade} (${report.score}/100)`;
    if (tabId === activeTabId) stepLog.textContent = st.status;

    if (asBounty) {
      stepLog.textContent = 'Formatting Bug Bounty report...';
      const narrative = await api.chatDirect(
        `Format these passive security findings as a concise, responsible-disclosure Bug Bounty Report (Title, Severity, Target, Safe Evidence, Non-Destructive Steps to Reproduce, Impact, Remediation).${customNotes ? ` Scope notes: ${customNotes}` : ''}\n${summarizeReportForAI(report)}`
      );
      appendMessage('assistant', narrative, tabId);
      st.status = 'Bug Bounty report ready.';
      if (tabId === activeTabId) stepLog.textContent = st.status;
    }
  } catch (err) {
    const msg = (err as Error).message || 'Security scan failed.';
    appendMessage('error', msg, tabId);
    st.status = msg.includes('cancelled') ? 'Scan stopped.' : 'Scan error.';
    if (tabId === activeTabId) stepLog.textContent = st.status;
  } finally {
    scanningTabs.delete(tabId);
    st.running = false;
    if (tabId === activeTabId) setRunning(false);
  }
}

btnTestSite.addEventListener('click', async () => {
  const fieldUrl = startUrlInput.value.trim() || urlInput.value.trim();
  const valid = normalizeAndValidateUrl(fieldUrl);
  if (!valid) {
    appendMessage('error', 'Please enter a valid Website link (e.g. https://example.com) before testing.');
    return;
  }
  startUrlInput.value = valid;
  siteLockToggle.checked = true;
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
  await runAgentTask({ goal: testGoal, startUrl: valid, siteLock: true }, 'Starting website test...');
});

btnExtremeTest.addEventListener('click', async () => {
  const fieldUrl = startUrlInput.value.trim() || urlInput.value.trim();
  const custom = goalInput.value.trim();
  goalInput.value = '';
  await executeSecurityAudit(fieldUrl, custom, false);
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
  await api.getVersion();
  const verEl = document.getElementById('app-version');
  if (verEl) verEl.textContent = 'v1.S.3';
  allLogs = await api.getLogs();
  renderLogs();
  localStorage.removeItem('cp_last_url');
  const s = await api.getSettings();
  applyDeveloperMode(Boolean(s.developerMode));
  voiceAutoRun = Boolean(s.voiceAutoRun);
  voiceSpeakReplies = Boolean(s.voiceSpeakReplies);
  const needsKey = !s.apiKeys?.length && !s.apiKey;
  if (!s.welcomeDismissed) {
    const userName = s.userProfile?.name?.trim();
    welcomeTitle.textContent = userName ? `Welcome back, ${userName}!` : 'Welcome to CursorPilot v1.S.3!';
    welcomeDevNote.classList.toggle('hidden', !s.developerMode);
    pendingOnboardingAfterWelcome = needsKey;
    welcomeModal.classList.remove('hidden');
  } else if (needsKey) {
    await openSettings(true, 'keys');
  }
})();
