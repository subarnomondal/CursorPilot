import { contextBridge, ipcRenderer } from 'electron';

export type ProviderId = 'openrouter' | 'groq' | 'nvidia' | 'gemini' | 'cerebras' | 'mistral' | 'local';

export interface SettingsPayload {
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
  userProfile?: {
    name: string;
    email: string;
    phone: string;
    notes: string;
    shareWithAI: boolean;
  };
}

contextBridge.exposeInMainWorld('cursorPilot', {
  navigate: (url: string) => ipcRenderer.invoke('browser:navigate', url),
  goBack: () => ipcRenderer.invoke('browser:back'),
  goForward: () => ipcRenderer.invoke('browser:forward'),
  reload: () => ipcRenderer.invoke('browser:reload'),
  openDevTools: () => ipcRenderer.invoke('browser:devtools'),
  newTab: (url?: string): Promise<number> => ipcRenderer.invoke('tabs:new', url),
  switchTab: (id: number): Promise<void> => ipcRenderer.invoke('tabs:switch', id),
  closeTab: (id: number): Promise<void> => ipcRenderer.invoke('tabs:close', id),
  onTabsUpdated: (cb: (tabs: Array<{ id: number; title: string; url: string; active: boolean; running?: boolean }>) => void) => {
    ipcRenderer.on('tabs:updated', (_e, tabs) => cb(tabs));
  },
  setChatWidth: (width: number) => ipcRenderer.send('layout:set-chat-width', width),
  onUrlChange: (cb: (url: string) => void) => {
    ipcRenderer.on('browser:url-changed', (_e, url: string) => cb(url));
  },

  getSettings: (): Promise<SettingsPayload> => ipcRenderer.invoke('settings:get'),
  getVersion: (): Promise<string> => ipcRenderer.invoke('app:version'),
  saveSettings: (s: SettingsPayload): Promise<void> => ipcRenderer.invoke('settings:save', s),

  startAgent: (payload: { goal: string; startUrl?: string; siteLock?: boolean; forceNavigate?: boolean; tabId?: number }): Promise<void> =>
    ipcRenderer.invoke('agent:start', payload),
  stopAgent: (tabId?: number): Promise<void> => ipcRenderer.invoke('agent:stop', tabId),
  chatDirect: (prompt: string): Promise<string> => ipcRenderer.invoke('agent:chat', prompt),
  transcribeAudio: (audioBytes: ArrayBuffer, mimeType: string): Promise<string> =>
    ipcRenderer.invoke('voice:transcribe', audioBytes, mimeType),
  onAgentStep: (cb: (ev: { tabId: number; text: string }) => void) => {
    ipcRenderer.on('agent:step', (_e, ev: { tabId: number; text: string }) => cb(ev));
  },
  onAgentDone: (cb: (ev: { tabId: number; answer: string }) => void) => {
    ipcRenderer.on('agent:done', (_e, ev: { tabId: number; answer: string }) => cb(ev));
  },
  onAgentError: (cb: (ev: { tabId: number; message: string }) => void) => {
    ipcRenderer.on('agent:error', (_e, ev: { tabId: number; message: string }) => cb(ev));
  },
  onConfirmSensitive: (cb: (req: { id: string; description: string }) => void) => {
    ipcRenderer.on('agent:confirm-sensitive', (_e, req: { id: string; description: string }) => cb(req));
  },
  respondConfirmSensitive: (id: string, allowed: boolean) => {
    ipcRenderer.send('agent:confirm-response', { id, allowed });
  },

  getLogs: () => ipcRenderer.invoke('logs:get'),
  clearLogs: () => ipcRenderer.invoke('logs:clear'),
  exportLogs: (format: 'json' | 'markdown' | 'html' | 'sarif'): Promise<string> => ipcRenderer.invoke('logs:export', format),
  runSecurityScan: (payload: { tabId?: number; startUrl?: string; maxPages?: number; apiPaths?: string[] }) =>
    ipcRenderer.invoke('security:run-scan', payload),
  scanLocalFolder: (tabId?: number) => ipcRenderer.invoke('security:scan-local-folder', tabId),
  stopSecurityScan: (tabId?: number): Promise<void> => ipcRenderer.invoke('security:stop-scan', tabId),
  exportSecurityReport: (payload: { tabId?: number; format: 'json' | 'markdown' | 'html' | 'sarif' }): Promise<string> =>
    ipcRenderer.invoke('security:export-report', payload),
  onSecurityProgress: (cb: (ev: { tabId: number; text: string; done: number; total: number }) => void) => {
    ipcRenderer.on('security:progress', (_e, ev: { tabId: number; text: string; done: number; total: number }) => cb(ev));
  },
  onLogEntry: (cb: (entry: unknown) => void) => {
    ipcRenderer.on('logs:entry', (_e, entry) => cb(entry));
  },
  onUpdateAvailable: (cb: (info: { version: string; url: string }) => void) => {
    ipcRenderer.on('app:update-available', (_e, info: { version: string; url: string }) => cb(info));
  },
});
