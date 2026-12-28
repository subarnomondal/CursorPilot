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
  onTabsUpdated: (cb: (tabs: Array<{ id: number; title: string; url: string; active: boolean }>) => void) => {
    ipcRenderer.on('tabs:updated', (_e, tabs) => cb(tabs));
  },
  setChatWidth: (width: number) => ipcRenderer.send('layout:set-chat-width', width),
  onUrlChange: (cb: (url: string) => void) => {
    ipcRenderer.on('browser:url-changed', (_e, url: string) => cb(url));
  },

  getSettings: (): Promise<SettingsPayload> => ipcRenderer.invoke('settings:get'),
  getVersion: (): Promise<string> => ipcRenderer.invoke('app:version'),
  saveSettings: (s: SettingsPayload): Promise<void> => ipcRenderer.invoke('settings:save', s),

  startAgent: (payload: { goal: string; startUrl?: string; siteLock?: boolean; forceNavigate?: boolean }): Promise<void> =>
    ipcRenderer.invoke('agent:start', payload),
  stopAgent: (): Promise<void> => ipcRenderer.invoke('agent:stop'),
  chatDirect: (prompt: string): Promise<string> => ipcRenderer.invoke('agent:chat', prompt),
  transcribeAudio: (audioBytes: ArrayBuffer, mimeType: string): Promise<string> =>
    ipcRenderer.invoke('voice:transcribe', audioBytes, mimeType),
  onAgentStep: (cb: (text: string) => void) => {
    ipcRenderer.on('agent:step', (_e, text: string) => cb(text));
  },
  onAgentDone: (cb: (answer: string) => void) => {
    ipcRenderer.on('agent:done', (_e, answer: string) => cb(answer));
  },
  onAgentError: (cb: (msg: string) => void) => {
    ipcRenderer.on('agent:error', (_e, msg: string) => cb(msg));
  },
  onConfirmSensitive: (cb: (req: { id: string; description: string }) => void) => {
    ipcRenderer.on('agent:confirm-sensitive', (_e, req: { id: string; description: string }) => cb(req));
  },
  respondConfirmSensitive: (id: string, allowed: boolean) => {
    ipcRenderer.send('agent:confirm-response', { id, allowed });
  },

  getLogs: () => ipcRenderer.invoke('logs:get'),
  clearLogs: () => ipcRenderer.invoke('logs:clear'),
  exportLogs: (format: 'json' | 'markdown' | 'html'): Promise<string> => ipcRenderer.invoke('logs:export', format),
  onLogEntry: (cb: (entry: unknown) => void) => {
    ipcRenderer.on('logs:entry', (_e, entry) => cb(entry));
  },
  onUpdateAvailable: (cb: (info: { version: string; url: string }) => void) => {
    ipcRenderer.on('app:update-available', (_e, info: { version: string; url: string }) => cb(info));
  },
});
