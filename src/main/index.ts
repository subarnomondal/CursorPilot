import { app, BrowserWindow, dialog, ipcMain, nativeImage, session, WebContentsView } from 'electron';
import { execFile } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { injectCursor, waitIfLoading } from '../agent/cdp';
import { ErrorLogger } from '../agent/errorLogger';
import { AgentRunner, chatDirect } from '../agent/loop';
import { scanLocalProjectFolder, SecurityScanReport } from '../agent/securityChecks';
import { runFullSecurityScan } from '../agent/securityTools';
import { AppSettings, loadSettings, saveSettings } from './settings';

interface BrowserTab {
  id: number;
  title: string;
  url: string;
  view: WebContentsView;
}

let mainWindow: BrowserWindow | null = null;
let tabs: BrowserTab[] = [];
let activeTabId = 0;
let nextTabId = 1;

const runnersByTab = new Map<number, AgentRunner>();
const activeScanByTab = new Map<number, AbortController>();
const lastScanByTab = new Map<number, SecurityScanReport>();
const errorLogger = new ErrorLogger((entry) => {
  mainWindow?.webContents.send('logs:entry', entry);
});
const pendingConfirmations = new Map<string, { tabId: number; resolve: (allowed: boolean) => void }>();

const TOP_BAR_HEIGHT = 82; // 48px URL bar + 34px tab strip
let chatWidth = 420;

function requireDeveloperMode(): void {
  if (!loadSettings().developerMode) {
    throw new Error('Developer / Tester Mode is disabled.');
  }
}

function stopTabRunner(tabId: number): void {
  const scanCtrl = activeScanByTab.get(tabId);
  if (scanCtrl) {
    scanCtrl.abort();
    activeScanByTab.delete(tabId);
  }
  const runner = runnersByTab.get(tabId);
  if (runner) {
    runner.stop();
    runnersByTab.delete(tabId);
  }
  for (const [cid, entry] of pendingConfirmations) {
    if (entry.tabId === tabId) {
      entry.resolve(false);
      pendingConfirmations.delete(cid);
    }
  }
  sendTabsUpdate();
}

function getActiveTab(): BrowserTab | undefined {
  return tabs.find((t) => t.id === activeTabId) || tabs[0];
}

function sendTabsUpdate(): void {
  mainWindow?.webContents.send(
    'tabs:updated',
    tabs.map((t) => ({
      id: t.id,
      title: t.title || 'New Tab',
      url: t.url,
      active: t.id === activeTabId,
      running: runnersByTab.has(t.id) || activeScanByTab.has(t.id),
    }))
  );
  const active = getActiveTab();
  if (active) {
    mainWindow?.webContents.send('browser:url-changed', active.url);
  }
}

function layoutBrowserView(): void {
  const active = getActiveTab();
  if (!mainWindow || !active) return;
  const [width, height] = mainWindow.getContentSize();
  const clampedChatWidth = Math.max(280, Math.min(chatWidth, width - 360));
  const leftWidth = Math.max(0, width - clampedChatWidth);
  active.view.setBounds({
    x: 0,
    y: TOP_BAR_HEIGHT,
    width: leftWidth,
    height: Math.max(0, height - TOP_BAR_HEIGHT),
  });
}

function switchTab(id: number): void {
  if (!mainWindow) return;
  const target = tabs.find((t) => t.id === id);
  if (!target) return;
  const prev = getActiveTab();
  if (prev && prev.id !== target.id) {
    mainWindow.contentView.removeChildView(prev.view);
  }
  activeTabId = target.id;
  mainWindow.contentView.addChildView(target.view);
  layoutBrowserView();
  sendTabsUpdate();
}

function createTab(rawUrl = 'https://www.google.com', activate = true): BrowserTab {
  const id = nextTabId++;
  const url = /^https?:\/\//i.test(rawUrl) ? rawUrl : `https://${rawUrl}`;
  const view = new WebContentsView({
    webPreferences: {
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      backgroundThrottling: false,
    },
  });

  const tab: BrowserTab = { id, title: 'Loading...', url, view };
  tabs.push(tab);

  const wc = view.webContents;
  errorLogger.attach(wc);
  wc.setWindowOpenHandler(({ url: openUrl }) => {
    if (/^https?:\/\//i.test(openUrl)) {
      createTab(openUrl, true);
    }
    return { action: 'deny' };
  });
  void wc.loadURL(url).catch(() => {});

  wc.on('did-finish-load', () => {
    tab.title = wc.getTitle() || tab.url;
    void injectCursor(wc);
    sendTabsUpdate();
  });
  wc.on('page-title-updated', (_e, title) => {
    tab.title = title || tab.url;
    sendTabsUpdate();
  });
  wc.on('did-navigate', (_e, navUrl) => {
    tab.url = navUrl;
    void injectCursor(wc);
    sendTabsUpdate();
  });
  wc.on('did-navigate-in-page', (_e, navUrl) => {
    tab.url = navUrl;
    void injectCursor(wc);
    sendTabsUpdate();
  });

  if (activate) {
    switchTab(id);
  } else {
    sendTabsUpdate();
  }
  return tab;
}

function closeTab(id: number): void {
  const idx = tabs.findIndex((t) => t.id === id);
  if (idx === -1) return;
  stopTabRunner(id);
  lastScanByTab.delete(id);
  const [removed] = tabs.splice(idx, 1);
  if (mainWindow && removed.id === activeTabId) {
    mainWindow.contentView.removeChildView(removed.view);
  }
  removed.view.webContents.close();

  if (tabs.length === 0) {
    createTab('https://www.google.com', true);
  } else if (removed.id === activeTabId) {
    const next = tabs[Math.min(idx, tabs.length - 1)];
    switchTab(next.id);
  } else {
    sendTabsUpdate();
  }
}

const DISPLAY_VERSION = 'v1.S.3';

function createWindow(): void {
  mainWindow = new BrowserWindow({
    width: 1400,
    height: 900,
    minWidth: 960,
    minHeight: 640,
    title: `CursorPilot ${DISPLAY_VERSION}`,
    icon: nativeImage.createFromPath(path.join(app.getAppPath(), 'assets', 'icon.png')),
    backgroundColor: '#000000',
    webPreferences: {
      preload: path.join(__dirname, '..', 'preload', 'index.js'),
      contextIsolation: true,
      nodeIntegration: false,
    },
  });

  mainWindow.loadFile(path.join(__dirname, '..', 'renderer', 'index.html'));
  mainWindow.on('resize', layoutBrowserView);
  createTab('https://www.google.com', true);
}

function isNewerVersion(latest: string, current: string): boolean {
  const a = latest.split('.').map((n) => parseInt(n, 10) || 0);
  const b = current.split('.').map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    if ((a[i] || 0) > (b[i] || 0)) return true;
    if ((a[i] || 0) < (b[i] || 0)) return false;
  }
  return false;
}

export function shouldNotifyUpdate(
  latestTag: string,
  currentSemver: string,
  currentDisplay: string
): boolean {
  const clean = latestTag.replace(/^v/i, '').trim();
  if (!clean) return false;
  if (/^\d+(?:\.\d+)*$/.test(clean)) {
    return isNewerVersion(clean, currentSemver);
  }
  const curClean = currentDisplay.replace(/^v/i, '').trim().toLowerCase();
  return clean.toLowerCase() !== curClean;
}

async function checkForUpdates(): Promise<void> {
  try {
    const res = await fetch('https://api.github.com/repos/subarnomondal/CursorPilot/releases/latest', {
      headers: { 'User-Agent': 'CursorPilot' },
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) return;
    const data = (await res.json()) as { tag_name?: string; html_url?: string };
    const latest = (data.tag_name || '').replace(/^v/i, '').trim();
    if (shouldNotifyUpdate(latest, app.getVersion(), DISPLAY_VERSION)) {
      mainWindow?.webContents.send('app:update-available', {
        version: latest,
        url: data.html_url || 'https://github.com/subarnomondal/CursorPilot/releases',
      });
    }
  } catch {
    // Ignore offline / network errors
  }
}

app.whenReady().then(() => {
  session.defaultSession.setPermissionRequestHandler((wc, permission, callback, details) => {
    const reqUrl = details.requestingUrl || wc.getURL() || '';
    const isMainFile = Boolean(mainWindow && wc.id === mainWindow.webContents.id && reqUrl.startsWith('file://'));
    if (permission === 'media' || permission === 'notifications') {
      callback(isMainFile);
      return;
    }
    callback(permission === 'fullscreen' || permission === 'clipboard-sanitized-write');
  });

  createWindow();
  setTimeout(() => void checkForUpdates(), 3000);

  ipcMain.handle('browser:navigate', (_e, rawUrl: string) => {
    const active = getActiveTab();
    if (!active) return;
    const url = /^https?:\/\//i.test(rawUrl) ? rawUrl : `https://${rawUrl}`;
    return active.view.webContents.loadURL(url);
  });
  ipcMain.handle('browser:back', () => {
    const active = getActiveTab();
    if (active?.view.webContents.navigationHistory.canGoBack()) {
      active.view.webContents.navigationHistory.goBack();
    }
  });
  ipcMain.handle('browser:forward', () => {
    const active = getActiveTab();
    if (active?.view.webContents.navigationHistory.canGoForward()) {
      active.view.webContents.navigationHistory.goForward();
    }
  });
  ipcMain.handle('browser:reload', () => {
    getActiveTab()?.view.webContents.reload();
  });
  ipcMain.handle('browser:devtools', () => {
    getActiveTab()?.view.webContents.openDevTools({ mode: 'detach' });
  });

  ipcMain.handle('tabs:new', (_e, url?: string) => createTab(url || 'https://www.google.com', true).id);
  ipcMain.handle('tabs:switch', (_e, id: number) => switchTab(id));
  ipcMain.handle('tabs:close', (_e, id: number) => closeTab(id));

  ipcMain.on('layout:set-chat-width', (_e, newWidth: number) => {
    if (typeof newWidth === 'number' && Number.isFinite(newWidth)) {
      chatWidth = newWidth;
      layoutBrowserView();
    }
  });

  ipcMain.handle('settings:get', () => loadSettings());
  ipcMain.handle('app:version', () => app.getVersion());
  ipcMain.handle('settings:save', (_e, settings: AppSettings) => {
    saveSettings(settings);
  });

  ipcMain.handle(
    'agent:start',
    async (_e, payload: { goal: string; startUrl?: string; siteLock?: boolean; forceNavigate?: boolean; tabId?: number }) => {
      const initialTab = (payload.tabId ? tabs.find((t) => t.id === payload.tabId) : undefined) || getActiveTab();
      if (!initialTab || !mainWindow) return;
      const originTabId = initialTab.id;
      if (runnersByTab.has(originTabId)) {
        mainWindow.webContents.send('agent:error', {
          tabId: originTabId,
          message: 'A task is already running in this tab. Wait or click Stop first.',
        });
        return;
      }

      const settings = loadSettings();
      if (settings.provider !== 'local' && !settings.apiKeys?.length && !settings.apiKey) {
        mainWindow.webContents.send('agent:error', {
          tabId: originTabId,
          message: 'Please add at least one API key in Settings first.',
        });
        return;
      }

      const { goal, startUrl, siteLock, forceNavigate } = payload;
      if (startUrl) {
        const currentUrl = initialTab.view.webContents.getURL();
        let sameOrigin = false;
        try {
          sameOrigin = new URL(currentUrl).origin === new URL(startUrl).origin;
        } catch {
          sameOrigin = false;
        }

        if (forceNavigate || !sameOrigin) {
          try {
            mainWindow.webContents.send('agent:step', { tabId: originTabId, text: `Opening ${startUrl}...` });
            await initialTab.view.webContents.loadURL(startUrl);
          } catch (err) {
            mainWindow.webContents.send('agent:error', {
              tabId: originTabId,
              message: `Failed to load ${startUrl}: ${(err as Error).message || 'Navigation error'}`,
            });
            return;
          }
        }
      }

      let targetTabId = originTabId;
      const runner = new AgentRunner();
      runnersByTab.set(originTabId, runner);
      sendTabsUpdate();

      try {
        await runner.run(
          { goal, startUrl, siteLock },
          () => (tabs.find((t) => t.id === targetTabId) || initialTab).view.webContents,
          settings,
          {
            onStep: (text) => mainWindow?.webContents.send('agent:step', { tabId: originTabId, text }),
            onDone: (answer) => mainWindow?.webContents.send('agent:done', { tabId: originTabId, answer }),
            onError: (message) => mainWindow?.webContents.send('agent:error', { tabId: originTabId, message }),
            confirmSensitive: (description) =>
              new Promise<boolean>((resolve) => {
                const id = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
                pendingConfirmations.set(id, { tabId: originTabId, resolve });
                const label = originTabId !== activeTabId ? `[${(initialTab.title || 'Background tab').slice(0, 22)}] ` : '';
                mainWindow?.webContents.send('agent:confirm-sensitive', { id, description: `${label}${description}` });
              }),
            getTabs: () =>
              tabs.map((t, i) => ({
                index: i + 1,
                title: t.title || 'New Tab',
                active: t.id === targetTabId,
              })),
            onNewTab: async (url) => {
              const show = targetTabId === activeTabId;
              const nt = createTab(url, show);
              targetTabId = nt.id;
              await waitIfLoading(nt.view.webContents, 300, 3500);
            },
            onSwitchTab: (index) => {
              const target = tabs[index - 1];
              if (target) {
                const shouldActivate = targetTabId === activeTabId;
                targetTabId = target.id;
                if (shouldActivate) switchTab(target.id);
              }
            },
            onCloseTab: (index) => {
              const target = index ? tabs[index - 1] : tabs.find((t) => t.id === targetTabId);
              if (target && target.id !== originTabId) {
                const wasCurrent = target.id === targetTabId;
                const wasViewing = target.id === activeTabId;
                closeTab(target.id);
                if (wasCurrent) {
                  targetTabId = originTabId;
                  if (wasViewing) switchTab(originTabId);
                }
              }
            },
          },
          // ponytail: ErrorLogger.currentStep is shared across concurrent tabs; per-tab step tagging can wait if needed.
          errorLogger
        );
      } finally {
        if (runnersByTab.get(originTabId) === runner) {
          runnersByTab.delete(originTabId);
          sendTabsUpdate();
        }
      }
    }
  );

  ipcMain.handle('agent:stop', (_e, tabId?: number) => {
    stopTabRunner(tabId ?? activeTabId);
  });

  ipcMain.handle('agent:chat', async (_e, prompt: string) => {
    const settings = loadSettings();
    if (settings.provider !== 'local' && !settings.apiKeys?.length && !settings.apiKey) {
      throw new Error('Please add at least one API key in Settings first.');
    }
    return chatDirect(prompt, settings, errorLogger.getLogs().slice(-15));
  });

  ipcMain.handle('voice:transcribe', async (_e, audioBytes: ArrayBuffer, mimeType: string) => {
    if (!audioBytes || audioBytes.byteLength === 0) {
      throw new Error('No audio captured. Please try speaking again.');
    }
    if (audioBytes.byteLength > 20 * 1024 * 1024) {
      throw new Error('Recording is too long (max 20 MB).');
    }
    const cleanMime = typeof mimeType === 'string' ? mimeType.split(';')[0] : 'audio/wav';
    if (!cleanMime.includes('wav')) {
      throw new Error('Expected PCM WAV audio for offline Whisper recognition.');
    }

    const roots = [
      path.join(process.resourcesPath || '', 'whisper'),
      path.join(app.getAppPath(), 'vendor', 'whisper'),
    ];
    const found = roots
      .map((dir) => ({ exe: path.join(dir, 'whisper-cli.exe'), model: path.join(dir, 'ggml-base-q5_1.bin') }))
      .find((p) => fs.existsSync(p.exe) && fs.existsSync(p.model));
    if (!found) {
      throw new Error('Local Whisper files are missing. Reinstall CursorPilot.');
    }

    const tmpWav = path.join(os.tmpdir(), `cursorpilot-voice-${Date.now()}-${Math.random().toString(36).slice(2)}.wav`);
    try {
      fs.writeFileSync(tmpWav, Buffer.from(audioBytes));
      const text = await new Promise<string>((resolve, reject) => {
        execFile(
          found.exe,
          [
            '-m', found.model,
            '-f', tmpWav,
            '-nt',
            '-np',
            '-l', 'auto',
            '--prompt', 'Browser commands: open, click, scroll, search, back, exit, stop, youtube.com, google.com.',
          ],
          { cwd: path.dirname(found.exe), timeout: 45000, windowsHide: true },
          (err, stdout) => (err ? reject(err) : resolve(stdout.trim()))
        );
      });
      // Strip common Whisper silence markers like [BLANK_AUDIO] or [MUSIC]
      return text.replace(/\[(?:BLANK_AUDIO|MUSIC|SILENCE|APPLAUSE|NOISE)\]/gi, '').replace(/\s+/g, ' ').trim();
    } finally {
      try {
        if (fs.existsSync(tmpWav)) fs.unlinkSync(tmpWav);
      } catch {
        // Ignore temp cleanup errors
      }
    }
  });

  ipcMain.handle('logs:get', () => errorLogger.getLogs());
  ipcMain.handle('logs:clear', () => {
    errorLogger.clearLogs();
  });
  ipcMain.handle('logs:export', (_e, format: 'json' | 'markdown' | 'html' | 'sarif') => errorLogger.exportLogs(format));

  ipcMain.handle(
    'security:run-scan',
    async (_e, payload: { tabId?: number; startUrl?: string; maxPages?: number; apiPaths?: string[] } = {}) => {
      requireDeveloperMode();
      const targetTab = (payload.tabId ? tabs.find((t) => t.id === payload.tabId) : undefined) || getActiveTab();
      if (!targetTab) throw new Error('No active tab to scan.');
      const tabId = targetTab.id;
      if (runnersByTab.has(tabId) || activeScanByTab.has(tabId)) {
        throw new Error('A task or security scan is already running in this tab.');
      }

      const ctrl = new AbortController();
      activeScanByTab.set(tabId, ctrl);
      sendTabsUpdate();
      try {
        if (payload.startUrl && /^https?:\/\//i.test(payload.startUrl)) {
          const cur = targetTab.view.webContents.getURL();
          if (cur.replace(/\/+$/, '') !== payload.startUrl.replace(/\/+$/, '')) {
            mainWindow?.webContents.send('security:progress', {
              tabId,
              text: `Opening ${payload.startUrl}...`,
              done: 0,
              total: 5,
            });
            await targetTab.view.webContents.loadURL(payload.startUrl);
            await waitIfLoading(targetTab.view.webContents, 250, 3500);
          }
        }
        const report = await runFullSecurityScan(targetTab.view.webContents, errorLogger, {
          maxPages: payload.maxPages ?? 8,
          apiPaths: payload.apiPaths,
          signal: ctrl.signal,
          onProgress: (text, done, total) => {
            mainWindow?.webContents.send('security:progress', { tabId, text, done, total });
          },
        });
        lastScanByTab.set(tabId, report);
        return report;
      } finally {
        if (activeScanByTab.get(tabId) === ctrl) {
          activeScanByTab.delete(tabId);
          sendTabsUpdate();
        }
      }
    }
  );

  ipcMain.handle('security:stop-scan', (_e, tabId?: number) => {
    requireDeveloperMode();
    const id = tabId ?? activeTabId;
    const ctrl = activeScanByTab.get(id);
    if (ctrl) {
      ctrl.abort();
      activeScanByTab.delete(id);
      sendTabsUpdate();
    }
  });

  ipcMain.handle('security:scan-local-folder', async (_e, tabId?: number) => {
    requireDeveloperMode();
    if (!mainWindow) return null;
    const pick = await dialog.showOpenDialog(mainWindow, {
      title: 'Select your local SaaS / website project folder (read-only local scan)',
      properties: ['openDirectory'],
    });
    if (pick.canceled || !pick.filePaths[0]) return null;
    const report = await scanLocalProjectFolder(pick.filePaths[0]);
    const id = tabId ?? activeTabId;
    lastScanByTab.set(id, report);
    return report;
  });

  ipcMain.handle(
    'security:export-report',
    (_e, payload: { tabId?: number; format: 'json' | 'markdown' | 'html' | 'sarif' }) => {
      requireDeveloperMode();
      const id = payload.tabId ?? activeTabId;
      const report = lastScanByTab.get(id);
      if (!report) throw new Error('No security scan report available for this tab yet.');
      return errorLogger.exportScanReport(report, payload.format);
    }
  );

  ipcMain.on('agent:confirm-response', (_e, { id, allowed }: { id: string; allowed: boolean }) => {
    const entry = pendingConfirmations.get(id);
    if (entry) {
      pendingConfirmations.delete(id);
      entry.resolve(allowed);
    }
  });

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});
