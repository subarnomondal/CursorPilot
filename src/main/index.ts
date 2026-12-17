import { app, BrowserWindow, ipcMain, nativeImage, WebContentsView } from 'electron';
import * as path from 'path';
import { injectCursor } from '../agent/cdp';
import { ErrorLogger } from '../agent/errorLogger';
import { AgentRunner, chatDirect } from '../agent/loop';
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

const agentRunner = new AgentRunner();
const errorLogger = new ErrorLogger((entry) => {
  mainWindow?.webContents.send('logs:entry', entry);
});
const pendingConfirmations = new Map<string, (allowed: boolean) => void>();

const TOP_BAR_HEIGHT = 82; // 48px URL bar + 34px tab strip
let chatWidth = 420;

function getActiveTab(): BrowserTab | undefined {
  return tabs.find((t) => t.id === activeTabId) || tabs[0];
}

function sendTabsUpdate(): void {
  mainWindow?.webContents.send(
    'tabs:updated',
    tabs.map((t) => ({ id: t.id, title: t.title || 'New Tab', url: t.url, active: t.id === activeTabId }))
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
    },
  });

  const tab: BrowserTab = { id, title: 'Loading...', url, view };
  tabs.push(tab);

  const wc = view.webContents;
  errorLogger.attach(wc);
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

function createWindow(): void {
  mainWindow = new BrowserWindow({
    width: 1400,
    height: 900,
    minWidth: 960,
    minHeight: 640,
    title: `CursorPilot v${app.getVersion()}`,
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

async function checkForUpdates(): Promise<void> {
  try {
    const res = await fetch('https://api.github.com/repos/subarnomondal/CursorPilot/releases/latest', {
      headers: { 'User-Agent': 'CursorPilot' },
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) return;
    const data = (await res.json()) as { tag_name?: string; html_url?: string };
    const latest = (data.tag_name || '').replace(/^v/i, '').trim();
    const current = app.getVersion();
    if (latest && isNewerVersion(latest, current)) {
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
    async (_e, payload: { goal: string; startUrl?: string; siteLock?: boolean; forceNavigate?: boolean }) => {
      const active = getActiveTab();
      if (!active || !mainWindow) return;
      const settings = loadSettings();
      if (settings.provider !== 'local' && !settings.apiKeys?.length && !settings.apiKey) {
        mainWindow.webContents.send('agent:error', 'Please add at least one API key in Settings first.');
        return;
      }

      const { goal, startUrl, siteLock, forceNavigate } = payload;
      if (startUrl) {
        const currentUrl = active.view.webContents.getURL();
        let sameOrigin = false;
        try {
          sameOrigin = new URL(currentUrl).origin === new URL(startUrl).origin;
        } catch {
          sameOrigin = false;
        }

        if (forceNavigate || !sameOrigin) {
          try {
            mainWindow.webContents.send('agent:step', `Opening ${startUrl}...`);
            await active.view.webContents.loadURL(startUrl);
          } catch (err) {
            mainWindow.webContents.send(
              'agent:error',
              `Failed to load ${startUrl}: ${(err as Error).message || 'Navigation error'}`
            );
            return;
          }
        }
      }

      await agentRunner.run(
        { goal, startUrl, siteLock },
        () => getActiveTab()!.view.webContents,
        settings,
        {
          onStep: (text) => mainWindow?.webContents.send('agent:step', text),
          onDone: (answer) => mainWindow?.webContents.send('agent:done', answer),
          onError: (msg) => mainWindow?.webContents.send('agent:error', msg),
          confirmSensitive: (description) =>
            new Promise<boolean>((resolve) => {
              const id = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
              pendingConfirmations.set(id, resolve);
              mainWindow?.webContents.send('agent:confirm-sensitive', { id, description });
            }),
          onNewTab: async (url) => {
            createTab(url, true);
            await new Promise((r) => setTimeout(r, 1200));
          },
          onSwitchTab: (index) => {
            const target = tabs[index - 1];
            if (target) switchTab(target.id);
          },
          onCloseTab: (index) => {
            const target = index ? tabs[index - 1] : getActiveTab();
            if (target) closeTab(target.id);
          },
        },
        errorLogger
      );
    }
  );

  ipcMain.handle('agent:stop', () => {
    agentRunner.stop();
  });

  ipcMain.handle('agent:chat', async (_e, prompt: string) => {
    const settings = loadSettings();
    if (settings.provider !== 'local' && !settings.apiKeys?.length && !settings.apiKey) {
      throw new Error('Please add at least one API key in Settings first.');
    }
    return chatDirect(prompt, settings, errorLogger.getLogs().slice(-15));
  });

  ipcMain.handle('logs:get', () => errorLogger.getLogs());
  ipcMain.handle('logs:clear', () => {
    errorLogger.clearLogs();
  });
  ipcMain.handle('logs:export', (_e, format: 'json' | 'markdown' | 'html') => errorLogger.exportLogs(format));

  ipcMain.on('agent:confirm-response', (_e, { id, allowed }: { id: string; allowed: boolean }) => {
    const resolve = pendingConfirmations.get(id);
    if (resolve) {
      pendingConfirmations.delete(id);
      resolve(allowed);
    }
  });

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});
