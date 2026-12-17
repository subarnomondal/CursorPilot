import { WebContents } from 'electron';
import { CURSOR_OVERLAY_SCRIPT } from '../cursor/overlay';

export interface ObservedElement {
  id: number;
  role: string;
  name: string;
  value?: string;
  href?: string;
  sensitive?: boolean;
}

export interface PageObservation {
  title: string;
  url: string;
  pageText: string;
  scrollPercent: number;
  hasMoreBelow: boolean;
  elements: ObservedElement[];
  formattedList: string;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function ensureDebuggerAttached(wc: WebContents): void {
  if (!wc.debugger.isAttached()) {
    wc.debugger.attach('1.3');
  }
}

async function evalInPage<T>(wc: WebContents, expression: string): Promise<T> {
  ensureDebuggerAttached(wc);
  const res = await wc.debugger.sendCommand('Runtime.evaluate', {
    expression,
    returnByValue: true,
    awaitPromise: true,
  });
  if (res.exceptionDetails) {
    throw new Error(res.exceptionDetails.text || 'Page evaluation failed');
  }
  return res.result?.value as T;
}

export async function injectCursor(wc: WebContents): Promise<void> {
  try {
    await evalInPage<void>(wc, CURSOR_OVERLAY_SCRIPT);
  } catch {
    // Ignore errors on restricted pages (e.g. chrome:// or about:blank during transition)
  }
}

export async function observePage(wc: WebContents): Promise<PageObservation> {
  const script = `(() => {
    const MAX = 90;
    const selector = [
      'a[href]',
      'button',
      'input',
      'select',
      'textarea',
      '[role="button"]',
      '[role="link"]',
      '[role="menuitem"]',
      '[role="tab"]',
      '[contenteditable="true"]'
    ].join(',');

    const nodes = Array.from(document.querySelectorAll(selector));
    const elements = [];
    let nextId = 1;

    for (const el of nodes) {
      if (elements.length >= MAX) break;
      const rect = el.getBoundingClientRect();
      const style = window.getComputedStyle(el);
      if (
        rect.width < 2 ||
        rect.height < 2 ||
        rect.bottom < -200 ||
        rect.top > window.innerHeight + 900 ||
        style.display === 'none' ||
        style.visibility === 'hidden' ||
        style.opacity === '0'
      ) {
        continue;
      }

      const id = nextId++;
      el.setAttribute('data-cp-id', String(id));

      const tag = el.tagName.toLowerCase();
      const inputType = tag === 'input' ? (el.getAttribute('type') || 'text').toLowerCase() : '';
      const role = el.getAttribute('role') || (tag === 'a' ? 'link' : tag === 'input' ? ('input:' + inputType) : tag);

      const rawName =
        el.getAttribute('aria-label') ||
        el.getAttribute('placeholder') ||
        el.getAttribute('title') ||
        el.innerText ||
        el.getAttribute('value') ||
        '';
      const name = rawName.replace(/\\s+/g, ' ').trim().slice(0, 55);

      const value = ('value' in el && typeof el.value === 'string' && inputType !== 'password')
        ? el.value.slice(0, 40)
        : '';
      const rawHref = tag === 'a' ? (el.getAttribute('href') || '') : '';
      const href = rawHref && !rawHref.startsWith('javascript:') ? rawHref.slice(0, 45) : '';

      const formHasPassword = !!(el.closest('form') && el.closest('form').querySelector('input[type="password"]'));
      const sensitiveText = /\\b(pay|checkout|purchase|buy now|place order|delete|remove account|close account|transfer)\\b/i;
      const sensitive =
        inputType === 'password' ||
        (formHasPassword && (tag === 'button' || inputType === 'submit')) ||
        sensitiveText.test(name);

      elements.push({ id, role, name, value: value || undefined, href: href || undefined, sensitive });
    }

    const mainEl = document.querySelector('main, article, [role="main"]');
    const rawText = (mainEl && mainEl.innerText)
      ? mainEl.innerText
      : (document.body && document.body.innerText ? document.body.innerText : '');
    const cleanText = rawText.replace(/\\s+/g, ' ').trim();
    const maxScroll = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
    const scrollRatio = Math.min(1, Math.max(0, window.scrollY / maxScroll));
    const scrollPercent = Math.round(scrollRatio * 100);
    const hasMoreBelow = window.scrollY + window.innerHeight < document.documentElement.scrollHeight - 40;
    const startIdx = cleanText.length > 1800 ? Math.floor((cleanText.length - 1800) * scrollRatio) : 0;
    const pageText = cleanText.slice(startIdx, startIdx + 1800);

    return {
      title: document.title || '',
      url: window.location.href || '',
      pageText,
      scrollPercent,
      hasMoreBelow,
      elements
    };
  })()`;

  await injectCursor(wc);
  await evalInPage<void>(wc, `window.__cursorPilot && (window.__cursorPilot.setStatus('Reading'), window.__cursorPilot.showScan());`).catch(() => {});

  const data = await evalInPage<{
    title: string;
    url: string;
    pageText: string;
    scrollPercent: number;
    hasMoreBelow: boolean;
    elements: ObservedElement[];
  }>(wc, script);
  const formattedList = data.elements
    .map((el) => {
      const extra = el.value ? ` val="${el.value}"` : el.href && !el.name ? ` -> ${el.href}` : '';
      return `[${el.id}] ${el.role} "${el.name}"${extra}`;
    })
    .join('\n');

  return {
    title: data.title,
    url: data.url,
    pageText: data.pageText || '',
    scrollPercent: data.scrollPercent ?? 0,
    hasMoreBelow: Boolean(data.hasMoreBelow),
    elements: data.elements,
    formattedList,
  };
}

export async function getElementCenter(
  wc: WebContents,
  id: number
): Promise<{ x: number; y: number; rect: { left: number; top: number; width: number; height: number } } | null> {
  const script = `(() => {
    const el = document.querySelector('[data-cp-id="${id}"]');
    if (!el) return null;
    el.scrollIntoView({ block: 'center', inline: 'center', behavior: 'smooth' });
    return true;
  })()`;
  const found = await evalInPage<boolean | null>(wc, script);
  if (!found) return null;
  await sleep(320);

  const rectScript = `(() => {
    const el = document.querySelector('[data-cp-id="${id}"]');
    if (!el) return null;
    const r = el.getBoundingClientRect();
    return {
      x: r.left + r.width / 2,
      y: r.top + r.height / 2,
      rect: { left: r.left, top: r.top, width: r.width, height: r.height }
    };
  })()`;
  return evalInPage<{ x: number; y: number; rect: { left: number; top: number; width: number; height: number } } | null>(
    wc,
    rectScript
  );
}

export async function moveCursorAndClick(
  wc: WebContents,
  x: number,
  y: number,
  rect?: { left: number; top: number; width: number; height: number },
  statusLabel = 'Clicking'
): Promise<void> {
  await injectCursor(wc);
  await evalInPage<void>(wc, `window.__cursorPilot && window.__cursorPilot.setStatus(${JSON.stringify(statusLabel)});`);
  if (rect) {
    await evalInPage<void>(
      wc,
      `window.__cursorPilot && window.__cursorPilot.highlightRect(${rect.left}, ${rect.top}, ${rect.width}, ${rect.height});`
    );
  }
  await evalInPage<void>(wc, `window.__cursorPilot && window.__cursorPilot.moveTo(${x}, ${y});`);
  await sleep(860);
  await evalInPage<void>(wc, `window.__cursorPilot && window.__cursorPilot.clickRipple(${x}, ${y});`);
  await sleep(280);
  await evalInPage<void>(wc, `window.__cursorPilot && window.__cursorPilot.clearHighlight();`).catch(() => {});

  ensureDebuggerAttached(wc);
  await wc.debugger.sendCommand('Input.dispatchMouseEvent', { type: 'mouseMoved', x, y });
  await wc.debugger.sendCommand('Input.dispatchMouseEvent', {
    type: 'mousePressed',
    x,
    y,
    button: 'left',
    clickCount: 1,
  });
  await wc.debugger.sendCommand('Input.dispatchMouseEvent', {
    type: 'mouseReleased',
    x,
    y,
    button: 'left',
    clickCount: 1,
  });
}

export async function typeText(wc: WebContents, text: string, submit: boolean): Promise<void> {
  ensureDebuggerAttached(wc);
  const modifier = process.platform === 'darwin' ? 4 : 2; // Meta=4, Ctrl=2
  await wc.debugger.sendCommand('Input.dispatchKeyEvent', {
    type: 'keyDown',
    key: 'a',
    code: 'KeyA',
    modifiers: modifier,
    windowsVirtualKeyCode: 65,
  });
  await wc.debugger.sendCommand('Input.dispatchKeyEvent', {
    type: 'keyUp',
    key: 'a',
    code: 'KeyA',
    modifiers: modifier,
    windowsVirtualKeyCode: 65,
  });
  await wc.debugger.sendCommand('Input.dispatchKeyEvent', {
    type: 'keyDown',
    key: 'Backspace',
    code: 'Backspace',
    windowsVirtualKeyCode: 8,
  });
  await wc.debugger.sendCommand('Input.dispatchKeyEvent', {
    type: 'keyUp',
    key: 'Backspace',
    code: 'Backspace',
    windowsVirtualKeyCode: 8,
  });
  await wc.debugger.sendCommand('Input.insertText', { text });
  if (submit) {
    await wc.debugger.sendCommand('Input.dispatchKeyEvent', {
      type: 'keyDown',
      key: 'Enter',
      code: 'Enter',
      windowsVirtualKeyCode: 13,
      nativeVirtualKeyCode: 13,
    });
    await wc.debugger.sendCommand('Input.dispatchKeyEvent', {
      type: 'keyUp',
      key: 'Enter',
      code: 'Enter',
      windowsVirtualKeyCode: 13,
      nativeVirtualKeyCode: 13,
    });
  }
}

export async function navigateTo(wc: WebContents, url: string): Promise<void> {
  ensureDebuggerAttached(wc);
  const normalized = /^https?:\/\//i.test(url) ? url : `https://${url}`;
  await wc.debugger.sendCommand('Page.navigate', { url: normalized });
}

export async function scrollPage(wc: WebContents, direction: 'up' | 'down'): Promise<void> {
  await injectCursor(wc);
  await evalInPage<void>(wc, `window.__cursorPilot && window.__cursorPilot.setStatus('Scrolling');`).catch(() => {});
  const delta = direction === 'down' ? 550 : -550;
  await evalInPage<void>(wc, `window.scrollBy({ top: ${delta}, behavior: 'smooth' });`);
}

export function waitForLoad(wc: WebContents, timeoutMs = 3500): Promise<void> {
  return new Promise((resolve) => {
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      wc.removeListener('did-finish-load', finish);
      resolve();
    };
    wc.once('did-finish-load', finish);
    setTimeout(finish, timeoutMs);
  });
}
