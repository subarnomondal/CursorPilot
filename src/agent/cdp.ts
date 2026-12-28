import { WebContents } from 'electron';
import { CURSOR_OVERLAY_SCRIPT } from '../cursor/overlay';

export interface ObservedElement {
  id: number;
  role: string;
  name: string;
  value?: string;
  href?: string;
  state?: string;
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
  if (wc.isDestroyed()) {
    throw new Error('Browser tab was closed.');
  }
  if (!wc.debugger.isAttached()) {
    try {
      wc.debugger.attach('1.3');
    } catch (err) {
      const msg = (err as Error)?.message || '';
      if (!msg.includes('already attached')) {
        throw err;
      }
    }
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
      'summary',
      '[role="button"]',
      '[role="link"]',
      '[role="menuitem"]',
      '[role="tab"]',
      '[role="checkbox"]',
      '[role="radio"]',
      '[role="combobox"]',
      '[role="option"]',
      '[contenteditable="true"]'
    ].join(',');

    document.querySelectorAll('[data-cp-id]').forEach((n) => n.removeAttribute('data-cp-id'));
    const allNodes = Array.from(document.querySelectorAll(selector));

    // Prioritize elements inside the current viewport, then near-viewport elements.
    const inView = [];
    const nearView = [];
    for (const el of allNodes) {
      if (el.id === '__cursorpilot_root' || el.closest('#__cursorpilot_root')) continue;
      if (el.disabled || el.getAttribute('aria-disabled') === 'true') continue;
      const rect = el.getBoundingClientRect();
      const style = window.getComputedStyle(el);
      if (
        rect.width < 2 ||
        rect.height < 2 ||
        style.display === 'none' ||
        style.visibility === 'hidden' ||
        style.opacity === '0' ||
        style.pointerEvents === 'none'
      ) {
        continue;
      }
      if (rect.bottom > 0 && rect.top < window.innerHeight && rect.right > 0 && rect.left < window.innerWidth) {
        inView.push(el);
      } else if (rect.bottom >= -200 && rect.top <= window.innerHeight + 900) {
        nearView.push(el);
      }
    }

    const candidates = inView.concat(nearView).slice(0, MAX);
    const elements = [];
    let nextId = 1;

    const getLabel = (el) => {
      const direct = el.getAttribute('aria-label');
      if (direct) return direct;
      const labelledBy = el.getAttribute('aria-labelledby');
      if (labelledBy) {
        const txt = labelledBy
          .split(/\\s+/)
          .map((id) => document.getElementById(id)?.textContent || '')
          .join(' ')
          .trim();
        if (txt) return txt;
      }
      if (el.id) {
        const lbl = document.querySelector('label[for="' + CSS.escape(el.id) + '"]');
        if (lbl && lbl.textContent) return lbl.textContent;
      }
      const wrapLbl = el.closest('label');
      if (wrapLbl && wrapLbl.textContent) return wrapLbl.textContent;
      const alt = el.querySelector('img[alt]')?.getAttribute('alt');
      return (
        el.getAttribute('placeholder') ||
        el.getAttribute('title') ||
        el.innerText ||
        alt ||
        el.getAttribute('value') ||
        el.getAttribute('name') ||
        ''
      );
    };

    for (const el of candidates) {
      const id = nextId++;
      el.setAttribute('data-cp-id', String(id));

      const tag = el.tagName.toLowerCase();
      const inputType = tag === 'input' ? (el.getAttribute('type') || 'text').toLowerCase() : '';
      const role = el.getAttribute('role') || (tag === 'a' ? 'link' : tag === 'input' ? ('input:' + inputType) : tag);

      const name = String(getLabel(el)).replace(/\\s+/g, ' ').trim().slice(0, 55);

      let value = '';
      if (tag === 'select') {
        const selOpt = el.options && el.selectedIndex >= 0 ? el.options[el.selectedIndex] : null;
        value = selOpt ? String(selOpt.text || selOpt.value).trim().slice(0, 40) : '';
      } else if ('value' in el && typeof el.value === 'string' && inputType !== 'password' && inputType !== 'checkbox' && inputType !== 'radio') {
        value = el.value.slice(0, 40);
      } else if (el.isContentEditable) {
        value = String(el.innerText || '').replace(/\\s+/g, ' ').trim().slice(0, 40);
      }

      const stateParts = [];
      if (el.checked === true || el.getAttribute('aria-checked') === 'true') stateParts.push('checked');
      if (el.getAttribute('aria-expanded') === 'true') stateParts.push('expanded');
      if (el.getAttribute('aria-selected') === 'true') stateParts.push('selected');
      const state = stateParts.join(',') || undefined;

      const rawHref = tag === 'a' ? (el.getAttribute('href') || '') : '';
      const href = rawHref && !rawHref.startsWith('javascript:') ? rawHref.slice(0, 45) : '';

      const formHasPassword = !!(el.closest('form') && el.closest('form').querySelector('input[type="password"]'));
      const sensitiveText = /\\b(pay|checkout|purchase|buy now|place order|delete|remove account|close account|transfer)\\b/i;
      const sensitive =
        inputType === 'password' ||
        (formHasPassword && (tag === 'button' || inputType === 'submit')) ||
        sensitiveText.test(name);

      elements.push({ id, role, name, value: value || undefined, href: href || undefined, state, sensitive });
    }

    const mainEl = document.querySelector('main, article, [role="main"]');
    const rawText = (mainEl && mainEl.innerText)
      ? mainEl.innerText
      : (document.body && document.body.innerText ? document.body.innerText : '');
    let cleanText = rawText.replace(/\\s+/g, ' ').trim();
    if (cleanText.length < 40) {
      const metaDesc = document.querySelector('meta[name="description"]')?.getAttribute('content') || '';
      if (metaDesc) cleanText = (cleanText + ' ' + metaDesc).trim();
    }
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
  await evalInPage<void>(wc, `window.__cursorPilot && window.__cursorPilot.setStatus('Reading');`).catch(() => {});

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
      const parts: string[] = [];
      if (el.value) parts.push(`val="${el.value}"`);
      if (el.state) parts.push(`[${el.state}]`);
      if (el.href && !el.name) parts.push(`-> ${el.href}`);
      const extra = parts.length ? ` ${parts.join(' ')}` : '';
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

  const rectScript = `(() => {
    const el = document.querySelector('[data-cp-id="${id}"]');
    if (!el) return null;
    const r = el.getBoundingClientRect();
    const x = Math.max(1, Math.min(window.innerWidth - 2, r.left + r.width / 2));
    const y = Math.max(1, Math.min(window.innerHeight - 2, r.top + r.height / 2));
    return {
      x,
      y,
      rect: { left: r.left, top: r.top, width: r.width, height: r.height }
    };
  })()`;

  // Wait until smooth scroll settles (max ~640ms), or return early if already still.
  type CenterPos = { x: number; y: number; rect: { left: number; top: number; width: number; height: number } };
  let prev: CenterPos | null = null;
  for (let i = 0; i < 6; i++) {
    await sleep(i === 0 ? 80 : 110);
    const cur: CenterPos | null = await evalInPage<CenterPos | null>(wc, rectScript);
    if (!cur) return null;
    if (prev && Math.abs(cur.x - prev.x) < 1 && Math.abs(cur.y - prev.y) < 1) {
      return cur;
    }
    prev = cur;
  }
  return prev;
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
  // Scroll window first; if page locks window scroll (e.g. app dashboard), scroll the largest inner scroll container.
  await evalInPage<void>(
    wc,
    `(() => {
      const docStyle = window.getComputedStyle(document.documentElement);
      const bodyStyle = document.body ? window.getComputedStyle(document.body) : null;
      const winOverflowHidden = docStyle.overflowY === 'hidden' || (bodyStyle && bodyStyle.overflowY === 'hidden');
      const canScrollWin = !winOverflowHidden && document.documentElement.scrollHeight > window.innerHeight + 10;
      if (canScrollWin) {
        window.scrollBy({ top: ${delta}, behavior: 'auto' });
        return;
      }
      const containers = Array.from(document.querySelectorAll('main, section, div')).filter((el) => {
        const s = window.getComputedStyle(el);
        return (s.overflowY === 'auto' || s.overflowY === 'scroll') && el.scrollHeight > el.clientHeight + 20;
      });
      containers.sort((a, b) => (b.clientWidth * b.clientHeight) - (a.clientWidth * a.clientHeight));
      if (containers[0]) {
        containers[0].scrollBy({ top: ${delta}, behavior: 'auto' });
      } else {
        window.scrollBy({ top: ${delta}, behavior: 'auto' });
      }
    })()`
  );
}

export async function waitIfLoading(wc: WebContents, settleMs = 300, timeoutMs = 3500): Promise<void> {
  await sleep(settleMs);
  if (wc.isDestroyed() || !wc.isLoading()) return;
  await waitForLoad(wc, timeoutMs);
}

export function waitForLoad(wc: WebContents, timeoutMs = 3500): Promise<void> {
  return new Promise((resolve) => {
    let done = false;
    let timer: ReturnType<typeof setTimeout>;
    const finish = () => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      wc.removeListener('did-finish-load', finish);
      wc.removeListener('did-fail-load', finish);
      resolve();
    };
    wc.once('did-finish-load', finish);
    wc.once('did-fail-load', finish);
    timer = setTimeout(finish, timeoutMs);
  });
}
