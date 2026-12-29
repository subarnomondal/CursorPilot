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

    // Store element refs + iframe chain in memory so Shadow DOM and same-origin iframes stay clickable without mutating the DOM.
    const cpEls = new Map();
    window.__cpEls = cpEls;
    const seen = new Set();
    const collected = [];

    const walkRoot = (root, frameChain, offsetX, offsetY, depth) => {
      if (!root || depth > 4 || collected.length > 400) return;
      const win = root.ownerDocument ? root.ownerDocument.defaultView : window;
      const doc = root.ownerDocument || root;
      let matches = [];
      try { matches = root.querySelectorAll(selector); } catch {}
      for (const el of matches) {
        if (seen.has(el)) continue;
        seen.add(el);
        collected.push({ el, frameChain, doc, win, offsetX, offsetY });
      }
      let all = [];
      try { all = root.querySelectorAll('*'); } catch {}
      for (const el of all) {
        if (el.shadowRoot) {
          walkRoot(el.shadowRoot, frameChain, offsetX, offsetY, depth + 1);
        }
        if (el.tagName === 'IFRAME' || el.tagName === 'FRAME') {
          try {
            const subDoc = el.contentDocument;
            if (subDoc && subDoc.documentElement) {
              const fr = el.getBoundingClientRect();
              if (fr.width >= 20 && fr.height >= 20) {
                walkRoot(subDoc, frameChain.concat(el), offsetX + fr.left, offsetY + fr.top, depth + 1);
              }
            }
          } catch {}
        }
      }
    };
    walkRoot(document, [], 0, 0, 0);

    // Prioritize elements inside the current viewport, then near-viewport elements.
    const inView = [];
    const nearView = [];
    for (const item of collected) {
      const { el, win, offsetX, offsetY } = item;
      if (el.id === '__cursorpilot_root' || (el.closest && el.closest('#__cursorpilot_root'))) continue;
      if (el.disabled || el.getAttribute('aria-disabled') === 'true') continue;
      const rect = el.getBoundingClientRect();
      const style = (win || window).getComputedStyle(el);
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
      const top = rect.top + offsetY;
      const bottom = rect.bottom + offsetY;
      const left = rect.left + offsetX;
      const right = rect.right + offsetX;
      if (bottom > 0 && top < window.innerHeight && right > 0 && left < window.innerWidth) {
        inView.push(item);
      } else if (bottom >= -200 && top <= window.innerHeight + 900) {
        nearView.push(item);
      }
    }

    const candidates = inView.concat(nearView).slice(0, MAX);
    const elements = [];
    let nextId = 1;

    const getLabel = (el, doc) => {
      const direct = el.getAttribute('aria-label');
      if (direct) return direct;
      const labelledBy = el.getAttribute('aria-labelledby');
      if (labelledBy) {
        const root = el.getRootNode && el.getRootNode().getElementById ? el.getRootNode() : doc;
        const txt = labelledBy
          .split(/\\s+/)
          .map((id) => root.getElementById(id)?.textContent || '')
          .join(' ')
          .trim();
        if (txt) return txt;
      }
      if (el.id) {
        const root = el.getRootNode && el.getRootNode().querySelector ? el.getRootNode() : doc;
        const lbl = root.querySelector('label[for="' + CSS.escape(el.id) + '"]');
        if (lbl && lbl.textContent) return lbl.textContent;
      }
      const wrapLbl = el.closest ? el.closest('label') : null;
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

    for (const item of candidates) {
      const { el, frameChain, doc } = item;
      const id = nextId++;
      cpEls.set(id, { el, frameChain });

      const tag = el.tagName.toLowerCase();
      const inputType = tag === 'input' ? (el.getAttribute('type') || 'text').toLowerCase() : '';
      const role = el.getAttribute('role') || (tag === 'a' ? 'link' : tag === 'input' ? ('input:' + inputType) : tag);

      const name = String(getLabel(el, doc)).replace(/\\s+/g, ' ').trim().slice(0, 55);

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

      const form = el.closest ? el.closest('form') : null;
      const formHasPassword = !!(form && form.querySelector('input[type="password"]'));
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

export interface ElementCenter {
  x: number;
  y: number;
  rect: { left: number; top: number; width: number; height: number };
  occludedBy?: string;
}

export async function getElementCenter(wc: WebContents, id: number): Promise<ElementCenter | null> {
  const script = `(() => {
    const entry = window.__cpEls && window.__cpEls.get(${id});
    if (!entry || !entry.el || !entry.el.isConnected) return null;
    for (const f of entry.frameChain) {
      if (f && f.isConnected) f.scrollIntoView({ block: 'nearest', inline: 'nearest', behavior: 'auto' });
    }
    entry.el.scrollIntoView({ block: 'center', inline: 'center', behavior: 'auto' });
    return true;
  })()`;
  const found = await evalInPage<boolean | null>(wc, script);
  if (!found) return null;

  const rectScript = `(() => {
    const entry = window.__cpEls && window.__cpEls.get(${id});
    if (!entry || !entry.el || !entry.el.isConnected) return null;
    const el = entry.el;
    const r = el.getBoundingClientRect();
    let offsetX = 0;
    let offsetY = 0;
    for (const f of entry.frameChain) {
      if (!f || !f.isConnected) return null;
      const fr = f.getBoundingClientRect();
      offsetX += fr.left;
      offsetY += fr.top;
    }
    const left = r.left + offsetX;
    const top = r.top + offsetY;
    const x = Math.max(1, Math.min(window.innerWidth - 2, left + r.width / 2));
    const y = Math.max(1, Math.min(window.innerHeight - 2, top + r.height / 2));

    // Check occlusion via elementFromPoint inside the element's own document/shadow root.
    let occludedBy = '';
    try {
      const rootNode = el.getRootNode ? el.getRootNode() : el.ownerDocument;
      const doc = el.ownerDocument || document;
      const win = doc.defaultView || window;
      const lx = Math.max(1, Math.min(win.innerWidth - 2, r.left + r.width / 2));
      const ly = Math.max(1, Math.min(win.innerHeight - 2, r.top + r.height / 2));
      const hit = rootNode && rootNode.elementFromPoint ? rootNode.elementFromPoint(lx, ly) : doc.elementFromPoint(lx, ly);
      if (hit && hit !== el && !el.contains(hit) && !hit.contains(el)) {
        const elCtl = el.closest ? el.closest('button,a,label') : null;
        const hitCtl = hit.closest ? hit.closest('button,a,label') : null;
        const isRootOverlay = hit.id === '__cursorpilot_root' || (hit.closest && hit.closest('#__cursorpilot_root'));
        if (!isRootOverlay && !(elCtl && elCtl === hitCtl)) {
          const desc = (hit.getAttribute && (hit.getAttribute('aria-label') || hit.id)) || hit.innerText || '';
          occludedBy = (hit.tagName.toLowerCase() + ' ' + String(desc).replace(/\\s+/g, ' ').trim()).trim().slice(0, 40);
        }
      }
    } catch {}

    return {
      x,
      y,
      rect: { left, top, width: r.width, height: r.height },
      occludedBy: occludedBy || undefined
    };
  })()`;

  // Re-sample once after short settle in case layout shifted on scroll.
  let prev: ElementCenter | null = null;
  for (let i = 0; i < 4; i++) {
    await sleep(i === 0 ? 40 : 80);
    const cur: ElementCenter | null = await evalInPage<ElementCenter | null>(wc, rectScript);
    if (!cur) return null;
    if (prev && Math.abs(cur.x - prev.x) < 1 && Math.abs(cur.y - prev.y) < 1) {
      return cur;
    }
    prev = cur;
  }
  return prev;
}

export async function selectOption(wc: WebContents, id: number, valueOrLabel: string): Promise<string> {
  const script = `(() => {
    const entry = window.__cpEls && window.__cpEls.get(${id});
    if (!entry || !entry.el || entry.el.tagName !== 'SELECT') {
      return { ok: false, error: 'Element is not a <select> dropdown.' };
    }
    const sel = entry.el;
    const q = ${JSON.stringify(valueOrLabel)}.trim().toLowerCase();
    const opts = Array.from(sel.options || []);
    const match =
      opts.find((o) => o.value.toLowerCase() === q || o.text.trim().toLowerCase() === q) ||
      opts.find((o) => o.text.trim().toLowerCase().includes(q) || o.value.toLowerCase().includes(q));
    if (!match) {
      return { ok: false, error: 'Option not found. Available: ' + opts.slice(0, 12).map((o) => o.text.trim() || o.value).join(', ') };
    }
    sel.value = match.value;
    sel.dispatchEvent(new Event('input', { bubbles: true }));
    sel.dispatchEvent(new Event('change', { bubbles: true }));
    return { ok: true, selected: match.text.trim() || match.value };
  })()`;
  const res = await evalInPage<{ ok: boolean; selected?: string; error?: string }>(wc, script);
  if (!res.ok) throw new Error(res.error || 'Failed to select option.');
  return res.selected || valueOrLabel;
}

const KEY_MAP: Record<string, { key: string; code: string; vk: number; text?: string }> = {
  enter: { key: 'Enter', code: 'Enter', vk: 13 },
  escape: { key: 'Escape', code: 'Escape', vk: 27 },
  esc: { key: 'Escape', code: 'Escape', vk: 27 },
  tab: { key: 'Tab', code: 'Tab', vk: 9 },
  backspace: { key: 'Backspace', code: 'Backspace', vk: 8 },
  space: { key: ' ', code: 'Space', vk: 32, text: ' ' },
  arrowup: { key: 'ArrowUp', code: 'ArrowUp', vk: 38 },
  arrowdown: { key: 'ArrowDown', code: 'ArrowDown', vk: 40 },
  arrowleft: { key: 'ArrowLeft', code: 'ArrowLeft', vk: 37 },
  arrowright: { key: 'ArrowRight', code: 'ArrowRight', vk: 39 },
  pageup: { key: 'PageUp', code: 'PageUp', vk: 33 },
  pagedown: { key: 'PageDown', code: 'PageDown', vk: 34 },
  home: { key: 'Home', code: 'Home', vk: 36 },
  end: { key: 'End', code: 'End', vk: 35 },
};

export async function pressKey(wc: WebContents, rawKey: string): Promise<string> {
  ensureDebuggerAttached(wc);
  const k = rawKey.trim();
  const mapped = KEY_MAP[k.toLowerCase()];
  if (mapped) {
    await wc.debugger.sendCommand('Input.dispatchKeyEvent', {
      type: 'keyDown',
      key: mapped.key,
      code: mapped.code,
      windowsVirtualKeyCode: mapped.vk,
      nativeVirtualKeyCode: mapped.vk,
      ...(mapped.text ? { text: mapped.text } : {}),
    });
    await wc.debugger.sendCommand('Input.dispatchKeyEvent', {
      type: 'keyUp',
      key: mapped.key,
      code: mapped.code,
      windowsVirtualKeyCode: mapped.vk,
      nativeVirtualKeyCode: mapped.vk,
    });
    return mapped.key === ' ' ? 'Space' : mapped.key;
  }
  if (k.length === 1) {
    const upper = k.toUpperCase();
    const vk = upper.charCodeAt(0);
    await wc.debugger.sendCommand('Input.dispatchKeyEvent', {
      type: 'keyDown',
      key: k,
      code: /^[A-Z]$/.test(upper) ? `Key${upper}` : undefined,
      text: k,
      windowsVirtualKeyCode: vk,
    });
    await wc.debugger.sendCommand('Input.dispatchKeyEvent', {
      type: 'keyUp',
      key: k,
      code: /^[A-Z]$/.test(upper) ? `Key${upper}` : undefined,
      windowsVirtualKeyCode: vk,
    });
    return k;
  }
  throw new Error(`Unsupported key "${rawKey}".`);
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
  if (wc.isDestroyed()) return;
  if (wc.isLoading()) {
    await waitForLoad(wc, timeoutMs);
  }
  await waitForDomSettle(wc, 900);
}

/** Briefly waits for SPAs (React/YouTube/etc.) to finish hydrating interactive elements. */
export async function waitForDomSettle(wc: WebContents, timeoutMs = 1200): Promise<void> {
  const probe = `(() => {
    const count = document.querySelectorAll('a,button,input,select,textarea').length;
    const len = document.body ? document.body.innerText.length : 0;
    return count + ':' + len;
  })()`;
  const start = Date.now();
  let last = '';
  while (Date.now() - start < timeoutMs) {
    if (wc.isDestroyed()) return;
    try {
      const cur = await evalInPage<string>(wc, probe);
      if (last && cur === last) return;
      last = cur;
    } catch {
      return;
    }
    await sleep(180);
  }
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
