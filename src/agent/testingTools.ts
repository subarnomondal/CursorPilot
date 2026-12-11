import { WebContents } from 'electron';
import { ensureDebuggerAttached } from './cdp';
import { ErrorLogger } from './errorLogger';

async function evalPage<T>(wc: WebContents, expr: string): Promise<T> {
  ensureDebuggerAttached(wc);
  const res = await wc.debugger.sendCommand('Runtime.evaluate', {
    expression: expr,
    returnByValue: true,
    awaitPromise: true,
  });
  return res.result?.value as T;
}

export async function checkLinks(wc: WebContents, logger: ErrorLogger): Promise<string> {
  const siteUrl = wc.getURL();
  const urls = await evalPage<string[]>(
    wc,
    `Array.from(new Set(Array.from(document.querySelectorAll('a[href]')).map(a => a.href).filter(h => /^https?:\\/\\//i.test(h)))).slice(0, 50)`
  );

  if (!urls || urls.length === 0) return 'No HTTP(S) links found on page.';

  const broken: Array<{ url: string; status: string }> = [];
  const queue = [...urls];
  const workers = Array.from({ length: 5 }, async () => {
    while (queue.length > 0) {
      const url = queue.shift()!;
      try {
        let res = await fetch(url, { method: 'HEAD', signal: AbortSignal.timeout(8000) });
        if (res.status === 405 || res.status === 403) {
          res = await fetch(url, { method: 'GET', signal: AbortSignal.timeout(8000) });
        }
        if (res.status >= 400) {
          broken.push({ url, status: String(res.status) });
        }
      } catch (err) {
        broken.push({ url, status: (err as Error).message || 'fetch_error' });
      }
    }
  });

  await Promise.all(workers);

  for (const b of broken) {
    logger.addEntry({
      siteUrl,
      type: 'test.broken_link',
      severity: 'error',
      message: `Broken link (${b.status}): ${b.url}`,
    });
  }

  if (broken.length === 0) {
    return `Checked ${urls.length} links: all OK.`;
  }
  const list = broken.slice(0, 15).map((b) => `- ${b.status}: ${b.url}`).join('\n');
  return `Checked ${urls.length} links, ${broken.length} broken:\n${list}`;
}

export async function checkImages(wc: WebContents, logger: ErrorLogger): Promise<string> {
  const siteUrl = wc.getURL();
  const res = await evalPage<{ total: number; broken: string[]; missingAlt: string[] }>(
    wc,
    `(() => {
      const imgs = Array.from(document.querySelectorAll('img'));
      const broken = [];
      const missingAlt = [];
      for (const img of imgs) {
        const src = img.currentSrc || img.src || '(no src)';
        if (!img.complete || img.naturalWidth === 0) broken.push(src);
        if (!img.hasAttribute('alt') || !img.getAttribute('alt').trim()) missingAlt.push(src);
      }
      return { total: imgs.length, broken: broken.slice(0, 20), missingAlt: missingAlt.slice(0, 20) };
    })()`
  );

  for (const src of res.broken) {
    logger.addEntry({ siteUrl, type: 'test.broken_image', severity: 'error', message: `Broken image: ${src}` });
  }
  if (res.missingAlt.length > 0) {
    logger.addEntry({
      siteUrl,
      type: 'test.image_missing_alt',
      severity: 'warning',
      message: `${res.missingAlt.length} image(s) missing alt text`,
      details: res.missingAlt.join('\n'),
    });
  }

  return `Images: ${res.total} total, ${res.broken.length} broken, ${res.missingAlt.length} missing alt.`;
}

export async function checkForms(
  wc: WebContents,
  logger: ErrorLogger,
  confirmSensitive: (desc: string) => Promise<boolean>
): Promise<string> {
  const siteUrl = wc.getURL();
  const forms = await evalPage<Array<{ index: number; action: string; requiredCount: number; hasPassword: boolean }>>(
    wc,
    `Array.from(document.querySelectorAll('form')).map((f, i) => ({
      index: i + 1,
      action: f.getAttribute('action') || '(same page)',
      requiredCount: f.querySelectorAll('[required]').length,
      hasPassword: !!f.querySelector('input[type="password"]')
    }))`
  );

  if (!forms || forms.length === 0) return 'No forms found on page.';

  const ok = await confirmSensitive(
    `Found ${forms.length} form(s) on ${siteUrl}. Allow CursorPilot to test empty/invalid form validation?`
  );
  if (!ok) {
    return `Found ${forms.length} form(s), validation test skipped by user.`;
  }

  const results = await evalPage<string[]>(
    wc,
    `Array.from(document.querySelectorAll('form')).map((f, i) => {
      const valid = f.checkValidity();
      f.reportValidity();
      return 'Form #' + (i + 1) + ' (' + (f.getAttribute('action') || 'self') + '): valid=' + valid;
    })`
  );

  logger.addEntry({
    siteUrl,
    type: 'test.forms',
    severity: 'info',
    message: `Checked ${forms.length} form(s)`,
    details: results.join('\n'),
  });

  return `Forms (${forms.length}):\n${results.join('\n')}`;
}

export async function checkPerformance(wc: WebContents, logger: ErrorLogger): Promise<string> {
  const siteUrl = wc.getURL();
  const perf = await evalPage<{ loadMs: number; domNodes: number; largest: Array<{ name: string; kb: number }> }>(
    wc,
    `(() => {
      const nav = performance.getEntriesByType('navigation')[0];
      const loadMs = nav ? Math.round(nav.loadEventEnd - nav.startTime) : 0;
      const domNodes = document.querySelectorAll('*').length;
      const largest = performance.getEntriesByType('resource')
        .map(r => ({ name: r.name.slice(0, 80), kb: Math.round((r.transferSize || 0) / 1024) }))
        .sort((a, b) => b.kb - a.kb)
        .slice(0, 5);
      return { loadMs, domNodes, largest };
    })()`
  );

  if (perf.loadMs > 3000 || perf.domNodes > 1500) {
    logger.addEntry({
      siteUrl,
      type: 'test.performance',
      severity: 'warning',
      message: `Performance: load=${perf.loadMs}ms, DOM=${perf.domNodes} nodes`,
    });
  }

  const top = perf.largest.map((r) => `${r.kb}KB ${r.name}`).join('; ');
  return `Performance: load=${perf.loadMs}ms, DOM nodes=${perf.domNodes}. Largest: ${top || 'none'}`;
}

export async function checkAccessibility(wc: WebContents, logger: ErrorLogger): Promise<string> {
  const siteUrl = wc.getURL();
  const a11y = await evalPage<{
    missingLabels: number;
    missingAlt: number;
    emptyButtons: number;
    headingSkips: number;
  }>(
    wc,
    `(() => {
      const inputs = Array.from(document.querySelectorAll('input:not([type="hidden"]), select, textarea'));
      const missingLabels = inputs.filter(el => {
        const id = el.id;
        const hasFor = id && document.querySelector('label[for="' + id + '"]');
        return !hasFor && !el.closest('label') && !el.getAttribute('aria-label') && !el.getAttribute('placeholder');
      }).length;
      const missingAlt = Array.from(document.querySelectorAll('img')).filter(i => !i.hasAttribute('alt')).length;
      const emptyButtons = Array.from(document.querySelectorAll('button')).filter(b => !b.innerText.trim() && !b.getAttribute('aria-label')).length;
      const headings = Array.from(document.querySelectorAll('h1,h2,h3,h4,h5,h6')).map(h => Number(h.tagName[1]));
      let headingSkips = 0;
      for (let i = 1; i < headings.length; i++) {
        if (headings[i] - headings[i - 1] > 1) headingSkips++;
      }
      return { missingLabels, missingAlt, emptyButtons, headingSkips };
    })()`
  );

  const total = a11y.missingLabels + a11y.missingAlt + a11y.emptyButtons + a11y.headingSkips;
  if (total > 0) {
    logger.addEntry({
      siteUrl,
      type: 'test.accessibility',
      severity: 'warning',
      message: `A11y issues: ${a11y.missingLabels} unlabeled inputs, ${a11y.missingAlt} imgs missing alt, ${a11y.emptyButtons} empty buttons, ${a11y.headingSkips} heading skips`,
    });
  }
  return `Accessibility: unlabeledInputs=${a11y.missingLabels}, missingAlt=${a11y.missingAlt}, emptyButtons=${a11y.emptyButtons}, headingSkips=${a11y.headingSkips}`;
}

export async function checkResponsive(
  wc: WebContents,
  logger: ErrorLogger,
  widths: number[] = [375, 768, 1280]
): Promise<string> {
  const siteUrl = wc.getURL();
  ensureDebuggerAttached(wc);
  const issues: string[] = [];

  try {
    for (const width of widths.slice(0, 5)) {
      await wc.debugger.sendCommand('Emulation.setDeviceMetricsOverride', {
        width,
        height: 800,
        deviceScaleFactor: 1,
        mobile: width < 600,
      });
      await new Promise((r) => setTimeout(r, 250));
      const overflow = await evalPage<number>(
        wc,
        `Math.max(0, document.documentElement.scrollWidth - window.innerWidth)`
      );
      if (overflow > 2) {
        issues.push(`${width}px: horizontal overflow by ${overflow}px`);
      }
    }
  } finally {
    await wc.debugger.sendCommand('Emulation.clearDeviceMetricsOverride').catch(() => {});
  }

  if (issues.length > 0) {
    logger.addEntry({
      siteUrl,
      type: 'test.responsive',
      severity: 'warning',
      message: `Responsive overflow: ${issues.join('; ')}`,
    });
    return `Responsive issues:\n${issues.join('\n')}`;
  }
  return `Responsive (${widths.join(', ')}px): no horizontal overflow.`;
}
