/**
 * Self-contained script injected into every page to render the visible AI cursor.
 * Uses pure DOM/SVG creation (no innerHTML) so it works on Trusted Types sites (Google, YouTube, GitHub).
 * Exposes window.__cursorPilot = { moveTo, clickRipple, highlightRect, clearHighlight, setStatus, showScan }.
 */
export const CURSOR_OVERLAY_SCRIPT = `
(() => {
  if (window.__cursorPilot && document.getElementById('__cursorpilot_root')) {
    return;
  }

  const root = document.createElement('div');
  root.id = '__cursorpilot_root';
  root.style.cssText = [
    'position: fixed',
    'left: 0',
    'top: 0',
    'width: 0',
    'height: 0',
    'z-index: 2147483647',
    'pointer-events: none',
    'user-select: none',
  ].join(';');

  const style = document.createElement('style');
  style.textContent = \`
    @keyframes __cp_pulse {
      0%, 100% { transform: translate(-50%, -50%) scale(1); opacity: 0.9; }
      50% { transform: translate(-50%, -50%) scale(1.28); opacity: 0.4; }
    }
    @keyframes __cp_ripple {
      0% { transform: translate(-50%, -50%) scale(0.25); opacity: 0.95; }
      100% { transform: translate(-50%, -50%) scale(2.8); opacity: 0; }
    }
    @keyframes __cp_trail {
      0% { transform: translate(-50%, -50%) scale(1); opacity: 0.65; }
      100% { transform: translate(-50%, -50%) scale(0.2); opacity: 0; }
    }
    @keyframes __cp_scan {
      0% { top: 0%; opacity: 0; }
      15% { opacity: 0.85; }
      85% { opacity: 0.85; }
      100% { top: 100%; opacity: 0; }
    }
  \`;
  root.appendChild(style);

  let startX = 60;
  let startY = 60;
  try {
    const saved = JSON.parse(sessionStorage.getItem('__cp_pos') || 'null');
    if (saved && typeof saved.x === 'number' && typeof saved.y === 'number') {
      startX = saved.x;
      startY = saved.y;
    }
  } catch {}

  const highlight = document.createElement('div');
  highlight.style.cssText = [
    'position: fixed',
    'display: none',
    'border: 2px solid #38bdf8',
    'background: rgba(56, 189, 248, 0.12)',
    'border-radius: 8px',
    'box-shadow: 0 0 18px rgba(56, 189, 248, 0.45)',
    'pointer-events: none',
    'z-index: 2147483646',
    'transition: all 200ms ease',
  ].join(';');
  root.appendChild(highlight);

  const cursor = document.createElement('div');
  cursor.id = '__cursorpilot_cursor';
  cursor.style.cssText = [
    'position: fixed',
    'left: ' + startX + 'px',
    'top: ' + startY + 'px',
    'transition: left 850ms cubic-bezier(0.22, 1, 0.36, 1), top 850ms cubic-bezier(0.22, 1, 0.36, 1), transform 140ms ease',
    'pointer-events: none',
    'z-index: 2147483647',
    'filter: drop-shadow(0 3px 10px rgba(56, 189, 248, 0.75))',
  ].join(';');

  const wrap = document.createElement('div');
  wrap.style.cssText = 'position:relative;width:40px;height:40px;';

  const ring = document.createElement('div');
  ring.style.cssText = 'position:absolute;left:4px;top:4px;width:30px;height:30px;border-radius:50%;border:2px solid #38bdf8;box-shadow:0 0 14px rgba(56,189,248,0.85);animation:__cp_pulse 1.6s ease-in-out infinite;';

  const svgNS = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(svgNS, 'svg');
  svg.setAttribute('width', '30');
  svg.setAttribute('height', '30');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.style.cssText = 'position:relative;z-index:2;';

  const path = document.createElementNS(svgNS, 'path');
  path.setAttribute('d', 'M4 2L20 11L12.5 13.2L9.5 21L4 2Z');
  path.setAttribute('fill', '#0ea5e9');
  path.setAttribute('stroke', '#ffffff');
  path.setAttribute('stroke-width', '1.8');
  path.setAttribute('stroke-linejoin', 'round');
  svg.appendChild(path);

  const badge = document.createElement('span');
  badge.textContent = 'AI';
  badge.style.cssText = 'position:absolute;left:24px;top:20px;white-space:nowrap;background:#0ea5e9;color:#fff;font:700 10px/1 system-ui,sans-serif;padding:4px 7px;border-radius:999px;border:1.5px solid #fff;box-shadow:0 2px 8px rgba(0,0,0,0.45);letter-spacing:0.04em;';

  wrap.append(ring, svg, badge);
  cursor.appendChild(wrap);
  root.appendChild(cursor);
  (document.documentElement || document.body).appendChild(root);

  let curX = startX;
  let curY = startY;

  function spawnTrail(x, y) {
    const dot = document.createElement('div');
    dot.style.cssText = [
      'position: fixed',
      'left: ' + Math.round(x) + 'px',
      'top: ' + Math.round(y) + 'px',
      'width: 10px',
      'height: 10px',
      'border-radius: 50%',
      'background: rgba(56, 189, 248, 0.75)',
      'box-shadow: 0 0 8px rgba(56, 189, 248, 0.8)',
      'pointer-events: none',
      'z-index: 2147483646',
      'animation: __cp_trail 520ms ease-out forwards',
    ].join(';');
    root.appendChild(dot);
    setTimeout(() => dot.remove(), 540);
  }

  window.__cursorPilot = {
    setStatus(label) {
      badge.textContent = label ? 'AI · ' + label : 'AI';
    },
    highlightRect(left, top, width, height) {
      highlight.style.display = 'block';
      highlight.style.left = Math.round(left - 4) + 'px';
      highlight.style.top = Math.round(top - 4) + 'px';
      highlight.style.width = Math.round(width + 8) + 'px';
      highlight.style.height = Math.round(height + 8) + 'px';
    },
    clearHighlight() {
      highlight.style.display = 'none';
    },
    moveTo(x, y) {
      const steps = 5;
      for (let i = 1; i <= steps; i++) {
        const tx = curX + ((x - curX) * i) / steps;
        const ty = curY + ((y - curY) * i) / steps;
        setTimeout(() => spawnTrail(tx, ty), i * 110);
      }
      curX = x;
      curY = y;
      try { sessionStorage.setItem('__cp_pos', JSON.stringify({ x, y })); } catch {}
      requestAnimationFrame(() => {
        cursor.style.left = Math.round(x) + 'px';
        cursor.style.top = Math.round(y) + 'px';
      });
    },
    clickRipple(x, y) {
      cursor.style.transform = 'scale(0.84)';
      setTimeout(() => { cursor.style.transform = 'scale(1)'; }, 160);
      [0, 140].forEach((delay) => {
        setTimeout(() => {
          const ripple = document.createElement('div');
          ripple.style.cssText = [
            'position: fixed',
            'left: ' + Math.round(x) + 'px',
            'top: ' + Math.round(y) + 'px',
            'width: 26px',
            'height: 26px',
            'border-radius: 50%',
            'border: 3px solid #38bdf8',
            'background: rgba(56, 189, 248, 0.25)',
            'pointer-events: none',
            'z-index: 2147483647',
            'animation: __cp_ripple 560ms ease-out forwards',
          ].join(';');
          root.appendChild(ripple);
          setTimeout(() => ripple.remove(), 580);
        }, delay);
      });
    },
    showScan() {
      const beam = document.createElement('div');
      beam.style.cssText = [
        'position: fixed',
        'left: 0',
        'right: 0',
        'height: 2px',
        'background: linear-gradient(90deg, transparent, #38bdf8, transparent)',
        'box-shadow: 0 0 12px #38bdf8',
        'pointer-events: none',
        'z-index: 2147483646',
        'animation: __cp_scan 700ms ease-in-out forwards',
      ].join(';');
      root.appendChild(beam);
      setTimeout(() => beam.remove(), 750);
    },
  };
})();
`;
