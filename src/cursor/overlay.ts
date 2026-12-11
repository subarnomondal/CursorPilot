/**
 * Self-contained script injected into every page to render the visible AI cursor.
 * Exposes window.__cursorPilot = { moveTo(x, y), clickRipple(x, y) }.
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
      0%, 100% { transform: translate(-50%, -50%) scale(1); opacity: 0.85; }
      50% { transform: translate(-50%, -50%) scale(1.22); opacity: 0.45; }
    }
    @keyframes __cp_ripple {
      0% { transform: translate(-50%, -50%) scale(0.3); opacity: 0.95; }
      100% { transform: translate(-50%, -50%) scale(2.4); opacity: 0; }
    }
  \`;
  root.appendChild(style);

  const cursor = document.createElement('div');
  cursor.id = '__cursorpilot_cursor';
  cursor.style.cssText = [
    'position: fixed',
    'left: 40px',
    'top: 40px',
    'transform: translate(0, 0)',
    'transition: left 600ms cubic-bezier(0.22, 1, 0.36, 1), top 600ms cubic-bezier(0.22, 1, 0.36, 1)',
    'pointer-events: none',
    'z-index: 2147483647',
    'filter: drop-shadow(0 2px 8px rgba(56, 189, 248, 0.65))',
  ].join(';');

  cursor.innerHTML = \`
    <div style="position:relative;width:36px;height:36px;">
      <div style="
        position:absolute;left:4px;top:4px;width:28px;height:28px;border-radius:50%;
        border:2px solid #38bdf8;box-shadow:0 0 12px rgba(56,189,248,0.8);
        animation:__cp_pulse 1.8s ease-in-out infinite;
      "></div>
      <svg width="28" height="28" viewBox="0 0 24 24" fill="none" style="position:relative;z-index:2;">
        <path d="M4 2L20 11L12.5 13.2L9.5 21L4 2Z" fill="#0ea5e9" stroke="#ffffff" stroke-width="1.8" stroke-linejoin="round"/>
      </svg>
      <span style="
        position:absolute;left:22px;top:18px;
        background:#0ea5e9;color:#fff;font:700 10px/1 system-ui,sans-serif;
        padding:3px 6px;border-radius:999px;border:1px solid #fff;
        box-shadow:0 2px 6px rgba(0,0,0,0.35);letter-spacing:0.04em;
      ">AI</span>
    </div>
  \`;

  root.appendChild(cursor);
  (document.documentElement || document.body).appendChild(root);

  window.__cursorPilot = {
    moveTo(x, y) {
      cursor.style.left = Math.round(x) + 'px';
      cursor.style.top = Math.round(y) + 'px';
    },
    clickRipple(x, y) {
      const ripple = document.createElement('div');
      ripple.style.cssText = [
        'position: fixed',
        'left: ' + Math.round(x) + 'px',
        'top: ' + Math.round(y) + 'px',
        'width: 24px',
        'height: 24px',
        'border-radius: 50%',
        'border: 3px solid #38bdf8',
        'background: rgba(56, 189, 248, 0.25)',
        'pointer-events: none',
        'z-index: 2147483647',
        'animation: __cp_ripple 480ms ease-out forwards',
      ].join(';');
      root.appendChild(ripple);
      setTimeout(() => ripple.remove(), 500);
    },
  };
})();
`;
