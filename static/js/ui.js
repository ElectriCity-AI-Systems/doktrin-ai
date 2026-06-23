/**
 * DOKTRIN-AI — UI utility module
 * Components: toast, modal, gauges, tabs, skeletons, badges, escaping, formatters.
 */

export function $(selector, context = document) {
  return context.querySelector(selector);
}

export function $$(selector, context = document) {
  return Array.from(context.querySelectorAll(selector));
}

export function esc(str) {
  if (str == null) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function severityClass(severity) {
  const s = String(severity || '').toLowerCase();
  if (s.includes('crit')) return 'danger';
  if (s.includes('high') || s === 'bad') return 'danger';
  if (s.includes('warn') || s.includes('medium') || s.includes('elevated') || s.includes('partial')) return 'warning';
  if (s.includes('low') || s.includes('info')) return 'info';
  if (s.includes('success') || s.includes('ok') || s.includes('pass') || s.includes('covered') || s.includes('healthy') || s.includes('excellent') || s.includes('good')) return 'success';
  return 'muted';
}

export function severityIcon(severity) {
  const cls = severityClass(severity);
  const map = { danger: '🔴', warning: '🟡', success: '🟢', info: '🔵', muted: '⚪' };
  return map[cls] || '⚪';
}

export function badge(severity, text) {
  const cls = severityClass(severity);
  return `<span class="badge badge-${cls}">${esc(text)}</span>`;
}

export function fmtPct(value, digits = 0) {
  const n = Number(value);
  return Number.isFinite(n) ? `${n.toFixed(digits)}%` : '—';
}

export function fmtNum(value) {
  const n = Number(value);
  return Number.isFinite(n) ? new Intl.NumberFormat().format(n) : '—';
}

export function relTime(iso) {
  if (!iso) return '—';
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return '—';
  const diff = Math.round((Date.now() - then) / 1000);
  if (diff < 5) return 'gerade eben';
  if (diff < 60) return `vor ${diff}s`;
  if (diff < 3600) return `vor ${Math.floor(diff / 60)}m`;
  if (diff < 86400) return `vor ${Math.floor(diff / 3600)}h`;
  return new Date(iso).toLocaleDateString();
}

export function toast(message, type = 'info', duration = 5000) {
  let container = $('#toast-container');
  if (!container) {
    container = document.createElement('div');
    container.id = 'toast-container';
    container.className = 'toast-container';
    container.setAttribute('role', 'status');
    container.setAttribute('aria-live', 'polite');
    document.body.appendChild(container);
  }
  const el = document.createElement('div');
  el.className = `toast toast-${type}`;
  el.innerHTML = `<span class="toast-icon">${severityIcon(type)}</span><span>${esc(message)}</span>`;
  container.appendChild(el);
  requestAnimationFrame(() => el.classList.add('show'));
  if (duration > 0) {
    setTimeout(() => {
      el.classList.remove('show');
      setTimeout(() => el.remove(), 250);
    }, duration);
  }
  return el;
}

let _modalKeyHandler = null;

export function closeModal() {
  const overlay = $('#doktrin-modal');
  if (overlay) overlay.classList.remove('open');
  if (_modalKeyHandler) {
    document.removeEventListener('keydown', _modalKeyHandler);
    _modalKeyHandler = null;
  }
}

/**
 * Flexible modal. Returns { close, setBody, setTitle, setFooter }.
 * Either supply confirmText/cancelText/onConfirm (simple) OR buttons:[{label,variant,onClick,keepOpen}].
 */
export function modal(opts = {}) {
  const {
    title, body, confirmText = 'OK', cancelText = 'Abbrechen',
    onConfirm, onCancel, danger = false, buttons = null, size = '', hideFooter = false,
  } = opts;

  let overlay = $('#doktrin-modal');
  if (!overlay) {
    overlay = document.createElement('div');
    overlay.id = 'doktrin-modal';
    overlay.className = 'modal-overlay';
    overlay.innerHTML = `
      <div class="modal-box" role="dialog" aria-modal="true" aria-labelledby="doktrin-modal-title">
        <div class="modal-header"><h3 id="doktrin-modal-title" class="h4"></h3>
          <button class="modal-close" aria-label="Schließen">&times;</button>
        </div>
        <div class="modal-body"></div>
        <div class="modal-footer"></div>
      </div>`;
    document.body.appendChild(overlay);
    overlay.addEventListener('click', (e) => { if (e.target === overlay) closeModal(); });
    $('.modal-close', overlay).addEventListener('click', closeModal);
  }

  const box = $('.modal-box', overlay);
  box.className = `modal-box ${size ? `modal-${size}` : ''}`;

  const setTitle = (t) => { $('#doktrin-modal-title', overlay).textContent = t || ''; };
  const setBody = (content) => {
    const bodyEl = $('.modal-body', overlay);
    if (typeof content === 'string') bodyEl.innerHTML = content;
    else { bodyEl.innerHTML = ''; if (content) bodyEl.appendChild(content); }
  };

  const controls = { close: closeModal, setBody, setTitle, setFooter };
  setTitle(title);
  setBody(body);

  function setFooter(btnList) {
    const footer = $('.modal-footer', overlay);
    footer.innerHTML = '';
    footer.style.display = hideFooter ? 'none' : '';
    if (hideFooter) return;
    const list = btnList || (buttons || [
      { label: cancelText, variant: 'secondary', onClick: () => { if (onCancel) onCancel(); }, keepOpen: false },
      { label: confirmText, variant: danger ? 'danger' : 'primary', onClick: () => { if (onConfirm) onConfirm(); }, keepOpen: false },
    ]);
    list.forEach((b) => {
      const btn = document.createElement('button');
      btn.className = `btn btn-${b.variant || 'secondary'}`;
      btn.textContent = b.label;
      btn.addEventListener('click', () => {
        const result = b.onClick ? b.onClick(controls) : undefined;
        if (!b.keepOpen && !(result instanceof Promise)) closeModal();
        else if (result instanceof Promise && !b.keepOpen) result.finally(() => {});
      });
      footer.appendChild(btn);
    });
  }
  setFooter();

  if (_modalKeyHandler) document.removeEventListener('keydown', _modalKeyHandler);
  _modalKeyHandler = (e) => { if (e.key === 'Escape') closeModal(); };
  document.addEventListener('keydown', _modalKeyHandler);

  requestAnimationFrame(() => overlay.classList.add('open'));
  return controls;
}

export function setGauge(el, pct, label, sublabel) {
  if (!el) return;
  const svg = el.querySelector('svg');
  const arc = el.querySelector('.gauge-arc');
  const valEl = el.querySelector('.gauge-value .val');
  const subEl = el.querySelector('.gauge-value .label');
  if (!svg || !arc) return;

  const radius = 36;
  const circumference = 2 * Math.PI * radius;
  arc.setAttribute('stroke-dasharray', circumference);
  const clamped = Math.min(Math.max(Number(pct) || 0, 0), 100);
  const offset = circumference - (clamped / 100) * circumference;
  arc.setAttribute('stroke-dashoffset', offset);
  arc.setAttribute('stroke', `var(--gauge-${tierFor(clamped, el.dataset.invert === 'true')})`);

  if (valEl) valEl.textContent = label != null ? label : `${clamped}%`;
  if (subEl && sublabel !== undefined) subEl.textContent = sublabel;
}

/** For scores higher=better pass invert=true (low value = danger). */
function tierFor(value, invert) {
  if (invert) {
    if (value >= 75) return 'good';
    if (value >= 50) return 'warn';
    return 'bad';
  }
  if (value >= 90) return 'bad';
  if (value >= 75) return 'warn';
  if (value >= 50) return 'info';
  return 'good';
}

export function initTabs(container) {
  if (!container) return;
  const tabs = $$('.tab', container);
  const panels = $$('.tab-panel', container);
  tabs.forEach(tab => {
    tab.addEventListener('click', () => {
      const target = tab.dataset.tab;
      tabs.forEach(t => t.classList.remove('active'));
      panels.forEach(p => p.classList.remove('active'));
      tab.classList.add('active');
      const panel = $(`.tab-panel[data-tab="${target}"]`, container.parentElement || document);
      if (panel) panel.classList.add('active');
    });
  });
  if (tabs.length && !tabs.some(t => t.classList.contains('active'))) tabs[0].click();
}

export function setSkeleton(el, active) {
  if (!el) return;
  el.classList.toggle('skeleton', Boolean(active));
}

export function createSparkline(data, color = 'var(--primary)') {
  if (!data || data.length < 2) return '';
  const width = 200, height = 40;
  const min = Math.min(...data), max = Math.max(...data);
  const range = max - min || 1;
  const points = data.map((v, i) => `${(i / (data.length - 1)) * width},${height - ((v - min) / range) * height}`).join(' ');
  return `<svg class="sparkline" viewBox="0 0 ${width} ${height}" preserveAspectRatio="none"><polyline fill="none" stroke="${color}" stroke-width="2" points="${points}"/></svg>`;
}

export function stateColor(state) {
  const s = String(state || '').toLowerCase();
  if (s.includes('contain') || s.includes('freeze') || s.includes('emergency')) return 'danger';
  if (s.includes('rollback')) return 'warning';
  if (s.includes('safe') || s.includes('observe')) return 'success';
  if (s.includes('canary') || s.includes('controlled')) return 'info';
  if (s.includes('self_healing') || s.includes('centaur')) return 'primary';
  return 'muted';
}
