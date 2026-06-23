/**
 * DOKTRIN-AI — Main application module (v3 UI)
 * Navigation, polling, rendering, autonomy cockpit, hardening wizard, command palette.
 * All render functions read the REAL /api/status contract (control_plane.snapshot()).
 */

import { initI18n, setLocale, getLocale, onReady, t } from './i18n.js';
import * as api from './api.js';
import {
  $, $$, esc, badge, toast, modal, closeModal, setGauge, initTabs,
  severityClass, severityIcon, stateColor, fmtPct, relTime,
} from './ui.js';

const POLL_INTERVAL_MS = 5000;
const DONATE_URL = 'https://www.paypal.com/donate/?hosted_button_id=M5YN7K6JRF72L';
let currentPage = 'overview';
let lastStatus = null;
let lastAutonomy = null;
let lastThreatLevel = 'LOW';
let offersCache = null;
let reportCache = null;
let lastHQ = null;
let pollTimer = null;

const STATES = [
  'observe_only', 'safe_mode', 'controlled_apply', 'canary_mode',
  'containment_mode', 'rollback_mode', 'self_healing_active',
  'agent_supervised_mode', 'centaur_mode', 'emergency_freeze',
];
const RES_MAP = { LOW: 25, MEDIUM: 55, HIGH: 80, CRITICAL: 100 };

// ── bootstrap ────────────────────────────────────────────────────────────────
function init() {
  initI18n();
  initTheme();
  initNavigation();
  initSettings();
  initChat();
  initOverviewActions();
  initHardening();
  initAutonomy();
  initReleases();
  initCompliance();
  initFleetHQ();
  initCommandPalette();
  initTabs($('#security-tabs'));
  initTabs($('#health-tabs'));
  onReady(() => {
    applyTranslations();
    loadLicense();
    poll();
    pollTimer = setInterval(poll, POLL_INTERVAL_MS);
    document.addEventListener('visibilitychange', () => {
      if (document.hidden) { clearInterval(pollTimer); }
      else { poll(); pollTimer = setInterval(poll, POLL_INTERVAL_MS); }
    });
  });
}

function initTheme() {
  const stored = localStorage.getItem('doktrin-theme') || 'dark';
  document.documentElement.setAttribute('data-theme', stored);
  const toggle = () => {
    const themes = ['dark', 'light', 'contrast'];
    const current = document.documentElement.getAttribute('data-theme') || 'dark';
    const next = themes[(themes.indexOf(current) + 1) % themes.length];
    document.documentElement.setAttribute('data-theme', next);
    localStorage.setItem('doktrin-theme', next);
    const sel = $('#settings-theme');
    if (sel) sel.value = next;
  };
  $('#theme-toggle')?.addEventListener('click', toggle);
  $('#sidebar-theme-toggle')?.addEventListener('click', toggle);
}

function initNavigation() {
  const navigate = (page) => {
    currentPage = page || 'overview';
    $$('.page').forEach(p => p.classList.add('hidden'));
    $(`#page-${currentPage}`)?.classList.remove('hidden');
    $$('.nav-item').forEach(n => n.classList.toggle('active', n.dataset.page === currentPage));
    $$('.mobile-nav button').forEach(b => b.classList.toggle('active', b.dataset.page === currentPage));
    if (window.location.hash.replace('#', '') !== currentPage) window.location.hash = currentPage;
    onPageEnter(currentPage);
  };
  $$('.nav-item, .mobile-nav button').forEach(el => {
    el.addEventListener('click', (e) => { e.preventDefault(); navigate(el.dataset.page); });
  });
  navigate(window.location.hash.replace('#', '') || 'overview');
  window.addEventListener('hashchange', () => navigate(window.location.hash.replace('#', '') || 'overview'));
}

function onPageEnter(page) {
  // PRO-Gate: gesperrte Seiten zeigen nur die Upgrade-Karte, kein Datenabruf.
  if (applyProGate(page)) return;
  if (page === 'plans') loadOffers();
  if (page === 'compliance') loadReport();
  if (page === 'fleet') loadFleetHQ();
  if (lastStatus) render(lastStatus);
}

// ── operator token helper ────────────────────────────────────────────────────
async function ensureToken(reasonText) {
  if (api.hasOperatorToken()) return true;
  return new Promise((resolve) => {
    modal({
      title: t('operator.required') || 'Operator-Freigabe erforderlich',
      body: `<p class="text-muted mb-3">${esc(reasonText || (t('operator.hint') || 'Diese privilegierte Aktion erfordert einen Operator-Token.'))}</p>
        <input type="password" id="modal-token" class="form-input" placeholder="Operator-Token" autocomplete="off"/>`,
      buttons: [
        { label: t('common.cancel') || 'Abbrechen', variant: 'secondary', onClick: () => resolve(false) },
        { label: t('common.save') || 'Speichern', variant: 'primary', onClick: (c) => {
            const val = $('#modal-token')?.value.trim();
            if (!val) { toast('Bitte Token eingeben.', 'warning'); return; }
            api.setOperatorToken(val);
            const inp = $('#settings-token'); if (inp) inp.value = val;
            toast(t('settings.token_saved') || 'Operator-Token gespeichert.', 'success');
            resolve(true);
          } },
      ],
    });
  });
}

async function privileged(label, fn) {
  try {
    const res = await fn();
    if (res && res.success === false) toast(res.message || `${label} blockiert.`, 'warning', 6000);
    else toast((res && res.message) || `${label} ausgeführt.`, 'success');
    poll();
    return res;
  } catch (err) {
    if (err.status === 402) { showUpgrade(err.body); return null; }
    if (err.status === 401 || err.status === 503 || err.status === 403) {
      const ok = await ensureToken();
      if (ok) return privileged(label, fn);
    }
    toast(`${label}: ${err.message}`, 'danger', 6000);
    return null;
  }
}

// ── Free/PRO licensing (pay what you want) ────────────────────────────────────
let lastLicense = null;
const PRO_PAGE_FEATURE = { autonomy: 'autonomy', assistant: 'assistant', fleet: 'fleet_hq', compliance: 'executive_report' };

function isPro() { return !!(lastLicense && lastLicense.pro); }

async function loadLicense() {
  try { lastLicense = await api.getLicense(); }
  catch { lastLicense = { edition: 'free', pro: false, donate_url: DONATE_URL }; }
  applyLicenseUI();
  return lastLicense;
}

function applyLicenseUI() {
  const pro = isPro();
  // header edition badge
  const badge = $('#header-edition');
  if (badge) {
    badge.textContent = pro ? 'PRO' : 'FREE';
    badge.classList.toggle('is-pro', pro);
    badge.classList.toggle('is-free', !pro);
    badge.title = pro ? (lastLicense.holder ? `PRO · ${lastLicense.holder}` : 'DOKTRIN-AI PRO') : 'Free-Edition · auf PRO upgraden';
  }
  // header donate/upgrade label
  const hd = $('.header-donate span');
  if (hd) hd.textContent = pro ? (t('plans.donate_short') || 'Spenden') : (t('plans.upgrade_short') || 'PRO');
  // mark PRO nav items
  $$('.nav-item[data-page]').forEach(n => {
    const feat = PRO_PAGE_FEATURE[n.dataset.page];
    if (!feat) return;
    n.classList.toggle('nav-pro-locked', !pro);
    let tag = n.querySelector('.nav-pro-tag');
    if (!pro && !tag) {
      tag = document.createElement('span');
      tag.className = 'nav-pro-tag';
      tag.textContent = 'PRO';
      n.appendChild(tag);
    } else if (pro && tag) {
      tag.remove();
    }
  });
  // re-apply gate to the current page
  applyProGate(currentPage);
  // refresh settings panel if present
  renderLicenseSettings();
}

function upgradeCardHTML(label) {
  const url = (lastLicense && lastLicense.donate_url) || DONATE_URL;
  const price = (lastLicense && lastLicense.price) || 'Pay what you want';
  return `
    <div class="pro-upsell">
      <div class="pro-upsell__crown">🛡 PRO</div>
      <h2>${esc(label || (t('pro.title') || 'DOKTRIN-AI PRO'))}</h2>
      <p class="text-muted">${esc(t('pro.desc') || 'Diese Funktion gehört zur PRO-Edition. Schalte alle PRO-Funktionen frei – pay what you want.')}</p>
      <p class="pro-price">${esc(price)}</p>
      <a class="btn btn-donate pro-upsell__donate" href="${esc(url)}" target="_blank" rel="noopener noreferrer">
        <span aria-hidden="true">❤</span> ${esc(t('pro.donate') || 'Spenden & PRO freischalten')}
      </a>
      <div class="pro-activate">
        <p class="text-muted small">${esc(t('pro.after_donate') || 'Nach der Spende erhältst du automatisch per E-Mail einen Lizenzschlüssel. Hier einfügen:')}</p>
        <div class="pro-activate__row">
          <input type="text" class="form-input pro-key-input" placeholder="${esc(t('pro.key_placeholder') || 'Lizenzschlüssel einfügen…')}" autocomplete="off"/>
          <button class="btn btn-primary pro-key-activate">${esc(t('pro.activate') || 'Aktivieren')}</button>
        </div>
      </div>
    </div>`;
}

function wireUpgrade(container) {
  const btn = container.querySelector('.pro-key-activate');
  const inp = container.querySelector('.pro-key-input');
  btn?.addEventListener('click', () => activateKey(inp?.value || ''));
  inp?.addEventListener('keydown', (e) => { if (e.key === 'Enter') activateKey(inp.value); });
}

async function activateKey(key) {
  key = (key || '').trim();
  if (!key) { toast(t('pro.enter_key') || 'Bitte Lizenzschlüssel einfügen.', 'warning'); return false; }
  try {
    const res = await api.activateLicense(key);
    if (res && res.success) {
      lastLicense = res;
      toast(t('pro.activated') || 'DOKTRIN-AI PRO aktiviert. Danke für deine Unterstützung!', 'success', 6000);
      applyLicenseUI();
      if (lastStatus) render(lastStatus);
      onPageEnter(currentPage);
      return true;
    }
    toast((res && res.message) || (t('pro.invalid') || 'Schlüssel ungültig.'), 'danger', 6000);
  } catch (err) {
    toast(`${t('pro.activate') || 'Aktivieren'}: ${err.message}`, 'danger', 6000);
  }
  return false;
}

function applyProGate(page) {
  const sec = document.getElementById('page-' + page);
  if (!sec) return false;
  sec.querySelector(':scope > .pro-gate')?.remove();
  const feat = PRO_PAGE_FEATURE[page];
  if (!feat || isPro()) { sec.classList.remove('pro-locked'); return false; }
  sec.classList.add('pro-locked');
  const gate = document.createElement('div');
  gate.className = 'pro-gate';
  gate.innerHTML = upgradeCardHTML(PRO_FEATURE_LABELS[feat]);
  sec.prepend(gate);
  wireUpgrade(gate);
  return true;
}

const PRO_FEATURE_LABELS = {
  autonomy: 'Autonomie-Cockpit — PRO',
  assistant: 'KI-Assistent — PRO',
  fleet_hq: 'Fleet-HQ — PRO',
  one_click_harden: 'One-Click-Härtung — PRO',
  executive_report: 'Executive- & Compliance-Reports — PRO',
};

// Show an upgrade modal when a PRO action returns 402.
function showUpgrade(info) {
  const label = (info && (info.feature_label || PRO_FEATURE_LABELS[info.feature])) || (t('pro.title') || 'DOKTRIN-AI PRO');
  if (info && info.donate_url) lastLicense = { ...(lastLicense || {}), donate_url: info.donate_url, price: info.price };
  const m = modal({
    title: t('pro.title') || 'DOKTRIN-AI PRO',
    body: upgradeCardHTML(label),
    buttons: [{ label: t('common.close') || 'Schließen', variant: 'secondary', onClick: (c) => (typeof c === 'function' ? c() : closeModal()) }],
  });
  const body = document.querySelector('#doktrin-modal .modal-body');
  if (body) wireUpgrade(body);
  return m;
}

function renderLicenseSettings() {
  const host = $('#settings-license');
  if (!host) return;
  const pro = isPro();
  const url = (lastLicense && lastLicense.donate_url) || DONATE_URL;
  const price = (lastLicense && lastLicense.price) || 'Pay what you want';
  if (pro) {
    const who = (lastLicense && (lastLicense.holder || lastLicense.email)) || '';
    host.innerHTML = `
      <div class="pro-status pro-status--active">
        <span class="pro-badge is-pro">PRO</span>
        <div>
          <div class="pro-status__title">${esc(t('pro.active_title') || 'DOKTRIN-AI PRO ist aktiv')}</div>
          <div class="text-muted small">${esc(who ? (t('pro.licensed_to') || 'Lizenziert für') + ' ' + who : (t('pro.thanks') || 'Danke für deine Unterstützung!'))}</div>
        </div>
        <button class="btn btn-ghost btn-sm pro-deactivate">${esc(t('pro.deactivate') || 'Deaktivieren')}</button>
      </div>`;
    host.querySelector('.pro-deactivate')?.addEventListener('click', async () => {
      try { lastLicense = await api.deactivateLicense(); applyLicenseUI(); toast(t('pro.deactivated') || 'PRO deaktiviert.', 'info'); }
      catch (e) { toast(e.message, 'danger'); }
    });
  } else {
    host.innerHTML = `
      <div class="pro-status pro-status--free">
        <span class="pro-badge is-free">FREE</span>
        <div class="flex-1">
          <div class="pro-status__title">${esc(t('pro.free_title') || 'Free-Edition')}</div>
          <div class="text-muted small">${esc(t('pro.free_desc') || 'Auf PRO upgraden – pay what you want. Nach der Spende erhältst du automatisch einen Lizenzschlüssel per E-Mail.')}</div>
        </div>
        <span class="pro-price">${esc(price)}</span>
      </div>
      <a class="btn btn-donate mt-2" href="${esc(url)}" target="_blank" rel="noopener noreferrer"><span aria-hidden="true">❤</span> ${esc(t('pro.donate') || 'Spenden & PRO freischalten')}</a>
      <div class="pro-activate__row mt-2">
        <input type="text" class="form-input pro-key-input" placeholder="${esc(t('pro.key_placeholder') || 'Lizenzschlüssel einfügen…')}" autocomplete="off"/>
        <button class="btn btn-primary pro-key-activate">${esc(t('pro.activate') || 'Aktivieren')}</button>
      </div>`;
    wireUpgrade(host);
  }
}

// ── settings ─────────────────────────────────────────────────────────────────
function initSettings() {
  const localeSel = $('#settings-locale');
  if (localeSel) { localeSel.value = getLocale(); localeSel.addEventListener('change', () => setLocale(localeSel.value)); }
  const themeSel = $('#settings-theme');
  if (themeSel) {
    themeSel.value = localStorage.getItem('doktrin-theme') || 'dark';
    themeSel.addEventListener('change', () => {
      document.documentElement.setAttribute('data-theme', themeSel.value);
      localStorage.setItem('doktrin-theme', themeSel.value);
    });
  }
  const tokenInput = $('#settings-token');
  if (tokenInput && api.hasOperatorToken()) tokenInput.placeholder = '•••••••• (gespeichert)';
  $('#btn-save-token')?.addEventListener('click', () => {
    api.setOperatorToken(tokenInput.value.trim());
    toast(tokenInput.value.trim() ? (t('settings.token_saved') || 'Token gespeichert.') : 'Token entfernt.', 'success');
  });
}

// ── overview quick actions ───────────────────────────────────────────────────
function initOverviewActions() {
  $$('[id^="btn-one-click-harden"]').forEach(b => b.addEventListener('click', () => openHardenWizard('b2c_default')));
  $('#btn-self-healing-tick')?.addEventListener('click', () =>
    privileged('Self-Healing Tick', () => api.postSelfHealingTick()));
}

// ── hardening wizard ─────────────────────────────────────────────────────────
function initHardening() {
  $$('.harden-profile').forEach(btn => btn.addEventListener('click', () => openHardenWizard(btn.dataset.profile)));
}

async function openHardenWizard(profile) {
  const ctrl = modal({
    title: `${t('security.one_click_harden') || 'One-Click-Härtung'} · ${profile}`,
    size: 'lg',
    body: `<div class="wizard-loading"><div class="spinner"></div> ${esc(t('common.loading') || 'Simuliere…')}</div>`,
    buttons: [{ label: t('common.close') || 'Schließen', variant: 'secondary' }],
  });
  let sim;
  try { sim = await api.simulateHarden(profile); }
  catch (err) { ctrl.setBody(`<div class="alert alert-danger">${esc(err.message)}</div>`); return; }

  const rows = (sim.steps || []).map(s => `
    <div class="wizard-step ${s.success ? 'ok' : 'warn'}">
      <span class="wizard-step-icon">${s.success ? '✓' : '!'}</span>
      <div class="wizard-step-body">
        <div class="font-medium font-mono">${esc(s.action_id)}</div>
        <div class="text-sm text-muted">${esc(s.why)}</div>
        ${s.message ? `<div class="text-xs text-muted mt-1">${esc(s.message)}</div>` : ''}
      </div>
    </div>`).join('');

  ctrl.setBody(`
    <p class="text-muted mb-3">${esc(t('harden.preview_hint') || 'Vorschau aller Schritte. Jede Aktion ist reversibel (Snapshot + Timed-Rollback). Erst "Anwenden" verändert das System – und nur, wenn die Doktrin es zulässt.')}</p>
    <div class="wizard-summary badge badge-${sim.success ? 'success' : 'warning'}">${esc(sim.message || '')}</div>
    <div class="wizard-steps mt-3">${rows}</div>`);

  ctrl.setFooter([
    { label: t('common.cancel') || 'Abbrechen', variant: 'secondary' },
    { label: t('harden.apply') || 'Anwenden', variant: 'danger', keepOpen: true, onClick: async () => {
        if (!(await ensureToken(t('harden.apply_hint') || 'Das Anwenden der Härtung erfordert einen Operator-Token.'))) return;
        ctrl.setBody(`<div class="wizard-loading"><div class="spinner"></div> ${esc(t('harden.applying') || 'Wende Härtung an…')}</div>`);
        try {
          const res = await api.applyHarden(profile);
          const applied = res.applied || 0, blocked = res.blocked || 0, failed = res.failed || 0;
          ctrl.setBody(`<div class="alert alert-${res.success ? 'success' : 'warning'}">${esc(res.message || '')}</div>
            <div class="grid grid-cols-3 gap-2 mt-3 text-center">
              <div class="stat"><div class="stat-val text-success">${applied}</div><div class="stat-label">angewendet</div></div>
              <div class="stat"><div class="stat-val text-warning">${blocked}</div><div class="stat-label">blockiert</div></div>
              <div class="stat"><div class="stat-val text-danger">${failed}</div><div class="stat-label">fehlgeschlagen</div></div>
            </div>`);
          ctrl.setFooter([{ label: t('common.close') || 'Schließen', variant: 'primary' }]);
          toast(res.message || 'Härtung verarbeitet.', res.success ? 'success' : 'warning', 6000);
          poll();
        } catch (err) {
          if (err.status === 402) { ctrl.close?.(); showUpgrade(err.body); return; }
          ctrl.setBody(`<div class="alert alert-danger">${esc(err.message)}</div>`);
          ctrl.setFooter([{ label: t('common.close') || 'Schließen', variant: 'secondary' }]);
        }
      } },
  ]);
}

// ── autonomy cockpit ─────────────────────────────────────────────────────────
function initAutonomy() {
  $('#btn-autonomy-self-healing')?.addEventListener('click', () =>
    privileged('Self-Healing Tick', () => api.postSelfHealingTick()));
  $('#btn-autonomy-containment')?.addEventListener('click', () => {
    modal({
      title: t('autonomy.containment') || 'Containment aktivieren',
      body: `<p>${esc(t('autonomy.containment_confirm') || 'Defensiven Containment-Modus jetzt aktivieren?')}</p>`,
      confirmText: t('autonomy.containment') || 'Aktivieren', danger: true,
      onConfirm: () => privileged('Containment', () => api.postContainment()),
    });
  });
  $$('.autonomy-toggle').forEach(el => {
    el.addEventListener('change', async () => {
      const key = el.dataset.switch;
      const value = el.checked;
      if (!(await ensureToken(t('autonomy.token_hint') || 'Das Ändern der Autonomie-Stufe erfordert einen Operator-Token.'))) {
        el.checked = !value; return;
      }
      try {
        const res = await api.postAutonomy({ [key]: value });
        if (res.success) { lastAutonomy = res; renderAutonomy(); toast(`${t('autonomy.updated') || 'Autonomie aktualisiert'}: ${res.autonomy_label}`, 'success'); }
        else { el.checked = !value; toast(res.message || 'Abgelehnt.', 'warning'); }
      } catch (err) { el.checked = !value; toast(err.message, 'danger'); }
    });
  });
}

// ── releases ─────────────────────────────────────────────────────────────────
let selectedReleaseProfile = 'dev';
function initReleases() {
  const sel = $('#release-profile-selector');
  sel?.addEventListener('change', () => { selectedReleaseProfile = sel.value; });
  $('#btn-release-build')?.addEventListener('click', () =>
    privileged('Release Build', () => api.postReleaseBuild(selectedReleaseProfile)));
  $('#btn-release-verify')?.addEventListener('click', () =>
    privileged('Release Verify', () => api.postReleaseVerify()));
}

// ── compliance ───────────────────────────────────────────────────────────────
function initCompliance() {
  const proOpen = (url, feature) => () => {
    if (!isPro()) { showUpgrade({ feature, feature_label: PRO_FEATURE_LABELS[feature] }); return; }
    window.open(url, '_blank');
  };
  $('#btn-export-oscal')?.addEventListener('click', proOpen(api.oscalExportUrl, 'executive_report'));
  $('#btn-export-pdf')?.addEventListener('click', proOpen(api.executiveReportUrl, 'executive_report'));
}

async function loadReport() {
  try { reportCache = (await api.getComplianceReport()).report; renderCompliance(); }
  catch (err) { console.error('[report]', err); }
}

async function loadOffers() {
  if (offersCache) return renderPlans();
  try { offersCache = await api.getOffers(); renderPlans(); }
  catch (err) { console.error('[offers]', err); }
}

// ── Fleet-HQ (server mode / device coupling / capacity) ──────────────────────
function initFleetHQ() {
  $('#btn-capacity-calc')?.addEventListener('click', calcCapacity);
  $('#btn-start-trial')?.addEventListener('click', () => promptTenant('Testphase starten (30 Tage Standard)', async (tenant) => {
    await privileged('Testphase', () => api.startTrial(tenant, 'standard'));
    loadFleetHQ();
  }));
  $('#btn-activate-sub')?.addEventListener('click', () => promptTenant('Abo aktivieren', async (tenant) => {
    await privileged('Aktivierung', () => api.activateSubscription(tenant, 'standard'));
    loadFleetHQ();
  }));
  $('#btn-create-coupling')?.addEventListener('click', openCouplingWizard);
}

function promptTenant(title, onOk) {
  modal({
    title,
    body: `<label class="form-label">Mandant (Tenant-ID)</label><input id="tenant-input" class="form-input" value="acme-gmbh" placeholder="z. B. kunde-01"/>`,
    confirmText: 'OK',
    onConfirm: async () => {
      const tenant = $('#tenant-input')?.value.trim();
      if (!tenant) { toast('Tenant-ID erforderlich.', 'warning'); return; }
      if (!(await ensureToken())) return;
      onOk(tenant);
    },
  });
}

async function loadFleetHQ() {
  try { lastHQ = await api.getFleetHQ(); renderFleetHQ(); }
  catch (err) { console.error('[hq]', err); }
}

function renderFleetHQ() {
  const hq = lastHQ; if (!hq) return;
  setText('#fleet-server-mode', hq.server_mode ? 'Server-Modus: AN' : 'Server-Modus: AUS (lokal)');
  const smb = $('#fleet-server-mode'); if (smb) smb.className = `badge badge-${hq.server_mode ? 'success' : 'muted'}`;

  const tenants = hq.subscription?.tenants || [];
  const primary = tenants[0];
  setText('#hq-trial-days', primary ? (primary.state === 'trial' ? `${primary.days_remaining}` : '—') : '—');
  const subBadge = $('#hq-sub-badge');
  if (subBadge) {
    const st = primary?.state || 'none';
    subBadge.textContent = st;
    subBadge.className = `badge badge-${st === 'active' ? 'success' : st === 'trial' ? 'info' : st === 'expired' ? 'danger' : 'muted'}`;
  }
  const subList = $('#hq-sub-list');
  if (subList) subList.innerHTML = tenants.length
    ? tenants.slice(0, 6).map(t => `<li class="list-item"><span>${esc(t.tenant_id)}</span><span class="text-sm">${esc(t.plan)} · ${esc(t.state)} · ${t.device_cap} Geräte${t.state === 'trial' ? ` · ${t.days_remaining}T` : ''}</span></li>`).join('')
    : '<li class="list-item text-muted">Noch keine Mandanten – Testphase starten</li>';

  const enr = hq.enrollment || {};
  setText('#hq-enrolled', String(enr.enrolled_devices ?? 0));
  setText('#hq-online', String(enr.online_devices ?? 0));
  setText('#hq-device-count', String(enr.enrolled_devices ?? 0));

  const devices = enr.devices || [];
  const allowed = enr.allowed_remote_actions || [];
  const tbody = $('#hq-device-table');
  if (tbody) {
    tbody.innerHTML = devices.length ? devices.map(d => {
      const health = d.posture?.health ?? d.posture?.health_score ?? '—';
      return `<tr><td><div class="font-medium">${esc(d.hostname || d.device_id)}</div><div class="text-xs text-muted font-mono">${esc(d.device_id)}</div></td>
        <td>${esc(d.tenant_id)}</td><td>${badge(d.status === 'online' ? 'success' : d.revoked ? 'danger' : 'muted', d.status)}</td>
        <td class="font-mono">${esc(String(health))}</td><td class="text-sm text-muted">${d.last_seen ? relTime(d.last_seen) : 'nie'}</td>
        <td><div class="flex gap-1">${d.revoked ? '<span class="text-xs text-muted">widerrufen</span>' : `<button class="btn btn-sm btn-secondary hq-cmd" data-id="${esc(d.device_id)}">Befehl</button><button class="btn btn-sm btn-ghost hq-revoke" data-id="${esc(d.device_id)}">Revoke</button>`}</div></td></tr>`;
    }).join('') : '<tr><td colspan="6" class="text-muted">Keine gekoppelten Geräte</td></tr>';
    $$('.hq-cmd', tbody).forEach(b => b.addEventListener('click', () => openCommandModal(b.dataset.id, allowed)));
    $$('.hq-revoke', tbody).forEach(b => b.addEventListener('click', () => {
      modal({ title: 'Gerät widerrufen', body: `Kopplung für <span class="font-mono">${esc(b.dataset.id)}</span> widerrufen?`, danger: true, confirmText: 'Widerrufen',
        onConfirm: async () => { if (!(await ensureToken())) return; await privileged('Revoke', () => api.revokeDevice(b.dataset.id)); loadFleetHQ(); } });
    }));
  }

  const capTable = $('#hq-capacity-table');
  if (capTable) {
    const tiers = hq.capacity?.tiers || [];
    capTable.innerHTML = tiers.map(r => `<tr><td>${esc(r.name)}</td><td class="font-mono">${r.vcpu} / ${r.ram_gb}GB</td><td class="font-mono">${r.max_devices.toLocaleString()}</td><td>${badge('info', r.bottleneck)}</td><td class="font-mono">${r.standard_customers.toLocaleString()}</td><td class="font-mono">${r.pro_customers.toLocaleString()}</td></tr>`).join('');
  }
}

async function calcCapacity() {
  const vcpu = Number($('#cap-vcpu')?.value || 4);
  const ram = Number($('#cap-ram')?.value || 8);
  const link = Number($('#cap-link')?.value || 250);
  try {
    const res = await api.computeCapacity(vcpu, ram, link);
    const c = res.capacity;
    $('#cap-result').innerHTML = `<div class="alert alert-success"><strong>${c.max_devices.toLocaleString()}</strong> Geräte · Engpass: ${esc(c.bottleneck)}<br/>Standard-Kunden: <strong>${c.customers_by_plan.standard.toLocaleString()}</strong> · Pro: ${c.customers_by_plan.pro.toLocaleString()}<br/><span class="text-xs text-muted">${c.requests_per_second} Heartbeats/s</span></div>`;
  } catch (err) { $('#cap-result').innerHTML = `<div class="alert alert-danger">${esc(err.message)}</div>`; }
}

function openCommandModal(deviceId, allowed) {
  modal({
    title: `Befehl an ${deviceId}`,
    body: `<p class="text-sm text-muted mb-2">Nur reversible Aktionen. Das Gerät validiert den Befehl lokal erneut durch seine Doktrin.</p>
      <label class="form-label">Aktion</label>
      <select id="cmd-action" class="form-select">${(allowed || []).map(a => `<option value="${esc(a)}">${esc(a)}</option>`).join('')}</select>`,
    confirmText: 'Senden', danger: true,
    onConfirm: async () => {
      const action = $('#cmd-action')?.value;
      if (!(await ensureToken())) return;
      await privileged('Befehl', () => api.sendDeviceCommand(deviceId, action, {}));
      loadFleetHQ();
    },
  });
}

async function openCouplingWizard() {
  promptTenant('Kopplungsprogramm erzeugen', async (tenant) => {
    const ctrl = modal({ title: `Kopplungsprogramm · ${tenant}`, size: 'lg', body: `<div class="wizard-loading"><div class="spinner"></div> Erzeuge…</div>`, buttons: [{ label: 'Schließen', variant: 'secondary' }] });
    try {
      const res = await api.createCoupling(tenant, window.location.origin);
      if (!res.success) { ctrl.setBody(`<div class="alert alert-warning">${esc(res.message)}</div>`); return; }
      ctrl.setBody(`
        <p class="text-muted mb-2">${esc(res.note)}</p>
        <label class="form-label">Installationsbefehl (auf dem Kundengerät ausführen)</label>
        <pre class="code-block" id="coupling-oneliner">${esc(res.install_oneliner)}</pre>
        <details class="mt-2"><summary class="text-sm text-muted" style="cursor:pointer">Vollständiges Skript anzeigen</summary><pre class="code-block mt-2">${esc(res.install_script)}</pre></details>`);
      ctrl.setFooter([
        { label: 'Befehl kopieren', variant: 'primary', keepOpen: true, onClick: () => { navigator.clipboard?.writeText(res.install_oneliner); toast('Kopiert.', 'success'); } },
        { label: 'Schließen', variant: 'secondary' },
      ]);
    } catch (err) { ctrl.setBody(`<div class="alert alert-danger">${esc(err.message)}</div>`); }
  });
}

// ── chat ─────────────────────────────────────────────────────────────────────
function initChat() {
  const input = $('#chat-input'), sendBtn = $('#chat-send'), messages = $('#chat-messages');
  if (!messages) return;
  const append = (text, sender = 'assistant') => {
    messages.querySelector('.empty-state')?.remove();
    const div = document.createElement('div');
    div.className = `chat-bubble ${sender}`;
    div.innerHTML = `<div class="chat-bubble-inner">${esc(text)}</div>`;
    messages.appendChild(div);
    messages.scrollTop = messages.scrollHeight;
  };
  const send = async () => {
    const text = input.value.trim();
    if (!text) return;
    append(text, 'user');
    input.value = ''; input.style.height = 'auto';
    const thinking = document.createElement('div');
    thinking.className = 'chat-bubble assistant';
    thinking.innerHTML = `<div class="chat-bubble-inner typing"><span></span><span></span><span></span></div>`;
    messages.appendChild(thinking); messages.scrollTop = messages.scrollHeight;
    try {
      const res = await api.postChat(text, lastStatus ? { doctrine_state: lastStatus.doctrine?.state, resonance: lastStatus.doctrine?.resonance } : {});
      thinking.remove();
      append(res.reply || res.message || 'OK', 'assistant');
    } catch (err) { thinking.remove(); append(`Fehler: ${err.message}`, 'assistant'); }
  };
  sendBtn?.addEventListener('click', send);
  input?.addEventListener('keydown', (e) => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send(); } });
  input?.addEventListener('input', () => { input.style.height = 'auto'; input.style.height = `${input.scrollHeight}px`; });
}

// ── command palette ──────────────────────────────────────────────────────────
function initCommandPalette() {
  const commands = [
    { id: 'nav-overview', label: 'Übersicht öffnen', icon: '▦', run: () => goto('overview') },
    { id: 'nav-security', label: 'Sicherheit öffnen', icon: '🛡', run: () => goto('security') },
    { id: 'nav-health', label: 'System Health öffnen', icon: '❤', run: () => goto('health') },
    { id: 'nav-autonomy', label: 'Autonomie-Cockpit öffnen', icon: '◎', run: () => goto('autonomy') },
    { id: 'nav-actions', label: 'Aktionen öffnen', icon: '⚡', run: () => goto('actions') },
    { id: 'nav-plans', label: 'Pläne & Preise öffnen', icon: '◈', run: () => goto('plans') },
    { id: 'harden-b2c', label: 'One-Click-Härtung: Standard (B2C)', icon: '🔒', run: () => openHardenWizard('b2c_default') },
    { id: 'harden-b2b', label: 'One-Click-Härtung: Server (B2B)', icon: '🔒', run: () => openHardenWizard('b2b_server') },
    { id: 'self-heal', label: 'Self-Healing Tick ausführen', icon: '✚', run: () => privileged('Self-Healing Tick', () => api.postSelfHealingTick()) },
    { id: 'report', label: 'Executive Report (PDF) öffnen', icon: '📄', run: () => { if (!isPro()) { showUpgrade({ feature: 'executive_report', feature_label: PRO_FEATURE_LABELS.executive_report }); } else window.open(api.executiveReportUrl, '_blank'); } },
    { id: 'theme', label: 'Theme wechseln', icon: '◐', run: () => $('#theme-toggle')?.click() },
    { id: 'donate', label: 'DOKTRIN-AI unterstützen (Spenden via PayPal)', icon: '❤', run: () => window.open(DONATE_URL, '_blank', 'noopener') },
  ];
  let overlay = $('#cmd-palette');
  if (!overlay) {
    overlay = document.createElement('div');
    overlay.id = 'cmd-palette';
    overlay.className = 'cmd-overlay';
    overlay.innerHTML = `<div class="cmd-box" role="dialog" aria-label="Befehlspalette">
      <input id="cmd-input" class="cmd-input" placeholder="Befehl oder Seite suchen…  (Esc zum Schließen)" autocomplete="off"/>
      <ul id="cmd-list" class="cmd-list"></ul></div>`;
    document.body.appendChild(overlay);
    overlay.addEventListener('click', (e) => { if (e.target === overlay) closePalette(); });
  }
  const input = $('#cmd-input'), list = $('#cmd-list');
  let active = 0, filtered = commands;
  const goto = (p) => { window.location.hash = p; closePalette(); };
  const renderList = () => {
    list.innerHTML = filtered.map((c, i) => `<li class="cmd-item ${i === active ? 'active' : ''}" data-i="${i}"><span class="cmd-icon">${c.icon}</span>${esc(c.label)}</li>`).join('') || '<li class="cmd-empty">Keine Treffer</li>';
    $$('.cmd-item', list).forEach(li => {
      li.addEventListener('mouseenter', () => { active = Number(li.dataset.i); renderList(); });
      li.addEventListener('click', () => { filtered[Number(li.dataset.i)]?.run(); });
    });
  };
  const openPalette = () => { overlay.classList.add('open'); input.value = ''; filtered = commands; active = 0; renderList(); setTimeout(() => input.focus(), 30); };
  const closePalette = () => overlay.classList.remove('open');
  window._openPalette = openPalette;
  input.addEventListener('input', () => {
    const q = input.value.toLowerCase();
    filtered = commands.filter(c => c.label.toLowerCase().includes(q));
    active = 0; renderList();
  });
  input.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown') { active = Math.min(active + 1, filtered.length - 1); renderList(); e.preventDefault(); }
    else if (e.key === 'ArrowUp') { active = Math.max(active - 1, 0); renderList(); e.preventDefault(); }
    else if (e.key === 'Enter') { filtered[active]?.run(); }
    else if (e.key === 'Escape') { closePalette(); }
  });
  document.addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); openPalette(); }
  });
  $('#cmd-trigger')?.addEventListener('click', openPalette);
}

// ── polling ──────────────────────────────────────────────────────────────────
async function poll() {
  try {
    const [status, autonomy] = await Promise.all([api.getStatus(), api.getAutonomy().catch(() => null)]);
    lastStatus = status;
    if (autonomy) lastAutonomy = autonomy;
    detectThreatEscalation(status);
    render(status);
  } catch (err) {
    console.error('[poll]', err);
    setConnState(false);
    return;
  }
  setConnState(true);
}

function setConnState(ok) {
  const dot = $('#conn-indicator');
  if (dot) { dot.classList.toggle('online', ok); dot.classList.toggle('offline', !ok); dot.title = ok ? 'Verbunden' : 'Verbindung unterbrochen'; }
}

function detectThreatEscalation(status) {
  const level = status?.sentinel?.threat_level || 'LOW';
  const order = { LOW: 0, MEDIUM: 1, HIGH: 2, CRITICAL: 3 };
  if (order[level] > order[lastThreatLevel]) {
    toast(`⚠ Bedrohungsstufe gestiegen: ${lastThreatLevel} → ${level}`, level === 'CRITICAL' || level === 'HIGH' ? 'danger' : 'warning', 8000);
  }
  lastThreatLevel = level;
}

// ── render dispatch ──────────────────────────────────────────────────────────
function render(data) {
  renderHeader(data);
  renderOverview(data);
  renderSecurity(data);
  renderHealth(data);
  renderActions(data);
  renderAutonomy();
  renderFleet(data);
  renderCompliance();
  renderTrust(data);
  renderReleases(data);
}

function secScoreOf(d) { return Math.round(Number(d?.security?.hardening_score ?? 0)); }
function healthScoreOf(d) { return Math.round(Number(d?.health?.score ?? 0)); }
function threatScoreOf(d) { return Math.round(Number(d?.sentinel?.threat_score ?? 0) * 100); }

function renderHeader(data) {
  const doctrine = data?.doctrine || {};
  const sec = secScoreOf(data), health = healthScoreOf(data);
  const stateLabel = $('#header-state-label'); if (stateLabel) stateLabel.textContent = doctrine.state || 'observe_only';
  const stateDot = $('#header-state-dot');
  if (stateDot) { const cls = stateColor(doctrine.state); stateDot.style.background = `var(--${cls})`; stateDot.style.boxShadow = `0 0 8px var(--${cls})`; }
  const res = $('#header-resonance');
  if (res) { res.textContent = doctrine.resonance || 'LOW'; res.className = `score-value ${severityClass(doctrine.resonance)}`; }
  setScorePill('#header-security-score', sec);
  setScorePill('#header-health-score', health);
  const host = $('#header-hostname'); if (host) host.textContent = data?.system?.hostname || 'ubuntu';
}

function setScorePill(sel, score) {
  const el = $(sel); if (!el) return;
  el.textContent = `${score}`;
  el.className = `score-value ${score >= 75 ? 'success' : score >= 50 ? 'warning' : 'danger'}`;
}

function renderOverview(data) {
  const system = data?.system || {}, security = data?.security || {}, sentinel = data?.sentinel || {}, health = data?.health || {};
  const healthScore = healthScoreOf(data), secScore = secScoreOf(data), threatScore = threatScoreOf(data);

  gauge('#overview-health-gauge', healthScore, `${healthScore}`, 'Health', true);
  gauge('#overview-security-gauge', secScore, `${secScore}`, 'Security', true);
  gauge('#overview-resonance-gauge', RES_MAP[data?.doctrine?.resonance] || 0, data?.doctrine?.resonance || 'LOW', 'Resonanz', false);
  gauge('#overview-threat-gauge', threatScore, `${threatScore}`, 'Threat', false);

  setText('#overview-health-detail', health.label || (healthScore >= 75 ? 'Gesund' : healthScore >= 50 ? 'Beobachten' : 'Kritisch'));
  setText('#overview-security-detail', security.posture || '—');
  setText('#overview-resonance-detail', data?.doctrine?.resonance || 'LOW');
  setText('#overview-threat-detail', `${sentinel.threat_level || 'LOW'} · ${sentinel.signal_count || 0} Signale`);

  setText('#overview-snap-time', system.timestamp ? relTime(system.timestamp) : '—');
  setText('#overview-cpu', fmtPct(system.cpu_percent));
  setText('#overview-ram', fmtPct(system.ram_percent));
  setText('#overview-disk', system.disks?.[0] ? fmtPct(system.disks[0].percent) : '—');
  setText('#overview-load', `${system.load_avg_1m ?? 0} · ${system.load_avg_5m ?? 0} · ${system.load_avg_15m ?? 0}`);

  setText('#overview-doctrine-badge', data?.doctrine?.state || 'observe_only');
  setText('#overview-brain-mode', data?.doctrine_brain?.cognitive_mode || data?.actions?.doctrine_brain?.arbitration_mode || '—');
  setText('#overview-executor', data?.executor?.status || '—');
  setText('#overview-fleet', data?.fleet?.server_mode || '—');

  const actions = data?.actions?.items || [];
  setText('#overview-action-count', String(actions.length));
  const list = $('#overview-action-list');
  if (list) list.innerHTML = actions.length
    ? actions.slice(0, 5).map(a => `<li class="list-item"><span>${esc(a.title || a.action_id)}</span>${badge(a.risk_level, a.risk_level || 'LOW')}</li>`).join('')
    : `<li class="list-item text-muted">${esc(t('actions.no_actions') || 'Keine offenen Aktionen')}</li>`;
  navBadge('#nav-badge-overview', actions.length);
}

function renderSecurity(data) {
  const security = data?.security || {}, sentinel = data?.sentinel || {}, controls = security.controls || {};
  const score = secScoreOf(data);
  gauge('#security-score-gauge', score, `${score}`, 'Score', true);
  setText('#security-score-text', `${score}/100`);
  const postureBadge = $('#security-posture-badge');
  if (postureBadge) { postureBadge.textContent = security.posture || 'hardened'; postureBadge.className = `badge badge-${severityClass(security.posture)}`; }
  setText('#security-controls', `UFW ${ctrlState(controls.ufw_active)} · Updates ${controls.pending_updates ?? '–'} · Ports ${controls.public_ports ?? '–'}`);

  const findings = security.findings || [];
  const fList = $('#security-findings-list');
  if (fList) fList.innerHTML = findings.length
    ? findings.map(f => `<li class="list-item"><span class="list-item-icon">${severityIcon(f.severity)}</span><div class="flex-1"><div class="font-medium">${esc(f.title || f.code)}</div><div class="text-sm text-muted">${esc(f.recommendation || f.evidence || '')}</div></div>${badge(f.severity, f.severity || 'INFO')}</li>`).join('')
    : '<li class="list-item text-muted">Keine Findings</li>';
  navBadge('#nav-badge-security', findings.filter(f => severityClass(f.severity) === 'danger').length);

  const tbody = $('#security-controls-table');
  if (tbody) {
    const rows = [
      ['Firewall (UFW)', ctrlState(controls.ufw_active), controls.ufw_observable ? 'sichtbar' : 'nicht verifizierbar'],
      ['Offene Updates', controls.pending_updates ?? '—', `${controls.security_updates ?? 0} sicherheitsrelevant`],
      ['Öffentliche Ports', controls.public_ports ?? '—', `${controls.unexpected_public_ports ?? 0} unerwartet`],
      ['Auth-Fehler (jüngst)', controls.failed_auth_events_recent ?? '—', controls.auth_observable ? 'Logs sichtbar' : 'Logs nicht verifizierbar'],
      ['Angemeldete Nutzer', controls.logged_in_users ?? '—', ''],
    ];
    tbody.innerHTML = rows.map(([k, v, note]) => `<tr><td>${esc(k)}</td><td class="font-mono">${esc(String(v))}</td><td class="text-sm text-muted">${esc(note)}</td></tr>`).join('');
  }

  const tlb = $('#threat-level-badge');
  if (tlb) { tlb.textContent = sentinel.threat_level || 'LOW'; tlb.className = `badge badge-${severityClass(sentinel.threat_level)}`; }
  const signals = sentinel.signals || [];
  const tl = $('#threat-list');
  if (tl) tl.innerHTML = signals.length
    ? signals.map(s => `<li class="list-item"><span class="list-item-icon">${severityIcon(s.severity)}</span><div class="flex-1"><div class="font-medium">${esc(s.title || s.category)}</div><div class="text-sm text-muted">${esc(s.evidence || '')}</div><div class="text-xs text-muted mt-1">${esc(s.recommendation || '')}</div></div>${badge(s.severity, s.severity || 'INFO')}</li>`).join('')
    : '<li class="list-item text-muted">Keine Bedrohungen erkannt</li>';

  const sw = lastAutonomy?.switches || {};
  setText('#sentinel-status-badge', sentinel.enabled ? 'aktiv' : 'inaktiv');
  setText('#sentinel-self-healing', sw.self_healing_enabled ? 'an' : 'aus');
  setText('#sentinel-auto-block', sw.auto_block_sources ? 'an' : 'aus');
  setText('#sentinel-learning', sentinel.learning ? 'an' : 'aus');
  const al = $('#sentinel-actions-list');
  if (al) {
    const auto = signals.filter(s => s.self_healing_allowed);
    al.innerHTML = auto.length
      ? auto.map(s => `<li class="list-item"><span>${esc(s.title)}</span>${badge('info', s.recommended_action || 'auto')}</li>`).join('')
      : '<li class="list-item text-muted">Keine Auto-Aktionen vorgemerkt</li>';
  }
}

function renderHealth(data) {
  const system = data?.system || {}, anomaly = data?.anomaly || {}, health = data?.health || {};
  gauge('#gauge-cpu', system.cpu_percent ?? 0, fmtPct(system.cpu_percent), 'CPU', false);
  gauge('#gauge-ram', system.ram_percent ?? 0, fmtPct(system.ram_percent), 'RAM', false);
  gauge('#gauge-disk', system.disks?.[0]?.percent ?? 0, fmtPct(system.disks?.[0]?.percent), 'Disk', false);
  gauge('#gauge-swap', system.swap_percent ?? 0, fmtPct(system.swap_percent), 'Swap', false);

  setText('#health-load', `${system.load_avg_1m ?? 0} · ${system.load_avg_5m ?? 0} · ${system.load_avg_15m ?? 0}`);
  setText('#health-uptime', `${Math.round((system.uptime_hours ?? 0) / 24)}d (${system.uptime_hours ?? 0}h)`);
  setText('#health-os', system.os_info || '—');
  setText('#health-kernel', system.kernel_version || '—');

  const hsBadge = $('#health-score-badge');
  if (hsBadge) { hsBadge.textContent = `${health.score ?? '—'} · ${health.label || health.grade || ''}`; hsBadge.className = `badge badge-${severityClass(health.posture)}`; }

  const drivers = health.drivers || [];
  const dl = $('#health-drivers-list');
  if (dl) dl.innerHTML = drivers.length
    ? drivers.map(d => `<li class="list-item"><span class="list-item-icon">${severityIcon(d.severity)}</span><div class="flex-1"><div class="font-medium">${esc(d.detail)}</div></div><span class="badge badge-danger">${d.impact}</span></li>`).join('')
    : '<li class="list-item text-muted">Keine negativen Treiber – System gesund</li>';

  const anomalies = anomaly.anomalies || [];
  const aList = $('#health-anomaly-list');
  if (aList) aList.innerHTML = anomalies.length ? anomalies.map(a => `<li class="list-item"><span class="list-item-icon">🟡</span>${esc(a)}</li>`).join('') : '<li class="list-item text-muted">Keine Anomalien</li>';

  const preds = health.predictions || [];
  const pList = $('#health-predictions-list');
  if (pList) pList.innerHTML = preds.length
    ? preds.map(p => `<li class="list-item"><span class="list-item-icon">${severityIcon(p.severity)}</span><div class="flex-1"><div class="font-medium">${esc(p.title)}</div><div class="text-sm text-muted">${esc(p.detail)}</div></div><span class="badge badge-${severityClass(p.severity)}">${esc(p.eta_hint || '')}</span></li>`).join('')
    : '<li class="list-item text-muted">Keine Risiko-Vorhersagen</li>';
  navBadge('#nav-badge-health', preds.filter(p => severityClass(p.severity) === 'danger').length);

  const procs = system.top_processes || [];
  const pt = $('#health-proc-table');
  if (pt) pt.innerHTML = procs.length ? procs.slice(0, 10).map(p => `<tr><td>${esc(p.name)}</td><td class="font-mono">${p.pid ?? '—'}</td><td class="font-mono">${Number(p.cpu_percent).toFixed(1)}</td><td class="font-mono">${Number(p.memory_percent).toFixed(1)}</td></tr>`).join('') : '<tr><td colspan="4" class="text-muted">Keine Prozessdaten</td></tr>';
}

function renderActions(data) {
  const actions = data?.actions || {}, items = actions.items || [];
  setText('#actions-mode', actions.autonomy_mode || '—');
  const tbody = $('#actions-table');
  if (tbody) {
    tbody.innerHTML = items.length ? items.map((a, i) => {
      const exec = a.executor_action || '';
      const canRun = Boolean(exec) && a.simulation_available !== false;
      const ctrls = `<div class="flex gap-1">
        ${canRun ? `<button class="btn btn-sm btn-secondary action-simulate" data-id="${esc(exec)}">Sim</button>
        <button class="btn btn-sm btn-primary action-apply" data-id="${esc(exec)}" data-title="${esc(a.title || exec)}">Apply</button>` : '<span class="text-xs text-muted">nur Analyse</span>'}
        <button class="btn btn-sm btn-ghost action-why" data-id="${esc(a.action_id)}">?</button></div>`;
      return `<tr><td class="font-mono">${esc(String(a.priority ?? i + 1))}</td><td><div class="font-medium">${esc(a.title || a.action_id)}</div><div class="text-sm text-muted">${esc(a.summary || '')}</div></td><td>${badge(a.risk_level, a.risk_level || 'LOW')}</td><td>${badge(a.status || 'proposal', a.status || 'proposal')}</td><td>${ctrls}</td></tr>`;
    }).join('') : '<tr><td colspan="5" class="text-muted">Keine offenen Aktionen</td></tr>';
    $$('.action-simulate', tbody).forEach(b => b.addEventListener('click', () => handleSimulate(b.dataset.id)));
    $$('.action-apply', tbody).forEach(b => b.addEventListener('click', () => handleApply(b.dataset.id, b.dataset.title)));
    $$('.action-why', tbody).forEach(b => b.addEventListener('click', () => handleWhy(b.dataset.id)));
  }
  navBadge('#nav-badge-actions', items.length);

  const stateContainer = $('#state-buttons');
  if (stateContainer && !stateContainer.dataset.built) {
    const cur = data?.doctrine?.state;
    stateContainer.innerHTML = STATES.map(s => `<button class="btn btn-sm ${s === cur ? 'btn-primary' : 'btn-secondary'} state-btn" data-state="${esc(s)}">${esc(s)}</button>`).join('');
    $$('.state-btn', stateContainer).forEach(btn => btn.addEventListener('click', () => handleStateTransition(btn.dataset.state)));
    stateContainer.dataset.built = 'true';
  } else if (stateContainer) {
    const cur = data?.doctrine?.state;
    $$('.state-btn', stateContainer).forEach(b => b.classList.toggle('btn-primary', b.dataset.state === cur));
  }
}

function handleStateTransition(state) {
  modal({
    title: `Zustandswechsel → ${state}`,
    body: `<p class="text-muted mb-2">Begründung (min. 12 Zeichen, wird auditiert):</p>
      <input id="state-reason" class="form-input" placeholder="z. B. Geplante Wartung durch Operator"/>
      <label class="flex items-center gap-2 mt-3 text-sm"><input type="checkbox" id="state-breakglass"/> Breakglass (Defensivität bewusst senken)</label>`,
    confirmText: 'Wechseln', danger: true,
    onConfirm: async () => {
      const reason = $('#state-reason')?.value.trim() || '';
      const breakglass = $('#state-breakglass')?.checked || false;
      if (reason.length < 12) { toast('Begründung zu kurz (min. 12 Zeichen).', 'warning'); return; }
      if (!(await ensureToken())) return;
      privileged(`Zustandswechsel ${state}`, () => api.postStateTransition(state, reason, breakglass));
    },
  });
}

async function handleSimulate(actionId) {
  try {
    const res = await api.postSimulate(actionId);
    modal({ title: `Simulation · ${actionId}`, size: 'lg', body: `<pre class="code-block">${esc(JSON.stringify(res, null, 2))}</pre>`, buttons: [{ label: 'Schließen', variant: 'secondary' }] });
  } catch (err) { toast(err.message, 'danger'); }
}

function handleApply(actionId, title) {
  modal({
    title: 'Freigabe erforderlich',
    body: `Aktion <strong>${esc(title || actionId)}</strong> (<span class="font-mono">${esc(actionId)}</span>) anwenden? Sie wird simuliert, per Snapshot gesichert und ist reversibel.`,
    confirmText: 'Freigeben & Anwenden', danger: true,
    onConfirm: async () => {
      if (!(await ensureToken())) return;
      privileged(`Apply ${actionId}`, () => api.postApply(actionId, {}, {
        approved_by: 'operator',
        doctrine_state: lastStatus?.doctrine?.state,
        resonance: lastStatus?.doctrine?.resonance,
      }));
    },
  });
}

async function handleWhy(actionId) {
  try {
    const res = await api.postWhy(actionId);
    modal({ title: `Warum? · ${actionId}`, size: 'lg', body: `<pre class="code-block">${esc(JSON.stringify(res, null, 2))}</pre>`, buttons: [{ label: 'Schließen', variant: 'secondary' }] });
  } catch (err) { toast(err.message, 'danger'); }
}

function renderAutonomy() {
  const a = lastAutonomy; if (!a) return;
  const sw = a.switches || {};
  setText('#autonomy-level', a.autonomy_label || a.autonomy_level || '—');
  setText('#autonomy-desc', a.autonomy_description || '');
  const lvlBadge = $('#autonomy-level-badge');
  if (lvlBadge) {
    const tone = { blind: 'danger', detect_only: 'info', guarded_autonomy: 'warning', active_defense: 'success' }[a.autonomy_level] || 'muted';
    lvlBadge.className = `badge badge-${tone}`; lvlBadge.textContent = a.autonomy_level || '—';
  }
  ['sentinel_enabled', 'self_healing_enabled', 'auto_block_sources'].forEach(key => {
    const el = $(`.autonomy-toggle[data-switch="${key}"]`);
    if (el && document.activeElement !== el) el.checked = Boolean(sw[key]);
  });
  navBadge('#nav-badge-autonomy', 0);
}

function renderFleet(data) {
  const fleet = data?.fleet || {};
  setText('#fleet-stage', fleet.server_mode || '—');
  const summary = fleet.summary || {};
  setText('#fleet-summary', `${summary.total_devices ?? 0} Geräte · ${summary.tenant_count ?? 0} Mandanten · nächste Stufe: ${fleet.next_stage || '—'}`);
  const devices = fleet.devices || [];
  const dl = $('#fleet-devices');
  if (dl) dl.innerHTML = devices.length ? devices.map(d => `<div class="mini-card"><div class="font-medium">${esc(d.hostname || d.device_id || d.name || 'Node')}</div><div class="text-sm text-muted">${esc(d.role || d.status || '')}</div>${badge(d.posture || d.health || 'info', d.posture || d.health || 'aktiv')}</div>`).join('') : '<div class="text-muted">Keine Geräte</div>';
  const intel = (data?.fleet_intelligence?.signals || data?.fleet_intelligence?.items || []);
  const il = $('#fleet-intelligence-list');
  if (il) il.innerHTML = intel.length ? intel.map(i => `<li class="list-item"><span>${esc(i.title || i.type || i.message || 'Signal')}</span>${badge(i.severity, i.severity || 'info')}</li>`).join('') : '<li class="list-item text-muted">Keine Fleet-Signale</li>';
}

function renderCompliance() {
  const r = reportCache; if (!r) return;
  const c = r.compliance || {};
  setScoreText('#compliance-score', r.overall_score);
  setText('#compliance-controls', `${c.controls_covered ?? 0}/${c.controls_total ?? 0}`);
  setText('#compliance-findings', String(r.security?.open_findings ?? 0));
  const tbody = $('#compliance-table');
  if (tbody) tbody.innerHTML = (c.frameworks || []).map(f => `<tr><td>${esc(f.name)}</td><td><div class="bar"><span style="width:${f.coverage}%"></span></div></td><td class="font-mono">${f.coverage}%</td><td>${badge(f.status === 'covered' ? 'success' : f.status === 'partial' ? 'warning' : 'danger', fwLabel(f.status))}</td></tr>`).join('') || '<tr><td colspan="4" class="text-muted">Keine Framework-Daten</td></tr>';
}

function renderTrust(data) {
  const trust = data?.trust || {}, provenance = data?.provenance || {};
  const ts = $('#trust-summary');
  if (ts) { ts.textContent = trust.status || '—'; ts.className = `badge badge-${severityClass(trust.status)}`; }
  const artifacts = trust.artifacts || [];
  const tp = $('#trust-panel');
  if (tp) tp.innerHTML = artifacts.length ? artifacts.slice(0, 12).map(a => `<li class="list-item"><span class="font-mono text-sm flex-1">${esc(a.artifact_id || a.artifact_type || 'artifact')}</span>${badge(a.fail_closed ? 'danger' : (a.verified ? 'success' : 'warning'), a.fail_closed ? 'fail-closed' : (a.verified ? 'verified' : 'unverifiziert'))}</li>`).join('') : '<li class="list-item text-muted">Keine Trust-Artefakte</li>';
  const recent = provenance.recent || [];
  const pp = $('#provenance-panel');
  if (pp) pp.innerHTML = recent.length ? recent.slice(0, 12).map(p => `<li class="list-item"><span class="font-mono text-sm flex-1">${esc(p.artifact_id || p.artifact_type || 'artifact')}</span><span class="text-xs text-muted">${esc((p.builder_identity || '').slice(0, 24))}</span></li>`).join('') : '<li class="list-item text-muted">Keine Provenance-Daten</li>';
}

function renderReleases(data) {
  const release = data?.release || {}, gate = data?.release_gate || {};
  const latest = release.latest || {};
  const gateLatest = gate.latest || {};
  const rs = $('#release-status');
  if (rs) { rs.textContent = latest.status || 'unbuilt'; rs.className = `badge badge-${severityClass(latest.status === 'built' ? 'success' : 'muted')}`; }
  const gs = $('#release-gate-status');
  if (gs) { gs.textContent = gateLatest.passed ? 'passed' : (gateLatest.reason ? 'blocked' : '—'); gs.className = `badge badge-${gateLatest.passed ? 'success' : 'danger'}`; }

  const sel = $('#release-profile-selector');
  if (sel && !sel.dataset.built) {
    const profs = release.profiles?.profiles || ['dev'];
    sel.innerHTML = profs.map(p => `<option value="${esc(p)}">${esc(p)}</option>`).join('');
    selectedReleaseProfile = release.profiles?.default_profile || profs[0];
    sel.value = selectedReleaseProfile;
    sel.dataset.built = 'true';
  }
  const checks = gateLatest.checks || [];
  const gp = $('#release-gate-panel');
  if (gp) gp.innerHTML = checks.length ? checks.map(c => `<li class="list-item"><span>${esc(c.name || c.check || 'check')}</span>${badge(c.passed ? 'success' : 'danger', c.passed ? 'PASS' : 'FAIL')}</li>`).join('') : `<li class="list-item text-muted">${esc(gateLatest.reason || 'Keine Gate-Daten')}</li>`;
  const rp = $('#release-panel');
  if (rp) rp.innerHTML = `<li class="list-item"><span>Releases gesamt</span><span class="font-mono">${release.release_count ?? 0}</span></li>
    <li class="list-item"><span>Profil</span><span class="font-mono">${esc(latest.profile || '—')}</span></li>
    <li class="list-item"><span>Reproduzierbarkeit</span>${badge(severityClass(release.reproducibility?.status), release.reproducibility?.status || '—')}</li>`;
}

function renderPlans() {
  const data = offersCache; if (!data) return;
  const wrap = $('#plans-grid'); if (!wrap) return;
  const segIcon = (t) => /msp|tenant|fleet|enterprise|rechenzentr|regul/i.test(t) ? 'B2B' : 'B2C';
  wrap.innerHTML = (data.offers || []).map(o => `
    <div class="card plan-card">
      <div class="card-body">
        <div class="flex items-center justify-between mb-2">
          <span class="badge badge-${segIcon(o.target_customer) === 'B2B' ? 'info' : 'success'}">${segIcon(o.target_customer)}</span>
          <span class="text-xs text-muted">${esc(o.billing)}</span>
        </div>
        <div class="h3">${esc(o.name)}</div>
        <div class="plan-price">${o.base_price_eur} € <span class="text-sm text-muted">/Monat</span></div>
        <div class="text-sm text-muted mb-3">+ ${o.setup_fee_eur} € Setup · ${o.included_units} inkl. · ${o.extra_unit_price_eur} €/extra</div>
        <div class="text-sm text-muted mb-2">${esc(o.target_customer)}</div>
        <ul class="plan-features">${(o.use_cases || []).map(u => `<li>✓ ${esc(u)}</li>`).join('')}</ul>
      </div>
    </div>`).join('');
}

// ── small helpers ────────────────────────────────────────────────────────────
function gauge(sel, pct, label, sub, invert) { const el = $(sel); if (el) { el.dataset.invert = invert ? 'true' : 'false'; setGauge(el, pct, label, sub); } }
function setText(sel, text) { const el = $(sel); if (el) el.textContent = text; }
function setScoreText(sel, score) { const el = $(sel); if (!el) return; el.textContent = `${score}`; el.className = `h2 ${score >= 75 ? 'text-success' : score >= 50 ? 'text-warning' : 'text-danger'}`; }
function navBadge(sel, count) { const el = $(sel); if (!el) return; el.textContent = String(count); el.classList.toggle('hidden', !count); }
function ctrlState(v) { return v === true ? 'aktiv' : v === false ? 'inaktiv' : '?'; }
function fwLabel(s) { return { covered: 'Abgedeckt', partial: 'Teilweise', gap: 'Lücke' }[s] || s; }

function applyTranslations() {
  $$('[data-i18n]').forEach(el => { const txt = t(el.dataset.i18n); if (txt !== el.dataset.i18n) el.textContent = txt; });
  $$('[data-i18n-placeholder]').forEach(el => { const txt = t(el.dataset.i18nPlaceholder); if (txt !== el.dataset.i18nPlaceholder) el.placeholder = txt; });
  $$('[data-i18n-title]').forEach(el => { const txt = t(el.dataset.i18nTitle); if (txt !== el.dataset.i18nTitle) el.title = txt; });
}
document.addEventListener('i18n:changed', applyTranslations);

init();
