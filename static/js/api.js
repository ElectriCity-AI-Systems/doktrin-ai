/**
 * DOKTRIN-AI — API client module
 * Wrapper around the Flask REST API with retry, timeout and error handling.
 */

const DEFAULT_RETRY = 2;
const DEFAULT_TIMEOUT = 12000;

function getOperatorToken() {
  return sessionStorage.getItem('doktrin-operator-token') || '';
}

export function setOperatorToken(token) {
  if (token) sessionStorage.setItem('doktrin-operator-token', token);
  else sessionStorage.removeItem('doktrin-operator-token');
}

export function hasOperatorToken() {
  return Boolean(getOperatorToken());
}

async function fetchWithTimeout(url, options = {}, timeout = DEFAULT_TIMEOUT) {
  const controller = new AbortController();
  const id = setTimeout(() => controller.abort(), timeout);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(id);
  }
}

export async function apiRequest(path, options = {}, { retry = DEFAULT_RETRY, timeout = DEFAULT_TIMEOUT } = {}) {
  const token = getOperatorToken();
  const headers = {
    'Accept': 'application/json',
    'Content-Type': 'application/json',
    // Backend (modules/operator_auth.py) erwartet diesen Header bzw. Authorization: Bearer.
    ...(token ? { 'X-Operator-Token': token, 'Authorization': `Bearer ${token}` } : {}),
    ...options.headers,
  };

  // Mutierende Requests nicht wiederholen (kein versehentliches Doppel-Apply).
  const method = (options.method || 'GET').toUpperCase();
  const effectiveRetry = method === 'GET' ? retry : 0;

  let lastError;
  for (let attempt = 0; attempt <= effectiveRetry; attempt++) {
    try {
      const res = await fetchWithTimeout(path, { ...options, headers }, timeout);
      if (!res.ok) {
        let detail = `HTTP ${res.status}`;
        let body = null;
        try {
          body = await res.json();
          detail = body.error || body.message || detail;
        } catch { /* non-JSON error body */ }
        const error = new Error(detail);
        error.status = res.status;
        error.body = body;
        throw error;
      }
      if (res.status === 204) return null;
      const contentType = res.headers.get('content-type') || '';
      return contentType.includes('application/json') ? await res.json() : await res.text();
    } catch (err) {
      lastError = err;
      if (attempt < effectiveRetry) await new Promise(r => setTimeout(r, 400 * (attempt + 1)));
    }
  }
  throw lastError;
}

// ── Read ───────────────────────────────────────────────────────────────────
export function getStatus() { return apiRequest('/api/status'); }
export function getAudit(limit = 40) { return apiRequest(`/api/audit?limit=${limit}`); }
export function getHealthScore() { return apiRequest('/api/health/score'); }
export function getHardenProfiles() { return apiRequest('/api/harden/profiles'); }
export function getAutonomy() { return apiRequest('/api/autonomy'); }
export function getSentinelConfig() { return apiRequest('/api/sentinel/config'); }
export function getComplianceReport() { return apiRequest('/api/compliance/report'); }
export function getOffers() { return apiRequest('/api/offers'); }
export const executiveReportUrl = '/api/report/executive';
export const oscalExportUrl = '/api/compliance/oscal/export';

// ── Mutations (operator-gated server-side) ──────────────────────────────────
export function postSimulate(actionId, params = {}) {
  return apiRequest(`/api/actions/simulate/${actionId}`, { method: 'POST', body: JSON.stringify({ parameters: params }) });
}
export function postApply(actionId, params = {}, meta = {}) {
  return apiRequest(`/api/actions/apply/${actionId}`, { method: 'POST', body: JSON.stringify({ parameters: params, ...meta }) });
}
export function postRollback(actionId) {
  return apiRequest(`/api/actions/rollback/${actionId}`, { method: 'POST' });
}
export function postWhy(actionId) { return apiRequest(`/api/evidence/why/${actionId}`, { method: 'GET' }); }
export function postChat(message, context = {}) {
  return apiRequest('/api/chat', { method: 'POST', body: JSON.stringify({ message, context }) });
}
export function postStateTransition(state, reason, breakglass = false) {
  return apiRequest('/api/state/transition', { method: 'POST', body: JSON.stringify({ state, reason, breakglass }) });
}
export function postSelfHealingTick() { return apiRequest('/api/self-healing/tick', { method: 'POST' }); }
export function simulateHarden(profile) {
  return apiRequest('/api/harden/one-click', { method: 'POST', body: JSON.stringify({ profile, mode: 'simulate' }) });
}
export function applyHarden(profile, breakglass = false) {
  return apiRequest('/api/harden/one-click', { method: 'POST', body: JSON.stringify({ profile, mode: 'apply', confirm: true, breakglass }) });
}
export function postAutonomy(switches) {
  return apiRequest('/api/autonomy', { method: 'POST', body: JSON.stringify({ switches }) });
}
export function postContainment(breakglass = false) {
  return apiRequest('/api/containment/activate', { method: 'POST', body: JSON.stringify({ breakglass }) });
}
export function postReleaseBuild(profile) {
  return apiRequest('/api/release/build', { method: 'POST', body: JSON.stringify({ profile }) });
}
export function postReleaseVerify() { return apiRequest('/api/release/verify', { method: 'POST' }); }

// ── Fleet-HQ / server mode ──────────────────────────────────────────────────
export function getFleetHQ() { return apiRequest('/api/fleet/hq'); }
export function computeCapacity(vcpu, ramGb, linkMbps) {
  return apiRequest(`/api/fleet/capacity?vcpu=${vcpu}&ram_gb=${ramGb}&link_mbps=${linkMbps}`);
}
export function startTrial(tenantId, plan = 'standard') {
  return apiRequest('/api/fleet/subscription/trial', { method: 'POST', body: JSON.stringify({ tenant_id: tenantId, plan }) });
}
export function activateSubscription(tenantId, plan = 'standard') {
  return apiRequest('/api/fleet/subscription/activate', { method: 'POST', body: JSON.stringify({ tenant_id: tenantId, plan }) });
}
export function createCoupling(tenantId, serverUrl) {
  return apiRequest('/api/fleet/coupling', { method: 'POST', body: JSON.stringify({ tenant_id: tenantId, server_url: serverUrl }) });
}
export function sendDeviceCommand(deviceId, actionId, parameters = {}) {
  return apiRequest('/api/fleet/command', { method: 'POST', body: JSON.stringify({ device_id: deviceId, action_id: actionId, parameters }) });
}
export function revokeDevice(deviceId) {
  return apiRequest('/api/fleet/device/revoke', { method: 'POST', body: JSON.stringify({ device_id: deviceId }) });
}

// ── Free/PRO licensing (pay what you want) ───────────────────────────────────
export function getLicense() { return apiRequest('/api/license'); }
export function activateLicense(key) {
  return apiRequest('/api/license', { method: 'POST', body: JSON.stringify({ license_key: key }) });
}
export function deactivateLicense() { return apiRequest('/api/license', { method: 'DELETE' }); }
