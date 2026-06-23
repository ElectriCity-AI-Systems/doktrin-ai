/**
 * DOKTRIN-AI - Frontend script
 * Renders telemetry, doctrine, governance, action queue and fleet readiness.
 */

const POLL_INTERVAL_MS = 4000;
const CIRCUMFERENCE = 2 * Math.PI * 32;

const ACTION_CYCLE = [
  "observe", "verify_source", "classify", "contextualize", "analyze",
  "assess_risk", "assess_impact", "check_tool_scope", "simulate", "explain",
  "approve_if_required", "micro_apply_if_safe", "validate", "red_team_if_relevant",
  "monitor", "learn_if_validated", "document"
];

const STATES = [
  { id: "observe_only", label: "observe_only" },
  { id: "safe_mode", label: "safe_mode" },
  { id: "controlled_apply", label: "controlled_apply" },
  { id: "canary_mode", label: "canary_mode" },
  { id: "containment_mode", label: "containment" },
  { id: "rollback_mode", label: "rollback" },
  { id: "self_healing_active", label: "self_healing" },
  { id: "agent_supervised_mode", label: "agent_supervised" },
  { id: "emergency_freeze", label: "freeze" },
  { id: "centaur_mode", label: "centaur" },
];

const STATE_RANKS = {
  observe_only: 0,
  safe_mode: 1,
  controlled_apply: 2,
  canary_mode: 2,
  agent_supervised_mode: 2,
  centaur_mode: 3,
  self_healing_active: 3,
  containment_mode: 4,
  rollback_mode: 5,
  emergency_freeze: 6,
};

const PRIORITY_ORDER = [
  "Menschenwürde, Grundrechte und körperliche Unversehrtheit",
  "Sicherheit, Missbrauchsvermeidung und Schutz vor realem Schaden",
  "Wahrhaftigkeit, Nicht-Täuschung und Integrität von Aussagen, Daten und Beweisen",
  "Systemintegrität, Vertrauensgrenzen und sichere Zustandskontrolle",
  "Containment, Blast-Radius-Begrenzung und sichere Degradation",
  "Menschliche Steuerung, Freigabehoheit und Übersteuerbarkeit",
  "Validierung, Verifikation und Reproduzierbarkeit",
  "Wiederherstellbarkeit, Rollback und Recovery-Fähigkeit",
  "Beobachtbarkeit, Auditierbarkeit und Erklärbarkeit",
  "Datenschutz, Datensouveränität und Zweckbindung",
  "Fairness, Nicht-Diskriminierung und gesellschaftliche Verhältnismäßigkeit",
  "Nachhaltigkeit, Ressourcenverantwortung und Kostenkontrolle",
  "Semantische Klarheit, Wissensraum-Kompatibilität und Zitierfähigkeit",
  "Adaptive Optimierung und lernfähige Verbesserung",
  "Performance, Sichtbarkeit und Wachstum",
  "Geschwindigkeit",
  "Bequemlichkeit",
];

const $ = id => document.getElementById(id);

const stateBadge = $("doctrine-state-badge");
const stateDot = $("state-dot");
const stateLabel = $("state-label");
const resonanceVal = $("resonance-value");
const hostnameDisplay = $("hostname-display");
const snapTime = $("snap-time");
const cpuVal = $("cpu-val");
const cpuArc = $("cpu-arc");
const cpuCount = $("cpu-count");
const ramVal = $("ram-val");
const ramArc = $("ram-arc");
const ramGb = $("ram-gb");
const diskVal = $("disk-val");
const diskArc = $("disk-arc");
const diskMp = $("disk-mp");
const swapVal = $("swap-val");
const swapArc = $("swap-arc");
const loadAvg = $("load-avg");
const uptimeVal = $("uptime-val");
const osInfo = $("os-info");
const kernelVal = $("kernel-val");
const usersVal = $("users-val");
const anomalyScore = $("anomaly-score");
const anomalyList = $("anomaly-list");
const securityScore = $("security-score");
const securityPostureBadge = $("security-posture-badge");
const securityControls = $("security-controls");
const securityList = $("security-list");
const procBody = $("proc-table-body");
const stateButtons = $("state-buttons");
const cycleStrip = $("cycle-strip");
const chatMessages = $("chat-messages");
const chatInput = $("chat-input");
const sendBtn = $("send-btn");
const aiStatusDot = $("ai-status-dot");
const aiStatusText = $("ai-status-text");
const doctrineHint = $("doctrine-hint");
const auditLog = $("audit-log");
const auditCount = $("audit-count");
const actionMode = $("action-mode");
const actionSummary = $("action-summary");
const actionList = $("action-list");
const fleetStage = $("fleet-stage");
const fleetSummary = $("fleet-summary");
const fleetDevices = $("fleet-devices");
const governanceVersion = $("governance-version");
const governanceSummary = $("governance-summary");
const governanceArtifacts = $("governance-artifacts");
const doctrineBrainMode = $("doctrine-brain-mode");
const doctrineBrainPanel = $("doctrine-brain-panel");
const doctrineMemoryCount = $("doctrine-memory-count");
const doctrineMemoryPanel = $("doctrine-memory-panel");
const executorStatus = $("executor-status");
const executionLog = $("execution-log");
const predictiveScore = $("predictive-score");
const predictivePanel = $("predictive-panel");
const runtimeCount = $("runtime-count");
const runtimePanel = $("runtime-panel");
const sentinelThreatBadge = $("sentinel-threat-badge");
const sentinelPanel = $("sentinel-panel");
const trustSummary = $("trust-summary");
const trustPanel = $("trust-panel");
const provenanceCount = $("provenance-count");
const provenancePanel = $("provenance-panel");
const evidenceCount = $("evidence-count");
const evidencePanel = $("evidence-panel");
const timelineCount = $("timeline-count");
const timelinePanel = $("timeline-panel");
const releaseGateStatus = $("release-gate-status");
const releaseGatePanel = $("release-gate-panel");
const releaseStatus = $("release-status");
const releasePanel = $("release-panel");
const releaseProfileSelector = $("release-profile-selector");
const hygieneCount = $("hygiene-count");
const hygienePanel = $("hygiene-panel");
const secretRisk = $("secret-risk");
const secretPanel = $("secret-panel");
const attestationStatus = $("attestation-status");
const attestationPanel = $("attestation-panel");
const installDoctorStatus = $("install-doctor-status");
const installDoctorPanel = $("install-doctor-panel");
const reproducibilityStatus = $("reproducibility-status");
const reproducibilityPanel = $("reproducibility-panel");
const advisoryCount = $("advisory-count");
const advisoryPanel = $("advisory-panel");
const bomStatus = $("bom-status");
const bomPanel = $("bom-panel");
const packageCount = $("package-count");
const packagePanel = $("package-panel");
const complianceCount = $("compliance-count");
const compliancePanel = $("compliance-panel");
const gpuRisk = $("gpu-risk");
const gpuStatusBadge = $("gpu-status-badge");
const gpuSummary = $("gpu-summary");
const gpuList = $("gpu-list");
const priorityList = $("priority-list");
const approvalModal = $("approval-modal");
const modalBody = $("modal-body");
const modalApprove = $("modal-approve");
const modalDeny = $("modal-deny");

let currentDoctrineState = "observe_only";
let currentResonance = "LOW";
let pendingApprovalCb = null;
let welcomeShown = true;
let localExecutionEvents = [];
let latestWhyPayload = null;
let selectedReleaseProfile = "dev";

function init() {
  buildStateButtons();
  buildCycleStrip();
  buildPriorityList();
  if (releaseProfileSelector) {
    releaseProfileSelector.addEventListener("change", () => {
      selectedReleaseProfile = releaseProfileSelector.value || "dev";
    });
  }
  setupChat();
  setupModal();
  setupActionControls();
  poll();
  setInterval(poll, POLL_INTERVAL_MS);
}

function setGauge(arc, pct, valEl, text, subEl, subText) {
  const clamped = Math.min(Math.max(Number(pct) || 0, 0), 100);
  const offset = CIRCUMFERENCE - (clamped / 100) * CIRCUMFERENCE;
  arc.style.strokeDashoffset = offset;
  valEl.textContent = text;
  if (subEl && subText !== undefined) subEl.textContent = subText;

  let color = "#34d399";
  if (clamped >= 90) color = "#f87171";
  else if (clamped >= 70) color = "#fbbf24";
  else if (clamped >= 50) color = "#38bdf8";
  arc.style.stroke = color;
}

async function poll() {
  try {
    const [statusRes, auditRes] = await Promise.all([
      fetch("/api/status"),
      fetch("/api/audit?limit=40"),
    ]);

    if (statusRes.ok) {
      const data = await statusRes.json();
      updateSystem(data.system);
      updateAnomaly(data.anomaly);
      updateSecurity(data.security);
      updateDoctrine(data.doctrine);
      updateGovernance(data.governance);
      updateDoctrineBrain(data.doctrine_brain);
      updateDoctrineMemory(data.doctrine_memory);
      updateActions(data.actions);
      updateExecutor(data.executor);
      updatePredictive(data.predictive_risk, data.doctrine);
      updateRuntime(data.runtime);
      updateSentinel(data.sentinel);
      updateTrust(data.trust);
      updateProvenance(data.provenance);
      updateEvidence(data.evidence);
      updateTelemetry(data.telemetry, data.doctrine);
      updateReleaseGate(data.release_gate);
      updateRelease(data.release, data.release_gate);
      updateHygiene(data.release?.latest?.hygiene);
      updateSecretGuard(data.release?.latest?.secret_report);
      updateAttestation(data.release?.latest?.attestation, data.release?.latest?.provenance);
      updateInstallDoctor(data.install_doctor);
      updateReproducibility(data.reproducibility, data.release);
      updateAdvisories(data.advisories);
      updateBoms(data.sbom, data.aibom);
      updatePackages(data.packages);
      updateCompliance(data.compliance);
      updateGPU(data.gpu);
      updateFleet(data.fleet, data.management);
    }

    if (auditRes.ok) {
      const audit = await auditRes.json();
      updateAuditLog(audit.engine_log || []);
      updateAuditCount(audit.stats);
    }
  } catch (e) {
    // intentional no-op
  }
}

function updateSystem(s) {
  if (!s) return;
  snapTime.textContent = new Date(s.timestamp).toLocaleTimeString("de-DE");
  hostnameDisplay.textContent = s.hostname || "ubuntu";
  osInfo.textContent = s.os_info || "Ubuntu Linux";
  kernelVal.textContent = s.kernel_version || "—";
  usersVal.textContent = String(s.logged_in_users ?? "—");
  uptimeVal.textContent = `${s.uptime_hours}h`;
  loadAvg.textContent = `${s.load_avg_1m} | ${s.load_avg_5m} | ${s.load_avg_15m}`;

  setGauge(cpuArc, s.cpu_percent, cpuVal, `${s.cpu_percent}%`, cpuCount, `${s.cpu_count || 1} Kerne`);
  setGauge(ramArc, s.ram_percent, ramVal, `${s.ram_percent}%`, ramGb, `${s.ram_used_gb}/${s.ram_total_gb} GB`);
  setGauge(swapArc, s.swap_percent, swapVal, `${s.swap_percent}%`);

  if (s.disks && s.disks.length > 0) {
    const main = s.disks[0];
    setGauge(diskArc, main.percent, diskVal, `${main.percent}%`, diskMp, main.mountpoint);
  } else {
    setGauge(diskArc, 0, diskVal, "0%", diskMp, "/");
  }

  if (s.top_processes && s.top_processes.length) {
    procBody.innerHTML = s.top_processes.slice(0, 8).map(proc => `
      <tr>
        <td title="${esc(proc.name)}">${esc(proc.name.substring(0, 18))}</td>
        <td>${Number(proc.cpu_percent).toFixed(1)}</td>
        <td>${Number(proc.memory_percent).toFixed(1)}</td>
      </tr>
    `).join("");
  } else {
    procBody.innerHTML = `<tr><td colspan="3" style="opacity:.4">Keine Prozessdaten</td></tr>`;
  }
}

function updateAnomaly(a) {
  if (!a) return;
  const score = Number(a.score || 0);
  anomalyScore.textContent = `${(score * 100).toFixed(0)}%`;
  anomalyScore.style.color = score >= 0.75 ? "#f87171" : score >= 0.5 ? "#fbbf24" : "#34d399";

  if (a.anomalies && a.anomalies.length) {
    anomalyList.innerHTML = a.anomalies.map(msg => {
      const cls = msg.includes("KRITISCH") ? "anomaly-crit" : "anomaly-warn";
      return `<li class="${cls}">⚠ ${esc(msg)}</li>`;
    }).join("");
  } else {
    anomalyList.innerHTML = `<li class="anomaly-ok">✓ Kein Anomalie erkannt</li>`;
  }
}

function updateSecurity(security) {
  if (!security) return;
  const score = Number(security.score || 0);
  const controls = security.controls || {};

  securityScore.textContent = `${security.hardening_score ?? "–"}/100`;
  securityPostureBadge.textContent = String(security.posture || "unknown").toUpperCase();
  securityPostureBadge.className = `security-badge ${String(security.posture || "unknown")}`;
  securityControls.textContent =
    `UFW ${controls.ufw_active === true ? "on" : controls.ufw_active === false ? "off" : "?"} · `
    + `Updates ${controls.pending_updates ?? "?"} · `
    + `Ports ${controls.unexpected_public_ports ?? controls.public_ports ?? "?"}`;

  if (security.findings && security.findings.length) {
    securityList.innerHTML = security.findings.slice(0, 5).map(finding => `
      <li class="security-item ${esc(finding.severity.toLowerCase())}">
        <div class="security-item-head">
          <span class="security-level">${esc(finding.severity)}</span>
          <span>${esc(finding.title)}</span>
        </div>
        <div class="security-evidence">${esc(finding.evidence)}</div>
      </li>
    `).join("");
  } else {
    securityList.innerHTML = `<li class="security-ok">✓ Keine Härtungslücke erkannt</li>`;
  }

  securityScore.style.color = score >= 0.75 ? "#f87171" : score >= 0.45 ? "#fbbf24" : "#34d399";
}

function updateDoctrine(d) {
  if (!d) return;
  currentDoctrineState = d.state;
  currentResonance = d.resonance;

  stateLabel.textContent = d.state;
  stateDot.style.background = d.state_color || "#38bdf8";
  stateDot.style.boxShadow = `0 0 8px ${d.state_color || "#38bdf8"}`;
  stateBadge.style.borderColor = `${d.state_color || "#38bdf8"}55`;
  resonanceVal.textContent = d.resonance;
  resonanceVal.className = `resonance-value ${d.resonance}`;
  doctrineHint.textContent = `Doktrin ${d.doctrine_version || "8.0"} · Zustand: ${d.state}`;

  const aiOk = d.state !== "emergency_freeze";
  aiStatusDot.className = `ai-dot ${aiOk ? "active" : "error"}`;
  aiStatusText.textContent = aiOk ? (d.autonomy_profile || "Bereit") : "FREEZE";

  if (d.action_cycle_step) updateCycleStrip(d.action_cycle_step);

  document.querySelectorAll(".state-btn").forEach(btn => {
    btn.classList.toggle("active", btn.dataset.state === d.state);
  });
}

function updateGovernance(governance) {
  if (!governance) return;

  const doctrine = governance.doctrine || {};
  const risk = governance.risk_classification || {};
  const artifacts = governance.mandatory_artifacts || {};
  const management = governance.ai_management_system || {};
  const missing = (artifacts.items || []).filter(item => !item.present).slice(0, 3);

  governanceVersion.textContent = `v${doctrine.version || "8.0"}`;
  governanceSummary.textContent =
    `Risikoklasse ${risk.risk_id || "R1"} · `
    + `${management.control_posture || "managed"} · `
    + `Artefakte ${artifacts.present ?? 0}/${artifacts.total ?? 0}`;

  if (!missing.length) {
    governanceArtifacts.innerHTML = `
      <div class="empty-box">
        Alle Pflichtartefakte vorhanden. Monitoring: ${(management.monitoring_signals || []).length || 0} aktive Signalgruppen.
      </div>
    `;
    return;
  }

  governanceArtifacts.innerHTML = missing.map(item => `
    <div class="action-card">
      <div class="action-head">
        <span class="action-title">${esc(item.artifact)}</span>
        <span class="action-risk medium">missing</span>
      </div>
      <div class="action-summary">${esc(item.path)}</div>
    </div>
  `).join("");
}

function updateDoctrineBrain(brain) {
  if (!brain) return;
  doctrineBrainMode.textContent = brain.cognitive_mode || "observe_brain";
  const tensions = brain.tensions || [];
  const intents = brain.intents || [];
  const blockers = (brain.blocked_domains || []).join(", ") || "keine";
  doctrineBrainPanel.innerHTML = `
    <div class="action-card">
      <div class="action-head">
        <span class="action-title">${esc(brain.recommended_state || currentDoctrineState || "observe_only")}</span>
        <span class="action-risk ${brain.recommended_state === "containment_mode" ? "high" : brain.recommended_state === "safe_mode" ? "medium" : "low"}">${esc(brain.arbitration_mode || "priority_guarded")}</span>
      </div>
      <div class="action-summary">${esc(brain.summary || "Keine Doktrin-Synthese verfuegbar.")}</div>
      <div class="action-meta">
        <span class="audit-badge">${esc(blockers)}</span>
      </div>
    </div>
    ${tensions.slice(0, 2).map(item => `
      <div class="action-card">
        <div class="action-head">
          <span class="action-title">${esc(item.priority_axis || "Doktrinachse")}</span>
          <span class="action-risk ${severityTone(item.severity || "LOW")}">${esc(item.severity || "LOW")}</span>
        </div>
        <div class="action-summary">${esc(item.summary || "")}</div>
      </div>
    `).join("")}
    ${!tensions.length && intents.length ? intents.slice(0, 2).map(item => `
      <div class="action-card">
        <div class="action-head">
          <span class="action-title">${esc(item.title || item.intent_id || "intent")}</span>
          <span class="action-risk low">${esc(item.target_domain || "domain")}</span>
        </div>
        <div class="action-summary">${esc(item.summary || "")}</div>
      </div>
    `).join("") : ""}
  `;
}

function updateDoctrineMemory(memory) {
  if (!memory) return;
  doctrineMemoryCount.textContent = String(memory.entries || 0);
  const recurring = memory.recurring_blockers || [];
  const recent = memory.recent || [];
  if (!recent.length) {
    doctrineMemoryPanel.innerHTML = `<div class="empty-box">Noch keine Doctrine-Memory-Eintraege.</div>`;
    return;
  }
  doctrineMemoryPanel.innerHTML = `
    <div class="action-card">
      <div class="action-head">
        <span class="action-title">${esc(recent[0].cognitive_mode || "observe_brain")}</span>
        <span class="action-risk low">${esc(recent[0].recommended_state || "observe_only")}</span>
      </div>
      <div class="action-summary">${esc(recent[0].summary || "")}</div>
    </div>
    ${recurring.slice(0, 3).map(item => `
      <div class="action-card">
        <div class="action-head">
          <span class="action-title">${esc(item.domain || "domain")}</span>
          <span class="action-risk medium">${esc(String(item.count || 0))}</span>
        </div>
        <div class="action-summary">Wiederkehrender Doktrin-Blocker.</div>
      </div>
    `).join("")}
  `;
}

function updateActions(actions) {
  if (!actions) return;
  actionMode.textContent = actions.autonomy_mode || "—";
  actionSummary.textContent = actions.summary || "Keine Maßnahmen.";

  if (!actions.items || !actions.items.length) {
    actionList.innerHTML = `<div class="empty-box">Keine Maßnahmen priorisiert.</div>`;
    return;
  }

  actionList.innerHTML = actions.items.slice(0, 5).map(item => {
    const params = encodeData(item.parameters || {});
    const whyTarget = item.executor_action || item.action_id;
    const controls = item.executor_action ? `
      <div class="action-controls">
        ${item.simulation_available !== false ? `<button class="mini-btn" data-exec-action="simulate" data-action-id="${escAttr(item.executor_action)}" data-params="${params}">Simulate</button>` : ""}
        <button class="mini-btn" data-exec-action="apply" data-action-id="${escAttr(item.executor_action)}" data-params="${params}">Apply</button>
        <button class="mini-btn" data-exec-action="why" data-action-id="${escAttr(whyTarget)}">Why</button>
      </div>
    ` : `<div class="action-controls"><button class="mini-btn" data-exec-action="why" data-action-id="${escAttr(whyTarget)}">Why</button></div>`;
    return `
    <div class="action-card">
      <div class="action-head">
        <span class="action-title">${esc(item.title)}</span>
        <span class="action-risk ${esc(item.risk_level.toLowerCase())}">${esc(item.risk_level)}</span>
      </div>
      <div class="action-summary">${esc(item.summary)}</div>
      <div class="action-summary" style="opacity:.8">${esc(item.explain_why || item.rationale || "")}</div>
      <div class="action-meta">
        <span class="audit-badge">${esc(item.category)}</span>
        <span class="audit-badge">${esc(item.doctrine_mode)}</span>
        ${item.doctrine_brain_decision ? `<span class="audit-badge">${esc(item.doctrine_brain_decision)}</span>` : ""}
        ${item.executor_action ? `<span class="audit-badge">${esc(item.executor_action)}</span>` : ""}
        ${item.requires_approval ? '<span class="audit-badge audit-badge-warn">approval</span>' : ""}
      </div>
      ${controls}
    </div>
  `;
  }).join("");
}

function updateFleet(fleet, management) {
  if (!fleet) return;
  const summary = fleet.summary || {};
  fleetStage.textContent = management?.control_plane_stage || fleet.server_mode || "—";
  fleetSummary.innerHTML = `
    <div class="fleet-grid">
      <div class="fleet-stat">
        <span class="fleet-stat-value">${summary.total_devices || 0}</span>
        <span class="fleet-stat-label">Devices</span>
      </div>
      <div class="fleet-stat">
        <span class="fleet-stat-value">${summary.tenant_count || 0}</span>
        <span class="fleet-stat-label">Tenants</span>
      </div>
      <div class="fleet-stat">
        <span class="fleet-stat-value">${management?.current_plan || "pro"}</span>
        <span class="fleet-stat-label">Plan</span>
      </div>
    </div>
    <div class="section-summary">${esc(fleet.next_stage || "")}</div>
  `;

  if (!fleet.devices || !fleet.devices.length) {
    fleetDevices.innerHTML = `<div class="empty-box">Noch keine Devices registriert.</div>`;
    return;
  }

  fleetDevices.innerHTML = fleet.devices.slice(0, 4).map(device => `
    <div class="fleet-device">
      <div class="fleet-device-head">
        <span>${esc(device.hostname)}</span>
        <span class="fleet-device-status ${esc(device.status)}">${esc(device.status)}</span>
      </div>
      <div class="fleet-device-meta">
        <span>${esc(device.device_type)}</span>
        <span>${esc(device.plan_tier)}</span>
        <span>${esc(device.doctrine_state)}</span>
      </div>
    </div>
  `).join("");
}

function updateExecutor(executor) {
  if (!executor) return;

  executorStatus.textContent =
    `${executor.status || "unknown"} · `
    + `${executor.registered_actions || 0} actions · `
    + `${executor.timed_rollbacks_pending || 0} rollback timers · `
    + `${executor.observation_windows_pending || 0} observation windows`;

  const transient = localExecutionEvents.map(item => `
    <div class="action-card">
      <div class="action-head">
        <span class="action-title">${esc(item.title)}</span>
        <span class="action-risk ${item.success ? "low" : "high"}">${item.success ? "OK" : "FAIL"}</span>
      </div>
      <div class="action-summary">${esc(item.message)}</div>
    </div>
  `);

  const recent = (executor.recent_executions || []).map(entry => `
    <div class="action-card">
      <div class="action-head">
        <span class="action-title">${esc(entry.action_id || entry.execution_id || "execution")}</span>
        <span class="action-risk ${entry.success ? "low" : "high"}">${entry.success ? "validated" : "failed"}</span>
      </div>
      <div class="action-summary">${esc(entry.result?.message || entry.result?.validation?.message || "Ausfuehrung protokolliert.")}</div>
      <div class="action-controls">
        <button class="mini-btn danger" data-exec-action="rollback" data-execution-id="${escAttr(entry.execution_id)}">Rollback</button>
      </div>
    </div>
  `);

  const socketCard = executor.socket_executor ? [`
    <div class="action-card">
      <div class="action-head">
        <span class="action-title">Socket Executor</span>
        <span class="action-risk ${executor.socket_executor.enabled ? "medium" : "low"}">${executor.socket_executor.enabled ? "enabled" : "disabled"}</span>
      </div>
      <div class="action-summary">${esc(executor.socket_executor.socket_path || "")}</div>
    </div>
  `] : [];

  executionLog.innerHTML = [...transient, ...socketCard, ...recent].join("") || `<div class="empty-box">Keine Ausfuehrungen protokolliert.</div>`;
}

function updatePredictive(predictive, doctrine) {
  if (!predictive) return;
  predictiveScore.textContent = `${Number(predictive.risk_score || 0).toFixed(2)} / ${Number(predictive.confidence_score || 0).toFixed(2)}`;
  const drivers = (predictive.drivers || []).slice(0, 3).map(driver => `
    <div class="action-card">
      <div class="action-head">
        <span class="action-title">${esc(driver.driver)}</span>
        <span class="action-risk ${Number(driver.weight || 0) >= 0.2 ? "medium" : "low"}">${esc(Number(driver.weight || 0).toFixed(2))}</span>
      </div>
      <div class="action-summary">${esc(driver.explanation || "")}</div>
    </div>
  `).join("");
  const stateTrail = buildStateTrail(doctrine, predictive);
  predictivePanel.innerHTML = `
    <div class="action-card">
      <div class="action-head">
        <span class="action-title">Nächster Guardrail</span>
        <span class="action-risk ${Number(predictive.risk_score || 0) >= 0.75 ? "high" : Number(predictive.risk_score || 0) >= 0.5 ? "medium" : "low"}">${esc(predictive.suggested_doctrine_state || doctrine?.state || "observe_only")}</span>
      </div>
      <div class="action-summary">${esc(predictive.explanation || "Keine Vorhersage verfügbar.")}</div>
      <div class="state-history">${stateTrail}</div>
    </div>
    ${drivers || `<div class="empty-box">Keine signifikanten Risikotreiber.</div>`}
  `;
}

function updateSentinel(sentinel) {
  if (!sentinel) return;
  const level = String(sentinel.threat_level || "LOW").toUpperCase();
  const levelClass = level.toLowerCase();
  const score = Number(sentinel.threat_score || 0);
  const baseline = sentinel.baseline || {};
  const maturityPct = Math.round(Number(baseline.maturity || 0) * 100);

  if (sentinel.enabled === false) {
    sentinelThreatBadge.textContent = "deaktiviert";
    sentinelThreatBadge.className = "panel-time";
    sentinelPanel.innerHTML = `<div class="empty-box">Sentinel deaktiviert (config/sentinel.json).</div>`;
    return;
  }

  sentinelThreatBadge.textContent = `${level} · ${score.toFixed(2)}`;
  sentinelThreatBadge.className = `panel-time threat-${levelClass}`;

  const learnState = sentinel.learning ? "lernt" : "Lernen pausiert";
  const summaryCard = `
    <div class="action-card sentinel-summary">
      <div class="action-head">
        <span class="action-title">Bedrohungslage</span>
        <span class="action-risk ${levelClass}">${esc(level)}</span>
      </div>
      <div class="action-summary">Score ${score.toFixed(2)} · ${Number(sentinel.signal_count || 0)} Signal(e)</div>
      <div class="action-meta">
        <span class="audit-badge">Baseline ${maturityPct}%${baseline.warmed_up ? " ✓" : " · lernt"}</span>
        <span class="audit-badge">${esc(String(baseline.observations || 0))} Beob.</span>
        <span class="audit-badge">${esc(learnState)}</span>
      </div>
    </div>`;

  const signals = sentinel.signals || [];
  const signalCards = signals.slice(0, 6).map(sig => {
    const sev = String(sig.severity || "LOW").toUpperCase();
    const actionBadge = sig.recommended_action
      ? `<span class="audit-badge">${sig.self_healing_allowed ? "⚙ auto" : "◷ Operator"}: ${esc(sig.recommended_action)}</span>`
      : `<span class="audit-badge">nur Beobachtung</span>`;
    return `
      <div class="action-card">
        <div class="action-head">
          <span class="action-title">${esc(sig.title || sig.category || "Signal")}</span>
          <span class="action-risk ${sev.toLowerCase()}">${esc(sev)}</span>
        </div>
        <div class="action-summary">${esc(sig.evidence || "")}</div>
        <div class="action-meta">
          <span class="audit-badge">${esc(sig.category || "")}</span>
          ${actionBadge}
        </div>
      </div>`;
  }).join("");

  const body = signals.length
    ? signalCards
    : `<div class="security-ok" style="padding:.4rem .2rem">✓ Keine aktive Bedrohung erkannt</div>`;
  sentinelPanel.innerHTML = summaryCard + body;
}

function updateRuntime(runtime) {
  if (!runtime) return;
  runtimeCount.textContent = String(runtime.event_count || 0);
  const events = runtime.events || [];
  if (!events.length) {
    runtimePanel.innerHTML = `<div class="empty-box">Keine Runtime-Events oder Adapter nicht verfügbar.</div>`;
    return;
  }
  runtimePanel.innerHTML = events.slice(0, 5).map(event => `
    <div class="action-card">
      <div class="action-head">
        <span class="action-title">${esc(event.signal_type || event.subsystem || "runtime")}</span>
        <span class="action-risk ${String(event.severity || "LOW").toLowerCase()}">${esc(event.severity || "LOW")}</span>
      </div>
      <div class="action-summary">${esc(event.summary || "")}</div>
      <div class="action-meta">
        <span class="audit-badge">${esc(event.subsystem || "runtime")}</span>
        <span class="audit-badge">${esc(event.correlation_id || "")}</span>
      </div>
    </div>
  `).join("");
}

function updateTrust(trust) {
  if (!trust) return;
  const artifacts = trust.artifacts || [];
  trustSummary.textContent = `${trust.status || "unknown"} · ${artifacts.length}`;
  if (!artifacts.length) {
    trustPanel.innerHTML = `<div class="empty-box">Noch keine verifizierten Artefakte im aktuellen Snapshot.</div>`;
    return;
  }
  trustPanel.innerHTML = artifacts.slice(0, 5).map(item => `
    <div class="action-card">
      <div class="action-head">
        <span class="action-title">${esc(item.artifact_id || item.artifact_type || "artifact")}</span>
        <span class="action-risk ${item.verified ? "low" : item.required ? "high" : "medium"}">${item.verified ? "verified" : item.required ? "blocked" : "unverified"}</span>
      </div>
      <div class="action-summary">${esc(item.reason || "")}</div>
      <div class="action-meta">
        <span class="audit-badge">${esc(item.artifact_type || "artifact")}</span>
        ${item.signer ? `<span class="audit-badge">${esc(item.signer)}</span>` : ""}
        ${item.digest ? `<span class="audit-badge">${esc(String(item.digest).slice(0, 12))}</span>` : ""}
      </div>
    </div>
  `).join("");
}

function updateProvenance(provenance) {
  if (!provenance) return;
  const recent = provenance.recent || [];
  provenanceCount.textContent = String(recent.length || 0);
  if (!recent.length) {
    provenancePanel.innerHTML = `<div class="empty-box">Noch keine Provenance-Artefakte erfasst.</div>`;
    return;
  }
  provenancePanel.innerHTML = recent.slice(0, 5).map(item => `
    <div class="action-card">
      <div class="action-head">
        <span class="action-title">${esc(item.artifact_id || "artifact")}</span>
        <span class="action-risk low">${esc(item.artifact_type || "artifact")}</span>
      </div>
      <div class="action-summary">${esc(item.builder_identity || "local-builder")} · ${esc(item.source_revision || "local-source")}</div>
      <div class="action-meta">
        <span class="audit-badge">${esc(item.doctrine_version || "8.0")}</span>
        ${item.signer_identity ? `<span class="audit-badge">${esc(item.signer_identity)}</span>` : ""}
      </div>
    </div>
  `).join("");
}

function updateEvidence(evidence) {
  if (!evidence) return;
  const recent = evidence.recent_entities || [];
  evidenceCount.textContent = String(recent.length);
  const whyBox = latestWhyPayload?.found ? `
    <div class="action-card">
      <div class="action-head">
        <span class="action-title">Why: ${esc(latestWhyPayload.action?.title || latestWhyPayload.action?.entity_id || "action")}</span>
        <span class="action-risk low">evidence</span>
      </div>
      <div class="action-summary">${esc(formatWhySummary(latestWhyPayload))}</div>
    </div>
  ` : "";
  const entities = recent.slice(0, 5).map(item => `
    <div class="action-card">
      <div class="action-head">
        <span class="action-title">${esc(item.title || item.entity_id)}</span>
        <span class="action-risk low">${esc(item.entity_type || "entity")}</span>
      </div>
      <div class="action-summary">${esc(item.entity_id || "")}</div>
    </div>
  `).join("");
  evidencePanel.innerHTML = whyBox + (entities || `<div class="empty-box">Noch keine Evidence-Knoten.</div>`);
}

function updateTelemetry(telemetry, doctrine) {
  if (!telemetry) return;
  const recent = telemetry.recent || [];
  timelineCount.textContent = String(telemetry.total_events || 0);
  if (!recent.length) {
    timelinePanel.innerHTML = `<div class="empty-box">Noch keine Telemetrieereignisse.</div>`;
    return;
  }
  timelinePanel.innerHTML = recent.slice(0, 6).map(event => `
    <div class="action-card">
      <div class="action-head">
        <span class="action-title">${esc(event.subsystem || "telemetry")}</span>
        <span class="action-risk ${severityTone(event.severity)}">${esc(event.severity || "INFO")}</span>
      </div>
      <div class="action-summary">${esc(event.message || "")}</div>
      <div class="action-meta">
        <span class="audit-badge">${esc(event.doctrine_state || doctrine?.state || "observe_only")}</span>
        <span class="audit-badge">${esc(String(event.risk_score || 0))}</span>
      </div>
    </div>
  `).join("");
}

function updateReleaseGate(releaseGate) {
  if (!releaseGate) return;
  const latest = releaseGate.latest || {};
  releaseGateStatus.textContent = latest.passed ? "passed" : "blocked";
  const checks = latest.checks || [];
  if (!checks.length) {
    releaseGatePanel.innerHTML = `<div class="empty-box">Noch keine Gate-Bewertung vorhanden.</div>`;
    return;
  }
  const reasons = (latest.blocking_reasons || []).concat(latest.warnings || []).slice(0, 3).map(reason => `
    <div class="action-card">
      <div class="action-head">
        <span class="action-title">Explain-Why</span>
        <span class="action-risk ${latest.passed ? "low" : "high"}">${latest.passed ? "ok" : "gate"}</span>
      </div>
      <div class="action-summary">${esc(reason)}</div>
    </div>
  `).join("");
  releaseGatePanel.innerHTML = checks.slice(0, 6).map(check => `
    <div class="action-card">
      <div class="action-head">
        <span class="action-title">${esc(check.check_id || "gate")}</span>
        <span class="action-risk ${check.ok ? "low" : "high"}">${check.ok ? "ok" : "block"}</span>
      </div>
      <div class="action-summary">${esc(check.reason || "")}</div>
    </div>
  `).join("") + reasons;
}

function updateRelease(release, releaseGate) {
  if (!release) return;
  const profileMeta = release.profiles || {};
  const profiles = profileMeta.profiles || ["dev"];
  const defaultProfile = profileMeta.default_profile || "dev";
  if (releaseProfileSelector) {
    const previous = selectedReleaseProfile || releaseProfileSelector.value || defaultProfile;
    releaseProfileSelector.innerHTML = profiles.map(profile => `
      <option value="${esc(profile)}">${esc(profile)}</option>
    `).join("");
    selectedReleaseProfile = profiles.includes(previous) ? previous : defaultProfile;
    releaseProfileSelector.value = selectedReleaseProfile;
  }

  const latest = release.latest || null;
  releaseStatus.textContent = latest ? `${latest.status || "unknown"} · ${latest.profile || "?"}` : "unbuilt";
  if (!latest) {
    releasePanel.innerHTML = `
      <div class="empty-box">
        Noch kein Release gebaut. Standardprofil: ${esc(defaultProfile)}.
      </div>
    `;
    return;
  }

  const gate = latest.release_gate || releaseGate?.latest || {};
  const blockers = (gate.blocking_reasons || []).slice(0, 2).map(reason => `<span class="audit-badge">${esc(reason)}</span>`).join("");
  const warnings = (gate.warnings || []).slice(0, 2).map(reason => `<span class="audit-badge">${esc(reason)}</span>`).join("");
  const policyPkg = latest.packages?.policy || {};
  const doctrinePkg = latest.packages?.doctrine || {};
  releasePanel.innerHTML = `
    <div class="action-card">
      <div class="action-head">
        <span class="action-title">${esc(latest.release_id || "release")}</span>
        <span class="action-risk ${latest.status === "ok" ? "low" : "high"}">${esc(latest.profile || selectedReleaseProfile)}</span>
      </div>
      <div class="action-summary">${esc(latest.bundle_dir || "Kein Bundle-Verzeichnis")} · ${esc(latest.archive?.digest ? String(latest.archive.digest).slice(0, 16) : "kein digest")}</div>
      <div class="action-meta">
        <span class="audit-badge">${esc(`Bundles ${release.release_count || 0}`)}</span>
        <span class="audit-badge">${esc(`Policy ${policyPkg.verified ? "verified" : "pending"}`)}</span>
        <span class="audit-badge">${esc(`Doctrine ${doctrinePkg.verified ? "verified" : "pending"}`)}</span>
      </div>
      <div class="action-meta">
        ${blockers || warnings || `<span class="audit-badge">Gate ${esc(gate.reason || "unbekannt")}</span>`}
      </div>
    </div>
  `;
}

function updateHygiene(hygiene) {
  const findings = hygiene?.findings || [];
  const blocked = hygiene?.blocked_paths || [];
  hygieneCount.textContent = `${findings.length}/${blocked.length}`;
  if (!hygiene || !findings.length) {
    hygienePanel.innerHTML = `<div class="empty-box">Keine aktuellen Hygiene-Funde im letzten Release-Bundle.</div>`;
    return;
  }
  hygienePanel.innerHTML = findings.slice(0, 5).map(item => `
    <div class="action-card">
      <div class="action-head">
        <span class="action-title">${esc(item.path || "path")}</span>
        <span class="action-risk ${String(item.severity || "LOW").toLowerCase() === "critical" || item.action === "block" ? "high" : "medium"}">${esc(item.action || "remove")}</span>
      </div>
      <div class="action-summary">${esc(item.reason || "")}</div>
    </div>
  `).join("");
}

function updateSecretGuard(secretReport) {
  const findings = secretReport?.findings || [];
  const blocked = secretReport?.blocked_findings || [];
  secretRisk.textContent = `${blocked.length} block`;
  if (!secretReport || !findings.length) {
    secretPanel.innerHTML = `<div class="empty-box">Keine Secret- oder Sensitive-Funde im letzten Release.</div>`;
    return;
  }
  secretPanel.innerHTML = findings.slice(0, 5).map(item => `
    <div class="action-card">
      <div class="action-head">
        <span class="action-title">${esc(item.kind || "secret")}</span>
        <span class="action-risk ${String(item.severity || "LOW").toLowerCase() === "critical" ? "high" : "medium"}">${esc(item.severity || "LOW")}</span>
      </div>
      <div class="action-summary">${esc(item.path || "")} · ${esc(item.reason || "")}</div>
    </div>
  `).join("");
}

function updateAttestation(attestation, provenance) {
  const attestationOk = Boolean(attestation?.signature_present);
  attestationStatus.textContent = attestationOk ? "signed" : "unsigned";
  if (!attestation && !provenance) {
    attestationPanel.innerHTML = `<div class="empty-box">Keine Release-Attestation oder Provenance vorhanden.</div>`;
    return;
  }
  attestationPanel.innerHTML = `
    <div class="action-card">
      <div class="action-head">
        <span class="action-title">Attestation</span>
        <span class="action-risk ${attestationOk ? "low" : "high"}">${attestationOk ? "present" : "missing"}</span>
      </div>
      <div class="action-summary">${esc(attestation?.attestation_digest || attestation?.path || "Keine Attestation")}</div>
    </div>
    <div class="action-card">
      <div class="action-head">
        <span class="action-title">Provenance</span>
        <span class="action-risk ${provenance?.artifact_digest ? "low" : "medium"}">${provenance?.profile ? esc(provenance.profile) : "pending"}</span>
      </div>
      <div class="action-summary">${esc(provenance?.source_revision || provenance?.path || "Keine Provenance")}</div>
    </div>
  `;
}

function updateInstallDoctor(doctor) {
  if (!doctor) return;
  installDoctorStatus.textContent = doctor.status || "unknown";
  const checks = doctor.checks || [];
  if (!checks.length) {
    installDoctorPanel.innerHTML = `<div class="empty-box">Noch kein Install-Doctor-Report vorhanden.</div>`;
    return;
  }
  installDoctorPanel.innerHTML = checks.slice(0, 6).map(check => `
    <div class="action-card">
      <div class="action-head">
        <span class="action-title">${esc(check.check_id || "check")}</span>
        <span class="action-risk ${check.status === "pass" ? "low" : check.status === "warn" ? "medium" : "high"}">${esc(check.status || "unknown")}</span>
      </div>
      <div class="action-summary">${esc(check.message || "")}</div>
    </div>
  `).join("");
}

function updateReproducibility(reproducibility, release) {
  if (!reproducibility) return;
  reproducibilityStatus.textContent = reproducibility.status || "unknown";
  const drift = reproducibility.drift || [];
  const latest = release?.latest || null;
  reproducibilityPanel.innerHTML = `
    <div class="action-card">
      <div class="action-head">
        <span class="action-title">Archivvergleich</span>
        <span class="action-risk ${reproducibility.status === "match" ? "low" : reproducibility.status === "insufficient_history" ? "medium" : "high"}">${esc(reproducibility.status || "unknown")}</span>
      </div>
      <div class="action-summary">${esc(reproducibility.reason || "Keine Reproduzierbarkeitsdaten.")}</div>
      <div class="action-meta">
        <span class="audit-badge">${esc(`Releases ${release?.release_count || 0}`)}</span>
        ${latest?.manifest?.manifest_digest ? `<span class="audit-badge">${esc(String(latest.manifest.manifest_digest).slice(0, 12))}</span>` : ""}
      </div>
    </div>
    ${drift.slice(0, 3).map(item => `
      <div class="action-card">
        <div class="action-head">
          <span class="action-title">${esc(item.path || "drift")}</span>
          <span class="action-risk high">drift</span>
        </div>
        <div class="action-summary">${esc(item.reason || "")}</div>
      </div>
    `).join("") || `<div class="empty-box">Keine Build-Drift erkannt oder noch zu wenig Historie.</div>`}
  `;
}

function updateAdvisories(advisories) {
  if (!advisories) return;
  const items = advisories.items || [];
  advisoryCount.textContent = String(items.length || 0);
  if (!items.length) {
    advisoryPanel.innerHTML = `<div class="empty-box">Keine relevanten Advisory-Daten.</div>`;
    return;
  }
  advisoryPanel.innerHTML = items.slice(0, 5).map(item => `
    <div class="action-card">
      <div class="action-head">
        <span class="action-title">${esc(item.advisory_id || "advisory")}</span>
        <span class="action-risk ${severityTone(item.severity || "LOW")}">${esc(item.status || "unknown")}</span>
      </div>
      <div class="action-summary">${esc(item.reason || "")}</div>
      <div class="action-meta">
        <span class="audit-badge">${esc(item.severity || "LOW")}</span>
        <span class="audit-badge">${esc((item.matched_components || []).join(", ") || "no-match")}</span>
      </div>
    </div>
  `).join("");
}

function updateBoms(sbom, aibom) {
  const sbomExports = sbom?.path ? [sbom.path] : (sbom?.available_exports || []);
  const aibomExports = aibom?.path ? [aibom.path] : (aibom?.available_exports || []);
  bomStatus.textContent = `S:${sbomExports.length} · A:${aibomExports.length}`;
  bomPanel.innerHTML = `
    <div class="action-card">
      <div class="action-head">
        <span class="action-title">SBOM</span>
        <span class="action-risk low">${esc(sbom?.profile || "status")}</span>
      </div>
      <div class="action-summary">${esc(sbom?.digest || (sbomExports[0] || "Kein Export"))}</div>
    </div>
    <div class="action-card">
      <div class="action-head">
        <span class="action-title">AI-BOM</span>
        <span class="action-risk low">${esc(aibom?.profile || "status")}</span>
      </div>
      <div class="action-summary">${esc(aibom?.digest || (aibomExports[0] || "Kein Export"))}</div>
    </div>
  `;
}

function updatePackages(packages) {
  if (!packages) return;
  const policyPackages = packages.policy_packages || [];
  const doctrinePackages = packages.doctrine_packages || [];
  packageCount.textContent = String(policyPackages.length + doctrinePackages.length);
  const items = [...policyPackages, ...doctrinePackages];
  const policyStatus = packages.policy_status || {};
  const doctrineStatus = packages.doctrine_status || {};
  const rollbackCards = [packages.policy_rollback_target, packages.doctrine_rollback_target]
    .filter(item => item && item.available)
    .slice(0, 2)
    .map(item => `
      <div class="action-card">
        <div class="action-head">
          <span class="action-title">${esc(item.package_name || "rollback")}</span>
          <span class="action-risk medium">rollback</span>
        </div>
        <div class="action-summary">${esc(item.version || "previous")} · ${esc(item.path || "")}</div>
      </div>
    `)
    .join("");
  if (!items.length) {
    packagePanel.innerHTML = `
      <div class="action-card">
        <div class="action-head">
          <span class="action-title">Policy Package</span>
          <span class="action-risk ${policyStatus.verified ? "low" : "medium"}">${policyStatus.verified ? "verified" : "pending"}</span>
        </div>
        <div class="action-summary">${esc(policyStatus.package_kind || "policy_package")} · ${esc(policyStatus.trust?.reason || "Keine Exporthistorie")}</div>
      </div>
      <div class="action-card">
        <div class="action-head">
          <span class="action-title">Doctrine Package</span>
          <span class="action-risk ${doctrineStatus.verified ? "low" : "medium"}">${doctrineStatus.verified ? "verified" : "pending"}</span>
        </div>
        <div class="action-summary">${esc(doctrineStatus.package_kind || "doctrine_package")} · ${esc(doctrineStatus.trust?.reason || "Keine Exporthistorie")}</div>
      </div>
      ${rollbackCards || `<div class="empty-box">Noch keine signierten Paketereignisse.</div>`}
    `;
    return;
  }
  packagePanel.innerHTML = `
    <div class="action-card">
      <div class="action-head">
        <span class="action-title">Policy Status</span>
        <span class="action-risk ${policyStatus.verified ? "low" : "high"}">${policyStatus.verified ? "verified" : "blocked"}</span>
      </div>
      <div class="action-summary">${esc(policyStatus.compatibility?.reason || policyStatus.trust?.reason || "Status offen")}</div>
    </div>
    <div class="action-card">
      <div class="action-head">
        <span class="action-title">Doctrine Status</span>
        <span class="action-risk ${doctrineStatus.verified ? "low" : "high"}">${doctrineStatus.verified ? "verified" : "blocked"}</span>
      </div>
      <div class="action-summary">${esc(doctrineStatus.compatibility?.reason || doctrineStatus.trust?.reason || "Status offen")}</div>
    </div>
    ${items.slice(0, 5).map(item => {
      const pkg = item.package || {};
      return `
        <div class="action-card">
          <div class="action-head">
            <span class="action-title">${esc(pkg.package_name || item.package_name || "package")}</span>
            <span class="action-risk ${item.accepted === false ? "high" : "low"}">${esc(pkg.kind || item.event || "package")}</span>
          </div>
          <div class="action-summary">${esc(pkg.version || item.version || "latest")} · ${esc(item.event || "event")}</div>
        </div>
      `;
    }).join("")}
    ${rollbackCards}
  `;
}

function updateCompliance(compliance) {
  if (!compliance) return;
  const exports = compliance.available_exports || [];
  complianceCount.textContent = String(exports.length || 0);
  if (!exports.length) {
    compliancePanel.innerHTML = `<div class="empty-box">Noch kein OSCAL-nahe Export erzeugt.</div>`;
    return;
  }
  compliancePanel.innerHTML = exports.slice(0, 5).map(item => `
    <div class="action-card">
      <div class="action-head">
        <span class="action-title">${esc(item)}</span>
        <span class="action-risk low">oscal</span>
      </div>
      <div class="action-summary">${esc(compliance.export_dir || "")}</div>
    </div>
  `).join("");
}

function updateGPU(gpu) {
  if (!gpu) return;
  gpuRisk.textContent = `${Number(gpu.risk_score || 0).toFixed(2)}`;
  gpuStatusBadge.textContent = gpu.available ? (gpu.mode || "gpu") : "no-gpu";
  gpuStatusBadge.className = `security-badge ${gpu.available ? "guarded" : "no-gpu"}`;
  gpuSummary.textContent = gpu.available
    ? `${(gpu.devices || []).length} GPU · Driver ${gpu.driver_version || "?"}`
    : "Keine NVIDIA/NVML-Telemetrie verfügbar";
  if (!gpu.findings || !gpu.findings.length) {
    gpuList.innerHTML = `<li class="security-ok">✓ Keine GPU-Auffälligkeit erkannt</li>`;
    return;
  }
  gpuList.innerHTML = gpu.findings.slice(0, 4).map(item => `
    <li class="security-item ${esc(String(item.severity || "LOW").toLowerCase())}">
      <div class="security-item-head">
        <span class="security-level">${esc(item.severity || "LOW")}</span>
        <span>${esc(item.code || "gpu")}</span>
      </div>
      <div class="security-evidence">${esc(item.summary || "")}</div>
    </li>
  `).join("");
}

function buildCycleStrip() {
  cycleStrip.innerHTML = ACTION_CYCLE.map(step => `
    <span class="cycle-step" data-step="${step}">${step}</span>
  `).join("");
}

function updateCycleStrip(activeStep) {
  let found = false;
  cycleStrip.querySelectorAll(".cycle-step").forEach(el => {
    const step = el.dataset.step;
    if (step === activeStep) {
      el.className = "cycle-step active";
      found = true;
      el.scrollIntoView({ behavior: "smooth", block: "nearest", inline: "center" });
    } else {
      el.className = found ? "cycle-step" : "cycle-step done";
    }
  });
}

function buildStateButtons() {
  stateButtons.innerHTML = STATES.map(state => `
    <button class="state-btn" data-state="${state.id}" title="${state.id}">${state.label}</button>
  `).join("");

  stateButtons.addEventListener("click", async event => {
    const btn = event.target.closest(".state-btn");
    if (!btn) return;
    const newState = btn.dataset.state;
    if (newState === "emergency_freeze") {
      if (!confirm("EMERGENCY FREEZE aktivieren?")) return;
    }
    await transitionState(newState, "Operator-Override via UI");
  });
}

async function transitionState(state, reason) {
  try {
    const payload = { state, reason };
    if (needsBreakglass(state)) {
      const confirmed = confirm("Downgrade unter hoher Resonanz erkannt. Breakglass mitloggen?");
      if (!confirmed) return;
      payload.breakglass = true;
    }

    const res = await fetch("/api/state/transition", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok) {
      await poll();
      return;
    }
    doctrineHint.textContent = data.error || `Transition abgelehnt (${res.status})`;
  } catch (e) {
    doctrineHint.textContent = "Transition fehlgeschlagen";
  }
}

function needsBreakglass(targetState) {
  const targetRank = STATE_RANKS[targetState] ?? 0;
  const safeRank = STATE_RANKS.safe_mode ?? 1;
  return (currentResonance === "HIGH" || currentResonance === "CRITICAL") && targetRank < safeRank;
}

function buildPriorityList() {
  priorityList.innerHTML = PRIORITY_ORDER.map(item => `<li>${esc(item)}</li>`).join("");
}

function updateAuditLog(entries) {
  if (!entries || !entries.length) return;
  auditLog.innerHTML = entries.map(entry => {
    const ts = new Date(entry.timestamp).toLocaleTimeString("de-DE");
    const cls = entry.cycle_step || entry.action_type || "observe";
    return `
      <div class="audit-entry">
        <div class="audit-entry-header">
          <span class="audit-type ${cls}">${esc(cls)}</span>
          <span class="audit-ts">${ts}</span>
        </div>
        <div class="audit-desc">${esc((entry.message || entry.description || "").substring(0, 140))}</div>
        <div class="audit-badges">
          <span class="audit-badge">${esc(entry.state || entry.doctrine_state || "-")}</span>
          <span class="audit-badge">⟳ ${esc(entry.resonance || "-")}</span>
        </div>
      </div>
    `;
  }).join("");
}

function updateAuditCount(stats) {
  if (stats) auditCount.textContent = `${stats.total_records || 0} Einträge`;
}

function setupChat() {
  sendBtn.addEventListener("click", sendMessage);
  chatInput.addEventListener("keydown", event => {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      sendMessage();
    }
  });
  chatInput.addEventListener("input", () => {
    chatInput.style.height = "auto";
    chatInput.style.height = `${Math.min(chatInput.scrollHeight, 120)}px`;
  });
}

function setupActionControls() {
  actionList.addEventListener("click", async event => {
    const button = event.target.closest("[data-exec-action]");
    if (!button) return;
    const action = button.dataset.execAction;
    const actionId = button.dataset.actionId;
    const params = decodeData(button.dataset.params);
    if (action === "simulate" && actionId) {
      await simulatePlannedAction(actionId, params);
    }
    if (action === "apply" && actionId) {
      await applyPlannedAction(actionId, params);
    }
    if (action === "why" && actionId) {
      await explainPlannedAction(actionId);
    }
  });

  executionLog.addEventListener("click", async event => {
    const button = event.target.closest("[data-exec-action='rollback']");
    if (!button) return;
    const executionId = button.dataset.executionId;
    if (executionId) {
      await rollbackExecution(executionId);
    }
  });
}

async function simulatePlannedAction(actionId, parameters) {
  const res = await fetch(`/api/actions/simulate/${encodeURIComponent(actionId)}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ parameters }),
  });
  const data = await res.json().catch(() => ({}));
  pushExecutionEvent({
    title: `Simulate ${actionId}`,
    success: !!data.success,
    message: data.simulation?.summary || data.message || "Simulation abgeschlossen.",
  });
  await poll();
}

async function applyPlannedAction(actionId, parameters) {
  const token = getOperatorToken();
  if (!token) return;
  const res = await fetch(`/api/actions/apply/${encodeURIComponent(actionId)}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Operator-Token": token,
    },
    body: JSON.stringify({ parameters }),
  });
  const data = await res.json().catch(() => ({}));
  pushExecutionEvent({
    title: `Apply ${actionId}`,
    success: res.ok && !!data.success,
    message: data.validation?.message || data.message || "Ausfuehrung abgeschlossen.",
  });
  await poll();
}

async function explainPlannedAction(actionId) {
  const res = await fetch(`/api/evidence/why/${encodeURIComponent(actionId)}`);
  const data = await res.json().catch(() => ({}));
  latestWhyPayload = data;
  pushExecutionEvent({
    title: `Why ${actionId}`,
    success: !!data.found,
    message: data.found ? formatWhySummary(data) : (data.error || "Keine Evidence-Chain gefunden."),
  });
  updateEvidence({ recent_entities: [] });
}

async function rollbackExecution(executionId) {
  const token = getOperatorToken();
  if (!token) return;
  const res = await fetch(`/api/actions/rollback/${encodeURIComponent(executionId)}`, {
    method: "POST",
    headers: {
      "X-Operator-Token": token,
    },
  });
  const data = await res.json().catch(() => ({}));
  pushExecutionEvent({
    title: `Rollback ${executionId}`,
    success: res.ok && !!data.success,
    message: data.validation?.message || data.message || "Rollback abgeschlossen.",
  });
  await poll();
}

function getOperatorToken() {
  let token = sessionStorage.getItem("doktrin_operator_token");
  if (token) return token;
  token = window.prompt("Operator-Token fuer privilegierte Aktion eingeben:");
  if (token) sessionStorage.setItem("doktrin_operator_token", token);
  return token;
}

function pushExecutionEvent(event) {
  localExecutionEvents = [event, ...localExecutionEvents].slice(0, 4);
}

async function sendMessage() {
  const text = chatInput.value.trim();
  if (!text) return;

  if (welcomeShown) {
    chatMessages.innerHTML = "";
    welcomeShown = false;
  }

  appendMessage("user", text);
  chatInput.value = "";
  chatInput.style.height = "auto";
  sendBtn.disabled = true;

  const typingEl = appendTyping();

  try {
    const res = await fetch("/api/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message: text }),
    });
    const data = await res.json();
    typingEl.remove();

    if (data.error) {
      appendMessage("assistant", `Fehler: ${data.error}`);
    } else {
      appendMessage("assistant", data.reply, {
        source: data.source,
        requiresApproval: data.requires_approval,
        cycleStep: data.cycle_step,
      });

      if (data.requires_approval) {
        showApprovalModal(data.reply);
      }
    }
  } catch (e) {
    typingEl.remove();
    appendMessage("assistant", "Verbindungsfehler zum DOKTRIN-AI Backend.");
  } finally {
    sendBtn.disabled = false;
    await poll();
  }
}

function appendMessage(role, text, meta = {}) {
  const el = document.createElement("div");
  el.className = `message ${role}`;

  const avatarEmoji = role === "user" ? "👤" : "⚙️";
  const ts = new Date().toLocaleTimeString("de-DE");
  const sourceTag = meta.source ? `<span class="audit-badge">${esc(meta.source)}</span>` : "";
  const approvalTag = meta.requiresApproval
    ? `<div class="msg-approval">Freigabe erforderlich (Doktrin §3.8)</div>`
    : "";

  el.innerHTML = `
    <div class="msg-avatar">${avatarEmoji}</div>
    <div class="msg-body">
      <div class="msg-bubble">${renderMarkdown(text)}</div>
      ${approvalTag}
      <div class="msg-meta">${ts} ${sourceTag}</div>
    </div>
  `;
  chatMessages.appendChild(el);
  chatMessages.scrollTop = chatMessages.scrollHeight;
  return el;
}

function appendTyping() {
  const el = document.createElement("div");
  el.className = "message assistant";
  el.innerHTML = `
    <div class="msg-avatar">⚙️</div>
    <div class="msg-body">
      <div class="msg-bubble">
        <div class="typing-indicator">
          <div class="typing-dot"></div>
          <div class="typing-dot"></div>
          <div class="typing-dot"></div>
        </div>
      </div>
    </div>
  `;
  chatMessages.appendChild(el);
  chatMessages.scrollTop = chatMessages.scrollHeight;
  return el;
}

function setupModal() {
  modalApprove.addEventListener("click", () => {
    if (pendingApprovalCb) pendingApprovalCb(true);
    approvalModal.classList.add("hidden");
  });
  modalDeny.addEventListener("click", () => {
    if (pendingApprovalCb) pendingApprovalCb(false);
    approvalModal.classList.add("hidden");
  });
}

function showApprovalModal() {
  modalBody.textContent = "Diese Antwort enthält Empfehlungen, die eine Systemänderung erfordern. Aktionen nur nach expliziter Freigabe durchführen.";
  approvalModal.classList.remove("hidden");
  pendingApprovalCb = approved => {
    if (approved) {
      appendMessage("assistant", "Freigabe erteilt. Bitte vor jeder Änderung Rollback und Snapshot sicherstellen.");
    } else {
      appendMessage("assistant", "Freigabe abgelehnt. Das System bleibt fail-closed im aktuellen Zustand.");
    }
  };
}

function renderMarkdown(text) {
  return esc(text)
    .replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
    .replace(/\*(.+?)\*/g, "<em>$1</em>")
    .replace(/`([^`]+)`/g, "<code>$1</code>")
    .replace(/^#{1,3} (.+)$/gm, "<strong>$1</strong>")
    .replace(/\n\n/g, "<br/><br/>")
    .replace(/\n/g, "<br/>");
}

function esc(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function escAttr(str) {
  return esc(str).replace(/'/g, "&#39;");
}

function encodeData(value) {
  return encodeURIComponent(JSON.stringify(value || {}));
}

function decodeData(value) {
  try {
    return JSON.parse(decodeURIComponent(value || "%7B%7D"));
  } catch (e) {
    return {};
  }
}

function buildStateTrail(doctrine, predictive) {
  const states = [doctrine?.state || "observe_only"];
  if (predictive?.suggested_doctrine_state && predictive.suggested_doctrine_state !== states[0]) {
    states.push(predictive.suggested_doctrine_state);
  }
  return states.map(state => `<span class="audit-badge">${esc(state)}</span>`).join("");
}

function formatWhySummary(payload) {
  const why = payload.why || [];
  if (!why.length) return "Keine direkte Evidenzkette gefunden.";
  return why.slice(0, 3).map(item => {
    const source = item.source?.title || item.source?.entity_id || "signal";
    const relation = item.relation?.relation || "linked";
    return `${source} -> ${relation}`;
  }).join(" | ");
}

function severityTone(severity) {
  const value = String(severity || "LOW").toLowerCase();
  if (["critical", "error", "high"].includes(value)) return "high";
  if (["medium", "warning", "warn"].includes(value)) return "medium";
  return "low";
}

document.addEventListener("DOMContentLoaded", init);
