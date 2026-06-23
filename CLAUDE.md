# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

DOKTRIN-AI is a local-first, fail-closed Ubuntu control plane governed by "System-Doktrin 8.0" (the master text `Doktrin04.04.2026-Version-8.0.txt` is **proprietary and not included in the public repo**; the app degrades to in-code doctrine constants when it is absent — see `modules/doctrine_v8.py`). It is a single Flask app plus ~70 modules implementing telemetry, runtime/GPU security adapters, an evidence graph, fleet intelligence, predictive risk, a supply-chain trust fabric (SBOM/AIBOM/provenance/attestation), release distribution, and a "Doctrine Brain" that fuses all of these into one prioritization and blocking decision.

Most code, comments, log messages, and docs are in **German**. Match that when editing.

## Commands

```bash
# Setup (creates .venv, installs deps, writes .env template, desktop launcher)
./install.sh

# Run the web control plane (serves http://127.0.0.1:5000)
source .venv/bin/activate
python app.py

# Stop a running server started from this dir
./stop.sh

# Tests (primary runner is unittest)
python3 -m unittest discover -s tests -v
python3 -m unittest tests.test_trust_fabric -v          # single module
python3 -m unittest tests.test_trust_fabric.TestName.test_method -v   # single test
python3 -m pytest -q                                     # pytest also works (declared in requirements.txt)
```

There is no lint/format config; keep to the surrounding style (`from __future__ import annotations`, dataclasses, type hints).

## Runtime configuration (`.env`)

- `GEMINI_API_KEY` — enables the optional AI assistant (`modules/ai_assistant.py`, Google `google-genai`). App runs fine without it (degrades).
- `DOKTRIN_HOST` (default `127.0.0.1`), `FLASK_PORT` (default `5000`).
- `DOKTRIN_OPERATOR_TOKEN` / `DOKTRIN_OPERATOR_TOKENS` (JSON, multi-operator with roles+scopes) — **required for any privileged route** (apply/rollback/state_transition/policy_reload/emergency). Without it those routes fail closed.
- `DOKTRIN_USE_SUDO` (default `0`) — must be explicitly `1` to allow root-near commands.
- `DOKTRIN_EXECUTOR_TICK_SECONDS` — interval for the optional executor tick service.

## Architecture

### Composition root: `app.py`
`app.py` is where every module is instantiated as a module-level singleton and wired together (see lines ~68–167). Dependencies flow downward via constructor injection; there is no DI framework. `UbuntuControlPlane` (`modules/control_plane.py`) receives nearly all subsystems and produces a single aggregated `ControlPlaneStatus` snapshot via `control_plane.snapshot().to_dict()`, which most read-only API routes return. When adding a subsystem, instantiate it in `app.py` and thread it through `control_plane` and/or `privileged_executor`.

### The state machine: `doktrin_engine.py` + `modules/doctrine_v8.py`
`DocktrinEngine` is the heart. It holds the current `DocktrinState` (starts at `observe_only`) and a `ResonanceLevel` (LOW→CRITICAL risk signal). The critical gate is `can_apply_change(...)` — every mutation must pass it. Rules: `observe_only` and `emergency_freeze` block all changes; `safe_mode` allows only low-risk containment/service/rollback/protect; high/critical resonance forces containment-only. Rising resonance auto-escalates state (e.g. CRITICAL → `containment_mode`). `requires_breakglass()` gates de-escalation while resonance is high. `modules/doctrine_v8.py` holds the static doctrine constants (`PRIORITY_ORDER`, `ACTION_CYCLE`, `RISK_CLASSES` R0–R4, `MANDATORY_ARTIFACTS`, `COMPLIANCE_FRAMEWORKS`) and parses the master `.txt`.

### Mutation path (the only way the system changes the host)
There is **no free-form command input** anywhere. All mutations go through an allowlist:
`modules/privileged_executor.py` holds a registry of `RegisteredAction`s, each with explicit `simulate` / `apply` / `validate` / `rollback` callables, risk level, category, and snapshot targets. The lifecycle per action is **simulate → snapshot → apply → validate → (timed) rollback**. Privileged routes in `app.py` are local-only (`require_local_request`) AND require an operator scope (`authorize_operator(scope)` via `modules/operator_auth.py`). The concrete guards live in `modules/{firewall,service,ssh,patch,fail2ban}_manager.py`, `resource_optimizer.py`, `change_executor.py`, `rollback_manager.py`.

### Optional out-of-process services
- `executor_socket_service.py` — runs `PrivilegedExecutor` behind a unix socket (`modules/executor_socket.py`). When `config/executor_socket.json` enables and requires it, `app.py`'s `dispatch_executor_request` routes apply/rollback there instead of in-process; if required-but-unavailable it fails closed. Prefer this for root-near execution.
- `executor_tick.py` — daemon loop that refreshes status and processes timed rollbacks / observation windows.
- `monitor_daemon.py` — the always-on **Sentinel daemon** (see below).
- `deploy/systemd/*.service` + `deploy/sudoers/doktrin-ai-minimal` are the production deployment artifacts.

### Autonomous Sentinel + self-learning baseline
The detect→assess→escalate→heal pipeline lives entirely inside `control_plane.snapshot()`, so it only runs when something *calls* it. Three pieces make it continuous and behavioral (full write-up: `docs/autonomous-sentinel.md`):
- `modules/behavioral_baseline.py` — persistent, explainable per-host "normal" (EWMA mean/variance + frequency of normal ports/processes) in `storage/behavioral_baseline.json`. **Anti-poisoning**: only learns when the caller passes `learn=True`; the control plane sets that only when `threat_level ∈ {LOW,MEDIUM}` and state is `observe_only`/`safe_mode`.
- `modules/threat_sentinel.py` — turns baseline deviations + host signals into `ThreatSignal`s (brute-force velocity, credential-compromise, backdoor port, connection surge, persistence-file change, miner-ish process). Read-only. `as_security_findings()` emits `SecurityFinding`-shaped dicts that `control_plane.snapshot()` appends to `security.findings`, so they reuse the existing `incident_orchestrator → action_planner → self_healing_tick` path with zero special-casing. `threat_score` feeds resonance and can auto-escalate the doctrine state.
- `monitor_daemon.py` — drives the full cycle on an **adaptive, resource-gentle interval** (tightens under threat, relaxes when calm; systemd unit also caps CPU). Only calls `self_healing_tick` when policy `self_healing_enabled` is true.
- Config `config/sentinel.json` (JSON, not real YAML — same loader pattern). **Fail-closed by default**: `auto_block_sources: false` and `self_healing_enabled: false` mean the daemon observes/learns/warns but mutates nothing until you opt in. `snapshot()` now holds a `threading.Lock` so the daemon and HTTP requests don't race on engine state. New status key: `status["sentinel"]`; routes `GET /api/sentinel`, `GET /api/baseline`.

### Trust / supply-chain layer
A largely self-contained cluster: `artifact_trust`, `signature_registry`, `sigstore_adapter`, `provenance_engine`, `intoto_adapter`, `sbom_manager`, `aibom_manager`, `advisory_intake`, `vex_manager`, `oscal_exporter`, `control_mapper`, `release_gate`. `release_builder` orchestrates building hygiene-scanned, secret-scanned, deterministic, attested release bundles into `exports/` gated by `config/release_profiles.yaml`. These paths are local-first and optional — missing external tools (cosign, etc.) degrade gracefully rather than hard-failing, **except** for required artifacts or release gates.

### Doctrine Brain
`modules/doctrine_brain.py` + `doctrine_memory.py` synthesize security, predictive risk, trust, release gates, and advisory state into a unified priority/blocking decision. Exposed at `GET /api/doctrine/brain`.

### Presentation / capability layer (v3 UI)
The dashboard (`templates/`, `static/js/app.js`, `static/css/enhancements.css`) reads the **real** `control_plane.snapshot()` contract — when adding fields, keep the snapshot authoritative and adapt the renderers rather than inventing client-side shapes. Four read-only/capability modules feed it, all dependency-free and fail-closed:
- `modules/health_score.py` — explainable 0–100 System Health score + predictive hints; wired additively as `status["health"]` and `GET /api/health/score`.
- `modules/hardening_orchestrator.py` — One-Click hardening = an ordered list of existing allowlisted `RegisteredAction`s; `simulate` is observe-only/local, `apply` routes through `privileged_executor.apply` so the `can_apply_change` gate + operator scope still apply (blocked in `observe_only` by design). `POST /api/harden/one-click`.
- `modules/autonomy_manager.py` — single surface for the autonomy switches (`self_healing_enabled` in `config/policies.json`; `enabled`/`auto_block_sources`/`daemon.self_healing` in `config/sentinel.json`), atomic writes + live reload of `policy_engine`/`threat_sentinel`. Operator-gated `POST /api/autonomy`.
- `modules/executive_report.py` — audit summary JSON (`/api/compliance/report`) + standalone print-to-PDF HTML (`/api/report/executive`); compliance coverage is an explicitly-labeled indicative self-assessment derived from hardening/artifacts/trust.

Frontend operator token is sent as `X-Operator-Token`/`Authorization: Bearer` (session-only) — matching `modules/operator_auth.py`. Tests: `tests/test_health_score.py`, `test_hardening.py`, `test_autonomy.py`, `test_executive_report.py`.

### Server mode / Fleet-HQ (central remote management)
Optional, OFF by default behind `DOKTRIN_SERVER_MODE=1`. Turns the app into a central HQ that remotely steers entitled customer devices:
- `modules/subscription_manager.py` — per-tenant 30-day trial → active → expired; entitlement gate; plan→device-cap (`storage/subscriptions.json`).
- `modules/enrollment_manager.py` — HMAC enrollment tokens (server secret `DOKTRIN_FLEET_SECRET`, else auto-persisted `storage/fleet_secret.key`), coupling-program/install-script generator, device enroll/list/revoke, signed heartbeats, and a **central command queue restricted to `ALLOWED_REMOTE_ACTIONS` (reversible only)**. Key invariant: the central only *enqueues*; the edge agent is a full DOKTRIN-AI that re-validates every command through its own `can_apply_change` gate — consent-based, revocable, end-to-end fail-closed (not a covert backdoor). `storage/enrollments.json`.
- `modules/capacity_planner.py` — deterministic server sizing (CPU/RAM/bandwidth-bound) + per-plan customer counts; tunable coefficients.
- Routes: local/operator-gated `GET /api/fleet/hq|capacity`, `POST /api/fleet/subscription/{trial,activate}|coupling|command|device/revoke`; network/server-mode `GET /api/fleet/agent/install`, `POST /api/fleet/{enroll,heartbeat,command/ack}` (return 503 when server mode off). UI: Fleet tab → Fleet-HQ. Tests: `tests/test_fleet_server.py`.

### Free / PRO licensing ("pay what you want")
A monetization tier layered on top of the open code (does not touch the doctrine
safety gate):
- `modules/licensing.py` — offline **Ed25519** license keys (`<payload_b64>.<sig_b64>`,
  payload `{name,email,edition,issued}`). App ships the public key (`PUBLIC_KEY_B64`)
  and verifies offline; publisher holds `config/license_signing_key.pem` (gitignored).
  CLI: `python -m modules.licensing keygen|issue|verify`.
- `modules/license_manager.py` — Free/PRO state in `config/license.json` (gitignored),
  `is_pro()`, `has_feature()`, and the `PRO_FEATURES` set. Routes `GET/POST/DELETE /api/license`.
- `app.py` `require_pro(feature)` — gates PRO endpoints (one-click harden *apply*,
  autonomy POST, executive/compliance/OSCAL, chat/assistant, Fleet-HQ) with **HTTP 402**
  + upgrade payload. Free stays useful: monitoring + manual control + simulate.
- `server/license_server.py` — PayPal IPN → verify → sign → email the key (automatic
  delivery; idempotent; always 200 to PayPal). Deploy: `server/README.md`.
- Frontend: header FREE/PRO badge, nav PRO tags, full-page `applyProGate`, 402→`showUpgrade`
  modal, Settings activation panel. Donation is the upgrade path. Tests: `tests/test_licensing.py`.
  Note: the code is public (PolyForm-NC), so the gate is honor-based by nature — keep it
  a clean upsell, not a hard DRM claim.

### Persistence
SQLite DBs and JSONL append logs in `storage/` (`evidence.db`, `provenance.db`, `telemetry.db`, `*.jsonl`) with schemas in `storage/*.sql`. `audit_log.jsonl` and `fleet_registry.json` are at repo root. `config/` holds JSON/YAML policy files; `governance/` holds the mandatory-artifact JSON records; `exports/` holds generated SBOM/OSCAL/attestation/release output; `.snapshots/` holds before-state captures (e.g. sshd_config).

## Conventions & guardrails to preserve

- **Fail-closed is the contract.** Default state is `observe_only`; new features must be feature-flag/config gated and degrade to observation when dependencies are absent. Do not introduce paths that mutate the host outside the `can_apply_change` gate + allowlisted `RegisteredAction` flow.
- **Privileged routes are local-only + operator-scoped.** Never expose them without `require_local_request` and `authorize_operator(scope)`.
- The README (German) is the most complete map of API routes and config files — consult it before adding endpoints.
- `requirements.txt` is intentionally minimal (flask, psutil, google-genai, python-dotenv, pytest). The trust/supply-chain code shells out to optional external tools rather than adding Python deps.
