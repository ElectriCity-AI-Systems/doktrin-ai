# DOKTRIN-AI

> **Doctrine-governed, fail-closed cybersecurity & system-health control plane for Linux.**
> Free for noncommercial use ("pay what you want") · Commercial & Fleet-HQ via paid license.

[![License: PolyForm-NC-1.0.0](https://img.shields.io/badge/license-PolyForm--NC--1.0.0-blue.svg)](LICENSE)
[![Commercial license](https://img.shields.io/badge/commercial-Doktrin%20AI%20License-orange.svg)](LICENSING.md)
[![CI](https://github.com/<your-org>/doktrin-ai/actions/workflows/ci.yml/badge.svg)](.github/workflows/ci.yml)
[![Donate](https://img.shields.io/badge/Donate-PayPal-0070ba.svg)](https://www.paypal.com/donate/?hosted_button_id=M5YN7K6JRF72L)

DOKTRIN-AI protects the host it runs on and keeps it healthy — autonomously, but
fail-closed and under operator control. It never accepts free-form commands;
every change is simulated, snapshotted, applied through an allowlist, validated,
and time-rollback-protected. An always-on Sentinel learns a behavioral baseline
and detects attacks (brute-force, credential compromise, backdoor ports, C2/exfil,
persistence, miners). Optional Fleet-HQ mode steers many devices from a central HQ.

## Quick start

```bash
git clone https://github.com/<your-org>/doktrin-ai.git
cd doktrin-ai
./install.sh                 # creates .venv, installs deps, writes templates
source .venv/bin/activate
cp .env.example .env         # set a strong DOKTRIN_OPERATOR_TOKEN
python app.py                # -> http://127.0.0.1:5000
```

Run the tests: `python3 -m unittest discover -s tests -v`

## License & pricing (read before using)

DOKTRIN-AI is **dual-licensed** — see [`LICENSING.md`](LICENSING.md), [`LICENSE`](LICENSE), [`NOTICE`](NOTICE).

| Use case | Allowed in public release | License |
| --- | --- | --- |
| Personal, research, education, non-profit, government, evaluation | ✅ free | PolyForm Noncommercial 1.0.0 |
| Any commercial / for-profit use (incl. internal IT, OEM, paid hosting) | ❌ | **Doktrin AI Commercial License** (paid) |
| Fleet-HQ central management of multiple devices (B2B) | ❌ | **Fleet-HQ paid tier** |
| Reuse of doctrine text, safety model, architecture, or brand | ❌ | All Rights Reserved — written permission |

"Pay what you want": noncommercial use is free; voluntary support is appreciated
and funds development — **[❤ Donate via PayPal](https://www.paypal.com/donate/?hosted_button_id=M5YN7K6JRF72L)**.
Commercial/Fleet-HQ licensing: **pierrestephan57@gmail.com**.

### Free vs PRO (in-app tier)

The app ships a **Free** edition and a **PRO** upgrade unlocked via the
pay-what-you-want donation. After donating you automatically receive a license
key by email (see `server/`), then paste it in **Settings → DOKTRIN-AI PRO**.

| Free | PRO (upgrade) |
| --- | --- |
| Overview, Security & Threat view, System Health, manual Actions (+simulate), Sentinel status, Trust, Releases, capacity calculator | Autonomy cockpit (auto-defense), One-Click Hardening (apply), Executive/Compliance reports + OSCAL export, AI Assistant, Fleet-HQ |

Licensing is **offline Ed25519** (`modules/licensing.py`): the app ships the public
key and verifies keys locally — no license server needed at runtime. Publisher side:

```bash
python -m modules.licensing keygen                                  # one-time keypair
python -m modules.licensing issue --name "Jane" --email jane@x.com  # mint a PRO key
```

Automatic delivery on each PayPal donation is handled by `server/license_server.py`
(PayPal IPN → sign → email). See [`server/README.md`](server/README.md).

---

DOKTRIN-AI ist eine doctrine-governed, telemetry-native, evidence-driven Ubuntu Control Plane. Die bestehende Flask-/Doctrine-/Policy-/Rollback-Architektur bleibt erhalten; erweitert wurden eine Unified Telemetry Plane, Runtime-Security-Adapter, ein lokaler Evidence Graph, GPU-Awareness, Fleet-Intelligence, eine erklaerbare Predictive-Risk-Schicht, eine verifizierbare Trust-Fabric mit Supply-Chain-Attestation, eine explizite Doctrine-Brain-Schicht und jetzt eine release-grade Distributionsebene mit Hygiene-, Reproducibility-, Install-Doctor- und Attestation-Pfaden. Die Doktrin ist damit nicht nur Regelwerk, sondern das zentrale Gehirn der Suite fuer Priorisierung, Konfliktaufloesung, Release-Haertung und defensive Zustandsfuehrung.

## Betriebsprinzip

- Startet weiter fail-closed in `observe_only`
- keine freie Kommandoeingabe ueber API oder UI
- aktive Mutationen nur lokal, allowlist-basiert, mit Simulation, Snapshot, Validation und Rollback
- neue Innovationsschichten sind optional und feature-flag-basiert
- fehlende Runtime-, GPU-, Landscape- oder OTel-Komponenten degradieren sauber auf Beobachtung
- Trust-, Sigstore- und in-toto-Pfade bleiben local-first und optional; fehlende Tools fuehren nicht zu Hard-Failures ausser bei required artifacts oder Release-Gates
- das Doctrine Brain synthestisiert Security, Predictive Risk, Trust, Release Gates und Advisory-Lage zu einer einheitlichen Prioritaets- und Blockierlogik
- Release-Bundles werden nur aus whitelisten Pfaden gebaut, vorab hygienisch und auf Secrets gescannt, deterministisch archiviert, attestiert und ueber profile-spezifische Gates bewertet
- ein dauerhaft laufender Sentinel-Daemon ueberwacht das System im Hintergrund, lernt ein erklaerbares Normalprofil (BehavioralBaseline) und erkennt Cyberangriffe (Brute-Force, Credential-Compromise, Backdoor-Ports, C2/Exfil, Persistenz, Miner) als Abweichung davon — schonend durch adaptive Taktung, fail-closed durch policy-gegatete Auto-Abwehr

## Kernmodule

- Control Plane: `app.py`, `doktrin_engine.py`, `modules/control_plane.py`
- Mutationspfad: `modules/policy_engine.py`, `modules/privileged_executor.py`, `modules/change_executor.py`, `modules/rollback_manager.py`
- Telemetry/Evidence: `modules/telemetry_hub.py`, `modules/otel_bridge.py`, `modules/evidence_graph.py`, `modules/causality_engine.py`
- Runtime/GPU: `modules/runtime_adapter.py`, `modules/tetragon_adapter.py`, `modules/falco_adapter.py`, `modules/gpu_guard.py`, `modules/nvml_adapter.py`, `modules/dcgm_adapter.py`
- Fleet/Predictive: `modules/fleet_intelligence.py`, `modules/policy_federation.py`, `modules/landscape_bridge.py`, `modules/predictive_risk.py`, `modules/baseline_model.py`
- Trust/Provenance/Compliance: `modules/artifact_trust.py`, `modules/signature_registry.py`, `modules/sigstore_adapter.py`, `modules/provenance_engine.py`, `modules/intoto_adapter.py`, `modules/sbom_manager.py`, `modules/aibom_manager.py`, `modules/advisory_intake.py`, `modules/vex_manager.py`, `modules/oscal_exporter.py`, `modules/control_mapper.py`, `modules/release_gate.py`, `modules/policy_package_manager.py`
- Release/Distribution: `modules/release_builder.py`, `modules/release_manifest.py`, `modules/distribution_profile.py`, `modules/bundle_sanitizer.py`, `modules/secret_guard.py`, `modules/reproducible_builds.py`, `modules/release_provenance.py`, `modules/attestation_manager.py`, `modules/install_doctor.py`, `modules/release_validator.py`, `modules/config_sealer.py`
- Doctrine Brain: `modules/doctrine_brain.py`, `modules/doctrine_memory.py`
- Autonomous Sentinel: `modules/behavioral_baseline.py`, `modules/threat_sentinel.py`, `monitor_daemon.py` (siehe [docs/autonomous-sentinel.md](docs/autonomous-sentinel.md))

## Start

```bash
source .venv/bin/activate
python app.py
```

Browser: `http://127.0.0.1:5000` (siehe auch **Quick start** oben).

## Relevante APIs

- Status und Planung: `GET /api/status`, `GET /api/actions`, `GET /api/incidents`
- Executor: `POST /api/actions/simulate/<action_id>`, `POST /api/actions/apply/<action_id>`, `POST /api/actions/rollback/<action_id>`, `GET /api/executor/health`
- Telemetry und Evidence: `GET /api/telemetry/summary`, `GET /api/telemetry/stream`, `GET /api/evidence/<entity_id>`, `GET /api/evidence/why/<action_id>`
- Runtime/GPU/Predictive: `GET /api/runtime/events`, `GET /api/gpu/status`, `GET /api/predictive-risk`
- Sentinel/Baseline: `GET /api/sentinel`, `GET /api/baseline` (lokal-only)
- Fleet/Interop: `GET /api/fleet`, `GET /api/fleet/intelligence`
- Produktionshärtung: `GET /api/executor/socket`, `GET /api/fleet/package/export`, `POST /api/fleet/package/verify`
- Trust/Attestation: `GET /api/trust/status`, `GET /api/trust/artifacts`, `POST /api/trust/verify`, `GET /api/provenance/<artifact_id>`
- SBOM/Compliance: `GET /api/sbom/export`, `GET /api/aibom/export`, `GET /api/advisories`, `GET /api/advisories/relevance`, `GET /api/compliance/oscal/export`, `GET /api/release-gate/status`
- Release/Distribution: `GET /api/release/status`, `GET /api/release/manifest`, `POST /api/release/build`, `POST /api/release/verify`, `GET /api/release/hygiene`, `GET /api/release/provenance`, `GET /api/release/attestation`, `GET /api/install/doctor`, `GET /api/packages/policy/status`, `GET /api/packages/doctrine/status`, `GET /api/reproducibility/status`
- Pakete: `POST /api/policy-package/import`, `GET /api/policy-package/list`
- Doctrine Brain: `GET /api/doctrine/brain`, `GET /api/doctrine/memory`
- Admin read-only reloads: `POST /api/otel/reload`, `POST /api/runtime/rescan`
- System Health: `GET /api/health/score` (erklaerbarer 0-100-Health-Score + praediktive Hinweise; auch in `GET /api/status` unter `health`)
- One-Click-Haertung: `GET /api/harden/profiles`, `POST /api/harden/one-click` (Body `{profile, mode: "simulate"|"apply", confirm}`; Simulation lokal, Anwenden operator-gegated, fail-closed durch das Doktrin-Gate)
- Autonomie-Cockpit: `GET /api/autonomy`, `POST /api/autonomy` (Schalter `sentinel_enabled`, `self_healing_enabled`, `auto_block_sources`; operator-gegated, atomare Writes nach `config/policies.json` + `config/sentinel.json`); `GET/POST /api/sentinel/config`
- Reporting: `GET /api/compliance/report` (Executive-Summary JSON), `GET /api/report/executive` (druckbarer HTML-/PDF-Lagebericht), `GET /api/offers` (B2C/B2B-Katalog)

Privilegierte Routen bleiben lokal-only und brauchen Operator-Auth.

## Bedienoberflaeche (v3)

Das Dashboard (`templates/`, `static/js/app.js`, `static/css/enhancements.css`) ist vollstaendig an den realen `control_plane.snapshot()`-Vertrag angebunden. Neu:

- **System Health** mit erklaerbarem Score, Health-Treibern und praediktiven Warnungen (`modules/health_score.py`)
- **Autonomie-Cockpit**: sichere, kontrollierte Stufen (Erkennen & Warnen → Gefuehrte Autonomie → Aktive Verteidigung) mit Live-Schaltern (`modules/autonomy_manager.py`)
- **One-Click-Haertung** als Wizard (Simulieren → Pruefen → Anwenden) ueber bestehende, reversible Executor-Aktionen (`modules/hardening_orchestrator.py`)
- **Executive Report** (audit-fertig, Print-to-PDF) und Compliance-Abdeckung (`modules/executive_report.py`)
- **Plaene & Preise** (B2C/B2B-Katalog), **Befehlspalette** (Strg/Cmd+K), Bedrohungs-Eskalations-Toasts, vollstaendige DE/EN-Lokalisierung, A11y- und Reduced-Motion-Politur

Operator-Token wird clientseitig nur in der Browser-Sitzung gehalten und als `X-Operator-Token`/`Authorization: Bearer` gesendet. Ohne Token bleiben alle mutierenden Aktionen fail-closed.

## Server-Modus & Fleet-HQ (zentrale Fernsteuerung)

DOKTRIN-AI kann als **Zentrale (HQ)** betrieben werden, die berechtigte Kundengeraete
fernsteuert. Modell (einwilligungsbasiert, fail-closed):

- **Abo/Testphase** (`modules/subscription_manager.py`): pro Mandant 30-Tage-Standard-Testphase → `active` (bezahlt) → `expired`. Das **Entitlement-Gate** gibt Kopplung nur frei, solange das Abo berechtigt ist. Geraete-Cap je Plan (standard 10, pro 25, fleet 50, enterprise 250).
- **Kopplungsprogramm** (`modules/enrollment_manager.py`): die Zentrale gibt einen einmaligen, HMAC-signierten Enrollment-Token + Installationsbefehl aus. Der Kunde fuehrt ihn auf seinem Geraet aus → das Geraet koppelt sich, laeuft mit **vollem Funktionsumfang** und meldet signierte Heartbeats.
- **Zentrale Steuerung**: das HQ reiht **nur reversible, allowlisted Aktionen** in die Geraete-Queue. Das Edge-Geraet ist selbst eine volle DOKTRIN-AI und **validiert jeden Befehl lokal erneut** durch sein `can_apply_change`-Gate → Ende-zu-Ende fail-closed (kein verdeckter Zugriff; Geraete sind sichtbar und per `revoke` widerrufbar).
- **Kapazitaetsplanung** (`modules/capacity_planner.py`): berechnet max. Geraete pro Server (CPU-/RAM-/Bandbreiten-Grenze) und Kunden je Abo. Referenz (Defaults, RAM-gebunden): Small 2vCPU/4GB ≈ **1.644**, Medium 4/8 ≈ **3.556**, Large 8/16 ≈ **7.379**, X-Large 16/32 ≈ **15.025** Geraete.

Aktivierung (netzfaehige Routen nur dann, sonst 503):
```bash
DOKTRIN_SERVER_MODE=1 DOKTRIN_OPERATOR_TOKEN=<token> DOKTRIN_FLEET_SECRET=<langer-zufallswert> \
  DOKTRIN_HOST=0.0.0.0 FLASK_PORT=5000 python app.py
```
- Lokale HQ-Verwaltung (operator-/local-gegated): `GET /api/fleet/hq`, `GET /api/fleet/capacity`, `POST /api/fleet/subscription/trial|activate`, `POST /api/fleet/coupling`, `POST /api/fleet/command`, `POST /api/fleet/device/revoke`
- Netzfaehige Geraete-Routen (Server-Modus, token-/HMAC-authentifiziert): `GET /api/fleet/agent/install`, `POST /api/fleet/enroll`, `POST /api/fleet/heartbeat`, `POST /api/fleet/command/ack`

Produktion: hinter TLS/Reverse-Proxy betreiben (idealerweise mTLS); `DOKTRIN_FLEET_SECRET` stabil setzen, damit Tokens Neustarts ueberstehen. UI: Tab **Fleet** → Fleet-HQ.

## Konfiguration

- Basisrichtlinien: [config/policies.json](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/config/policies.json)
- Netzwerk/Services/SSH/Updates: [config/network_baseline.json](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/config/network_baseline.json), [config/service_allowlist.json](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/config/service_allowlist.json), [config/ssh_policy.json](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/config/ssh_policy.json), [config/update_policy.json](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/config/update_policy.json)
- Telemetry/Runtime/GPU/Fleet/Landscape: [config/otel.yaml](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/config/otel.yaml), [config/runtime_sources.yaml](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/config/runtime_sources.yaml), [config/gpu_policy.yaml](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/config/gpu_policy.yaml), [config/fleet_policy.yaml](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/config/fleet_policy.yaml), [config/landscape_bridge.yaml](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/config/landscape_bridge.yaml)
- Produktionshärtung: [config/observation_policy.json](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/config/observation_policy.json), [config/executor_socket.json](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/config/executor_socket.json)
- Trust/Supply Chain/Compliance: [config/trust_policy.yaml](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/config/trust_policy.yaml), [config/trusted_identities.yaml](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/config/trusted_identities.yaml), [config/sigstore.yaml](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/config/sigstore.yaml), [config/sbom_policy.yaml](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/config/sbom_policy.yaml), [config/advisory_sources.yaml](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/config/advisory_sources.yaml), [config/release_gate.yaml](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/config/release_gate.yaml), [config/control_profiles/baseline.json](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/config/control_profiles/baseline.json)
- Distribution/Release-Hygiene: [config/release_profiles.yaml](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/config/release_profiles.yaml), [config/sanitizer_rules.yaml](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/config/sanitizer_rules.yaml), [config/secret_guard.yaml](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/config/secret_guard.yaml), [config/reproducibility.yaml](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/config/reproducibility.yaml), [config/templates/env.example](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/config/templates/env.example)
- Doctrine Brain: [config/doctrine_brain.yaml](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/config/doctrine_brain.yaml)
- Sentinel/Baseline: [config/sentinel.json](config/sentinel.json) (Schwellen, Persistenz-Watch, Lernrate, Daemon-Taktung; `auto_block_sources` default false)

## Tests

```bash
python3 -m unittest discover -s tests -v
```

`pytest` ist weiterhin in `requirements.txt` deklariert und kann spaeter zusaetzlich genutzt werden:

```bash
python3 -m pytest -q
```

## Hintergrunduebewachung (Sentinel-Daemon)

Dauerhafte Ueberwachung unabhaengig vom Dashboard, mit selbstlernendem Normalprofil
und adaptiver, ressourcenschonender Taktung:

```bash
source .venv/bin/activate
python monitor_daemon.py
```

Default fail-closed: ohne `self_healing_enabled: true` (in `config/policies.json`)
beobachtet, lernt und warnt der Daemon nur — er aendert nichts. Details und
Aktivierung der autonomen Abwehr: [docs/autonomous-sentinel.md](docs/autonomous-sentinel.md).

## Betrieb

- systemd: [deploy/systemd/doktrin-ai-web.service](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/deploy/systemd/doktrin-ai-web.service), [deploy/systemd/doktrin-ai-executor.service](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/deploy/systemd/doktrin-ai-executor.service), [deploy/systemd/doktrin-ai-sentinel.service](deploy/systemd/doktrin-ai-sentinel.service)
- sudoers-Minimum: [deploy/sudoers/doktrin-ai-minimal](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/deploy/sudoers/doktrin-ai-minimal)

## Weiterfuehrende Doku

- [docs/architecture.md](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/docs/architecture.md)
- [docs/policies.md](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/docs/policies.md)
- [docs/operator-runbook.md](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/docs/operator-runbook.md)
- [docs/evidence-graph.md](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/docs/evidence-graph.md)
- [docs/runtime-security.md](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/docs/runtime-security.md)
- [docs/gpu-awareness.md](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/docs/gpu-awareness.md)
- [docs/fleet-intelligence.md](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/docs/fleet-intelligence.md)
- [docs/otel-integration.md](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/docs/otel-integration.md)
- [docs/trust-fabric.md](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/docs/trust-fabric.md)
- [docs/provenance-model.md](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/docs/provenance-model.md)
- [docs/sbom-aibom.md](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/docs/sbom-aibom.md)
- [docs/advisory-decisioning.md](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/docs/advisory-decisioning.md)
- [docs/oscal-export.md](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/docs/oscal-export.md)
- [docs/release-gates.md](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/docs/release-gates.md)
- [docs/release-hygiene.md](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/docs/release-hygiene.md)
- [docs/secret-hygiene.md](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/docs/secret-hygiene.md)
- [docs/reproducible-builds.md](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/docs/reproducible-builds.md)
- [docs/release-attestations.md](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/docs/release-attestations.md)
- [docs/install-doctor.md](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/docs/install-doctor.md)
- [docs/install-upgrade-rollback.md](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/docs/install-upgrade-rollback.md)
- [docs/config-sealing.md](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/docs/config-sealing.md)
- [docs/release-profiles.md](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/docs/release-profiles.md)
- [docs/policy-packages.md](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/docs/policy-packages.md)
- [docs/doctrine-brain.md](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/docs/doctrine-brain.md)
- [docs/autonomous-sentinel.md](docs/autonomous-sentinel.md)
- [docs/threat-model.md](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/docs/threat-model.md)
- [docs/recovery.md](/home/pierrebobbystephan/Videos/FFFFFFFFFFFF-DOKTRIN-AI/doktrin_os_tool/docs/recovery.md)
