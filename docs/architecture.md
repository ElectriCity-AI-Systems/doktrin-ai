# Architektur

## Leitbild

Die Suite ist keine Chat-App mit Zusatzfunktionen, sondern eine doctrine-governed Ubuntu Control Plane. Die vorhandene Flask-/Doctrine-/Policy-/Rollback-Architektur bleibt die einzige Fuehrungsstruktur. Neue Telemetry-, Evidence-, Runtime-, GPU-, Fleet-, Trust-Fabric- und Doctrine-Brain-Funktionen haengen sich an dieselbe Status- und Freigabelogik an.

## Schichten

- `app.py`
  lokale Flask-Control-Plane, lokale APIs, Operator-Auth, lokale-only Admin-Routen
- `doktrin_engine.py`
  Doctrine-State-Maschine, Resonanzmodell, harte Apply-Gates
- `modules/control_plane.py`
  zentraler Snapshot-Orchestrator fuer System, Security, Runtime, GPU, Predictive Risk, Evidence und Fleet
- `modules/telemetry_hub.py` + `modules/otel_bridge.py`
  Unified Telemetry Plane mit lokalem JSONL-/SQLite-Fallback und optionalem OTel-Export
- `modules/evidence_graph.py` + `modules/causality_engine.py`
  lokaler Evidence Graph fuer `finding -> incident -> action -> execution -> validation -> rollback`
- `modules/runtime_adapter.py`, `modules/tetragon_adapter.py`, `modules/falco_adapter.py`
  optionale Runtime-Security-Adapter mit Presence Detection und sauberem Fallback
- `modules/gpu_guard.py`, `modules/nvml_adapter.py`, `modules/dcgm_adapter.py`
  GPU-Health und AI-Workload-Awareness, konservativ und policy-gesteuert
- `modules/predictive_risk.py`, `modules/baseline_model.py`
  erklaerbare Trend- und Baseline-Abweichungslogik
- `modules/fleet_intelligence.py`, `modules/policy_federation.py`, `modules/landscape_bridge.py`
  souveraene Fleet-Lernvorbereitung, Policy-Paketlogik und optionale Landscape-Interop
- `modules/artifact_trust.py`, `modules/signature_registry.py`, `modules/sigstore_adapter.py`
  lokale Vertrauenspruefung, Signatur-Registry und optionale Sigstore-/Cosign-Integration
- `modules/provenance_engine.py`, `modules/intoto_adapter.py`
  nachpruefbare Provenance fuer `source -> build -> package -> sign -> deploy -> validate`
- `modules/sbom_manager.py`, `modules/aibom_manager.py`
  deterministische SBOM-/AI-BOM-Exporte fuer Betrieb, Compliance und souveraene Weitergabe
- `modules/advisory_intake.py`, `modules/csaf_adapter.py`, `modules/vex_manager.py`
  lokale Advisory-Normalisierung und komponentenbasierte Relevanzbewertung
- `modules/control_mapper.py`, `modules/oscal_exporter.py`
  OSCAL-nahe Exportpfade fuer Governance-, Validation- und Rollback-Belege
- `modules/release_gate.py`, `modules/policy_package_manager.py`
  harte Freigabegates und signierbare, versionierte Policy-/Doctrine-Pakete
- `modules/release_builder.py`, `modules/release_manifest.py`, `modules/distribution_profile.py`
  deterministische Release-Bundles fuer `dev`, `pilot`, `prod` und `sovereign`
- `modules/bundle_sanitizer.py`, `modules/secret_guard.py`
  Bundle-Hygiene und Secret-Leakage-Scans vor jedem Release
- `modules/reproducible_builds.py`
  reproduzierbare Archivierung, Driftvergleich und Build-Rezept-Erfassung
- `modules/release_provenance.py`, `modules/attestation_manager.py`
  Release-Provenance und Attestations fuer Bundle, Manifest und Build-Umgebung
- `modules/install_doctor.py`, `modules/release_validator.py`, `modules/config_sealer.py`
  Install-Preflight, Smoke-Validation, Konfig-Templates und Trennung von shipbarer Konfiguration zu lokalen Secrets
- `modules/doctrine_brain.py`, `modules/doctrine_memory.py`
  zentrale Doktrin-Synthese, Konfliktauflösung, Priorisierung und persistente Lernspur
- `modules/observation_window.py`
  Post-Change-Observation mit Health-Rechecks und Rollback-Ausloesung bei Regression
- `modules/executor_socket.py`
  optionaler Unix-Socket-Transport fuer den existierenden allowlist-basierten Executor
- Mutationspfad
  `modules/policy_engine.py`, `modules/privileged_executor.py`, `modules/change_executor.py`, `modules/rollback_manager.py`
- Aktive Manager
  `modules/firewall_manager.py`, `modules/fail2ban_manager.py`, `modules/ssh_guard.py`, `modules/patch_manager.py`, `modules/service_guard.py`, `modules/resource_optimizer.py`

## Datenfluss

1. `SystemObserver` liest Hostzustand.
2. `AnomalyDetector`, `SecurityGuard`, `RuntimeSecurityAdapter` und `GPUGuard` erzeugen Observability und Risk-Signale.
3. `PredictiveRiskEngine` bewertet Verlauf, Baseline-Abweichung und Rollback-Historie.
4. `IncidentOrchestrator` und `ActionPlanner` uebersetzen Signale in doctrine-konforme Vorschlaege.
5. `TelemetryHub` persistiert den korrelierten Zustand; `CausalityEngine` schreibt die Evidence-Kette.
6. `PrivilegedExecutor` simuliert oder appliziert nur registrierte Aktionen.
7. `ChangeExecutor` erzwingt Snapshot, Validation und Rollback.
8. `ObservationWindowManager` ueberwacht riskantere Aenderungen nach dem Apply weiter.
9. `ArtifactTrust`, `ProvenanceEngine`, `SBOMManager`, `AIBOMManager`, `VEXManager` und `OSCALExporter` erzeugen verifizierbare Nachweise.
10. `ReleaseBuilder` sammelt whiteliste Pfade, scannt Hygiene und Secrets, erstellt deterministische Archive, Manifest, Provenance und Attestation.
11. `ReleaseGate` und `PolicyPackageManager` blockieren nicht ausreichend attestierte Release- und Importpfade fail-closed.
12. `InstallDoctor` und `ReleaseValidator` pruefen Bundle, Zielsystem und Installationspfad vor dem eigentlichen Rollout.
13. `DoctrineBrain` priorisiert Schutz vor Optimierung, blockiert Konfliktdomaenen und annotiert die Action Queue.
14. `DoctrineMemory` merkt wiederkehrende Blocker und kognitive Modi, ohne eine Parallelgovernance aufzubauen.
15. optional kann derselbe Executor lokal ueber einen Unix-Socket entkoppelt betrieben werden.

## Architekturprinzipien

- kein Rewrite der bestehenden Control Plane
- local-first, self-hosted, Ubuntu-first
- neue Innovationsschichten optional, nie harte Pflicht
- kein freier Remote-Exec, keine freien Shell-Parameter
- jede Mutation bleibt an Policy, Approval, Snapshot, Validation und Rollback gebunden
- Trust-, Provenance- und Gate-Entscheidungen bleiben erklaerbar und maschinenlesbar
- die Doktrin bleibt das Gehirn der Suite: Schutz, Integritaet und Verifizierbarkeit gehen vor Wachstum und Bequemlichkeit
- bei Unsicherheit: blockieren, nicht raten
