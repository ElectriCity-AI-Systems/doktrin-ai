# Release Gates

## Zweck

`modules/release_gate.py` erzwingt harte, erklaerbare Mindestbedingungen fuer Release-, Deploy- und Paket-Importpfade.

## Profile

- `dev`
  Hygiene, Secret-Scan, SBOM/AI-BOM, Docs-Minimum, Install-Doctor, Smoke-Tests und Rollback muessen passen. Signatur, Attestation und Signed Packages bleiben Warnungen.
- `pilot`
  wie `dev`, aber mit verpflichtender Provenance und verifizierten Policy-/Doctrine-Paketen.
- `prod`
  alle Release-Nachweise sind verpflichtend: Signatur, Signed Packages, Provenance, Attestation, Reproduzierbarkeit, Docs-Minimum, Install-Doctor und Smoke-Tests.
- `sovereign`
  gleich streng wie `prod`, aber fuer souveraene Pakete und Offline-/Mirror-Pfade gedacht.

## Gate-Checks

- `tests_passed`
- `hygiene_scan_passed`
- `secret_scan_passed`
- `reproducibility_check_passed`
- `signed_policy_package_present`
- `signed_doctrine_package_present`
- `provenance_present`
- `attestation_present`
- `signature_valid`
- `sbom_export_succeeded`
- `aibom_export_succeeded`
- `docs_minimum_present`
- `install_doctor_passed`
- `smoke_tests_passed`
- `required_approvals_present`
- `policy_compatibility_passed`
- `rollback_plan_available`
- `rollback_bundle_present`

## Verhalten

- bei `emergency_freeze` blockiert der Gate-Pfad immer
- bei fehlenden required checks wird fail-closed abgelehnt
- jede Gate-Entscheidung ist maschinenlesbar mit `checks[]`, `blocking_reasons[]`, `warnings[]` und `reason`
- `modules/release_builder.py` schreibt die letzte Gate-Entscheidung als `release_gate.json` ins Bundle-Verzeichnis
- `/api/release-gate/status` liefert denselben Status ueber die bestehende Control Plane
