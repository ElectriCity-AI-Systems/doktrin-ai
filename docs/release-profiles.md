# Release Profiles

## Verfuegbare Profile

- `dev`
  schnellster Engineering-Pfad, Signatur- und Attestation-Luecken werden als Warnung gefuehrt
- `pilot`
  fuer erste kontrollierte Auslieferungen mit verifizierten Policy-/Doctrine-Paketen
- `prod`
  volles Gate mit Signatur, Attestation, Provenance, Reproduzierbarkeit und Install-Doctor
- `sovereign`
  wie `prod`, aber fuer souveraene/offline-orientierte Distribution

## Quelle

Die Profile liegen in `config/release_profiles.yaml`.

## Gesteuert wird unter anderem

- Include-/Exclude-Pfade
- Docs-Minimum
- Test-Mitlieferung
- Gate-Profil
- Pflicht zu signierten Paketen
