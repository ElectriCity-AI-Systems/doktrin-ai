# Release Attestations

## Zweck

Release-Bundles erhalten einen eigenen Provenance- und Attestation-Pfad.

## Artefakte

- `manifest.json`
- `provenance.json`
- `attestation.json`
- `release_gate.json`
- `status.json`

## Inhalte

- Builder-Identitaet
- Source-Revision, falls verfuegbar
- Manifest- und Archiv-Digests
- Doctrine-Version
- Policy-/Doctrine-Paket-Referenzen
- Build-Umgebung

## Verifikation

- `/api/release/provenance`
- `/api/release/attestation`
- `/api/release/verify`

Ein Release gilt nur als verifiziert, wenn Archiv, Manifest-Signatur und Attestation zusammen konsistent sind.
