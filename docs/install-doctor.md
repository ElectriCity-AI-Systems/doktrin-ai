# Install Doctor

## Zweck

`modules/install_doctor.py` prueft Zielsysteme und Release-Bundles vor Installation oder Upgrade.

## Checks

- Python-Version
- `pip` und `venv`
- Schreibrechte und freier Speicher
- Config-Templates
- optionale Executor-, GPU- und Runtime-Tools
- Release-Manifest
- Release-Archiv
- Provenance
- Attestation
- Manifest-Signatur

## Ausgabe

- `pass`
- `warn`
- `block`

Die API liefert den Report ueber `/api/install/doctor`.
