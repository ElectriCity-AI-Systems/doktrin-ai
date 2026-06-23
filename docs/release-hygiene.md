# Release Hygiene

## Zweck

`modules/bundle_sanitizer.py` verhindert, dass lokale Betriebsreste in Release-Bundles gelangen.

## Hart geblockt

- `.env`
- `.venv`
- `storage/*.db`
- `storage/*.jsonl`
- `logs/*`
- `.snapshots/*`
- `tmp/*`
- Crash-Dumps und lokale Runtime-Artefakte

## Entfernt

- `__pycache__`
- `*.pyc`
- `.pytest_cache`

## Ablauf

1. `ReleaseBuilder` sammelt nur whiteliste Pfade aus dem aktiven Release-Profil.
2. `BundleSanitizer` bewertet jeden Pfad gegen `config/sanitizer_rules.yaml`.
3. Blocker machen das Bundle nicht release-faehig.
4. Das Ergebnis wird als `hygiene_report.json` im Bundle gespeichert.
