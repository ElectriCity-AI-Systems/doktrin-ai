# Secret Hygiene

## Zweck

`modules/secret_guard.py` scannt Release-Inhalt auf Tokens, Credentials, Private Keys und sensitive Pfade.

## Erkannt werden unter anderem

- `.env`-Dateien
- `GEMINI_API_KEY`
- `DOKTRIN_OPERATOR_TOKEN`
- generische Token-/Secret-Muster
- Private-Key-Material
- absolute lokale Home-Pfade

## Verhalten

- `CRITICAL` Findings blockieren das Release fail-closed
- alle Findings werden als `secret_report.json` im Bundle abgelegt
- die UI zeigt die letzten Findings im `SECRET GUARD`-Panel
