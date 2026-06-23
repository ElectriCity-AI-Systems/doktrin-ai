# Evidence Graph

## Zweck

Der Evidence Graph verknuepft lokale Beobachtungen mit Vorschlaegen und Ausfuehrungen. Ziel ist, dass jede Massnahme erklaerbar bleibt.

## Kette

- `finding`
- `incident`
- `action`
- `simulation`
- `execution`
- `validation`
- `rollback`

## Speicher

- SQLite-Datenbank: `storage/evidence.db`
- Schema: `storage/evidence_schema.sql`

## API

- `GET /api/evidence/<entity_id>`
- `GET /api/evidence/why/<action_id>`

## Designregeln

- nur lokale Speicherung
- keine Blackbox-Herkunft fuer Vorschlaege
- jede verknuepfte Aktion muss auf mindestens eine beobachtete Quelle zurueckgefuehrt werden koennen
