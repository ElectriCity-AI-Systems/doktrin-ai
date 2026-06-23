# OpenTelemetry Integration

## Prinzip

Die OTel-Anbindung ist optional. Die lokale Persistenz in JSONL und SQLite bleibt die Primaerquelle.

## Dateien

- Konfiguration: `config/otel.yaml`
- Lokaler Stream: `storage/telemetry.jsonl`
- Lokale Datenbank: `storage/telemetry.db`

## Verhalten

- bei deaktivierter oder unvollstaendiger Konfiguration: kein Hard-Failure
- bei Exportfehlern: lokale Telemetrie bleibt erhalten
- Export ist read-mostly und nicht Teil des Mutationspfads
