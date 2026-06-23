# Recovery

## Sofortmaßnahmen

- `POST /api/containment/activate`
- wenn nötig State auf `rollback_mode` oder `emergency_freeze`
- letzte Ausführungen und Audit-Log prüfen

## Rollback-Pfade

- Dateibasierte Änderungen: Restore aus `.snapshots`
- Firewall: Snapshot-Dateien wiederherstellen und UFW reload
- SSH: Drop-in aus Snapshot zurück und `sshd -t` prüfen
- Service: vorigen Start-/Stop-Zustand wiederherstellen
- timed rollback: wird über Executor-Tick oder Statuspfad verarbeitet

## Prüfpunkte nach Recovery

- `GET /api/executor/health`
- `GET /api/status`
- Audit-Log auf Rollback-Eintrag prüfen
- SSH-/UFW-/Service-Validation lesen
