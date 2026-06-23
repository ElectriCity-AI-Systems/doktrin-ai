# Threat Model

## Primäre Risiken

- exponierte Verwaltungsoberfläche
- unkontrollierte Root-Kommandos
- Firewall-/SSH-Fehlkonfiguration mit Lockout
- blinde Paket-Upgrades
- nicht auditierte Service-Manipulation
- Konfigurationsdrift ohne Rollback

## Gegenmaßnahmen

- lokale Bindung und lokale Route-Gates
- Operator-Scopes
- keine freien Commands, nur Registry-Aktionen
- Dry-Run vor Apply
- Datei- und State-Snapshots
- Health-Validation nach jeder Mutation
- timed rollback für riskante Änderungen

## Restliche Risiken

- echte Root-Aktionen brauchen weiterhin saubere Host-Härtung
- Paket-Rollback bleibt best-effort
- Dateischreibpfade wie SSH/sysctl verlangen passende Rechte oder dedizierten Executor-Service
