# Operator Runbook

## Standardablauf

1. `GET /api/status` oder UI prüfen.
2. `GET /api/actions` lesen.
3. gewünschte Maßnahme zuerst simulieren.
4. Auswirkungen und Rollback prüfen.
5. Operator-Token nur lokal verwenden.
6. Maßnahme gezielt anwenden.
7. Validation und Audit prüfen.
8. Bei komplexen Vorschlägen `GET /api/evidence/why/<action_id>` lesen.

## Typische Maßnahmen

- Firewall-Basislinie: `firewall.apply_baseline`
- Source-Block: `firewall.block_source`
- Fail2ban für SSH: `fail2ban.enable_sshd`
- SSH-Härtung: `ssh.apply_baseline`
- Security-Updates: `patch.apply_security_updates`
- Allowlist-Service restart: `service.restart_allowed`
- Swappiness-Tuning: `resource.tune_swappiness`

## Neue Beobachtungspfade

- Telemetry: `GET /api/telemetry/summary`, `GET /api/telemetry/stream`
- Runtime: `GET /api/runtime/events`
- GPU: `GET /api/gpu/status`
- Predictive Risk: `GET /api/predictive-risk`
- Fleet Intelligence: `GET /api/fleet/intelligence`
- Observation Windows: in `GET /api/status` und `GET /api/executor/health`
- Socket-Executor: `GET /api/executor/socket`
- Fleet-Paket: `GET /api/fleet/package/export`, `POST /api/fleet/package/verify`

## Breakglass

Breakglass ist nur fuer bewusst risikoreiche Downgrades oder Notlagen gedacht. Vor Breakglass:

- Snapshot prüfen
- Rollback-Pfad definieren
- Resonanz und Security-Posture lesen
- Aktion dokumentieren

## Runtime- und GPU-Befunde

- Runtime-Events zuerst korrelieren, nicht reflexhaft containen.
- GPU-Befunde zunaechst als Workload- und Thermikindikatoren lesen.
- Predictive Risk ist ein Guardrail, kein autonomer Ersatz fuer Operator-Entscheidungen.

## Post-Change Observation

- bestimmte Medium-Risk-Aktionen werden nach dem Apply weiter beobachtet
- bei Health-Regress wird der vorhandene Rollback-Pfad genutzt
- bei stabilem Verlauf werden passende Timed Rollbacks aufgehoben
