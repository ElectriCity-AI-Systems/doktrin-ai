# Autonomous Sentinel & Self-Learning Baseline

Diese Schicht macht DOKTRIN-AI zu einem dauerhaft wachenden, selbstlernenden und
schonend agierenden Schutzsystem. Sie besteht aus drei Bausteinen, die sich
nahtlos in die bestehende fail-closed-, allowlist- und doctrine-gesteuerte
Architektur einfuegen.

## Bausteine

### 1. BehavioralBaseline (`modules/behavioral_baseline.py`)
Ein persistentes, erklaerbares Normalprofil des Hosts. Es lernt deterministisch
per EWMA (exponentiell gewichteter Mittelwert + Varianz) und Haeufigkeitslernen:

- Numerische Baender: CPU, RAM, Swap, aktive Verbindungen, Auth-Fehlversuchsrate, Prozessanzahl
- Kategoriale Muster: normale **oeffentliche Ports** und **Prozessnamen**

Persistenz: `storage/behavioral_baseline.json` (atomar geschrieben, gedrosselt).
Reife (`maturity`) waechst mit der Beobachtungszahl; bis `warmup_observations`
erreicht ist, gelten baseline-basierte Signale als „lernend" und eskalieren nicht.

**Poisoning-Schutz:** Gelernt wird ausschliesslich, wenn der Aufrufer `learn=True`
uebergibt. Die Control Plane setzt das nur, wenn `threat_level ∈ {LOW, MEDIUM}`
und der Doctrine-State `observe_only`/`safe_mode` ist — ein laufender Angriff kann
das Normalprofil also nicht verschieben.

Kein externes ML, keine zusaetzlichen Abhaengigkeiten. Bewusst erklaerbar statt
Blackbox, weil sicherheitsrelevante Entscheidungen begruendbar bleiben muessen.

### 2. ThreatSentinel (`modules/threat_sentinel.py`)
Wandelt Baseline-Abweichungen und Host-Signale in strukturierte Bedrohungssignale.
Rein lesend. Erkennungen:

| Kategorie | Erkennt | Empfehlung | Auto-Heilung |
|-----------|---------|------------|--------------|
| `brute_force` | Velocity fehlgeschlagener Logins (absolut + Baseline-Z) | `fail2ban.enable_sshd` (+ optional `firewall.block_source`) | ja (gegated) |
| `credential_compromise` | Erfolgreicher Login nach Fehlversuchsserie derselben Quelle | `containment.activate` | nein (Mensch) |
| `new_listening_port` | Oeffentlicher Port ausserhalb des gelernten Profils (Backdoor) | `firewall.apply_baseline` | nein |
| `connection_surge` | Verbindungsausschlag (C2/Exfiltration) | `containment.activate` | nein |
| `persistence_change` | Aenderung an cron/systemd/sudoers/authorized_keys/passwd | `containment.activate` | nein |
| `suspicious_process` | Neuer, unbekannter Hochlast-Prozess (z. B. Cryptominer) | — | nein |

Absolute Erkennungen (Brute-Force-Hardlimit, Compromise, Persistenz) sind immer
aktiv; statistische Erkennungen (neue Ports, Connection-Surge, Prozesse) greifen
erst, wenn die Baseline `warmed_up` ist.

Die Signale werden als **Security-Findings** in die Control Plane injiziert und
durchlaufen damit unveraendert den bestehenden Pfad
`Findings → IncidentOrchestrator → ActionPlanner → self_healing_tick`.

### 3. Sentinel-Daemon (`monitor_daemon.py`)
Der immer-laufende Hintergrundprozess. Bisher lief der Erkennungszyklus nur bei
HTTP-Zugriffen (Dashboard-Polling) oder ueber den reinen Timed-Rollback-Tick. Der
Daemon treibt den **vollstaendigen** Zyklus dauerhaft an.

**Adaptive, schonende Taktung** (Konfig `daemon` in `config/sentinel.json`):

- Ruhe → Intervall weitet sich sanft bis `max_interval` (weniger Last)
- erhoehter Druck (Resonanz/Threat HIGH) → `base_interval / 2`
- kritisch → `min_interval` (schnelle Reaktion)

Zusaetzlich systemd-seitig gedeckelt (`Nice=10`, `CPUWeight=20`, `CPUQuota=25%`).

Wenn — und nur wenn — Self-Healing policy-seitig aktiviert ist, ruft der Daemon
`self_healing_tick` auf, sodass sichere, reversible Abwehraktionen (fail2ban,
Quelle blockieren) automatisch im Doctrine-Rahmen wirken. Jede Aktion bleibt
allowlist-basiert, low-risk, mit Timed-Rollback.

## Fail-closed by default

Out of the box passiert **keine** automatische Mutation:

- `config/policies.json` → `self_healing_enabled: false`
- `config/sentinel.json` → `auto_block_sources: false`

In diesem Zustand beobachtet, lernt und warnt die Schicht nur: sie hebt die
Resonanz, eskaliert den Doctrine-State (safe_mode/containment) und erzeugt
Incident-Vorschlaege — aendert aber nichts am System.

## Aktivierung der autonomen Abwehr

1. Self-Healing freigeben: in `config/policies.json` `self_healing_enabled: true`.
2. Optional aggressive Quell-Sperre: in `config/sentinel.json` `auto_block_sources: true`.
3. Daemon starten:
   ```bash
   source .venv/bin/activate
   python monitor_daemon.py
   # oder als Dienst:
   sudo cp deploy/systemd/doktrin-ai-sentinel.service /etc/systemd/system/
   sudo systemctl enable --now doktrin-ai-sentinel
   ```

## APIs

- `GET /api/sentinel` — aktuelle Bedrohungslage, Signale, Baseline-Reife
- `GET /api/baseline` — gelerntes Normalprofil (Ports, Prozesse, Metriken, maturity)
- `GET /api/health` — enthaelt jetzt `sentinel_threat_level`, `sentinel_threat_score`, `baseline_maturity`

## Konfiguration (`config/sentinel.json`)

- `enabled`, `auto_block_sources`
- `thresholds`: Auth-Hardlimit/Z-Score, Compromise-Minimum, Connection-Surge, Block-Quelle-Minimum, High-Risk-Portliste
- `persistence_watch`: ueberwachte Persistenz-/Autostart-Pfade
- `learning`: `warmup_observations`, `alpha`, Flush-Verhalten
- `daemon`: `base/min/max_interval`, `self_healing`, `heartbeat_every`
