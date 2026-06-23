# Policies

## Dateien

- `config/policies.json`: Doctrine-State-Regeln, Action-Allowlist, Wartungsfenster
- `config/network_baseline.json`: Management-/Public-Port-Basislinie
- `config/service_allowlist.json`: steuerbare Services
- `config/ssh_policy.json`: erlaubte SSH-Härtungsparameter
- `config/update_policy.json`: Update- und Reboot-Regeln
- `config/otel.yaml`: Feature-Flags und optionaler Collector-Export
- `config/runtime_sources.yaml`: Runtime-Adapter, Logpfade und Presence Detection
- `config/gpu_policy.yaml`: GPU-Schwellenwerte und konservative Schutzflags
- `config/fleet_policy.yaml`: anonymisierte Lern-/Federationsregeln
- `config/landscape_bridge.yaml`: optionale Landscape-Interop
- `config/observation_policy.json`: Post-Change-Observation und Stabilitaetsfenster
- `config/executor_socket.json`: lokaler Unix-Socket-Executor und Fallback-Regeln

## Grundregeln

- unbekannte Aktion => abgelehnt
- unbekannter State => abgelehnt
- `observe_only` => nur Simulation, keine Mutation
- `safe_mode` => nur Low-Risk containment-nahe Aktionen
- `containment_mode` => nur containment/rollback
- `self_healing_active` => nur Low/Medium ohne Human-Approval und nur wenn policy-seitig freigegeben
- `emergency_freeze` => nur Rollback

## Wartungsfenster

Patch-Aktionen koennen an Wartungsfenster gekoppelt werden. Standard ist ein Wochenendfenster. Fuer produktiven Betrieb muss das Fenster an echte Betriebszeiten angepasst werden.

## Feature Flags

- Telemetry, Runtime, GPU, Fleet Intelligence und Landscape Bridge sind optional.
- Observation Windows und Socket-Executor sind ebenfalls optional und standardmaessig defensiv.
- Fehlende Binaries, Module oder Logpfade duerfen nie zu einem Hard-Failure der Control Plane fuehren.
- Self-healing bleibt auch mit neuen Innovationsschichten explizit beschraenkt.
