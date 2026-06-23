# GPU Awareness

## Ziel

Die Suite soll AI-Hosts mit NVIDIA-GPUs besser verstehen, ohne blind in laufende Workloads einzugreifen.

## Quellen

- bevorzugt NVML
- optional DCGM fuer Zusatzsicht
- sauberer Fallback, wenn kein NVIDIA-Stack vorhanden ist

## Beobachtete Signale

- GPU-Utilization
- VRAM-Nutzung
- Temperatur
- Leistungsaufnahme
- Throttling-Indikatoren
- AI-nahe Prozessspitzen

## Schutzlogik

- konservativ
- warnen
- priorisieren
- evidenzbasiert empfehlen
- keine aggressiven Eingriffe ohne explizite Policy
