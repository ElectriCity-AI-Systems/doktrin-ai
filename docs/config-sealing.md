# Config Sealing

## Ziel

Shipbare Beispielkonfiguration und lokale Betreibergeheimnisse bleiben strikt getrennt.

## Mechanik

- `config/templates/` enthaelt nur mitlieferbare Beispiele
- `modules/config_sealer.py` erzeugt Ziel-Templates fuer Operatoren
- lokale Secret-Overlays bleiben ausserhalb des Release-Bundles
- Seal-Metadaten koennen Umgebung und Overlay-Keys dokumentieren, ohne Werte offenzulegen
