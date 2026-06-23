# Reproducible Builds

## Ziel

Release-Artefakte sollen deterministisch und erklaerbar erneut erzeugt werden koennen.

## Umsetzung

- kanonische Dateireihenfolge
- normalisierte Timestamps ueber `SOURCE_DATE_EPOCH` oder `config/reproducibility.yaml`
- stabile Tar-Erzeugung ohne zufaellige Owner-/Group-Metadaten
- Build-Rezept mit Dependency-Manifest und Build-Umgebung im Release-Manifest

## Driftanalyse

`modules/reproducible_builds.py` vergleicht die letzten beiden Manifest-Dateien und liefert:

- `status`: `match`, `drift`, `insufficient_history`
- `reason`: maschinenlesbare Drift-Erklaerung
- `drift[]`: betroffene Pfade
