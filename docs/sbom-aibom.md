# SBOM und AI-BOM

## SBOM

`modules/sbom_manager.py` exportiert deterministische Software-BOMs fuer:

- Python-Abhaengigkeiten aus `requirements.txt`
- lokale Module
- erlaubte Services
- Policy-Konfigurationen je nach Profil

Profile:

- `minimal`
- `operations`
- `compliance`
- `sovereign`

## AI-BOM

`modules/aibom_manager.py` exportiert AI-bezogene Komponenten:

- Doctrine-Paket
- konfiguriertes Modell
- Policy Engine
- Telemetry- und Runtime-Quellen
- Governance-/Registereintraege

## Ziel

Die Exporte sind lokal, sortiert und deterministisch, damit Advisory-Matching, Compliance-Belege und Trust-Gates auf reproduzierbaren Komponentenlisten basieren.
