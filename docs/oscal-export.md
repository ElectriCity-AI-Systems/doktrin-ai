# OSCAL-Export

## Ziel

Die Suite baut kein vollwertiges GRC-System. Sie exportiert stattdessen vorhandene Governance-, Control- und Evidence-Daten in eine OSCAL-nahe, maschinenlesbare Struktur.

## Exportinhalt

- Control-Catalog-Fragment aus internen Mappings
- Component Record fuer die Ubuntu Control Plane
- Assessment Evidence aus Doctrine-State, Validation, Rollback und Monitoring

## Quellen

- `governance/compliance_mapping.json`
- `config/control_profiles/*.json`
- aktueller Snapshot aus `modules/control_plane.py`

## Grenzen

- absichtlich reduziert und lokal
- Fokus auf belegbare Exportartefakte, nicht auf komplettes Compliance-Management
