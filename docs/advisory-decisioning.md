# Advisory Decisioning

## Prinzip

Nicht jede nackte CVE-Liste ist fuer den Host relevant. Die Advisory-Schicht bewertet lokale Relevanz gegen exportierte Komponenten.

## Bausteine

- `modules/advisory_intake.py`
  lokale Advisory-Intake-Schicht
- `modules/csaf_adapter.py`
  normalisiert CSAF-aehnliche Quellen
- `modules/vex_manager.py`
  bewertet `affected`, `not_affected`, `under_investigation`, `mitigated`

## Entscheidungslogik

- Advisory nennt betroffene Komponenten und diese sind im lokalen BOM vorhanden: `affected`
- Advisory nennt Komponenten, die lokal nicht vorhanden sind: `not_affected`
- Advisory ist lokal mitigiert markiert: `mitigated`
- Advisory ist unvollstaendig oder nicht klar zuordenbar: `under_investigation`

## Ziel

Erklaerbare Advisory-Relevanz statt alarmistischer CVE-Listen.
