# Policy Packages

## Zweck

Policy- und Doctrine-Pakete werden als versionierte, signierbare Artefakte behandelt. Import und Export laufen ueber dieselbe lokale Vertrauens- und Provenance-Schicht.

## Inhalte

- `package_name`
- `version`
- `payload`
- `digest`
- `signature`
- `signer_id`
- `compatibility`
- `metadata`

## Importpfad

- lokale Auth erforderlich
- kein freier Remote-Import
- Import ist weiter Doctrine-/Approval-gebunden
- Before-State wird als strukturierter Snapshot gesichert
- Release Gate entscheidet ueber Annahme oder Blockade

## Rollback

Der Paketimport aendert standardmaessig keine Live-Policy-Dateien blind. Zuerst wird ein auditierter, vertrauensgepruefter Staging-Import erzeugt. Damit bleibt der Pfad reversibel und nachvollziehbar.
