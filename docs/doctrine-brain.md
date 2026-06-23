# Doctrine Brain

## Zweck

Die Doktrin ist das Gehirn der Suite. `modules/doctrine_brain.py` fasst deshalb nicht nur Regeln zusammen, sondern synthetisiert den gesamten aktuellen Betriebszustand zu einer priorisierten, erklaerbaren Doktrinentscheidung.

## Eingangssignale

- aktueller Doctrine-State und Resonanz
- Security- und Predictive-Risk-Scores
- Runtime- und GPU-Druck
- Trust-Status, Release-Gates und Advisory-Relevanz
- Governance-Artefaktvollstaendigkeit
- bestehende Action Queue

## Ergebnis

Das Doctrine Brain erzeugt:

- `cognitive_mode`
- `arbitration_mode`
- `recommended_state`
- `blocked_domains`
- `tensions`
- `intents`
- `summary` und `explanation`

## Wirkung

- Schutz- und Containment-Aktionen koennen hochpriorisiert werden
- Optimierung kann aktiv blockiert oder nachrangig werden
- Release-, Policy- und Doctrine-Importpfade koennen doktrinseitig gehalten werden
- die Action Queue wird mit `doctrine_brain_decision`, `doctrine_domain` und angepasster Priorisierung annotiert

## Doctrine Memory

`modules/doctrine_memory.py` speichert wiederkehrende Verdicts und Blocker lokal in einer append-only JSONL-Datei. Dadurch wird sichtbar:

- welche Domaenen wiederholt blockiert werden
- welche kognitiven Modi haeufig auftreten
- ob die Suite sich stabilisiert oder in denselben Konflikten kreist

## Grenzen

- keine freie Autonomie
- keine zweite Governance-Schicht
- keine Zustandsmutation ohne die bestehenden Policy-/Approval-/Rollback-Gates
