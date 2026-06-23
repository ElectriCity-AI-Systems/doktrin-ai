# Runtime Security

## Quellen

- `Tetragon`, falls lokal vorhanden
- `Falco`, falls lokal vorhanden

## Ablauf

1. Presence Detection pruefen
2. Events lesen
3. auf ein gemeinsames Schema normalisieren
4. mit Security- und Anomaliepfaden korrelieren
5. nur Empfehlungen oder containment-nahe Vorschlaege ableiten

## Wichtige Regel

Runtime-Adapter erzwingen nichts. Wenn Quellen fehlen, bleibt die Suite funktionsfaehig und meldet nur den deaktivierten oder nicht verfuegbaren Zustand.
