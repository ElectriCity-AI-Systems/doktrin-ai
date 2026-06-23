# Provenance Model

## Modell

Die lokale Provenance Engine bildet Artefakte und Lieferkettenstufen in SQLite ab:

- `artifact_id`
- `artifact_type`
- `artifact_digest`
- `source_revision`
- `build_input_digest`
- `builder_identity`
- `signer_identity`
- `doctrine_version`
- `policy_version`
- `approval_chain_ref`

Zusatzschritte werden als `provenance_steps` gespeichert. Der `IntotoAdapter` kann lokale in-toto-aehnliche Step-Records normalisieren, ohne eine harte Tool-Abhaengigkeit zu erzwingen.

## Abfragen

- Was hat dieses Artefakt erzeugt?
- Welche Doctrine-/Policy-Version galt?
- Welcher Builder und welcher Signer waren beteiligt?
- Welche zusaetzlichen Lieferkettenschritte wurden dokumentiert?

## Einsatz

SBOM-/AI-BOM-/OSCAL-Exporte sowie Policy-Pakete koennen Provenance-Records ablegen. Dadurch werden Release Gates und spaetere Nachweise auf dieselbe lokale Faktengrundlage gestellt.
