# Trust Fabric

## Ziel

Die Trust Fabric erweitert die bestehende Control Plane um verifizierbare Artefakt- und Paketpruefung. Sie ersetzt keine bestehende Governance-Schicht, sondern haengt sich an dieselben lokalen Policy-, Approval- und Auditpfade.

## Bausteine

- `modules/artifact_trust.py`
  bewertet Artefakte gegen lokale Trust Policies und Trusted Identities
- `modules/signature_registry.py`
  fuehrt eine append-only Registry ueber Verifikationsresultate
- `modules/sigstore_adapter.py`
  optionaler Sigstore-/Cosign-Adapter mit Presence Detection und lokalem Bundle-Fallback
- `config/trust_policy.yaml`
  definiert required artifact types und erwartete Signer
- `config/trusted_identities.yaml`
  definiert lokal vertrauenswuerdige Identitaeten

## Entscheidungsmodell

- required artifacts ohne gueltige Verifikation werden fail-closed markiert
- optionale Artefakte duerfen unverified bleiben, werden aber sichtbar protokolliert
- Signer und Issuer werden gegen die lokale Trust Policy geprueft
- Signaturpruefungen sind erklaerbar und maschinenlesbar exportiert

## Grenzen

- keine harte Cloud-Pflicht
- fehlendes `cosign` oder fehlende Sigstore-Bundles fuehren nicht zu globalem Ausfall
- harte Blockade nur dort, wo Policies Verifikation explizit verlangen
