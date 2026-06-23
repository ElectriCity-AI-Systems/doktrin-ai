"""
VEX-MANAGER - Explainable advisory relevance evaluation against local components.
"""

from __future__ import annotations


class VEXManager:
    def evaluate(
        self,
        advisories: list[dict[str, object]],
        components: list[dict[str, object]],
    ) -> dict[str, object]:
        component_index = {
            str(component.get("name", "")).lower(): component
            for component in components
            if isinstance(component, dict) and str(component.get("name", "")).strip()
        }
        results = []
        for advisory in advisories:
            advisory_id = str(advisory.get("advisory_id", "advisory"))
            affected = [str(item).lower() for item in advisory.get("affected_components", []) if isinstance(item, str)]
            matches = [component_index[name] for name in affected if name in component_index]
            raw = advisory.get("raw", {})
            mitigated = bool(raw.get("mitigated", False)) if isinstance(raw, dict) else False
            if matches and mitigated:
                status = "mitigated"
                reason = "Komponente vorhanden, aber Advisory ist lokal mitigiert markiert."
            elif matches:
                status = "affected"
                reason = "Mindestens eine betroffene Komponente ist im lokalen BOM vorhanden."
            elif affected:
                status = "not_affected"
                reason = "Betroffene Komponenten sind im lokalen BOM nicht vorhanden."
            else:
                status = "under_investigation"
                reason = "Advisory enthaelt keine klaren Komponenten-Matches."
            results.append(
                {
                    "advisory_id": advisory_id,
                    "title": str(advisory.get("title", advisory_id)),
                    "severity": str(advisory.get("severity", "MEDIUM")),
                    "status": status,
                    "matched_components": [str(item.get("name", "")) for item in matches],
                    "reason": reason,
                }
            )
        counts: dict[str, int] = {}
        for item in results:
            counts[item["status"]] = counts.get(item["status"], 0) + 1
        return {"items": results, "counts": counts}
