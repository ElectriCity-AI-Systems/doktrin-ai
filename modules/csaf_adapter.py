"""
CSAF-ADAPTER - Normalizes local CSAF-like advisories into the internal schema.
"""

from __future__ import annotations


class CSAFAdapter:
    def normalize(self, payload: dict[str, object]) -> list[dict[str, object]]:
        vulnerabilities = payload.get("vulnerabilities", [])
        if not isinstance(vulnerabilities, list):
            return []
        advisories: list[dict[str, object]] = []
        for vuln in vulnerabilities:
            if not isinstance(vuln, dict):
                continue
            product_status = vuln.get("product_status", {})
            affected = []
            if isinstance(product_status, dict):
                for key in ("known_affected", "fixed", "under_investigation"):
                    values = product_status.get(key, [])
                    if isinstance(values, list):
                        affected.extend(str(item) for item in values)
            advisories.append(
                {
                    "advisory_id": str(vuln.get("cve") or vuln.get("id") or "advisory"),
                    "title": str(vuln.get("title") or payload.get("document", {}).get("title") if isinstance(payload.get("document"), dict) else vuln.get("id", "Advisory")),
                    "severity": str(vuln.get("scores", [{}])[0].get("cvss_v3", {}).get("baseSeverity", vuln.get("severity", "MEDIUM"))) if isinstance(vuln.get("scores"), list) else str(vuln.get("severity", "MEDIUM")),
                    "affected_components": sorted(set(affected or [str(item) for item in vuln.get("products", []) if isinstance(item, str)])),
                    "summary": str(vuln.get("notes", [{}])[0].get("text", "")) if isinstance(vuln.get("notes"), list) and vuln.get("notes") else "",
                    "raw": vuln,
                }
            )
        return advisories
