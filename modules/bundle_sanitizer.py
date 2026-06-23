"""
BUNDLE-SANITIZER - Preflight hygiene scan for release bundles.
"""

from __future__ import annotations

import fnmatch
import json
from pathlib import Path


CONFIG_PATH = Path(__file__).parent.parent / "config" / "sanitizer_rules.yaml"


class BundleSanitizer:
    def __init__(self, config_path: Path | None = None):
        self.config_path = config_path or CONFIG_PATH
        self._config: dict[str, object] = {}
        self.reload()

    def reload(self) -> dict[str, object]:
        try:
            self._config = json.loads(self.config_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            self._config = {}
        return self.summary([])

    def scan(self, relative_paths: list[str]) -> dict[str, object]:
        findings: list[dict[str, object]] = []
        kept: list[str] = []
        removed: list[str] = []
        blocked: list[str] = []
        rules = self._rules()
        for relative_path in sorted({self._normalize(path) for path in relative_paths if str(path).strip()}):
            decision = None
            for rule in rules:
                if any(fnmatch.fnmatch(relative_path, pattern) for pattern in rule.get("patterns", [])):
                    decision = rule
                    break
            if decision is None:
                kept.append(relative_path)
                continue
            finding = {
                "path": relative_path,
                "severity": decision.get("severity", "LOW"),
                "action": decision.get("action", "remove"),
                "reason": decision.get("reason", "Sanitizer-Regel ausgelöst."),
            }
            findings.append(finding)
            if decision.get("action") == "block":
                blocked.append(relative_path)
            else:
                removed.append(relative_path)
        kept.extend(path for path in sorted({self._normalize(path) for path in relative_paths if str(path).strip()}) if path not in removed and path not in blocked)
        kept = sorted(set(kept))
        critical = [item for item in findings if item["action"] == "block" or item["severity"] == "CRITICAL"]
        return {
            "passed": not blocked,
            "kept_paths": kept,
            "removed_paths": removed,
            "blocked_paths": blocked,
            "findings": findings,
            "critical_findings": critical,
            "summary": f"{len(findings)} Hygiene-Funde, {len(blocked)} blockierend, {len(removed)} entfernt.",
        }

    def summary(self, relative_paths: list[str]) -> dict[str, object]:
        report = self.scan(relative_paths)
        report["config_path"] = str(self.config_path)
        return report

    def _rules(self) -> list[dict[str, object]]:
        rules = self._config.get("rules", [])
        return [item for item in rules if isinstance(item, dict)]

    def _normalize(self, path: str) -> str:
        normalized = Path(path).as_posix()
        while normalized.startswith("./"):
            normalized = normalized[2:]
        return normalized
