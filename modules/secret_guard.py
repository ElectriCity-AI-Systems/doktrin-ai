"""
SECRET-GUARD - Detects secrets and sensitive release leakage before distribution.
"""

from __future__ import annotations

import json
import math
import re
from pathlib import Path


CONFIG_PATH = Path(__file__).parent.parent / "config" / "secret_guard.yaml"


class SecretGuard:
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

    def scan_paths(self, root: Path, relative_paths: list[str]) -> dict[str, object]:
        findings: list[dict[str, object]] = []
        for relative_path in sorted({self._normalize(path) for path in relative_paths if str(path).strip()}):
            absolute_path = root / relative_path
            path_findings = self._scan_path(relative_path)
            findings.extend(path_findings)
            if not absolute_path.exists() or absolute_path.is_dir():
                continue
            findings.extend(self._scan_file(relative_path, absolute_path))
        blocked = [item for item in findings if item["severity"] == "CRITICAL"]
        return {
            "passed": not blocked,
            "findings": findings,
            "blocked_findings": blocked,
            "summary": f"{len(findings)} Secret-/Sensitive-Funde, {len(blocked)} blockierend.",
            "config_path": str(self.config_path),
        }

    def summary(self, relative_paths: list[str]) -> dict[str, object]:
        return {
            "config_path": str(self.config_path),
            "patterns": [str(item.get("name", "")) for item in self._patterns()],
            "path_patterns": [str(item.get("pattern", "")) for item in self._path_rules()],
            "example_scan_count": len(relative_paths),
        }

    def _scan_path(self, relative_path: str) -> list[dict[str, object]]:
        findings = []
        for rule in self._path_rules():
            pattern = str(rule.get("pattern", ""))
            if re.search(pattern, relative_path):
                findings.append(
                    {
                        "path": relative_path,
                        "severity": str(rule.get("severity", "HIGH")),
                        "kind": str(rule.get("name", "sensitive_path")),
                        "reason": str(rule.get("reason", "Sensitiver Pfad gefunden.")),
                    }
                )
        return findings

    def _scan_file(self, relative_path: str, path: Path) -> list[dict[str, object]]:
        findings: list[dict[str, object]] = []
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return findings

        if not text.strip():
            return findings

        for rule in self._patterns():
            pattern = str(rule.get("pattern", ""))
            if not pattern:
                continue
            match = re.search(pattern, text, flags=re.MULTILINE)
            if match:
                findings.append(
                    {
                        "path": relative_path,
                        "severity": str(rule.get("severity", "HIGH")),
                        "kind": str(rule.get("name", "secret_pattern")),
                        "reason": str(rule.get("reason", "Secret Pattern gefunden.")),
                        "preview": self._redact(match.group(0)),
                    }
                )
        for token in re.findall(r"[A-Za-z0-9_\-]{24,}", text):
            if self._entropy(token) >= float(self._config.get("entropy_threshold", 4.0) or 4.0):
                findings.append(
                    {
                        "path": relative_path,
                        "severity": "MEDIUM",
                        "kind": "high_entropy_token",
                        "reason": "Potentiell sensitiver High-Entropy-String erkannt.",
                        "preview": self._redact(token),
                    }
                )
                break
        return findings

    def _patterns(self) -> list[dict[str, object]]:
        values = self._config.get("content_patterns", [])
        return [item for item in values if isinstance(item, dict)]

    def _path_rules(self) -> list[dict[str, object]]:
        values = self._config.get("path_patterns", [])
        return [item for item in values if isinstance(item, dict)]

    def _entropy(self, value: str) -> float:
        probabilities = [value.count(ch) / len(value) for ch in set(value)]
        return -sum(p * math.log2(p) for p in probabilities)

    def _redact(self, value: str) -> str:
        if len(value) <= 8:
            return "[redacted]"
        return value[:4] + "..." + value[-4:]

    def _normalize(self, path: str) -> str:
        normalized = Path(path).as_posix()
        while normalized.startswith("./"):
            normalized = normalized[2:]
        return normalized
