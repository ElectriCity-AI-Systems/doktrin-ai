from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import app as app_module
from modules.causality_engine import CausalityEngine
from modules.evidence_graph import EvidenceGraph
from modules.change_executor import ChangeExecutor, ValidationResult
from modules.executor_socket import ExecutorSocketClient
from modules.gpu_guard import GPUGuard
from modules.health_validator import HealthCheckResult
from modules.operator_auth import OperatorAuth
from modules.otel_bridge import OTelBridge
from modules.predictive_risk import PredictiveRiskEngine
from modules.privileged_executor import PrivilegedExecutor, RegisteredAction
from modules.runtime_adapter import RuntimeSecurityAdapter
from modules.telemetry_hub import TelemetryHub
from doktrin_engine import DocktrinEngine, DocktrinState
from modules.policy_engine import PolicyEngine
from modules.rollback_manager import RollbackManager


class DummyRollbackManager:
    def __init__(self, records: list[dict[str, object]] | None = None):
        self.records = records or []

    def get_recent(self, limit: int = 50):
        return self.records[-limit:]


class SequenceHealthValidator:
    def __init__(self, outcomes: list[bool]):
        self.outcomes = list(outcomes)

    def run_checks(self, checks, **_kwargs):
        ok = self.outcomes.pop(0) if self.outcomes else True
        return [HealthCheckResult(check_id=str(checks[0]) if checks else "health", ok=ok, message="ok" if ok else "failed")]

    def aggregate(self, results):
        ok = all(item.ok for item in results)
        return {
            "ok": ok,
            "message": "Alle Health-Checks erfolgreich." if ok else "Mindestens ein Health-Check ist fehlgeschlagen.",
            "checks": [item.to_dict() for item in results],
        }


class InnovationLayerTests(unittest.TestCase):
    def test_runtime_adapter_gracefully_handles_missing_tools(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = Path(tmpdir) / "runtime_sources.yaml"
            config_path.write_text(
                json.dumps(
                    {
                        "enabled": True,
                        "tetragon": {"enabled": True, "binary_candidates": ["definitely-not-installed"], "log_paths": ["/tmp/missing-tetragon.log"]},
                        "falco": {"enabled": True, "binary_candidates": ["definitely-not-installed-either"], "log_paths": ["/tmp/missing-falco.log"]},
                    }
                ),
                encoding="utf-8",
            )
            adapter = RuntimeSecurityAdapter(config_path=config_path)
            summary = adapter.rescan()

        self.assertTrue(summary["enabled"])
        self.assertEqual(summary["event_count"], 0)
        self.assertFalse(summary["sources"]["tetragon"]["available"])
        self.assertFalse(summary["sources"]["falco"]["available"])

    def test_otel_bridge_is_optional_and_non_fatal(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = Path(tmpdir) / "otel.yaml"
            config_path.write_text(
                json.dumps(
                    {
                        "enabled": True,
                        "collector_endpoint": "http://127.0.0.1:9/otlp",
                        "timeout_seconds": 1,
                        "service_name": "doktrin-ai-test",
                    }
                ),
                encoding="utf-8",
            )
            bridge = OTelBridge(config_path=config_path)
            result = bridge.emit_batch([{"event_id": "evt-1", "message": "test"}])

        self.assertFalse(result["success"])
        self.assertIn("error", result)

    def test_evidence_graph_links_recommendation_chain(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "evidence.db"
            schema_path = Path(__file__).resolve().parent.parent / "storage" / "evidence_schema.sql"
            graph = EvidenceGraph(db_path=db_path, schema_path=schema_path)
            causality = CausalityEngine(graph=graph)
            causality.record_snapshot(
                system={"timestamp": "2026-04-06T12:00:00", "hostname": "ubuntu-test"},
                anomaly={"score": 0.1, "anomalies": []},
                security={
                    "score": 0.7,
                    "findings": [
                        {
                            "code": "ufw_inactive",
                            "title": "Firewall-Basislinie fehlt",
                            "severity": "HIGH",
                            "recommended_actions": [{"action_id": "firewall.apply_baseline", "parameters": {}}],
                        }
                    ],
                },
                doctrine={"state": "safe_mode", "resonance": "HIGH"},
                actions={
                    "items": [
                        {
                            "action_id": "protect-ufw-baseline",
                            "executor_action": "firewall.apply_baseline",
                            "title": "Firewall-Basislinie aktivieren",
                            "summary": "UFW fehlt.",
                        }
                    ]
                },
                incidents=[],
                runtime={"event_count": 0, "high_severity_events": 0, "events": []},
                gpu={"risk_score": 0.0, "devices": [], "findings": []},
                predictive_risk={"risk_score": 0.55, "suggested_doctrine_state": "safe_mode"},
            )

            why = causality.why_action("firewall.apply_baseline")

        self.assertTrue(why["found"])
        self.assertTrue(any(item["source"]["entity_id"] == "finding:ufw_inactive" for item in why["why"]))

    def test_predictive_risk_is_deterministic_and_explainable(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            telemetry = TelemetryHub(
                host_id="predictive-host",
                jsonl_path=Path(tmpdir) / "telemetry.jsonl",
                sqlite_path=Path(tmpdir) / "telemetry.db",
                otel_bridge=OTelBridge(config_path=Path(tmpdir) / "otel-disabled.yaml"),
            )
            for idx in range(4):
                telemetry.emit(
                    doctrine_state="safe_mode",
                    severity="MEDIUM",
                    subsystem="test.predictive",
                    message=f"event-{idx}",
                    risk_score=0.3,
                    correlation_id=f"corr-{idx}",
                )
            engine = PredictiveRiskEngine(
                telemetry_hub=telemetry,
                rollback_manager=DummyRollbackManager(records=[{"action_type": "rollback"}]),
            )
            kwargs = {
                "anomaly": {"score": 0.4},
                "security": {"score": 0.5, "controls": {"pending_updates": 10}},
                "doctrine": {"state": "safe_mode"},
                "runtime": {"high_severity_events": 1},
                "gpu": {"risk_score": 0.1},
            }
            first = engine.evaluate(**kwargs)
            second = engine.evaluate(**kwargs)

        self.assertEqual(first["risk_score"], second["risk_score"])
        self.assertEqual(first["confidence_score"], second["confidence_score"])
        self.assertEqual(first["explanation"], second["explanation"])
        self.assertTrue(first["drivers"])

    def test_gpu_guard_degrades_without_nvidia_stack(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = Path(tmpdir) / "gpu_policy.yaml"
            config_path.write_text(json.dumps({"enabled": True, "feature_flags": {"dcgm_enrichment": True, "process_awareness": True}}), encoding="utf-8")
            guard = GPUGuard(config_path=config_path)
            guard.nvml.snapshot = lambda: {"available": False, "devices": [], "driver_version": "", "mode": "none"}  # type: ignore[method-assign]
            guard.dcgm.snapshot = lambda: {"available": False, "devices": [], "details": {}}  # type: ignore[method-assign]
            snapshot = guard.snapshot(system={"top_processes": []})

        self.assertTrue(snapshot["enabled"])
        self.assertFalse(snapshot["available"])
        self.assertEqual(snapshot["risk_score"], 0.0)
        self.assertEqual(snapshot["findings"], [])

    def test_runtime_rescan_api_keeps_auth_barrier(self):
        client = app_module.app.test_client()
        original_auth = app_module.operator_auth
        original_runtime = app_module.runtime_adapter

        class RuntimeStub:
            def rescan(self):
                return {"status": "ok", "event_count": 0, "events": []}

        app_module.operator_auth = OperatorAuth(
            {
                "top-secret": {
                    "operator_id": "tester",
                    "role": "admin",
                    "scopes": ["runtime_rescan", "telemetry_admin"],
                }
            }
        )
        app_module.runtime_adapter = RuntimeStub()
        try:
            denied = client.post("/api/runtime/rescan")
            allowed = client.post("/api/runtime/rescan", headers={"X-Operator-Token": "top-secret"})
        finally:
            app_module.operator_auth = original_auth
            app_module.runtime_adapter = original_runtime

        self.assertEqual(denied.status_code, 401)
        self.assertEqual(allowed.status_code, 200)

    def test_observation_window_regression_triggers_rollback(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = DocktrinEngine()
            engine.state = DocktrinState.CONTROLLED_APPLY
            rollback = RollbackManager()
            executor = PrivilegedExecutor(
                engine=engine,
                change_executor=ChangeExecutor(engine=engine, rollback_manager=rollback),
                rollback_manager=rollback,
                policy_engine=PolicyEngine(),
                health_validator=SequenceHealthValidator([True, False]),
            )
            executor.observation_windows.state_path = Path(tmpdir) / "observation_windows.json"
            executor.observation_windows._windows = []
            executor.observation_windows._config = {
                "enabled": True,
                "default_window_seconds": 0,
                "default_checks": ["memory"],
                "actions": {"firewall.block_source": {"window_seconds": 0, "checks": ["memory"]}},
            }
            executor._actions["firewall.block_source"] = RegisteredAction(
                action_id="firewall.block_source",
                title="Block source",
                action_type="protect",
                category="containment",
                risk_level="LOW",
                requires_approval=False,
                simulate=lambda _params: {"ok": True},
                apply=lambda params: {"ok": True, "source": params["source"]},
                validate=lambda _result, _params: ValidationResult(ok=True, message="validated"),
                rollback=lambda result, _snapshots: {"ok": True, "message": f"rolled back {result['source']}"},
                default_parameters={"source": "10.0.0.10"},
                timed_rollback_seconds=60,
                self_healing_allowed=True,
            )

            applied = executor.apply(
                "firewall.block_source",
                approved_by="tester",
                doctrine_state="controlled_apply",
                resonance="LOW",
                host_role="ubuntu_control_plane",
            )
            self.assertTrue(applied["success"])
            observed = executor.tick_observation_windows("tester")

            self.assertEqual(len(observed), 1)
            self.assertTrue(observed[0]["success"])
            self.assertEqual(engine.state, DocktrinState.CONTROLLED_APPLY)

    def test_observation_window_success_cancels_timed_rollback(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = DocktrinEngine()
            engine.state = DocktrinState.CONTROLLED_APPLY
            rollback = RollbackManager()
            executor = PrivilegedExecutor(
                engine=engine,
                change_executor=ChangeExecutor(engine=engine, rollback_manager=rollback),
                rollback_manager=rollback,
                policy_engine=PolicyEngine(),
                health_validator=SequenceHealthValidator([True, True]),
            )
            executor.observation_windows.state_path = Path(tmpdir) / "observation_windows.json"
            executor.observation_windows._windows = []
            executor.observation_windows._config = {
                "enabled": True,
                "default_window_seconds": 0,
                "default_checks": ["memory"],
                "actions": {"firewall.block_source": {"window_seconds": 0, "checks": ["memory"]}},
            }
            executor._actions["firewall.block_source"] = RegisteredAction(
                action_id="firewall.block_source",
                title="Block source",
                action_type="protect",
                category="containment",
                risk_level="LOW",
                requires_approval=False,
                simulate=lambda _params: {"ok": True},
                apply=lambda params: {"ok": True, "source": params["source"]},
                validate=lambda _result, _params: ValidationResult(ok=True, message="validated"),
                rollback=lambda result, _snapshots: {"ok": True, "message": f"rolled back {result['source']}"},
                default_parameters={"source": "10.0.0.10"},
                timed_rollback_seconds=60,
                self_healing_allowed=True,
            )

            applied = executor.apply(
                "firewall.block_source",
                approved_by="tester",
                doctrine_state="controlled_apply",
                resonance="LOW",
                host_role="ubuntu_control_plane",
            )
            self.assertTrue(applied["success"])
            self.assertEqual(len(rollback.list_timed_rollbacks()), 1)
            observed = executor.tick_observation_windows("tester")

            self.assertEqual(len(observed), 1)
            self.assertTrue(observed[0]["success"])
            self.assertEqual(len(rollback.list_timed_rollbacks()), 0)

    def test_socket_client_degrades_cleanly_when_disabled(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = Path(tmpdir) / "executor_socket.json"
            config_path.write_text(json.dumps({"enabled": False, "socket_path": str(Path(tmpdir) / "executor.sock")}), encoding="utf-8")
            client = ExecutorSocketClient()
            client.config.config_path = config_path
            client.config.reload()
            result = client.request({"op": "health"})

        self.assertFalse(result["success"])
        self.assertIn("deaktiviert", result["message"])

    def test_fleet_package_verify_endpoint(self):
        client = app_module.app.test_client()
        export_response = client.get("/api/fleet/package/export")
        self.assertEqual(export_response.status_code, 200)
        package = export_response.get_json()["package"]

        verify_response = client.post("/api/fleet/package/verify", json={"package": package})
        self.assertEqual(verify_response.status_code, 200)
        self.assertIn("verification", verify_response.get_json())


if __name__ == "__main__":
    unittest.main()
