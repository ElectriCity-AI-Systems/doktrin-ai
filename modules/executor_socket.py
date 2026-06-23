"""
EXECUTOR-SOCKET - Optional Unix domain socket transport for the local executor.
"""

from __future__ import annotations

import json
import os
import socket
from pathlib import Path


CONFIG_PATH = Path(__file__).parent.parent / "config" / "executor_socket.json"


class ExecutorSocketConfig:
    def __init__(self, config_path: Path | None = None):
        self.config_path = config_path or CONFIG_PATH
        self._config: dict[str, object] = {}
        self.reload()

    def reload(self) -> dict[str, object]:
        try:
            self._config = json.loads(self.config_path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError):
            self._config = {}
        return self.snapshot()

    def snapshot(self) -> dict[str, object]:
        path = Path(str(self._config.get("socket_path", "/tmp/doktrin-ai-executor.sock")))
        return {
            "enabled": bool(self._config.get("enabled", False)),
            "required": bool(self._config.get("required", False)),
            "allow_local_fallback": bool(self._config.get("allow_local_fallback", True)),
            "socket_path": str(path),
            "socket_exists": path.exists(),
            "read_timeout_seconds": int(self._config.get("read_timeout_seconds", 5) or 5),
        }


class ExecutorSocketClient:
    def __init__(self, config: ExecutorSocketConfig | None = None):
        self.config = config or ExecutorSocketConfig()

    def request(self, payload: dict[str, object]) -> dict[str, object]:
        snapshot = self.config.snapshot()
        if not snapshot["enabled"]:
            return {"success": False, "message": "Socket-Executor ist deaktiviert.", "socket": snapshot}
        if not snapshot["socket_exists"]:
            return {"success": False, "message": "Socket-Executor ist nicht verfuegbar.", "socket": snapshot}
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(float(snapshot["read_timeout_seconds"]))
        try:
            sock.connect(str(snapshot["socket_path"]))
            sock.sendall(json.dumps(payload).encode("utf-8") + b"\n")
            buffer = b""
            while b"\n" not in buffer:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                buffer += chunk
            line = buffer.split(b"\n", 1)[0]
            if not line:
                return {"success": False, "message": "Leere Antwort vom Socket-Executor.", "socket": snapshot}
            response = json.loads(line.decode("utf-8"))
            response["socket"] = snapshot
            return response
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            return {"success": False, "message": f"Socket-Executor Fehler: {exc}", "socket": snapshot}
        finally:
            try:
                sock.close()
            except OSError:
                pass


class ExecutorSocketServer:
    def __init__(self, executor, config: ExecutorSocketConfig | None = None):
        self.executor = executor
        self.config = config or ExecutorSocketConfig()

    def handle_payload(self, payload: dict[str, object]) -> dict[str, object]:
        op = str(payload.get("op", ""))
        action_id = str(payload.get("action_id", ""))
        if op == "health":
            return {"success": True, "health": self.executor.executor_health()}
        if op == "catalog":
            return {"success": True, "catalog": self.executor.catalog()}
        if op == "simulate" and action_id:
            return self.executor.simulate(action_id, parameters=dict(payload.get("parameters", {})))
        if op == "apply" and action_id:
            return self.executor.apply(
                action_id,
                approved_by=str(payload.get("approved_by", "operator")),
                doctrine_state=str(payload.get("doctrine_state", "observe_only")),
                resonance=str(payload.get("resonance", "LOW")),
                host_role=str(payload.get("host_role", "ubuntu_control_plane")),
                parameters=dict(payload.get("parameters", {})),
                breakglass=bool(payload.get("breakglass", False)),
                self_healing=bool(payload.get("self_healing", False)),
            )
        if op == "rollback" and action_id:
            return self.executor.rollback(action_id, approved_by=str(payload.get("approved_by", "operator")))
        return {"success": False, "message": "Unbekannte oder unvollstaendige Socket-Operation. Fail-closed."}

    def serve_forever(self):
        snapshot = self.config.snapshot()
        if not snapshot["enabled"]:
            raise RuntimeError("Socket-Executor ist deaktiviert.")
        path = Path(str(snapshot["socket_path"]))
        if path.exists():
            path.unlink()
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            server.bind(str(path))
            os.chmod(path, int(str(self.config._config.get("socket_mode", "0600")), 8))
            server.listen(1)
            while True:
                connection, _ = server.accept()
                with connection:
                    raw = b""
                    while b"\n" not in raw:
                        chunk = connection.recv(65536)
                        if not chunk:
                            break
                        raw += chunk
                    try:
                        payload = json.loads(raw.split(b"\n", 1)[0].decode("utf-8"))
                    except (ValueError, json.JSONDecodeError):
                        response = {"success": False, "message": "Ungueltiges JSON fuer Socket-Executor."}
                    else:
                        response = self.handle_payload(payload)
                    connection.sendall(json.dumps(response).encode("utf-8") + b"\n")
        finally:
            server.close()
            if path.exists():
                path.unlink()
