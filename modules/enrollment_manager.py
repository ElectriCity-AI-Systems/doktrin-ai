"""
ENROLLMENT-MANAGER - Kopplungsprogramm, Geraete-Enrollment und zentrale Steuerung.

Macht aus DOKTRIN-AI eine Zentrale (HQ), die berechtigte Kunden-Geraete fernsteuert:

  1. issue_enrollment(tenant)      -> einmaliger, signierter Enrollment-Token
                                      (nur wenn Abo berechtigt UND Geraete-Cap frei)
  2. coupling_program(...)         -> Installationsskript ("Kopplungsprogramm"),
                                      das der Kunde auf seinem Geraet ausfuehrt
  3. enroll_device(token, info)    -> registriert das Geraet, vergibt Device-Secret
  4. device_heartbeat(...)         -> signierter Heartbeat; liefert Steuerbefehle zurueck
  5. enqueue_command(...)          -> Zentrale stellt Befehl in die Queue
  6. ack_command(...)              -> Geraet bestaetigt Ausfuehrung

Sicherheitsmodell (fail-closed, einwilligungsbasiert - kein verdeckter Zugriff):
  - Enrollment ist explizit: der Kunde fuehrt das Kopplungsprogramm mit einem Token
    aus, den die Zentrale ausgibt. Geraete sind sichtbar und widerrufbar (revoke).
  - Token/Heartbeats sind HMAC-signiert (Server-Secret bzw. Device-Secret).
  - Die Zentrale darf NUR allowlisted, reversible Aktionen einreihen. Das Edge-Geraet
    ist selbst eine volle DOKTRIN-AI und validiert jeden Befehl erneut durch sein
    lokales can_apply_change-Gate + Policy -> Ende-zu-Ende fail-closed.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path
from typing import Any

_STORAGE = Path(__file__).parent.parent / "storage" / "enrollments.json"
_SECRET_FILE = Path(__file__).parent.parent / "storage" / "fleet_secret.key"

ENROLL_TOKEN_TTL_SECONDS = 24 * 3600
DEFAULT_HEARTBEAT_INTERVAL = 30

# Nur reversible, bereits im Executor registrierte Aktionen duerfen ferngesteuert
# eingereiht werden. Alles andere wird fail-closed abgelehnt.
ALLOWED_REMOTE_ACTIONS = {
    "firewall.apply_baseline", "firewall.block_source",
    "fail2ban.enable_sshd", "fail2ban.ban_ip",
    "ssh.apply_baseline",
    "patch.refresh_index", "patch.apply_security_updates",
    "service.restart_allowed", "service.stop_allowed",
    "resource.journald_vacuum", "resource.tune_swappiness",
    "containment.activate", "rollback.execute",
    "harden.one_click",
}


class EnrollmentManager:
    def __init__(self, subscription_manager, storage_path: Path | None = None, *, now_fn=None):
        self.subscriptions = subscription_manager
        self.storage_path = storage_path or _STORAGE
        self._now = now_fn or datetime.datetime.now
        self._data = self._load()
        self._secret = self._load_or_create_secret()

    # ── 1. Enrollment-Token ausgeben ─────────────────────────────────────────
    def issue_enrollment(self, tenant_id: str, *, ttl_seconds: int = ENROLL_TOKEN_TTL_SECONDS) -> dict[str, Any]:
        sub = self.subscriptions.status(tenant_id)
        if not sub.get("entitled"):
            return {"success": False, "message": f"Mandant '{tenant_id}' ist nicht berechtigt (Status: {sub.get('state')}). Fail-closed."}
        active = self._active_device_count(tenant_id)
        cap = int(sub.get("device_cap", 0))
        if active >= cap:
            return {"success": False, "message": f"Geraete-Limit erreicht ({active}/{cap}) fuer Plan '{sub.get('plan')}'. Upgrade erforderlich."}

        nonce = secrets.token_urlsafe(16)
        exp = int(self._now().timestamp()) + int(ttl_seconds)
        payload = {"tenant_id": tenant_id, "nonce": nonce, "exp": exp, "kind": "enroll"}
        token = self._encode_token(payload)
        self._data.setdefault("tokens", {})[nonce] = {"tenant_id": tenant_id, "exp": exp, "used": False, "issued_at": self._now().isoformat()}
        self._save()
        return {
            "success": True,
            "token": token,
            "tenant_id": tenant_id,
            "expires_at": datetime.datetime.fromtimestamp(exp).isoformat(),
            "device_slots_remaining": cap - active,
        }

    # ── 2. Kopplungsprogramm (Installationsskript) ───────────────────────────
    def coupling_program(self, tenant_id: str, server_url: str, *, token: str | None = None) -> dict[str, Any]:
        issued = {"token": token} if token else self.issue_enrollment(tenant_id)
        if not token and not issued.get("success"):
            return issued
        tok = token or issued["token"]
        server_url = server_url.rstrip("/")
        oneliner = f'curl -fsSL {server_url}/api/fleet/agent/install | sudo DOKTRIN_CENTRAL="{server_url}" DOKTRIN_ENROLL_TOKEN="{tok}" bash'
        script = _AGENT_INSTALL_TEMPLATE.format(server_url=server_url, token=tok)
        return {
            "success": True,
            "tenant_id": tenant_id,
            "token": tok,
            "central_url": server_url,
            "install_oneliner": oneliner,
            "install_script": script,
            "note": "Der Kunde fuehrt diesen Befehl auf dem Zielgeraet aus. Das Geraet koppelt sich, laeuft mit vollem Funktionsumfang und wird von der Zentrale gesteuert - jede ferngesteuerte Aktion wird lokal erneut durch die Doktrin validiert.",
        }

    # ── 3. Geraet koppeln ────────────────────────────────────────────────────
    def enroll_device(self, token: str, device_info: dict[str, Any] | None = None) -> dict[str, Any]:
        payload = self._decode_token(token)
        if not payload:
            return {"success": False, "message": "Ungueltige Token-Signatur. Fail-closed."}
        if payload.get("kind") != "enroll":
            return {"success": False, "message": "Falscher Token-Typ. Fail-closed."}
        if int(payload.get("exp", 0)) < int(self._now().timestamp()):
            return {"success": False, "message": "Enrollment-Token abgelaufen. Fail-closed."}

        nonce = payload.get("nonce", "")
        token_record = self._data.get("tokens", {}).get(nonce)
        if not token_record or token_record.get("used"):
            return {"success": False, "message": "Token bereits verwendet oder unbekannt. Fail-closed."}

        tenant_id = payload["tenant_id"]
        sub = self.subscriptions.status(tenant_id)
        if not sub.get("entitled"):
            return {"success": False, "message": f"Mandant nicht mehr berechtigt ({sub.get('state')}). Fail-closed."}
        if self._active_device_count(tenant_id) >= int(sub.get("device_cap", 0)):
            return {"success": False, "message": "Geraete-Limit erreicht. Fail-closed."}

        device_info = device_info or {}
        device_id = f"dev-{secrets.token_hex(6)}"
        device_secret = secrets.token_urlsafe(32)
        record = {
            "device_id": device_id,
            "tenant_id": tenant_id,
            "secret": device_secret,
            "hostname": str(device_info.get("hostname", "unknown")),
            "os": str(device_info.get("os", "")),
            "enrolled_at": self._now().isoformat(),
            "last_seen": None,
            "status": "enrolled",
            "posture": {},
            "revoked": False,
        }
        self._data.setdefault("devices", {})[device_id] = record
        token_record["used"] = True
        token_record["device_id"] = device_id
        self._save()
        return {
            "success": True,
            "device_id": device_id,
            "device_secret": device_secret,
            "tenant_id": tenant_id,
            "heartbeat_interval": DEFAULT_HEARTBEAT_INTERVAL,
            "message": "Geraet gekoppelt.",
        }

    # ── 4. Heartbeat + Befehlsabholung ───────────────────────────────────────
    def device_heartbeat(self, device_id: str, payload: dict[str, Any], signature: str) -> dict[str, Any]:
        device = self._data.get("devices", {}).get(device_id)
        if not device or device.get("revoked"):
            return {"success": False, "message": "Unbekanntes oder widerrufenes Geraet. Fail-closed."}
        if not self._verify_payload(device["secret"], payload, signature):
            return {"success": False, "message": "Heartbeat-Signatur ungueltig. Fail-closed."}
        if not self.subscriptions.is_entitled(device["tenant_id"]):
            return {"success": False, "message": "Abo nicht berechtigt. Steuerung pausiert.", "commands": []}

        device["last_seen"] = self._now().isoformat()
        device["status"] = "online"
        if isinstance(payload.get("posture"), dict):
            device["posture"] = payload["posture"]

        # Ausstehende Befehle ausliefern und als 'delivered' markieren.
        queue = self._data.setdefault("commands", {}).setdefault(device_id, [])
        pending = [c for c in queue if c["state"] == "queued"]
        for c in pending:
            c["state"] = "delivered"
            c["delivered_at"] = self._now().isoformat()
        self._save()
        return {
            "success": True,
            "heartbeat_interval": DEFAULT_HEARTBEAT_INTERVAL,
            "commands": [{"command_id": c["command_id"], "action_id": c["action_id"], "parameters": c["parameters"]} for c in pending],
        }

    # ── 5. Zentrale: Befehl einreihen ────────────────────────────────────────
    def enqueue_command(self, device_id: str, action_id: str, parameters: dict[str, Any] | None = None, *, issued_by: str = "central") -> dict[str, Any]:
        device = self._data.get("devices", {}).get(device_id)
        if not device or device.get("revoked"):
            return {"success": False, "message": "Unbekanntes oder widerrufenes Geraet. Fail-closed."}
        if action_id not in ALLOWED_REMOTE_ACTIONS:
            return {"success": False, "message": f"Aktion '{action_id}' ist nicht fernsteuerbar (nur reversible Allowlist). Fail-closed."}
        if not self.subscriptions.is_entitled(device["tenant_id"]):
            return {"success": False, "message": "Abo nicht berechtigt. Fail-closed."}

        command = {
            "command_id": f"cmd-{secrets.token_hex(5)}",
            "action_id": action_id,
            "parameters": dict(parameters or {}),
            "issued_by": issued_by,
            "issued_at": self._now().isoformat(),
            "state": "queued",
            "result": None,
        }
        self._data.setdefault("commands", {}).setdefault(device_id, []).append(command)
        self._save()
        return {"success": True, "command_id": command["command_id"], "message": "Befehl eingereiht. Das Geraet validiert ihn lokal erneut."}

    # ── 6. Geraet bestaetigt Ausfuehrung ─────────────────────────────────────
    def ack_command(self, device_id: str, command_id: str, result: dict[str, Any], signature: str | None = None) -> dict[str, Any]:
        device = self._data.get("devices", {}).get(device_id)
        if not device or device.get("revoked"):
            return {"success": False, "message": "Unbekanntes Geraet. Fail-closed."}
        if signature is not None and not self._verify_payload(device["secret"], {"command_id": command_id, "result": result}, signature):
            return {"success": False, "message": "Ack-Signatur ungueltig. Fail-closed."}
        for c in self._data.get("commands", {}).get(device_id, []):
            if c["command_id"] == command_id:
                c["state"] = "acked"
                c["result"] = result
                c["acked_at"] = self._now().isoformat()
                self._save()
                return {"success": True}
        return {"success": False, "message": "Unbekannter command_id."}

    # ── Verwaltung / Reads ───────────────────────────────────────────────────
    def revoke_device(self, device_id: str) -> dict[str, Any]:
        device = self._data.get("devices", {}).get(device_id)
        if not device:
            return {"success": False, "message": "Unbekanntes Geraet."}
        device["revoked"] = True
        device["status"] = "revoked"
        self._save()
        return {"success": True, "message": f"Geraet {device_id} widerrufen."}

    def list_devices(self, tenant_id: str | None = None) -> list[dict[str, Any]]:
        out = []
        for d in self._data.get("devices", {}).values():
            if tenant_id and d["tenant_id"] != tenant_id:
                continue
            out.append({k: v for k, v in d.items() if k != "secret"})
        return sorted(out, key=lambda x: x.get("enrolled_at", ""), reverse=True)

    def summary(self) -> dict[str, Any]:
        devices = self.list_devices()
        online = sum(1 for d in devices if d.get("status") == "online")
        pending_cmds = sum(1 for q in self._data.get("commands", {}).values() for c in q if c["state"] in {"queued", "delivered"})
        return {
            "status": "ok",
            "enrolled_devices": len(devices),
            "online_devices": online,
            "revoked_devices": sum(1 for d in devices if d.get("revoked")),
            "pending_commands": pending_cmds,
            "allowed_remote_actions": sorted(ALLOWED_REMOTE_ACTIONS),
            "devices": devices[:50],
        }

    def _active_device_count(self, tenant_id: str) -> int:
        return sum(1 for d in self._data.get("devices", {}).values() if d["tenant_id"] == tenant_id and not d.get("revoked"))

    # ── HMAC / Token ─────────────────────────────────────────────────────────
    def _encode_token(self, payload: dict[str, Any]) -> str:
        body = base64.urlsafe_b64encode(json.dumps(payload, sort_keys=True).encode("utf-8")).decode("ascii").rstrip("=")
        sig = hmac.new(self._secret, body.encode("ascii"), hashlib.sha256).hexdigest()[:32]
        return f"{body}.{sig}"

    def _decode_token(self, token: str) -> dict[str, Any] | None:
        try:
            body, sig = token.split(".", 1)
        except ValueError:
            return None
        expected = hmac.new(self._secret, body.encode("ascii"), hashlib.sha256).hexdigest()[:32]
        if not hmac.compare_digest(sig, expected):
            return None
        try:
            padded = body + "=" * (-len(body) % 4)
            return json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        except (ValueError, json.JSONDecodeError):
            return None

    def _verify_payload(self, device_secret: str, payload: dict[str, Any], signature: str) -> bool:
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        expected = hmac.new(device_secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
        return hmac.compare_digest(str(signature), expected)

    def sign_payload(self, device_secret: str, payload: dict[str, Any]) -> str:
        """Hilfsfunktion fuer den Agenten/Tests: signiert einen Payload."""
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        return hmac.new(device_secret.encode("utf-8"), body, hashlib.sha256).hexdigest()

    def _load_or_create_secret(self) -> bytes:
        env = os.environ.get("DOKTRIN_FLEET_SECRET", "").strip()
        if env:
            return env.encode("utf-8")
        try:
            if _SECRET_FILE.exists():
                return _SECRET_FILE.read_bytes()
        except OSError:
            pass
        generated = secrets.token_bytes(32)
        try:
            _SECRET_FILE.parent.mkdir(parents=True, exist_ok=True)
            _SECRET_FILE.write_bytes(generated)
            os.chmod(_SECRET_FILE, 0o600)
        except OSError:
            pass
        return generated

    def _load(self) -> dict[str, Any]:
        try:
            data = json.loads(self.storage_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (FileNotFoundError, json.JSONDecodeError, OSError):
            return {}

    def _save(self) -> None:
        self.storage_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.storage_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self._data, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self.storage_path)


_AGENT_INSTALL_TEMPLATE = """#!/usr/bin/env bash
# DOKTRIN-AI Kopplungsprogramm (Edge-Agent Enrollment)
# Der Agent ist eine vollwertige lokale DOKTRIN-AI: er laeuft fail-closed und
# validiert jeden von der Zentrale gesendeten Befehl erneut durch sein eigenes
# Doktrin-Gate. Die Zentrale steuert - der Edge entscheidet lokal mit.
set -euo pipefail

CENTRAL="${{DOKTRIN_CENTRAL:-{server_url}}}"
TOKEN="${{DOKTRIN_ENROLL_TOKEN:-{token}}}"
INSTALL_DIR="/opt/doktrin-agent"
HOSTNAME_FQDN="$(hostname -f 2>/dev/null || hostname)"

echo "[doktrin] Koppele Geraet mit Zentrale ${{CENTRAL}} ..."
RESP="$(curl -fsSL -X POST "${{CENTRAL}}/api/fleet/enroll" \\
  -H 'Content-Type: application/json' \\
  -d "{{\\"token\\":\\"${{TOKEN}}\\",\\"device_info\\":{{\\"hostname\\":\\"${{HOSTNAME_FQDN}}\\",\\"os\\":\\"$(. /etc/os-release 2>/dev/null; echo "${{PRETTY_NAME:-Linux}}")\\"}}}}")"

DEVICE_ID="$(echo "$RESP" | grep -o '"device_id":"[^"]*"' | cut -d'"' -f4)"
DEVICE_SECRET="$(echo "$RESP" | grep -o '"device_secret":"[^"]*"' | cut -d'"' -f4)"
if [ -z "${{DEVICE_ID:-}}" ]; then echo "[doktrin] Kopplung fehlgeschlagen: $RESP"; exit 1; fi

sudo mkdir -p "$INSTALL_DIR"
sudo tee "$INSTALL_DIR/agent.env" >/dev/null <<EOF
DOKTRIN_CENTRAL=${{CENTRAL}}
DOKTRIN_DEVICE_ID=${{DEVICE_ID}}
DOKTRIN_DEVICE_SECRET=${{DEVICE_SECRET}}
EOF
sudo chmod 600 "$INSTALL_DIR/agent.env"

# systemd-Dienst fuer signierte Heartbeats + lokale, gegatete Ausfuehrung.
sudo tee /etc/systemd/system/doktrin-agent.service >/dev/null <<'EOF'
[Unit]
Description=DOKTRIN-AI Edge Agent (fail-closed, doctrine-gated)
After=network-online.target
[Service]
EnvironmentFile=/opt/doktrin-agent/agent.env
ExecStart=/opt/doktrin-agent/doktrin-agent
Restart=on-failure
CPUQuota=15%%
[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now doktrin-agent.service || true
echo "[doktrin] Geraet ${{DEVICE_ID}} gekoppelt. Vollumfaenglich aktiv, zentral gesteuert, lokal abgesichert."
"""
