"""
HARDENING-ORCHESTRATOR - One-Click-Haertung aus bestehenden, erlaubten Aktionen.

Stellt kuratierte Haertungsprofile (B2C/B2B/Docker/GPU) bereit. Ein Profil ist NUR
eine geordnete Liste bereits registrierter, reversibler Executor-Aktionen - es gibt
hier keinen neuen Mutationspfad und keine Freiform-Kommandos.

Sicherheitsmodell (Doktrin, fail-closed):
  - 'simulate' fuehrt ausschliesslich die Simulationspfade der Einzelaktionen aus
    (keine OS-Mutation) und liefert eine pruefbare Vorschau.
  - 'apply' ruft pro Schritt den regulaeren PrivilegedExecutor.apply auf. Damit
    greifen unveraendert: doctrine can_apply_change-Gate, Operator-Scope, Policy,
    Snapshot, Validation und Timed-Rollback. In observe_only/emergency_freeze werden
    die Schritte sauber blockiert und ausgewiesen - das ist gewolltes Verhalten.
"""

from __future__ import annotations

import datetime
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class HardeningStep:
    action_id: str
    why: str
    parameters: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class HardeningProfile:
    profile_id: str
    name: str
    target_customer: str
    description: str
    steps: tuple[HardeningStep, ...]


# Jede action_id muss im PrivilegedExecutor registriert sein (siehe _register_builtin_actions).
PROFILES: dict[str, HardeningProfile] = {
    "b2c_default": HardeningProfile(
        profile_id="b2c_default",
        name="Standard (B2C)",
        target_customer="Einzelplatz, Workstation, Heim-/kleiner Server",
        description="Konservative Grundhaertung: Firewall-Basislinie, SSH-Haertung, Brute-Force-Schutz und Patch-Index-Refresh. Keine ungeplanten Paket-Upgrades.",
        steps=(
            HardeningStep("firewall.apply_baseline", "Default-Deny eingehend mit Allowlist statt offener Angriffsflaeche."),
            HardeningStep("ssh.apply_baseline", "SSH gegen schwache Defaults absichern (Root-Login, Auth-Tries)."),
            HardeningStep("fail2ban.enable_sshd", "Automatischer Brute-Force-Schutz fuer SSH.", {"jail_name": "sshd"}),
            HardeningStep("patch.refresh_index", "Aktuellen Patch-Stand sichtbar machen, ohne Upgrades zu erzwingen."),
        ),
    ),
    "b2b_server": HardeningProfile(
        profile_id="b2b_server",
        name="Server (B2B)",
        target_customer="Produktions-/Team-Server, Managed Services",
        description="Vollere Haertung inkl. Anwenden sicherheitsrelevanter Updates und konservativem Speicher-Tuning fuer stabile Dauerlast.",
        steps=(
            HardeningStep("firewall.apply_baseline", "Strikte Firewall-Basislinie fuer exponierte Server."),
            HardeningStep("ssh.apply_baseline", "SSH-Haertung fuer Mehrbenutzer-Server."),
            HardeningStep("fail2ban.enable_sshd", "Brute-Force-Schutz fuer SSH.", {"jail_name": "sshd"}),
            HardeningStep("patch.apply_security_updates", "Sicherheitsrelevante Updates im kontrollierten Pfad einspielen."),
            HardeningStep("resource.tune_swappiness", "Swappiness fuer Server-Dauerlast konservativ setzen.", {"swappiness": 20}),
        ),
    ),
    "docker_host": HardeningProfile(
        profile_id="docker_host",
        name="Docker Host",
        target_customer="Container-Hosts, CI-Runner",
        description="Grundhaertung fuer Container-Hosts. Firewall-Basislinie und SSH-Schutz, ohne aggressive Eingriffe in Container-Netzwerke.",
        steps=(
            HardeningStep("firewall.apply_baseline", "Host-Firewall-Basislinie unterhalb der Container-Bridge."),
            HardeningStep("ssh.apply_baseline", "SSH-Zugang zum Host haerten."),
            HardeningStep("fail2ban.enable_sshd", "Brute-Force-Schutz fuer den Host-SSH.", {"jail_name": "sshd"}),
        ),
    ),
    "gpu_node": HardeningProfile(
        profile_id="gpu_node",
        name="GPU / AI Node",
        target_customer="AI-/Compute-Knoten, Trainings-/Inferenz-Hosts",
        description="Haertung fuer GPU-Knoten inkl. Log-Vakuum, um Disk-Druck durch lange Trainingslaeufe zu begrenzen.",
        steps=(
            HardeningStep("firewall.apply_baseline", "Firewall-Basislinie fuer exponierte Compute-Knoten."),
            HardeningStep("ssh.apply_baseline", "SSH-Haertung fuer Remote-Compute-Zugriff."),
            HardeningStep("fail2ban.enable_sshd", "Brute-Force-Schutz fuer SSH.", {"jail_name": "sshd"}),
            HardeningStep("resource.journald_vacuum", "Log-Wachstum durch lange Jobs begrenzen.", {"vacuum_size": "500M"}),
        ),
    ),
}

DEFAULT_PROFILE = "b2c_default"


class HardeningOrchestrator:
    def __init__(self, executor):
        self.executor = executor

    # ── Metadaten ────────────────────────────────────────────────────────────
    def profiles(self) -> dict[str, Any]:
        catalog = {item["action_id"]: item for item in self.executor.catalog()} if self.executor is not None else {}
        result = []
        for profile in PROFILES.values():
            steps = []
            for step in profile.steps:
                action = catalog.get(step.action_id, {})
                steps.append(
                    {
                        "action_id": step.action_id,
                        "title": str(action.get("title", step.action_id)),
                        "risk_level": str(action.get("risk_level", "LOW")),
                        "category": str(action.get("category", "")),
                        "why": step.why,
                        "parameters": dict(step.parameters),
                        "registered": step.action_id in catalog,
                    }
                )
            result.append(
                {
                    "profile_id": profile.profile_id,
                    "name": profile.name,
                    "target_customer": profile.target_customer,
                    "description": profile.description,
                    "step_count": len(steps),
                    "steps": steps,
                }
            )
        return {
            "status": "ok",
            "default_profile": DEFAULT_PROFILE,
            "profiles": result,
        }

    def has_profile(self, profile_id: str) -> bool:
        return profile_id in PROFILES

    # ── Simulation (keine Mutation) ──────────────────────────────────────────
    def simulate(self, profile_id: str) -> dict[str, Any]:
        profile = PROFILES.get(profile_id)
        if profile is None:
            return {"success": False, "mode": "simulate", "message": f"Unbekanntes Haertungsprofil: {profile_id}. Fail-closed."}

        steps_out: list[dict[str, Any]] = []
        ok_count = 0
        for step in profile.steps:
            result = self.executor.simulate(step.action_id, parameters=dict(step.parameters))
            success = bool(result.get("success"))
            ok_count += int(success)
            steps_out.append(
                {
                    "action_id": step.action_id,
                    "why": step.why,
                    "success": success,
                    "message": str(result.get("message") or result.get("simulation", {}).get("summary") or ""),
                    "simulation": result.get("simulation", {}),
                }
            )
        return {
            "success": ok_count == len(profile.steps),
            "mode": "simulate",
            "profile": profile_id,
            "profile_name": profile.name,
            "step_count": len(profile.steps),
            "simulated_ok": ok_count,
            "message": f"Simulation abgeschlossen: {ok_count}/{len(profile.steps)} Schritte ohne Beanstandung.",
            "steps": steps_out,
            "observed_at": datetime.datetime.now().isoformat(),
        }

    # ── Anwenden (regulaerer, gegateter Mutationspfad) ───────────────────────
    def apply(
        self,
        profile_id: str,
        *,
        approved_by: str,
        doctrine_state: str,
        resonance: str,
        host_role: str,
        breakglass: bool = False,
    ) -> dict[str, Any]:
        profile = PROFILES.get(profile_id)
        if profile is None:
            return {"success": False, "mode": "apply", "message": f"Unbekanntes Haertungsprofil: {profile_id}. Fail-closed."}

        steps_out: list[dict[str, Any]] = []
        applied = blocked = failed = 0
        for step in profile.steps:
            result = self.executor.apply(
                step.action_id,
                approved_by=approved_by,
                doctrine_state=doctrine_state,
                resonance=resonance,
                host_role=host_role,
                parameters=dict(step.parameters),
                breakglass=breakglass,
                self_healing=False,
            )
            success = bool(result.get("success"))
            policy_blocked = (not success) and bool(result.get("policy"))
            if success:
                applied += 1
            elif policy_blocked:
                blocked += 1
            else:
                failed += 1
            steps_out.append(
                {
                    "action_id": step.action_id,
                    "why": step.why,
                    "success": success,
                    "blocked": policy_blocked,
                    "message": str(result.get("message") or ""),
                    "rollback_available": bool(result.get("snapshots") or result.get("timed_rollback")),
                }
            )

        total = len(profile.steps)
        if applied == total:
            message = f"Haertung '{profile.name}' vollstaendig angewendet ({applied}/{total})."
        elif blocked and not failed:
            message = (
                f"{blocked}/{total} Schritte durch die Doktrin blockiert (Zustand: {doctrine_state}). "
                "Wechsel in controlled_apply/safe_mode oder Operator-Freigabe erforderlich."
            )
        else:
            message = f"Haertung teil-angewendet: {applied} ok, {blocked} blockiert, {failed} fehlgeschlagen (von {total})."

        return {
            "success": applied == total,
            "mode": "apply",
            "profile": profile_id,
            "profile_name": profile.name,
            "step_count": total,
            "applied": applied,
            "blocked": blocked,
            "failed": failed,
            "message": message,
            "steps": steps_out,
            "observed_at": datetime.datetime.now().isoformat(),
        }
