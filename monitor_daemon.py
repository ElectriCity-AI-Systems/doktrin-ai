"""
SENTINEL-DAEMON - Always-on, ressourcenschonende Hintergrunduebewachung.

Treibt den vollstaendigen Beobachtungs-/Erkennungszyklus der Control Plane
kontinuierlich an - unabhaengig davon, ob das Dashboard offen ist. Damit
ueberwacht DOKTRIN-AI das System dauerhaft, lernt sein Normalprofil weiter und
laesst - nur wenn Self-Healing policy-seitig aktiviert ist - sichere,
reversible Abwehraktionen ueber den bestehenden, gegateten Pfad auto-wirken.

Schonend ("schonend am Laufen halten"): adaptive Taktung. Bei Ruhe weitet sich
das Intervall (weniger Last), bei erkannter Bedrohung verengt es sich fuer
schnelle Reaktion. Nichts wird ausserhalb der Doktrin-Guards ausgefuehrt.
"""

from __future__ import annotations

import signal
import time

from app import (
    behavioral_baseline,
    current_host_role,
    current_status,
    policy_engine,
    privileged_executor,
    threat_sentinel,
)

_RUNNING = True

_RESONANCE_PRESSURE = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
_THREAT_PRESSURE = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


def _daemon_config() -> dict[str, object]:
    config = threat_sentinel.config.get("daemon", {})
    return config if isinstance(config, dict) else {}


def _next_interval(pressure: int, current: float, cfg: dict[str, object]) -> float:
    base = float(cfg.get("base_interval", 30))
    minimum = float(cfg.get("min_interval", 8))
    maximum = float(cfg.get("max_interval", 120))
    if pressure >= 3:
        return minimum
    if pressure == 2:
        return max(minimum, base / 2.0)
    if pressure == 1:
        return base
    # Ruhe: Intervall sanft weiten, um Systemlast zu minimieren.
    return min(maximum, max(base, current * 1.5))


def _run_self_healing(status: dict, cfg: dict[str, object]) -> list[dict]:
    if not bool(cfg.get("self_healing", True)):
        return []
    if not policy_engine.is_self_healing_enabled():
        return []
    incidents = status.get("incidents", [])
    if not any(item.get("auto_eligible") for item in incidents):
        return []
    results = privileged_executor.self_healing_tick(
        incidents,
        doctrine_state=status["doctrine"]["state"],
        resonance=status["doctrine"]["resonance"],
        host_role=current_host_role(),
    )
    return [item for item in results if isinstance(item, dict) and item.get("success")]


def _heartbeat(status: dict, healed: list[dict], interval: float) -> None:
    sentinel = status.get("sentinel", {})
    if privileged_executor.telemetry_hub is None:
        return
    privileged_executor.telemetry_hub.emit(
        doctrine_state=status["doctrine"]["state"],
        severity="INFO" if sentinel.get("threat_level", "LOW") in {"LOW", "MEDIUM"} else "HIGH",
        subsystem="sentinel.daemon",
        message=(
            f"Sentinel-Tick: threat={sentinel.get('threat_level', 'LOW')} "
            f"score={sentinel.get('threat_score', 0.0)} signals={sentinel.get('signal_count', 0)} "
            f"healed={len(healed)} naechstes_intervall={interval:.0f}s"
        ),
        risk_score=float(sentinel.get("threat_score", 0.0) or 0.0),
        payload={
            "threat_level": sentinel.get("threat_level"),
            "signal_count": sentinel.get("signal_count", 0),
            "baseline_maturity": sentinel.get("baseline", {}).get("maturity", 0.0),
            "self_healing_actions": len(healed),
            "interval_seconds": interval,
        },
        correlation_id="sentinel_daemon",
        dedupe_key="sentinel_daemon_heartbeat",
        ttl_seconds=int(max(interval, 5)),
    )


def _stop(_signum, _frame):
    global _RUNNING
    _RUNNING = False


def main() -> None:
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    cfg = _daemon_config()
    interval = float(cfg.get("base_interval", 30))
    heartbeat_every = int(cfg.get("heartbeat_every", 10))
    tick = 0

    print("DOKTRIN-AI Sentinel-Daemon gestartet.")
    print(f"  Self-Healing policy-aktiv : {policy_engine.is_self_healing_enabled()}")
    print(f"  Sentinel aktiviert        : {threat_sentinel.config.get('enabled', True)}")
    print(f"  Auto-Block Quellen        : {threat_sentinel.config.get('auto_block_sources', False)}")
    print(f"  Intervall (base/min/max)  : {cfg.get('base_interval', 30)}/{cfg.get('min_interval', 8)}/{cfg.get('max_interval', 120)}s")

    while _RUNNING:
        tick += 1
        try:
            status = current_status()
            sentinel = status.get("sentinel", {})
            pressure = max(
                _RESONANCE_PRESSURE.get(str(status["doctrine"].get("resonance", "LOW")), 0),
                _THREAT_PRESSURE.get(str(sentinel.get("threat_level", "LOW")), 0),
            )
            healed = _run_self_healing(status, cfg)
            interval = _next_interval(pressure, interval, cfg)

            if healed:
                for item in healed:
                    print(f"  [self-healing] {item.get('action_id', '?')} -> {item.get('message', 'ok')}")
            if tick % max(heartbeat_every, 1) == 0 or pressure >= 2 or healed:
                _heartbeat(status, healed, interval)
        except Exception as error:  # noqa: BLE001 - Daemon darf nie hart sterben.
            print(f"  [warn] Sentinel-Tick fehlgeschlagen: {error}")
            interval = float(cfg.get("base_interval", 30))

        slept = 0.0
        while _RUNNING and slept < interval:
            time.sleep(min(1.0, interval - slept))
            slept += 1.0

    behavioral_baseline.flush()
    print("Sentinel-Daemon gestoppt. Baseline persistiert.")


if __name__ == "__main__":
    main()
