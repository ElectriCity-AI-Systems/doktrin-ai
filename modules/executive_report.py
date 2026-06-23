"""
EXECUTIVE-REPORT - Audit-fertige Management-Zusammenfassung und PDF-faehiger Report.

Erzeugt aus dem Live-Snapshot eine verdichtete, geschaeftstaugliche Sicht auf
Security-Posture, System-Health, Autonomie-Status und Compliance-Abdeckung - als
JSON (fuer das Dashboard) und als eigenstaendige, druckbare HTML-Seite (Print -> PDF).

Bewusst dependency-frei (keine PDF-Bibliothek): Der Browser/`Strg+P` erzeugt das PDF.
Die Compliance-Abdeckung ist eine transparente, indikative Selbsteinschaetzung, die
direkt aus messbaren Signalen (Haertung, Pflichtartefakte, Trust-Fabric) abgeleitet
und als solche ausgewiesen wird - keine Zertifizierungsaussage.
"""

from __future__ import annotations

import datetime
import html
from typing import Any

# Framework -> Treiber, aus dem die indikative Abdeckung abgeleitet wird.
_FRAMEWORK_DRIVER = {
    "NIST AI RMF": "governance",
    "NIST SP 800-218A": "supply_chain",
    "ISO/IEC 42001": "governance",
    "ISO/IEC 42005": "governance",
    "OWASP LLM / GenAI Security": "security",
    "SLSA": "supply_chain",
    "C2PA": "supply_chain",
    "EU AI Act": "governance",
    "GPAI Code of Practice": "governance",
}


class ExecutiveReport:
    def summary(self, status: dict[str, Any], autonomy: dict[str, Any] | None = None) -> dict[str, Any]:
        status = status or {}
        autonomy = autonomy or {}
        system = status.get("system", {})
        security = status.get("security", {})
        health = status.get("health", {})
        sentinel = status.get("sentinel", {})
        doctrine = status.get("doctrine", {})
        governance = status.get("governance", {})
        trust = status.get("trust", {})
        actions = status.get("actions", {})

        findings = security.get("findings", []) if isinstance(security.get("findings"), list) else []
        critical = sum(1 for f in findings if str(f.get("severity", "")).upper() in {"CRITICAL", "HIGH"})
        hardening = int(security.get("hardening_score", 0) or 0)
        health_score = int(health.get("score", 0) or 0)
        artifact_completeness = int(governance.get("mandatory_artifacts", {}).get("completeness_score", 0) or 0)
        trust_ok = str(trust.get("status", "")).lower() in {"ok", "verified", "trusted"}

        drivers = {
            "security": hardening,
            "governance": artifact_completeness,
            "supply_chain": int((artifact_completeness + (100 if trust_ok else 40)) / 2),
        }

        mapping = governance.get("compliance_mapping", {})
        framework_names = mapping.get("frameworks", []) if isinstance(mapping, dict) else []
        frameworks = []
        for name in framework_names:
            driver = _FRAMEWORK_DRIVER.get(name, "governance")
            coverage = int(drivers.get(driver, artifact_completeness))
            frameworks.append({
                "name": name,
                "coverage": coverage,
                "status": "covered" if coverage >= 80 else ("partial" if coverage >= 50 else "gap"),
                "driver": driver,
            })

        controls_total = len(mapping.get("mapping", [])) if isinstance(mapping, dict) else 0
        # Abgedeckte Controls indikativ aus Artefakt-Vollstaendigkeit ableiten.
        controls_covered = round(controls_total * artifact_completeness / 100) if controls_total else 0

        overall = round(0.4 * health_score + 0.4 * hardening + 0.2 * artifact_completeness)

        top_actions = [str(item.get("title", "")) for item in actions.get("items", [])[:5] if item.get("title")]

        return {
            "status": "ok",
            "generated_at": datetime.datetime.now().isoformat(),
            "hostname": str(system.get("hostname", "ubuntu")),
            "overall_score": overall,
            "overall_grade": _grade(overall),
            "health": {
                "score": health_score,
                "grade": str(health.get("grade", "")),
                "label": str(health.get("label", "")),
                "prediction_count": int(health.get("prediction_count", 0) or 0),
            },
            "security": {
                "hardening_score": hardening,
                "posture": str(security.get("posture", "unknown")),
                "open_findings": len(findings),
                "critical_findings": critical,
            },
            "threat": {
                "level": str(sentinel.get("threat_level", "LOW")),
                "score": round(float(sentinel.get("threat_score", 0.0) or 0.0) * 100),
                "signals": int(sentinel.get("signal_count", 0) or 0),
            },
            "doctrine": {
                "state": str(doctrine.get("state", "observe_only")),
                "resonance": str(doctrine.get("resonance", "LOW")),
            },
            "autonomy": {
                "level": str(autonomy.get("autonomy_level", "detect_only")),
                "label": str(autonomy.get("autonomy_label", "")),
            },
            "compliance": {
                "frameworks": frameworks,
                "controls_total": controls_total,
                "controls_covered": controls_covered,
                "artifact_completeness": artifact_completeness,
                "risk_class": str(governance.get("risk_classification", {}).get("risk_id", "R1")),
                "note": "Indikative Selbsteinschaetzung aus Live-Signalen; keine Zertifizierungsaussage.",
            },
            "top_actions": top_actions,
        }

    # ── HTML / Print-to-PDF ──────────────────────────────────────────────────
    def render_html(self, status: dict[str, Any], autonomy: dict[str, Any] | None = None) -> str:
        s = self.summary(status, autonomy)
        ts = datetime.datetime.fromisoformat(s["generated_at"]).strftime("%d.%m.%Y %H:%M")

        def card(label: str, value: str, sub: str, tone: str) -> str:
            return (
                f'<div class="kpi {tone}"><div class="kpi-val">{html.escape(str(value))}</div>'
                f'<div class="kpi-label">{html.escape(label)}</div>'
                f'<div class="kpi-sub">{html.escape(sub)}</div></div>'
            )

        sec = s["security"]
        fw_rows = "".join(
            f'<tr><td>{html.escape(f["name"])}</td>'
            f'<td><div class="bar"><span style="width:{f["coverage"]}%"></span></div></td>'
            f'<td class="num">{f["coverage"]}%</td>'
            f'<td><span class="pill {f["status"]}">{_fw_label(f["status"])}</span></td></tr>'
            for f in s["compliance"]["frameworks"]
        ) or '<tr><td colspan="4" class="muted">Keine Framework-Daten</td></tr>'

        actions_rows = "".join(f"<li>{html.escape(a)}</li>" for a in s["top_actions"]) or "<li class='muted'>Keine offenen Massnahmen</li>"

        overall_tone = _tone(s["overall_score"])
        health_tone = _tone(s["health"]["score"])
        sec_tone = _tone(sec["hardening_score"])
        threat_tone = {"LOW": "good", "MEDIUM": "warn", "HIGH": "bad", "CRITICAL": "bad"}.get(s["threat"]["level"], "warn")

        return f"""<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1.0"/>
<title>DOKTRIN-AI Executive Report - {html.escape(s['hostname'])}</title>
<style>
  :root {{ --bg:#0b1020; --panel:#fff; --ink:#0f172a; --muted:#64748b; --line:#e2e8f0;
           --good:#16a34a; --warn:#d97706; --bad:#dc2626; --accent:#4f46e5; }}
  * {{ box-sizing:border-box; }}
  body {{ font-family:'Inter',-apple-system,Segoe UI,Roboto,Arial,sans-serif; margin:0; color:var(--ink); background:#f1f5f9; }}
  .page {{ max-width:920px; margin:0 auto; padding:40px; }}
  header {{ display:flex; align-items:center; justify-content:space-between; border-bottom:3px solid var(--accent); padding-bottom:18px; margin-bottom:26px; }}
  .brand {{ display:flex; align-items:center; gap:12px; }}
  .logo {{ width:42px; height:42px; border-radius:11px; background:linear-gradient(135deg,#a78bfa,#38bdf8); display:flex; align-items:center; justify-content:center; color:#fff; font-weight:800; font-size:20px; }}
  h1 {{ font-size:22px; margin:0; }}
  .sub {{ color:var(--muted); font-size:13px; }}
  .meta {{ text-align:right; font-size:12px; color:var(--muted); }}
  .kpis {{ display:grid; grid-template-columns:repeat(4,1fr); gap:14px; margin-bottom:26px; }}
  .kpi {{ background:var(--panel); border:1px solid var(--line); border-radius:14px; padding:18px; border-top:4px solid var(--muted); }}
  .kpi.good {{ border-top-color:var(--good); }} .kpi.warn {{ border-top-color:var(--warn); }} .kpi.bad {{ border-top-color:var(--bad); }}
  .kpi-val {{ font-size:30px; font-weight:800; }}
  .kpi-label {{ font-size:12px; text-transform:uppercase; letter-spacing:.5px; color:var(--muted); margin-top:2px; }}
  .kpi-sub {{ font-size:12px; color:var(--muted); margin-top:6px; }}
  section {{ background:var(--panel); border:1px solid var(--line); border-radius:14px; padding:22px; margin-bottom:20px; }}
  h2 {{ font-size:15px; margin:0 0 14px; text-transform:uppercase; letter-spacing:.6px; color:var(--accent); }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th, td {{ text-align:left; padding:8px 10px; border-bottom:1px solid var(--line); }}
  th {{ color:var(--muted); font-weight:600; font-size:11px; text-transform:uppercase; }}
  td.num {{ text-align:right; font-variant-numeric:tabular-nums; font-weight:600; }}
  .bar {{ background:#eef2f7; border-radius:6px; height:9px; overflow:hidden; min-width:120px; }}
  .bar span {{ display:block; height:100%; background:linear-gradient(90deg,#6366f1,#38bdf8); }}
  .pill {{ font-size:11px; padding:2px 9px; border-radius:999px; font-weight:600; }}
  .pill.covered {{ background:#dcfce7; color:#166534; }} .pill.partial {{ background:#fef3c7; color:#92400e; }} .pill.gap {{ background:#fee2e2; color:#991b1b; }}
  .grid2 {{ display:grid; grid-template-columns:1fr 1fr; gap:20px; }}
  ul {{ margin:0; padding-left:18px; font-size:13px; line-height:1.7; }}
  .muted {{ color:var(--muted); }}
  .note {{ font-size:11px; color:var(--muted); margin-top:10px; font-style:italic; }}
  .printbtn {{ position:fixed; top:18px; right:18px; background:var(--accent); color:#fff; border:0; padding:10px 18px; border-radius:10px; font-size:13px; font-weight:600; cursor:pointer; box-shadow:0 6px 18px rgba(79,70,229,.3); }}
  footer {{ text-align:center; color:var(--muted); font-size:11px; margin-top:26px; }}
  @media print {{ body {{ background:#fff; }} .printbtn {{ display:none; }} .page {{ padding:0; }} section, .kpi {{ break-inside:avoid; }} }}
</style>
</head>
<body>
<button class="printbtn" onclick="window.print()">Als PDF speichern</button>
<div class="page">
  <header>
    <div class="brand">
      <div class="logo">D</div>
      <div><h1>DOKTRIN-AI Executive Report</h1><div class="sub">Security &amp; System-Health Lagebericht · Host {html.escape(s['hostname'])}</div></div>
    </div>
    <div class="meta">Erstellt: {html.escape(ts)}<br/>Doktrin 8.0 · Risikoklasse {html.escape(s['compliance']['risk_class'])}</div>
  </header>

  <div class="kpis">
    {card("Gesamt-Posture", f"{s['overall_score']}", f"Note {s['overall_grade']}", overall_tone)}
    {card("System Health", f"{s['health']['score']}", s['health']['label'] or s['health']['grade'], health_tone)}
    {card("Security Härtung", f"{sec['hardening_score']}", sec['posture'], sec_tone)}
    {card("Bedrohungslage", s['threat']['level'], f"{s['threat']['signals']} Signale", threat_tone)}
  </div>

  <section>
    <h2>Lage auf einen Blick</h2>
    <div class="grid2">
      <div>
        <table>
          <tr><th>Kennzahl</th><th>Wert</th></tr>
          <tr><td>Doktrin-Zustand</td><td>{html.escape(s['doctrine']['state'])}</td></tr>
          <tr><td>Resonanz</td><td>{html.escape(s['doctrine']['resonance'])}</td></tr>
          <tr><td>Autonomie-Stufe</td><td>{html.escape(s['autonomy']['label'] or s['autonomy']['level'])}</td></tr>
          <tr><td>Offene Findings</td><td>{sec['open_findings']} ({sec['critical_findings']} kritisch/hoch)</td></tr>
          <tr><td>Health-Vorhersagen</td><td>{s['health']['prediction_count']}</td></tr>
        </table>
      </div>
      <div>
        <h2 style="font-size:13px">Priorisierte Maßnahmen</h2>
        <ul>{actions_rows}</ul>
      </div>
    </div>
  </section>

  <section>
    <h2>Compliance-Abdeckung (indikativ)</h2>
    <table>
      <tr><th>Framework</th><th>Abdeckung</th><th class="num">%</th><th>Status</th></tr>
      {fw_rows}
    </table>
    <div class="note">{html.escape(s['compliance']['note'])} · Controls abgedeckt: {s['compliance']['controls_covered']}/{s['compliance']['controls_total']} · Pflichtartefakte {s['compliance']['artifact_completeness']}%</div>
  </section>

  <footer>DOKTRIN-AI · Doctrine-governed, telemetry-native, evidence-driven Ubuntu Control Plane · Vertraulich</footer>
</div>
</body>
</html>"""


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "E"


def _tone(score: int) -> str:
    if score >= 75:
        return "good"
    if score >= 50:
        return "warn"
    return "bad"


def _fw_label(status: str) -> str:
    return {"covered": "Abgedeckt", "partial": "Teilweise", "gap": "Lücke"}.get(status, status)
