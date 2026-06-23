#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────
#  DOKTRIN-AI — Installer für Ubuntu
#  System-Doktrin 8.0 · Foundation Installer
# ─────────────────────────────────────────────────────────────
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV="$DIR/.venv"
ENV_FILE="$DIR/.env"

echo ""
echo "╔══════════════════════════════════════════════════════╗"
echo "║          DOKTRIN-AI — Installer  v8.0               ║"
echo "║          System-Doktrin 8.0 · Ubuntu Suite          ║"
echo "╚══════════════════════════════════════════════════════╝"
echo ""

# ── Python check ─────────────────────────────────────────
if ! command -v python3 &>/dev/null; then
  echo "❌  python3 nicht gefunden. Bitte installieren:"
  echo "    sudo apt install python3 python3-venv python3-pip"
  exit 1
fi

PY="$(python3 --version)"
echo "✅  $PY gefunden."

# ── venv ─────────────────────────────────────────────────
if [ ! -d "$VENV" ]; then
  echo "📦  Erstelle virtuelle Umgebung…"
  python3 -m venv "$VENV"
fi

# shellcheck disable=SC1091
source "$VENV/bin/activate"
echo "✅  Virtuelle Umgebung aktiv: $VENV"

# ── pip install ───────────────────────────────────────────
echo "📦  Installiere Abhängigkeiten…"
pip install --quiet --upgrade pip
pip install --quiet -r "$DIR/requirements.txt"
echo "✅  Abhängigkeiten installiert."

# ── .env ─────────────────────────────────────────────────
if [ ! -f "$ENV_FILE" ]; then
  cat > "$ENV_FILE" <<'EOF'
# DOKTRIN-AI Konfiguration
# Trage deinen Google Gemini API Key ein:
GEMINI_API_KEY=YOUR_GEMINI_API_KEY_HERE

# Optionales Modell (Default: gemini-2.5-flash)
# GEMINI_MODEL=gemini-2.5-flash

# Flask-Port (Standard: 5000)
# FLASK_PORT=5000

# Host-Bindung fuer den lokalen Betrieb
# DOKTRIN_HOST=127.0.0.1

# Standard: kein sudo-Aufruf aus der App. Fuer eng erlaubte Root-Kommandos bewusst auf 1 setzen.
# DOKTRIN_USE_SUDO=0

# Fester Secret Key fuer produktionsnahen Betrieb
# DOKTRIN_SECRET_KEY=change-me

# Pflicht fuer privilegierte Operator-Aktionen wie State-Transitions
# DOKTRIN_OPERATOR_TOKEN=change-this-operator-token

# Optional: Rollen/Scopes fuer mehrere Operatoren als JSON
# DOKTRIN_OPERATOR_TOKENS={"alice":{"token":"...","role":"admin","scopes":["apply","rollback","state_transition","policy_reload","emergency"]}}

# Optionaler Intervall fuer den lokalen Executor-Tick-Service
# DOKTRIN_EXECUTOR_TICK_SECONDS=15
EOF
  echo "⚙️   .env Datei erstellt: $ENV_FILE"
  echo "    ➜  Bitte GEMINI_API_KEY in .env eintragen!"
else
  echo "✅  .env bereits vorhanden."
fi

chmod 600 "$ENV_FILE" 2>/dev/null || true

# ── Desktop launcher ──────────────────────────────────────
LAUNCHER="$HOME/.local/share/applications/doktrin-ai.desktop"
if [ ! -f "$LAUNCHER" ]; then
  cat > "$LAUNCHER" <<EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=DOKTRIN-AI
Comment=Ubuntu AI Management Suite · System-Doktrin 8.0
Exec=bash -c 'cd "$DIR" && source .venv/bin/activate && python app.py & sleep 2 && xdg-open http://localhost:5000'
Icon=utilities-system-monitor
Terminal=false
Categories=Utility;System;
StartupNotify=true
EOF
  echo "🖥️   Desktop-Launcher erstellt: $LAUNCHER"
fi

echo ""
echo "══════════════════════════════════════════════════════"
echo "  FERTIG! Starte DOKTRIN-AI mit:"
echo ""
echo "    cd $(realpath "$DIR")"
echo "    source .venv/bin/activate"
echo "    python app.py"
echo ""
echo "  Dann Browser öffnen: http://localhost:5000"
echo ""
echo "  Produktionsnahe Artefakte:"
echo "    systemd web:      $DIR/deploy/systemd/doktrin-ai-web.service"
echo "    systemd executor: $DIR/deploy/systemd/doktrin-ai-executor.service"
echo "    sudoers Beispiel: $DIR/deploy/sudoers/doktrin-ai-minimal"
echo ""
echo "  Wichtige Hinweise:"
echo "    - Default bleibt fail-closed und lokal auf 127.0.0.1"
echo "    - Privilegierte Aktionen nur nach Review der Policy- und sudoers-Beispiele aktivieren"
echo "    - Fuer Root-nahe Ausfuehrung bevorzugt separaten lokalen Executor-Service nutzen"
echo "══════════════════════════════════════════════════════"
echo ""
