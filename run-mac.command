#!/usr/bin/env bash
# Double-click in Finder (or run in Terminal) to start the Content Sync panel.
# Installs into a throwaway virtual environment and DELETES it on exit, so the
# only lasting requirement is Python 3 itself. Your archive is kept.
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v python3 >/dev/null 2>&1; then
  echo "Python 3 is required. Install the Xcode Command Line Tools with:"
  echo "    xcode-select --install"
  read -r -p "Press Return to close."
  exit 1
fi

if [ ! -f .env ]; then
  echo "First run: set a panel access code (your employees will type this to log in)."
  read -r -p "Access code: " code
  printf 'PANEL_ACCESS_CODE=%s\n' "$code" > .env
fi

VENV=".venv_run"
cleanup() {
  echo
  echo "Cleaning up: removing the virtual environment..."
  deactivate 2>/dev/null || true
  rm -rf "$VENV"
  echo "Done. Your archive in ./assets and ./pages is kept. Nothing else left behind."
}
trap cleanup EXIT INT TERM

echo "Setting up (one-time per run)..."
python3 -m venv "$VENV"
# shellcheck disable=SC1091
source "$VENV/bin/activate"
pip install --quiet --upgrade pip >/dev/null 2>&1 || true
pip install --quiet -r requirements.txt

URL="http://127.0.0.1:8000"
( sleep 3; open "$URL" >/dev/null 2>&1 || true ) &
echo
echo "Panel running at $URL"
echo "Press Ctrl+C here to stop — the environment auto-deletes afterward."
python3 app.py
