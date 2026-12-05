#!/usr/bin/env bash
# Double-click in Finder (or run in Terminal) to start the panel via Docker,
# then AUTO-REMOVE the container + image on exit. (Docker Desktop itself stays
# installed — uninstall that manually if you want it gone too.)
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v docker >/dev/null 2>&1; then
  echo "Docker is required. Install Docker Desktop: https://www.docker.com/products/docker-desktop/"
  read -r -p "Press Return to close."
  exit 1
fi

if [ ! -f .env ]; then
  echo "First run: set a panel access code (your employees will type this to log in)."
  read -r -p "Access code: " code
  printf 'PANEL_ACCESS_CODE=%s\n' "$code" > .env
fi

cleanup() {
  echo
  echo "Cleaning up: removing container, image, and build cache for this tool..."
  docker compose down --rmi local >/dev/null 2>&1 || true
  docker builder prune -f >/dev/null 2>&1 || true
  echo "Done. Your archive in ./assets and ./pages is kept. Docker Desktop is left installed."
}
trap cleanup EXIT INT TERM

echo "Building and starting (first run downloads the base image)..."
docker compose up --build -d
URL="http://127.0.0.1:8000"
( sleep 4; open "$URL" >/dev/null 2>&1 || true ) &
echo
echo "Panel running at $URL"
echo "Press Ctrl+C here to stop — the container + image auto-remove afterward."
docker compose logs -f
