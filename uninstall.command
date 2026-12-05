#!/usr/bin/env bash
# Double-click to remove the Content Sync tool from this machine.
# Two-step typed confirmation; refuses to touch / or your home folder.
set -euo pipefail
cd "$(dirname "$0")"
DIR="$(pwd)"

# Safety guard: never operate on a dangerous root.
case "$DIR" in
  "" | "/" | "$HOME")
    echo "Refusing to run here ($DIR) for safety."; read -r -p "Press Return."; exit 1 ;;
esac

echo "Uninstall Content Sync from:"
echo "    $DIR"
echo
echo "This removes: the virtual environment, archived files (assets/, pages/,"
echo "decrypted/), logs, and your .env (access code)."
read -r -p 'Type REMOVE to continue (anything else cancels): ' ans
[ "$ans" = "REMOVE" ] || { echo "Cancelled. Nothing removed."; read -r -p "Press Return."; exit 0; }

# Stop a running panel, if any.
pkill -f "python3 app.py" 2>/dev/null || true

rm -rf .venv_run assets pages decrypted __pycache__ sync_log.txt server.log .env
echo "Removed the tool's data, environment, and local config."
echo

read -r -p 'Also delete the ENTIRE project folder (code included)? Type DELETE-ALL to confirm: ' ans2
if [ "$ans2" = "DELETE-ALL" ]; then
  PARENT="$(dirname "$DIR")"
  cd "$PARENT"
  rm -rf "$DIR"
  echo "Project folder removed. Content Sync is fully uninstalled."
else
  echo "Kept the code files in $DIR. Data uninstall complete."
fi
read -r -p "Press Return to close."
