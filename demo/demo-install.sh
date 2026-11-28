#!/usr/bin/env bash
# Demo install: sudo ./demo/demo-install.sh [--user NAME]
# Installs key-broker (safe to repeat), then adds the alias "demo" with a FAKE key. No real key is involved.
set -euo pipefail
USER_NAME="${SUDO_USER:-}"
while [ $# -gt 0 ]; do
  case "$1" in
    --user) USER_NAME="$2"; shift 2;;
    *) echo "usage: sudo $0 [--user NAME]"; exit 2;;
  esac
done
[ -n "$USER_NAME" ] || { echo "Run with sudo from your own account, or pass --user NAME."; exit 2; }
[ "$(id -u)" = 0 ] || { echo "Run as root: sudo $0"; exit 2; }
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
PORT=18765
FAKE='FAKE-DEMO-KEY-1234'

echo "== Step 1/3: install key-broker for '$USER_NAME' (repeatable) =="
"$ROOT/install.sh" --user "$USER_NAME"

echo
echo "== Step 2/3: reset today's counters for the demo alias only =="
systemctl stop key-broker.service || true
python3 - <<'PY'
import json, os
p = "/var/lib/key-broker/usage.json"
try:
    d = json.load(open(p))
    if d.get("aliases", {}).pop("demo", None) is not None:
        json.dump(d, open(p, "w"))
        print("demo counters cleared")
    else:
        print("no demo counters to clear")
except (OSError, ValueError):
    print("no usage file yet")
PY

echo
echo "== Step 3/3: add alias 'demo' -> 127.0.0.1:$PORT, FAKE key, cap 6 requests/day =="
echo "(the fake key goes in on stdin, not on the command line)"
printf '%s' "$FAKE" | key-broker-add demo --host "127.0.0.1:$PORT" --path-prefix / --max-requests-per-day 6

echo
echo "Done. Demo alias ready. Now, as your normal user (no sudo):"
echo "    $HERE/demo-check.sh"
echo "Remove the demo later with:  sudo $HERE/demo-remove.sh"
