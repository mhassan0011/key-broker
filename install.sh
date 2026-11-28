#!/usr/bin/env bash
# Install key-broker. Run as root in a terminal:   sudo ./install.sh [--user NAME] [--dry-run]
# Safe to run again: every step overwrites with the same result.
set -euo pipefail

DRY=0; USER_NAME="${SUDO_USER:-}"
while [ $# -gt 0 ]; do
  case "$1" in
    --user) USER_NAME="$2"; shift 2;;
    --dry-run) DRY=1; shift;;
    *) echo "usage: sudo $0 [--user NAME] [--dry-run]"; exit 2;;
  esac
done
[ -n "$USER_NAME" ] || { echo "Run with sudo from your own account, or pass --user NAME."; exit 2; }
id "$USER_NAME" >/dev/null || { echo "No such user: $USER_NAME"; exit 2; }
[ "$DRY" = 1 ] || [ "$(id -u)" = 0 ] || { echo "Run as root (sudo ./install.sh)."; exit 2; }
command -v systemd-creds >/dev/null || { echo "systemd-creds not found (needs systemd 250+)."; exit 2; }

SRC="$(cd "$(dirname "$0")" && pwd)"
run() { echo "+ $*"; [ "$DRY" = 1 ] || "$@"; }

echo "== key-broker install for user '$USER_NAME' =="
echo "Code is copied to root-owned paths, so processes running as $USER_NAME cannot alter it."
run install -d -m 0755 /usr/local/lib/key-broker
run install -m 0644 "$SRC/lib/broker.py" /usr/local/lib/key-broker/broker.py
run install -m 0644 "$SRC/lib/kb.py"     /usr/local/lib/key-broker/kb.py
run install -m 0755 "$SRC/bin/kb-curl"        /usr/local/bin/kb-curl
run install -m 0755 "$SRC/bin/key-broker-add" /usr/local/bin/key-broker-add

echo "Config: /etc/key-broker (rules readable by all, encrypted keys readable by root only)."
run install -d -m 0755 /etc/key-broker /etc/key-broker/aliases
run install -d -m 0700 /etc/key-broker/creds
run install -d -m 0755 /etc/systemd/system/key-broker.service.d

echo "systemd units (service runs under a throw-away dynamic user; socket is yours alone)."
run install -m 0644 "$SRC/systemd/key-broker.service" /etc/systemd/system/key-broker.service
echo "+ sed s/@USER@/$USER_NAME/ systemd/key-broker.socket > /etc/systemd/system/key-broker.socket"
if [ "$DRY" = 0 ]; then
  sed "s/@USER@/$USER_NAME/" "$SRC/systemd/key-broker.socket" > /etc/systemd/system/key-broker.socket
  chmod 0644 /etc/systemd/system/key-broker.socket
fi
command -v restorecon >/dev/null && run restorecon -R /usr/local/lib/key-broker /usr/local/bin/kb-curl /usr/local/bin/key-broker-add /etc/key-broker || true
run systemctl daemon-reload
run systemctl enable --now key-broker.socket
run systemctl try-restart key-broker.service

if systemd-creds has-tpm2 >/dev/null 2>&1; then
  echo "TPM2: available, key-broker-add will bind keys to it (host+tpm2)."
else
  echo "TPM2: not fully available, key-broker-add will fall back to the host key only."
fi
cat <<MSG

Done. Next:
  sudo key-broker-add openrouter --host openrouter.ai --path-prefix /api/ \\
       --credit-field usage.cost --credit-max-per-day 2
  kb-curl openrouter /api/v1/models
Audit log:  journalctl -u key-broker -o cat      (you need the adm or systemd-journal group)
Python:     sys.path.insert(0, "/usr/local/lib/key-broker"); import kb
MSG
