#!/usr/bin/env bash
# Remove key-broker. Run as root:  sudo ./uninstall.sh [--purge] [--dry-run]
# Without --purge the encrypted keys and rules in /etc/key-broker and the usage counters are kept.
set -euo pipefail
DRY=0; PURGE=0
for a in "$@"; do case "$a" in --dry-run) DRY=1;; --purge) PURGE=1;; *) echo "usage: sudo $0 [--purge] [--dry-run]"; exit 2;; esac; done
[ "$DRY" = 1 ] || [ "$(id -u)" = 0 ] || { echo "Run as root (sudo ./uninstall.sh)."; exit 2; }
run() { echo "+ $*"; [ "$DRY" = 1 ] || "$@"; }

run systemctl disable --now key-broker.socket key-broker.service || true
run rm -f /etc/systemd/system/key-broker.service /etc/systemd/system/key-broker.socket
run rm -f /usr/local/bin/kb-curl /usr/local/bin/key-broker-add
run rm -rf /usr/local/lib/key-broker
if [ "$PURGE" = 1 ]; then
  run rm -rf /etc/key-broker /etc/systemd/system/key-broker.service.d /var/lib/private/key-broker /var/lib/key-broker
else
  echo "Kept /etc/key-broker (encrypted keys, rules) and the service drop-ins. Use --purge to delete them."
fi
run systemctl daemon-reload
echo "Done."
