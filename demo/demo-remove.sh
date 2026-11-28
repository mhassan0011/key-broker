#!/usr/bin/env bash
# Remove only the demo alias. The broker stays installed for the real key.   sudo ./demo/demo-remove.sh
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Run as root: sudo $0"; exit 2; }
echo "== removing alias 'demo' (cred file, drop-in, rules) and restarting the service =="
key-broker-add --remove demo
systemctl stop key-broker.service || true
python3 - <<'PY'
import json
p = "/var/lib/key-broker/usage.json"
try:
    d = json.load(open(p)); d.get("aliases", {}).pop("demo", None); json.dump(d, open(p, "w"))
except (OSError, ValueError):
    pass
PY
echo "Done. key-broker itself is still installed; 'key-broker-add --list' shows what is left."
