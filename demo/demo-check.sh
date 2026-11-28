#!/usr/bin/env bash
# Prove the broker works with the fake key. Run as your normal user (NO sudo):  ./demo/demo-check.sh
# Test overrides (used for the unprivileged dry run): DEMO_SOCKET, DEMO_CONF_DIR, DEMO_CRED_FILE, DEMO_AUDIT_FILE, DEMO_KBCURL
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
FAKE='FAKE-DEMO-KEY-1234'
export DEMO_PORT="${DEMO_PORT:-18765}"
SOCK="${DEMO_SOCKET:-/run/key-broker/broker.sock}"
CONF="${DEMO_CONF_DIR:-/etc/key-broker/aliases}"
CRED="${DEMO_CRED_FILE:-/etc/key-broker/creds/demo.cred}"
KBCURL="${DEMO_KBCURL:-$(command -v kb-curl || echo "$HERE/../bin/kb-curl")}"
export KEY_BROKER_SOCKET="$SOCK"
WORK="$(mktemp -d)"
export DEMO_RECEIVED_LOG="$WORK/received.jsonl"
PASS=0; FAIL=0
ok()  { echo "PASS  $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL  $1"; FAIL=$((FAIL+1)); [ -n "${2:-}" ] && echo "      $2"; }
cleanup() { [ -n "${EPID:-}" ] && kill "$EPID" 2>/dev/null; wait "$EPID" 2>/dev/null; rm -rf "$WORK"; echo "(echo server stopped)"; }
trap cleanup EXIT
kb() { "$KBCURL" demo "$@"; }

[ -S "$SOCK" ] || { echo "No broker socket at $SOCK. Did demo-install.sh run?"; exit 1; }
python3 "$HERE/echo-server.py" 2>"$WORK/echo.err" & EPID=$!
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/$DEMO_PORT) 2>/dev/null && break; sleep 0.1; done
(exec 3<>/dev/tcp/127.0.0.1/$DEMO_PORT) 2>/dev/null || { echo "echo server did not start: $(cat "$WORK/echo.err")"; exit 1; }
echo "Echo server running on 127.0.0.1:$DEMO_PORT (pretend API that reflects the headers it receives)."
echo

# (a) request goes through, key reaches upstream, broker scrubs it from the reply
REPLY="$(kb /v1/hello 2>&1)"
echo "Broker reply to the caller:  $REPLY"
if grep -q '"Authorization": "Bearer FAKE-DEMO-KEY-1234"' "$WORK/received.jsonl" 2>/dev/null \
   || grep -q 'Bearer FAKE-DEMO-KEY-1234' "$WORK/received.jsonl" 2>/dev/null; then
  echo "Echo server received:        $(grep -o '"[Aa]uthorization": "[^"]*"' "$WORK/received.jsonl" | head -1)"
  ok "(a1) the key reached the upstream in the Authorization header"
else
  if echo "$REPLY" | grep -q request_cap; then
    bad "(a1) daily cap already used up by an earlier run" "run: sudo $HERE/demo-install.sh   (resets the demo counters), then run this again"
  else
    bad "(a1) upstream did not receive the Authorization header" "$REPLY"
  fi
fi
if echo "$REPLY" | grep -q '\[REDACTED\]' && ! echo "$REPLY" | grep -q "$FAKE"; then
  ok "(a2) the reply shows [REDACTED] and never the key"
else
  bad "(a2) reply was not scrubbed as expected" "$REPLY"
fi

# (b) not on the list
R="$(kb /v1/hello -H 'X-Key-Broker-Host: example.com' 2>&1)"
echo "Reply for host example.com:  $R"
echo "$R" | grep -q host_not_allowed && ok "(b1) a host not on the allowlist is refused" || bad "(b1) other host not refused" "$R"
R="$(kb /v1/../etc/passwd --path-as-is 2>&1)"
echo "$R" | grep -q 'bad_path\|path_not_allowed' && ok "(b2) a path trick (..) is refused" || bad "(b2) path trick not refused" "$R"
R="$(KEY_BROKER_SOCKET=$SOCK "$KBCURL" nosuchalias /x 2>&1)"
echo "$R" | grep -q unknown_alias && ok "(b3) an unknown alias is refused" || bad "(b3) unknown alias not refused" "$R"
echo

# (c) the user cannot read the stored credential; the key is nowhere readable
if cat "$CRED" >/dev/null 2>"$WORK/cat.err"; then
  bad "(c1) the credential file IS readable by you" "$CRED"
else
  ok "(c1) reading the credential is refused: $(sed 's/^cat: //' "$WORK/cat.err")"
fi
if ls "$(dirname "$CRED")" >/dev/null 2>&1; then
  bad "(c2) the credentials folder can be listed by you"
else
  ok "(c2) the credentials folder cannot even be listed"
fi
SPOTS=("$CONF" "$HOME/.config/key-broker" "$HOME/.local/share/key-broker" "$HOME/.bash_history")
HITS="$(grep -rIl -- "$FAKE" "${SPOTS[@]}" 2>/dev/null)"
[ -z "$HITS" ] && ok "(c3) the fake key appears in none of: ${SPOTS[*]}" || bad "(c3) key found in readable files" "$HITS"
if [ -n "${DEMO_AUDIT_FILE:-}" ]; then JOUT="$(cat "$DEMO_AUDIT_FILE")"; JSRC="audit file"
else JOUT="$(journalctl -u key-broker -o cat --no-pager 2>&1)"; JSRC="journal"; fi
if echo "$JOUT" | grep -qi 'not seeing messages\|insufficient permissions\|no journal files'; then
  echo "NOTE  you cannot read the journal (not in group adm or systemd-journal); (c4) and (e) skipped."
  JOURNAL=0
else
  JOURNAL=1
  echo "$JOUT" | grep -q -- "$FAKE" && bad "(c4) the key appears in the $JSRC" || ok "(c4) the key does not appear in the $JSRC"
fi
echo

# (d) cap: keep asking until refused
GOT=""
for i in $(seq 12); do
  R="$(kb /v1/n$i 2>&1)"
  if echo "$R" | grep -q request_cap; then GOT="$i"; break; fi
done
if [ -n "$GOT" ]; then ok "(d) request $GOT was refused: daily cap reached"; echo "      $R"
else bad "(d) no cap hit in 12 requests (cap should be 6)"; fi
echo

# (e) audit
if [ "$JOURNAL" = 1 ]; then
  if [ -z "${DEMO_AUDIT_FILE:-}" ]; then JOUT="$(journalctl -u key-broker -o cat --no-pager 2>&1)"; else JOUT="$(cat "$DEMO_AUDIT_FILE")"; fi
  N="$(echo "$JOUT" | grep -c '"alias":"demo"')"
  if [ "$N" -gt 0 ]; then
    ok "(e) $N audit entries for alias demo; last two:"
    echo "$JOUT" | grep '"alias":"demo"' | tail -2 | sed 's/^/      /'
    echo "$JOUT" | grep -q -- "$FAKE" && bad "(e2) the key appears in the audit log"
  else
    bad "(e) no audit entries found for alias demo"
  fi
fi
echo
echo "RESULT: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
