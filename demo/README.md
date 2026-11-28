# Demo with a fake key

Hassan, in Konsole, from the key-broker folder (`cd ~/1claude-workplace/tools/key-broker`):

1. `sudo ./demo/demo-install.sh` (installs the broker and adds a demo alias with the fake key FAKE-DEMO-KEY-1234; enter your password once)
2. `./demo/demo-check.sh` (no sudo; starts a pretend API on your machine, runs the tests, prints PASS or FAIL for each, then stops it)
3. `sudo ./demo/demo-remove.sh` (when done: removes only the demo alias; the broker stays installed for the real key)

Safe to repeat step 1. If the check says the daily cap is used up, run step 1 again; it resets the demo counters.

## What the check proves

- (a) A request through `kb-curl` reaches the pretend API with the Authorization header, but the broker's reply to you shows `[REDACTED]`, not the key.
- (b) A host that is not on the alias list, a `..` path trick and an unknown alias are all refused.
- (c) You cannot read the stored (encrypted) key, and the fake key text is not found in the rules folder, your own config folders or the log.
- (d) After 6 requests in a day the broker refuses more (the demo cap).
- (e) Every request, including the refused ones, is in the audit log: `journalctl -u key-broker -o cat`. If your user is not in the `adm` or `systemd-journal` group, the check says so and skips the log tests.

## Files

- `echo-server.py` pretend API on 127.0.0.1:18765, returns the headers it received. Run as you, not a service.
- `demo-install.sh`, `demo-remove.sh` run with sudo.
- `demo-check.sh` runs without sudo.
