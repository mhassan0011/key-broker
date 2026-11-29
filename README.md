# key-broker

A small local broker that lets scripts use an API key without any program on the machine, including AI coding agents
running as you, being able to read it.

The key is stored encrypted and is decrypted only inside a system service that runs under its own throw-away user.
Scripts do not ask for the key. They send their API request to the broker over a unix socket, naming a key alias. The
broker adds the authentication header and forwards the request, but only to the hosts and paths you listed for that alias.

```
 your script ──HTTP over unix socket──▶ key-broker (own user, holds key) ──HTTPS + key──▶ api.example.com
   no key                                 checks host, path, caps, caller
```

Python standard library only. About 550 lines of code (service and client). Linux with systemd 250 or newer (tested on Fedora).

## Why

Tools such as `pass`, `secret-tool`, `.env` files and `sops` all end the same way: the key is decrypted for a process
that runs as you, so anything else running as you can do the same. That includes an AI agent that you let run
commands unsandboxed. File permissions between processes of one user protect nothing.

The broker moves the key to a different user, and gives callers a narrower thing than the key: the ability to make
requests to named hosts within limits.

## Threat model

**What it stops**

- A program or AI agent running as your user reading the key: from disk (the encrypted file is root-only and
  only the service can decrypt it), from environment variables, shell history, or process memory (the service runs as a
  different user).
- Sending the key to somewhere else. The key is injected only into requests to the alias's allowlisted hosts and path
  prefixes. Path tricks (`..`, encoded dots) are refused. Redirects are passed back to the caller, not followed, so the
  key never goes along.
- An allowed API that reflects request headers back (a debug or echo endpoint). The broker replaces the key with
  `[REDACTED]` in response headers and bodies. It forces `Accept-Encoding: identity` and refuses compressed replies so
  this cannot be bypassed with gzip.
- Runaway spending. Each alias has a daily request cap and an optional daily credit cap.
- Silent use. Every request is logged with the caller's pid, executable and command line.

**What it does not stop**

- A program running as you can still **use** an allowed alias, within its caps. If an AI can run `kb-curl`, it can
  spend your credit on that API. The caps and the audit log limit and reveal this; they do not prevent it. For a hard
  limit, also create the upstream key with a spending limit at the provider.
- Root. Anyone who can become root (a `sudo` that does not ask, or a cached `sudo` timestamp) can decrypt the credential
  or read the service's memory. Root is outside this tool's model.
- Encoded leaks. Scrubbing matches the exact key bytes. An upstream that returns the key base64-encoded or split up would
  get through. Only list upstreams you trust not to do that.
- Caller identity is weak against same-user attackers. The kernel supplies the real pid (via `SO_PEERCRED`), so
  `/proc/<pid>/exe` is trustworthy at the moment of the call. The command line is not: a same-user process can set its
  own `argv`. The optional per-alias `allowed_callers` list matches the executable path or the script path (first two
  arguments). It stops accidents and casual use, and keeps a log honest. It does **not** stop a hostile same-user
  program, and it cannot tell scripts apart when they all run under the same interpreter, because a program can start
  `python3 /allowed/script.py` itself, or run python with the allowed script's name in `argv`. Treat it as a speed bump.
- Base-URL mode (see above) has no caller identity at all; it relies on the token, the loopback bind, the caps and a
  credit limit on the provider's key.
- The pid lookup can race with a process that exits right after connecting. The audit line may then lack `exe`.
- The `cmdline` in the audit log is recorded (cut at 200 characters). A command line containing a secret as an
  argument would be written to the log. The broker never logs request bodies, query strings, headers or keys.
- The machine's disk key. With `host+tpm2` the credential is useless on another computer. With the `host` fallback
  (no TPM) it is only protected by root's host key file.

## Install

Needs `sudo`, run by you in a terminal. Read `install.sh` first; it prints each step.

```
sudo ./install.sh              # or: sudo ./install.sh --dry-run   (show only)
sudo key-broker-add openrouter --host openrouter.ai --path-prefix /api/ \
     --max-requests-per-day 500 --credit-field usage.cost --credit-max-per-day 2
```

`key-broker-add` reads the key from stdin (hidden prompt, or pipe it in); it is never taken from an argument.

The install:

- copies the code to `/usr/local/lib/key-broker` and two commands to `/usr/local/bin` (root-owned);
- creates `/etc/key-broker/aliases` (rules, world-readable) and `/etc/key-broker/creds` (encrypted keys, root only);
- adds `key-broker.service` (a systemd `DynamicUser`, hardened) and `key-broker.socket`, owned by the installing user, mode 0600;
- enables the socket. The service starts on first use.

`key-broker-add` encrypts with `systemd-creds encrypt --with-key=host+tpm2` (falls back to `host` if the TPM is not usable)
and adds a `LoadCredentialEncrypted=` drop-in so systemd decrypts it for the service only.

Remove with `sudo ./uninstall.sh` (add `--purge` to delete stored keys).

## Use

From a shell:

```
kb-curl openrouter /api/v1/models
kb-curl openrouter /api/v1/chat/completions -H 'Content-Type: application/json' \
        -d '{"model":"...","messages":[{"role":"user","content":"hi"}]}'
```

From Python:

```python
import sys; sys.path.insert(0, "/usr/local/lib/key-broker")
import kb

r = kb.request("openrouter", "POST", "/api/v1/chat/completions",
               json={"model": "...", "messages": [{"role": "user", "content": "hi"}]})
print(r.status, r.json())

for line in kb.request("openrouter", "POST", "/api/v1/chat/completions", json={..., "stream": True},
                       stream=True).iter_lines():
    ...
```

`kb.BrokerRefused` is raised when the broker says no (unknown alias, host or path not allowed, cap reached, caller not allowed).
It carries `.status` and `.code`.

Any HTTP client works: `curl --unix-socket /run/key-broker/broker.sock http://key-broker/<alias>/<upstream path>`.
`X-Key-Broker-Host: <host>` selects another allowed host of the alias.

Audit log (JSON lines, no keys or bodies): `journalctl -u key-broker -o cat`.
Fields: `ts, alias, pid, uid, exe, cmdline, method, host, path, status, bytes, cost, outcome`.

### Base-URL mode (optional, off by default)

For programs that cannot use a unix socket but let you set an API base URL (opencode, SDKs). An alias that has
`"listen_port": 18790` also gets a plain-HTTP listener on `127.0.0.1:18790` and nowhere else. One listener serves
exactly one alias, so there is no alias segment: the client's base URL `http://127.0.0.1:18790/api/v1` is forwarded to
`https://openrouter.ai/api/v1/...`. The same host and path allowlist, daily request and credit caps, audit log and
`[REDACTED]` scrubbing (streamed replies included) apply, and the caps are shared with the unix socket.

```
sudo key-broker-add openrouter-opencode --host openrouter.ai --path-prefix /api/ \
     --credit-field usage.cost --credit-max-per-day 1 --listen-port 18790
```

This makes a random token. The broker holds one copy; yours is written to `~/.config/key-broker/<alias>.token` (mode
0600, or `--token-out`). The client sends it as its API key (`Authorization: Bearer <token>`); the broker checks it,
discards it and injects the real key. It must also see `Host: 127.0.0.1:<port>` or `localhost:<port>`.

What protects this path, since TCP gives no caller identity (`SO_PEERCRED` does not exist for it):
the dedicated alias, a credit limit set on the provider's own key, the loopback-only bind, the token (stops other
local users, and web pages in your browser that can reach loopback, as a page cannot set `Authorization` without a
rejected preflight) and the Host check (stops DNS rebinding). Not covered: any program running as you can read the
token file and use the alias, within its caps, exactly as it could use the unix socket. The audit lines say
`"via":"tcp"` and carry the client port but no pid or exe. An alias with `allowed_callers` gets no listener (the list
cannot be enforced), a missing or short token file means no listener, and a port that is taken or below 1024 is
skipped with a message; the unix socket keeps working in each case. Requests need a `Content-Length`; chunked request
bodies are refused. The service must be running to listen: `key-broker-add` enables it for you. Idle clients are dropped after 60 s and
at most 64 connections are served at once. The token protects the TCP path only: the unix socket (yours alone, mode
0600) still serves the alias without it. Give a listener alias narrow `--path-prefix` values (for OpenRouter:
`/api/v1/chat/completions` and `/api/v1/models`) so the key's account and credit endpoints are unreachable. Credit
counting reads the spend the reply reports; replies without it (and streams over 4 MB) are not counted, so the limit set
on the provider's own key is the real cap.

### Alias rules

`/etc/key-broker/aliases/<alias>.json`:

```json
{
  "alias": "openrouter",
  "hosts": ["openrouter.ai"],
  "path_prefixes": ["/api/"],
  "methods": ["GET"],
  "header": "Authorization",
  "format": "Bearer {key}",
  "max_requests_per_day": 500,
  "credit": {"fields": ["usage.cost"], "max_per_day": 2.0},
  "allowed_callers": []
}
```

`methods` is optional (omitted or empty = any method); a refused method is not counted against the caps. The key header
is configurable: for an API that wants `X-Subscription-Token: <key>` use `"header": "X-Subscription-Token", "format": "{key}"`
(`key-broker-add --header X-Subscription-Token --format '{key}' --method GET`).

Request counts are checked before forwarding. Credit is read from the reply (a dotted JSON path, in a JSON body or the
events of a stream) and added after, so a single request can overshoot the cap by its own cost. Counters reset at 00:00 UTC
and survive restarts. A cap of zero requests per day means unlimited.

Edit the rules file with root, then `sudo systemctl restart key-broker`.

## Tests

```
python3 -m unittest discover -s tests -v
```

They run the real broker unprivileged against a local fake upstream with a fake key. They cover injection, host and path
refusal, request and credit caps, the audit log, the key never appearing in logs, replies or errors, caller allowlists,
and `key-broker-add` (using `systemd-creds` with the null key).

## How this differs from existing tools

Written from reading the projects' READMEs and, for two of them, their source. Check them yourself before choosing; they move fast.

| Tool | Closest to | Where it differs from key-broker |
|---|---|---|
| [mikekelly/gap](https://github.com/mikekelly/gap) (Rust) | Same shape: a proxy under its own system user, with host matching. | On Linux its database encryption key comes from an environment variable of the process that starts it, so who starts it holds the key. key-broker uses `systemd-creds` with the TPM, so no environment variable or file readable by your user holds a key. gap is larger (plugins, activity database). |
| [tech4242/aquaman](https://github.com/tech4242/aquaman) (Node) | Has a `systemd-creds` backend, a unix socket and an audit log. | It runs as your own user, so a same-user process shares its privileges. key-broker runs the service as a different user, which is the point. |
| [superfly/tokenizer](https://github.com/superfly/tokenizer) (Go) | Injects secrets into outgoing requests; secrets are sealed blobs only the proxy can open. | Designed as a network proxy for services, listening on TCP. Callers hold the sealed blob, so it suits deployment more than a single laptop. No unix-socket peer identification or per-key daily caps in what I read. |
| `pass`, `gopass`, `secret-tool` (keyring), `sops`, `.env` loaders | Store secrets safely at rest. | They decrypt for your user, so anything running as you can run the same command and read the key. They protect the file, not the running session. key-broker never gives the key to the caller. |
| Claude Code sandbox credential masking (and Anthropic's `sandbox-runtime`) | Also swaps a fake token for the real one in a proxy outside the sandbox, so sandboxed commands never see the key. | Applies only to commands run inside the sandbox. The Read tool, hooks and MCP servers run outside it, and if you run the agent unsandboxed (to let it administer the machine) it does nothing. key-broker protects against any same-user process regardless of sandboxing, but it does not replace a sandbox for file access. They can be combined. |

None of these combine a different-user service, a TPM-bound credential, a unix socket limited to one user, allowlisted
hosts and paths, scrubbing of reflected keys and daily caps in one small package. That gap is why this exists. It is also
a young, single-author tool; the others have more users and more review.

## Files

```
lib/broker.py            the service
lib/kb.py                Python client
bin/kb-curl              curl wrapper
bin/key-broker-add       admin: store a key and its rules (root)
systemd/                 service and socket units
install.sh uninstall.sh  run by you with sudo
tests/                   unit tests
```

## Licence

MIT.
