#!/usr/bin/python3
"""key-broker: a forwarding proxy that injects API keys on behalf of local callers.

Callers talk plain HTTP over a unix socket and name a key alias in the first
path segment:  POST /openrouter/api/v1/chat/completions
The broker checks the request against that alias's rules, adds the auth header
holding the secret, forwards it to the alias's allowlisted upstream host and
streams the answer back. The secret itself is never sent to the caller.

Standard library only; runs as a systemd service under a dynamic user.
"""
import argparse
import glob
import hmac
import http.client
import http.server
import ipaddress
import json
import os
import re
import socket
import socketserver
import ssl
import struct
import sys
import threading
import time
import urllib.parse

ALIAS_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
HEADER_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
HOST_RE = re.compile(r"^[A-Za-z0-9.-]+(:[0-9]{1,5})?$")
# Headers that describe one hop of a connection; never copied across.
HOP_HEADERS = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
               "te", "trailer", "transfer-encoding", "upgrade", "proxy-connection"}
MAX_BODY = 32 * 1024 * 1024        # largest request body accepted
MAX_CAPTURE = 4 * 1024 * 1024      # largest response kept in memory to read the cost from
REDACTED = b"[REDACTED]"
LISTEN_HOST = "127.0.0.1"                      # base-URL listeners bind here and nowhere else
MIN_LISTEN_PORT = 1024
_AUDIT_LOCK = threading.Lock()


def is_loopback(hostport):
    host = hostport.rsplit(":", 1)[0] if re.search(r":[0-9]+$", hostport) else hostport
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class Refuse(Exception):
    """Raised to turn a request away; carries the HTTP status and a short code."""
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


# ---------------------------------------------------------------- configuration
class Alias:
    def __init__(self, cfg, key):
        self.name = cfg["alias"]
        self.hosts = [h.lower() for h in cfg["hosts"]]
        self.prefixes = cfg.get("path_prefixes") or ["/"]
        self.methods = [m.upper() for m in cfg.get("methods") or []]    # empty = any method
        self.header = cfg.get("header", "Authorization")
        self.header_value = cfg.get("format", "Bearer {key}").replace("{key}", key.decode("latin-1"))
        self.scheme = cfg.get("scheme", "https")
        self.max_requests = cfg.get("max_requests_per_day")      # None = unlimited
        credit = cfg.get("credit") or {}
        self.credit_fields = credit.get("fields", [])
        self.max_credit = credit.get("max_per_day")
        self.callers = cfg.get("allowed_callers") or []
        self.key = key                                           # bytes, only used for scrubbing
        self.listen_port, self.token = None, None                # base-URL mode, set by load_aliases

    @staticmethod
    def validate(cfg):
        if not ALIAS_RE.match(str(cfg.get("alias", ""))):
            raise ValueError("bad alias name")
        hosts = cfg.get("hosts")
        if not hosts or not all(isinstance(h, str) and HOST_RE.match(h) for h in hosts):
            raise ValueError("hosts must be a non-empty list of host[:port]")
        if cfg.get("scheme", "https") not in ("https", "http"):
            raise ValueError("scheme must be https or http")
        if cfg.get("scheme", "https") == "http" and not all(is_loopback(h) for h in hosts):
            raise ValueError("plain http is only allowed for loopback hosts")
        if not HEADER_RE.match(cfg.get("header", "Authorization")):
            raise ValueError("bad header name")
        if "{key}" not in cfg.get("format", "Bearer {key}"):
            raise ValueError("format must contain {key}")
        for m in cfg.get("methods") or []:
            if not isinstance(m, str) or not re.match(r"^[A-Za-z]{3,10}$", m):
                raise ValueError("bad method name")
        for p in cfg.get("path_prefixes") or ["/"]:
            if not p.startswith("/"):
                raise ValueError("path prefixes must start with /")


def _listener_token(cfg, cred_dir):
    """Checks a base-URL listener can be started safely; returns its token or raises ValueError."""
    port = cfg["listen_port"]
    if isinstance(port, bool) or not isinstance(port, int) or not MIN_LISTEN_PORT <= port <= 65535:
        raise ValueError("listen_port must be an integer from %d to 65535" % MIN_LISTEN_PORT)
    if cfg.get("allowed_callers"):
        raise ValueError("allowed_callers cannot be checked over TCP; remove it or the listener")
    try:
        with open(os.path.join(cred_dir, cfg["alias"] + ".token"), "rb") as f:
            token = f.read().rstrip(b"\r\n")
    except OSError:
        raise ValueError("token file missing")
    if len(token) < 32 or re.search(rb"[^\x21-\x7e]", token):
        raise ValueError("token must be 32+ printable ASCII characters without spaces")
    return token


def load_aliases(conf_dir, cred_dir):
    aliases = {}
    for path in sorted(glob.glob(os.path.join(conf_dir, "*.json"))):
        try:
            with open(path) as f:
                cfg = json.load(f)
            Alias.validate(cfg)
            with open(os.path.join(cred_dir, cfg["alias"]), "rb") as f:
                key = f.read().rstrip(b"\r\n")
            if not key or re.search(rb"[\x00-\x1f\x7f-\xff]", key):
                raise ValueError("credential empty or not printable ASCII")
            alias = Alias(cfg, key)
            if "listen_port" in cfg:
                try:
                    alias.token = _listener_token(cfg, cred_dir)
                    alias.listen_port = cfg["listen_port"]
                except ValueError as e:                  # alias still serves the unix socket, just no listener
                    print("key-broker: no listener for %s: %s" % (cfg["alias"], e), file=sys.stderr, flush=True)
            aliases[cfg["alias"]] = alias
        except Exception as e:                       # skip the alias, say why, keep serving others
            print("key-broker: skipping %s: %s" % (os.path.basename(path), type(e).__name__ + ": " + str(e)),
                  file=sys.stderr, flush=True)
    return aliases


# ---------------------------------------------------------------- daily usage
class Usage:
    """Per-alias request and credit counters for the current UTC day, kept in one JSON file."""
    def __init__(self, path):
        self.path, self.lock = path, threading.Lock()
        self.data = {"day": "", "aliases": {}}
        try:
            with open(path) as f:
                self.data = json.load(f)
        except (OSError, ValueError):
            pass

    def _roll(self):
        day = time.strftime("%Y-%m-%d", time.gmtime())
        if self.data.get("day") != day:
            self.data = {"day": day, "aliases": {}}

    def _save(self):
        try:
            tmp = self.path + ".tmp"
            with open(tmp, "w") as f:
                json.dump(self.data, f)
            os.replace(tmp, self.path)
        except OSError:
            pass                                     # counting continues in memory

    def admit(self, alias):
        """Count one request unless a cap is already reached. Returns None or a refusal code."""
        with self.lock:
            self._roll()
            u = self.data["aliases"].setdefault(alias.name, {"requests": 0, "credit": 0.0})
            if alias.max_requests is not None and u["requests"] >= alias.max_requests:
                return "request_cap"
            if alias.max_credit is not None and u["credit"] >= alias.max_credit:
                return "credit_cap"
            u["requests"] += 1
            self._save()
            return None

    def add_credit(self, alias, amount):
        with self.lock:
            self._roll()
            u = self.data["aliases"].setdefault(alias.name, {"requests": 0, "credit": 0.0})
            u["credit"] += amount
            self._save()


def dig(obj, dotted):
    for part in dotted.split("."):
        if not isinstance(obj, dict) or part not in obj:
            return None
        obj = obj[part]
    return obj


def cost_of(obj, fields):
    for f in fields:
        v = dig(obj, f)
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            return float(v)
    return None


def read_cost(captured, content_type, fields):
    """Find the spend an API reports in its reply (JSON body, or the last usable SSE event)."""
    text = captured.decode("utf-8", "replace")
    if "event-stream" in content_type:
        found = None
        for line in text.splitlines():
            if line.startswith("data:") and "[DONE]" not in line:
                try:
                    c = cost_of(json.loads(line[5:]), fields)
                except ValueError:
                    continue
                if c is not None:
                    found = c
        return found
    try:
        return cost_of(json.loads(text), fields)
    except ValueError:
        return None


# ---------------------------------------------------------------- scrubbing
class Scrubber:
    """Replaces the secret with [REDACTED] in a byte stream, even across chunk borders.
    Stops an allowed upstream endpoint that reflects request headers from handing the key back."""
    def __init__(self, key):
        self.key, self.carry = key, b""

    def feed(self, chunk):
        buf = (self.carry + chunk).replace(self.key, REDACTED)
        keep = len(self.key) - 1
        if keep and len(buf) > keep:
            out, self.carry = buf[:-keep], buf[-keep:]
        else:
            out, self.carry = (b"", buf) if keep else (buf, b"")
        return out

    def flush(self):
        out, self.carry = self.carry.replace(self.key, REDACTED), b""
        return out


# ---------------------------------------------------------------- caller identity
def peer_info(sock):
    pid, uid, gid = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
    info = {"pid": pid, "uid": uid, "exe": None, "cmdline": None, "cwd": None}
    for field, link in (("exe", "exe"), ("cwd", "cwd")):
        try:
            info[field] = os.readlink("/proc/%d/%s" % (pid, link))
        except OSError:
            pass                                     # needs CAP_SYS_PTRACE for other users' processes
    try:
        with open("/proc/%d/cmdline" % pid, "rb") as f:
            info["args"] = [a.decode("utf-8", "replace") for a in f.read().split(b"\0") if a]
            info["cmdline"] = " ".join(info["args"])[:200]
    except OSError:
        info["args"] = []
    return info


def caller_allowed(alias, peer):
    """True if the alias has no caller list, or the caller's exe or script path is on it.
    Same-user processes can fake argv, so this is a speed bump, not a wall (see README)."""
    if not alias.callers:
        return True
    cands = []
    if peer["exe"]:
        cands.append(os.path.realpath(peer["exe"]))
    for a in peer.get("args", [])[:2]:               # interpreter scripts: "python3 /path/script.py"
        p = a if os.path.isabs(a) else (os.path.join(peer["cwd"], a) if peer["cwd"] else None)
        if p:
            cands.append(os.path.realpath(p))
    return any(os.path.realpath(c) in cands for c in alias.callers)


# ---------------------------------------------------------------- the proxy
class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"                    # one request per connection, body ends at close
    timeout = 60                                     # a client that goes silent for 60 s is dropped (slowloris)

    def log_message(self, *a):                       # silence stdlib access log (we write our own)
        pass

    def send_error(self, code, message=None, explain=None):      # JSON instead of HTML, for parse errors
        self._reply_json(code, {"error": "bad_request", "message": "malformed request"})

    def _reply_json(self, status, obj):
        body = json.dumps(obj).encode()
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Key-Broker-Refused", "1")
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            pass
        self.ev["status"] = status

    def _handle(self):
        srv = self.server
        self.ev = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "alias": None,
                   "method": self.command, "host": None, "path": None, "status": None,
                   "outcome": "ok", "bytes": 0}
        try:
            if srv.fixed_alias:                      # base-URL mode: TCP has no SO_PEERCRED, so no caller identity
                self.peer = None
                self.ev.update(via="tcp", client_port=self.client_address[1])
            else:
                self.peer = peer_info(self.request)
                self.ev.update(pid=self.peer["pid"], uid=self.peer["uid"], exe=self.peer["exe"],
                               cmdline=self.peer["cmdline"])
            self._serve()
        except Refuse as r:
            self.ev["outcome"] = "denied:" + r.code
            self._reply_json(r.status, {"error": r.code, "message": r.message})
        except Exception as e:                       # never put exception text (could echo secrets) in replies
            self.ev["outcome"] = "error:" + type(e).__name__
            if self.ev["status"] is None:
                self._reply_json(502, {"error": "upstream_error", "message": "upstream request failed"})
        finally:
            srv.audit(self.ev)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _handle

    def _serve(self):
        srv = self.server
        if not self.path.startswith("/"):
            raise Refuse(400, "bad_target", "request target must be a path")
        raw_path, _, query = self.path.partition("?")
        if srv.fixed_alias:
            alias, rest = srv.fixed_alias, raw_path  # base URL maps straight onto the upstream path
            self._check_listener_caller(srv)
        else:
            parts = raw_path.split("/", 2)           # ['', alias, rest]
            alias = srv.aliases.get(parts[1]) if len(parts) > 1 else None
            if alias is None:
                raise Refuse(404, "unknown_alias", "no such alias")
            rest = "/" + (parts[2] if len(parts) > 2 else "")
        self.ev["alias"] = alias.name

        # path: reject anything that could climb out of an allowed prefix
        decoded = urllib.parse.unquote(urllib.parse.unquote(rest))
        if re.search(r"[\x00-\x1f\x7f\\]", decoded) or any(s in ("..", ".") for s in decoded.split("/")):
            raise Refuse(400, "bad_path", "path not allowed")
        self.ev["path"] = rest
        if not any(decoded.startswith(p) for p in alias.prefixes):
            raise Refuse(403, "path_not_allowed", "path is outside this alias's allowed prefixes")

        # host: default is the alias's first host; a caller may pick another one only from the list
        chosen = None if srv.fixed_alias else self.headers.get("X-Key-Broker-Host")   # not honoured on TCP
        host = (chosen or alias.hosts[0]).lower()
        self.ev["host"] = host
        if host not in alias.hosts:
            raise Refuse(403, "host_not_allowed", "host is not allowed for this alias")

        if alias.methods and self.command.upper() not in alias.methods:
            raise Refuse(405, "method_not_allowed", "method is not allowed for this alias")
        if self.peer is not None and not caller_allowed(alias, self.peer):
            raise Refuse(403, "caller_not_allowed", "caller is not on this alias's list")
        if self.headers.get("Transfer-Encoding"):
            raise Refuse(411, "length_required", "send a Content-Length, chunked bodies are not supported")
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise Refuse(400, "bad_length", "bad Content-Length")
        if length < 0 or length > MAX_BODY:
            raise Refuse(413, "too_large", "request body too large")

        why = srv.usage.admit(alias)                 # counts the request if allowed
        if why:
            raise Refuse(429, why, "daily cap reached for this alias")
        body = self.rfile.read(length) if length else None

        # build the upstream request
        out = {}
        for k, v in self.headers.items():
            kl = k.lower()
            if (kl in HOP_HEADERS or kl in ("host", "content-length", "accept-encoding", alias.header.lower())
                    or (srv.fixed_alias and kl == "authorization")      # the listener token never goes upstream
                    or kl.startswith("x-key-broker-")):
                continue
            out[k] = v
        out["Host"] = host
        out["Accept-Encoding"] = "identity"          # compressed replies could not be scrubbed
        out[alias.header] = alias.header_value
        if body is not None:
            out["Content-Length"] = str(len(body))
        target = rest + ("?" + query if query else "")

        if alias.scheme == "https":
            conn = http.client.HTTPSConnection(host, timeout=300, context=ssl.create_default_context())
        else:
            conn = http.client.HTTPConnection(host, timeout=300)
        try:
            conn.request(self.command, target, body=body, headers=out)
            resp = conn.getresponse()
            self._relay(alias, resp)
        finally:
            conn.close()

    def _check_listener_caller(self, srv):
        """Base-URL mode: the Host header must name this listener (stops DNS rebinding), and the bearer token
        must match (stops other local users and web pages that can reach loopback)."""
        if (self.headers.get("Host") or "").lower() not in ("127.0.0.1:%d" % srv.port, "localhost:%d" % srv.port):
            raise Refuse(403, "bad_host_header", "Host header must be this listener's loopback address")
        auth = self.headers.get("Authorization") or ""
        scheme, _, sent = auth.partition(" ")
        if scheme.lower() != "bearer" or not hmac.compare_digest(sent.strip().encode("latin-1", "replace"),
                                                                  srv.fixed_alias.token):
            raise Refuse(401, "bad_token", "missing or wrong listener token")

    def _relay(self, alias, resp):
        enc = (resp.getheader("Content-Encoding") or "identity").lower()
        if enc != "identity":
            raise Refuse(502, "encoded_reply", "upstream sent a compressed reply that cannot be scrubbed")
        scrub = Scrubber(alias.key)
        self.send_response(resp.status, resp.reason)
        ctype = resp.getheader("Content-Type") or ""
        for k, v in resp.getheaders():
            if k.lower() in HOP_HEADERS or k.lower() in ("content-length", "content-encoding"):
                continue
            self.send_header(k, v.encode("latin-1").replace(alias.key, REDACTED).decode("latin-1"))
        self.end_headers()                           # no Content-Length: body ends when we close
        self.ev["status"] = resp.status
        want_cost = bool(alias.credit_fields)
        captured, size = [], 0
        while True:
            chunk = resp.read1(8192)
            piece = scrub.feed(chunk) if chunk else scrub.flush()
            if piece:
                self.ev["bytes"] += len(piece)
                if want_cost and size < MAX_CAPTURE:
                    captured.append(piece)
                    size += len(piece)
                try:
                    self.wfile.write(piece)
                except OSError:
                    self.ev["outcome"] = "client_gone"
                    break
            if not chunk:
                break
        if want_cost:
            c = read_cost(b"".join(captured), ctype, alias.credit_fields)
            if c is not None:
                self.server.usage.add_credit(alias, c)
                self.ev["cost"] = c


def write_audit(afile, ev):
    """One JSON line per request. Contains no keys, tokens or bodies, and no query string."""
    line = json.dumps({k: v for k, v in ev.items() if v is not None}, separators=(",", ":"))
    with _AUDIT_LOCK:
        if afile:
            with open(afile, "a") as f:
                f.write(line + "\n")
        else:
            print(line, flush=True)                  # stdout goes to the journal under systemd


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    request_queue_size = 64
    fixed_alias = None                               # the unix socket serves every alias, named in the path

    def __init__(self, sock_or_path, aliases, usage, audit_file):
        if isinstance(sock_or_path, str):
            if os.path.exists(sock_or_path):
                os.unlink(sock_or_path)
            super().__init__(sock_or_path, Handler)
            os.chmod(sock_or_path, 0o600)
        else:                                        # socket handed over by systemd
            super().__init__(sock_or_path.getsockname(), Handler, bind_and_activate=False)
            self.socket.close()
            self.socket = sock_or_path
        self.aliases, self.usage = aliases, usage
        self._afile = audit_file

    def audit(self, ev):
        write_audit(self._afile, ev)


class TcpServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    """Base-URL mode: loopback TCP, bound to ONE alias. No caller identity is available here."""
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64
    MAX_CONNECTIONS = 64                             # more than this at once are closed unanswered

    def __init__(self, port, alias, usage, audit_file):
        super().__init__((LISTEN_HOST, port), Handler)
        self._slots = threading.BoundedSemaphore(self.MAX_CONNECTIONS)
        self.port, self.fixed_alias, self.usage, self.aliases = port, alias, usage, {}
        self._afile = audit_file

    def audit(self, ev):
        write_audit(self._afile, ev)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--socket", help="bind this path (default: socket passed in by systemd)")
    ap.add_argument("--config-dir", default=os.environ.get("KEY_BROKER_CONFIG_DIR", "/etc/key-broker/aliases"))
    ap.add_argument("--cred-dir", default=os.environ.get("CREDENTIALS_DIRECTORY"))
    ap.add_argument("--state-dir", default=os.environ.get("STATE_DIRECTORY", "/var/lib/key-broker"))
    ap.add_argument("--audit-file", help="append the audit log here instead of stdout")
    a = ap.parse_args()
    if not a.cred_dir:
        sys.exit("key-broker: no credentials directory (run under systemd or pass --cred-dir)")
    aliases = load_aliases(a.config_dir, a.cred_dir)
    print("key-broker: loaded aliases: %s" % (", ".join(sorted(aliases)) or "none"), file=sys.stderr, flush=True)
    usage = Usage(os.path.join(a.state_dir, "usage.json"))
    for al in aliases.values():                      # base-URL listeners, one per alias that asks for one
        if al.listen_port:
            try:
                srv = TcpServer(al.listen_port, al, usage, a.audit_file)
            except OSError as e:
                print("key-broker: cannot listen for %s on %s:%s: %s" % (al.name, LISTEN_HOST, al.listen_port, e.strerror),
                      file=sys.stderr, flush=True)
                continue
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            print("key-broker: base URL for %s at http://%s:%d/" % (al.name, LISTEN_HOST, al.listen_port),
                  file=sys.stderr, flush=True)
    if a.socket:
        target = a.socket
    elif os.environ.get("LISTEN_PID") == str(os.getpid()) and os.environ.get("LISTEN_FDS") == "1":
        target = socket.socket(fileno=3)
    else:
        sys.exit("key-broker: no socket (use --socket or systemd socket activation)")
    Server(target, aliases, usage, a.audit_file).serve_forever()


if __name__ == "__main__":
    main()
