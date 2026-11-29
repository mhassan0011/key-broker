"""Tests: run the real broker unprivileged with a fake key against a local fake upstream.
Run:  python3 -m unittest discover -s tests -v
"""
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
import kb  # noqa: E402

FAKE_KEY = "sk-fake-0123456789abcdef-TESTKEY"


class Upstream(http.server.BaseHTTPRequestHandler):
    """Fake API. Records what it received; /echo reflects headers (a hostile or sloppy upstream)."""
    seen = []
    protocol_version = "HTTP/1.0"

    def log_message(self, *a):
        pass

    def _go(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        Upstream.seen.append({"method": self.command, "path": self.path, "headers": dict(self.headers), "body": body})
        if self.path.startswith("/v1/echo"):
            out, ctype = json.dumps({"you_sent": dict(self.headers)}).encode(), "application/json"
        elif self.path.startswith("/v1/sse"):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            for i in range(3):
                self.wfile.write(b'data: {"n": %d}\n\n' % i)
                self.wfile.flush()
                time.sleep(0.05)
            self.wfile.write(b'data: {"usage": {"cost": 0.25}}\n\ndata: [DONE]\n\n')
            return
        else:
            out, ctype = json.dumps({"ok": True, "usage": {"cost": 0.5}}).encode(), "application/json"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    do_GET = do_POST = _go


class Rig:
    """A broker process with its own temp config, credentials, state and socket."""
    def __init__(self, upstream_port, token=None, **alias_overrides):
        self.dir = tempfile.mkdtemp(prefix="kbtest-")
        for d in ("conf", "creds", "state"):
            os.mkdir(os.path.join(self.dir, d))
        cfg = {"alias": "fake", "hosts": ["127.0.0.1:%d" % upstream_port], "path_prefixes": ["/v1/"],
               "scheme": "http", "header": "Authorization", "format": "Bearer {key}",
               "max_requests_per_day": 100}
        cfg.update(alias_overrides)
        with open(os.path.join(self.dir, "conf", "fake.json"), "w") as f:
            json.dump(cfg, f)
        with open(os.path.join(self.dir, "creds", "fake"), "w") as f:
            f.write(FAKE_KEY + "\n")
        if token is not None:                       # base-URL listener token, loaded like systemd LoadCredential
            with open(os.path.join(self.dir, "creds", "fake.token"), "w") as f:
                f.write(token + "\n")
        self.sock = os.path.join(self.dir, "b.sock")
        self.audit = os.path.join(self.dir, "audit.jsonl")
        self.proc = subprocess.Popen(
            [sys.executable, "-I", os.path.join(ROOT, "lib", "broker.py"), "--socket", self.sock,
             "--config-dir", os.path.join(self.dir, "conf"), "--cred-dir", os.path.join(self.dir, "creds"),
             "--state-dir", os.path.join(self.dir, "state"), "--audit-file", self.audit],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        for _ in range(100):
            if os.path.exists(self.sock):
                break
            time.sleep(0.05)

    def req(self, *a, **kw):
        return kb.request(*a, socket_path=self.sock, **kw)

    def audit_lines(self):
        time.sleep(0.1)
        with open(self.audit) as f:
            return [json.loads(l) for l in f if l.strip()]

    def stop(self):
        self.proc.terminate()
        out, err = self.proc.communicate(timeout=10)
        self.outputs = out + err
        text = ""
        if os.path.exists(self.audit):
            with open(self.audit) as f:
                text = f.read()
        shutil.rmtree(self.dir, ignore_errors=True)
        return text


class BrokerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.up = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
        cls.port = cls.up.server_address[1]
        threading.Thread(target=cls.up.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.up.shutdown()

    def setUp(self):
        Upstream.seen.clear()
        self.rigs = []

    def tearDown(self):
        for r in self.rigs:
            audit = r.stop()
            # the key must be nowhere in the audit log, nor in anything the broker printed
            self.assertNotIn(FAKE_KEY, audit)
            self.assertNotIn(FAKE_KEY.encode(), r.outputs)

    def rig(self, **kw):
        r = Rig(self.port, **kw)
        self.rigs.append(r)
        return r

    # --- injection
    def test_key_is_injected_and_client_auth_is_replaced(self):
        r = self.rig()
        resp = r.req("fake", "POST", "/v1/chat", json={"hello": "world"},
                     headers={"Authorization": "Bearer attacker-supplied"})
        self.assertEqual(resp.status, 200)
        got = Upstream.seen[0]
        self.assertEqual(got["headers"]["Authorization"], "Bearer " + FAKE_KEY)
        self.assertEqual(json.loads(got["body"]), {"hello": "world"})
        self.assertEqual(got["headers"]["Host"], "127.0.0.1:%d" % self.port)
        self.assertEqual(got["headers"]["Accept-Encoding"], "identity")
        self.assertNotIn("X-Key-Broker-Host", got["headers"])

    def test_query_string_and_get(self):
        r = self.rig()
        resp = r.req("fake", "GET", "/v1/models", params={"a": "1"})
        self.assertEqual(Upstream.seen[0]["path"], "/v1/models?a=1")
        self.assertTrue(resp.json()["ok"])

    # --- allowlists
    def test_host_not_allowed(self):
        r = self.rig()
        with self.assertRaises(kb.BrokerRefused) as cm:
            r.req("fake", "GET", "/v1/models", host="evil.example")
        self.assertEqual((cm.exception.status, cm.exception.code), (403, "host_not_allowed"))
        self.assertEqual(Upstream.seen, [])

    def test_second_allowed_host_can_be_chosen(self):
        r = self.rig(hosts=["127.0.0.1:%d" % self.port, "localhost:%d" % self.port])
        r.req("fake", "GET", "/v1/models", host="localhost:%d" % self.port)
        self.assertEqual(Upstream.seen[0]["headers"]["Host"], "localhost:%d" % self.port)

    def test_path_prefix_and_traversal(self):
        r = self.rig()
        for path, code in (("/other/thing", "path_not_allowed"), ("/v1/../admin", "bad_path"),
                           ("/v1/%2e%2e/admin", "bad_path"), ("/v1/%252e%252e/admin", "bad_path")):
            with self.assertRaises(kb.BrokerRefused) as cm:
                r.req("fake", "GET", path)
            self.assertEqual(cm.exception.code, code, path)
        self.assertEqual(Upstream.seen, [])

    def test_unknown_alias(self):
        r = self.rig()
        with self.assertRaises(kb.BrokerRefused) as cm:
            r.req("nope", "GET", "/v1/x")
        self.assertEqual(cm.exception.status, 404)

    def test_plain_http_to_remote_host_rejected_at_load(self):
        r = self.rig(hosts=["api.example.com"])   # scheme http + non-loopback: alias must not load
        with self.assertRaises(kb.BrokerRefused) as cm:
            r.req("fake", "GET", "/v1/x")
        self.assertEqual(cm.exception.code, "unknown_alias")

    # --- caps
    def test_request_cap(self):
        r = self.rig(max_requests_per_day=2)
        r.req("fake", "GET", "/v1/a")
        r.req("fake", "GET", "/v1/b")
        with self.assertRaises(kb.BrokerRefused) as cm:
            r.req("fake", "GET", "/v1/c")
        self.assertEqual((cm.exception.status, cm.exception.code), (429, "request_cap"))
        self.assertEqual(len(Upstream.seen), 2)

    def test_credit_cap(self):
        r = self.rig(credit={"fields": ["usage.cost"], "max_per_day": 1.0})   # each call reports 0.5
        r.req("fake", "GET", "/v1/a")
        r.req("fake", "GET", "/v1/b")
        with self.assertRaises(kb.BrokerRefused) as cm:
            r.req("fake", "GET", "/v1/c")
        self.assertEqual(cm.exception.code, "credit_cap")
        self.assertEqual(len(Upstream.seen), 2)

    def test_credit_from_stream(self):
        r = self.rig(credit={"fields": ["usage.cost"], "max_per_day": 0.5})
        resp = r.req("fake", "GET", "/v1/sse", stream=True)
        lines = [l for l in resp.iter_lines() if l.startswith("data:")]
        self.assertEqual(len(lines), 5)
        self.assertIn('"n": 0', lines[0])
        time.sleep(0.2)
        list(r.req("fake", "GET", "/v1/sse", stream=True).iter_lines())   # spend now 0.5 = cap
        time.sleep(0.2)
        with self.assertRaises(kb.BrokerRefused) as cm:
            r.req("fake", "GET", "/v1/a")
        self.assertEqual(cm.exception.code, "credit_cap")

    def test_usage_survives_restart(self):
        r = self.rig(max_requests_per_day=1)
        r.req("fake", "GET", "/v1/a")
        r.proc.terminate()
        r.proc.wait()
        r.proc = subprocess.Popen(r.proc.args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        time.sleep(0.5)
        with self.assertRaises(kb.BrokerRefused) as cm:
            r.req("fake", "GET", "/v1/a")
        self.assertEqual(cm.exception.code, "request_cap")

    # --- secrecy
    def test_reflecting_upstream_cannot_leak_key(self):
        r = self.rig()
        resp = r.req("fake", "GET", "/v1/echo")
        self.assertNotIn(FAKE_KEY, resp.text)
        self.assertIn("[REDACTED]", resp.text)
        self.assertNotIn(FAKE_KEY, json.dumps(resp.headers))

    def test_errors_do_not_contain_key(self):
        r = self.rig(hosts=["127.0.0.1:1"])        # nothing listens: upstream connection fails
        with self.assertRaises(kb.BrokerRefused) as cm:
            r.req("fake", "GET", "/v1/x")
        self.assertEqual(cm.exception.status, 502)
        self.assertNotIn(FAKE_KEY, str(cm.exception))

    def test_scrubber_across_chunk_borders(self):
        sys.path.insert(0, os.path.join(ROOT, "lib"))
        import broker
        key = FAKE_KEY.encode()
        data = b"xx" + key + b"yy" + key + b"z"
        for cut in range(1, len(data)):
            s = broker.Scrubber(key)
            out = s.feed(data[:cut]) + s.feed(data[cut:]) + s.flush()
            self.assertEqual(out, b"xx[REDACTED]yy[REDACTED]z", cut)

    # --- audit and caller identity
    def test_audit_log_contents(self):
        r = self.rig()
        r.req("fake", "POST", "/v1/chat?secret=in-query", json={"prompt": "TOP-SECRET-BODY"})
        with self.assertRaises(kb.BrokerRefused):
            r.req("fake", "GET", "/v1/x", host="evil.example")
        lines = r.audit_lines()
        self.assertEqual(len(lines), 2)
        ok, bad = lines
        self.assertEqual((ok["alias"], ok["method"], ok["path"], ok["status"], ok["outcome"]),
                         ("fake", "POST", "/v1/chat", 200, "ok"))
        self.assertEqual(ok["pid"], os.getpid())
        self.assertEqual(os.path.realpath(ok["exe"]), os.path.realpath(sys.executable))
        self.assertIn("host", ok)
        self.assertEqual(bad["outcome"], "denied:host_not_allowed")
        with open(r.audit) as f:
            raw = f.read()
        for leak in ("TOP-SECRET-BODY", "in-query", FAKE_KEY):
            self.assertNotIn(leak, raw)

    def test_caller_allowlist(self):
        me = os.path.realpath(__file__)
        r = self.rig(allowed_callers=["/nonexistent/other-script.py"])
        with self.assertRaises(kb.BrokerRefused) as cm:
            r.req("fake", "GET", "/v1/a")
        self.assertEqual(cm.exception.code, "caller_not_allowed")
        r2 = self.rig(allowed_callers=[os.path.realpath(sys.executable)])   # exe match
        self.assertEqual(r2.req("fake", "GET", "/v1/a").status, 200)
        # script match: run a child "python script.py" and let only that script in
        script = os.path.join(r2.dir, "child.py")
        with open(script, "w") as f:
            f.write("import sys; sys.path.insert(0, %r); import kb\n"
                    "print(kb.request('fake','GET','/v1/a',socket_path=sys.argv[1]).status)\n" % os.path.join(ROOT, "lib"))
        r3 = self.rig(allowed_callers=[script])
        out = subprocess.run([sys.executable, script, r3.sock], capture_output=True, text=True)
        self.assertEqual(out.stdout.strip(), "200", out.stderr)
        with self.assertRaises(kb.BrokerRefused):                           # this test file is not allowed
            r3.req("fake", "GET", "/v1/a")
        self.assertTrue(me)

    def test_socket_is_private(self):
        r = self.rig()
        self.assertEqual(os.stat(r.sock).st_mode & 0o777, 0o600)

    def test_kb_curl(self):
        if not shutil.which("curl"):
            self.skipTest("curl not installed")
        r = self.rig()
        env = dict(os.environ, KEY_BROKER_SOCKET=r.sock)
        out = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "kb-curl"), "fake", "/v1/models"],
                             capture_output=True, text=True, env=env)
        self.assertEqual(json.loads(out.stdout)["ok"], True, out.stderr)
        self.assertEqual(Upstream.seen[0]["headers"]["Authorization"], "Bearer " + FAKE_KEY)


class AdminTests(unittest.TestCase):
    def test_key_broker_add_stores_encrypted_and_reads_stdin(self):
        if not shutil.which("systemd-creds") or not os.environ.get("KB_TEST_SYSTEMD_CREDS"):
            self.skipTest("uses systemd-creds (may raise a polkit prompt); set KB_TEST_SYSTEMD_CREDS=1 to run")
        d = tempfile.mkdtemp(prefix="kbadd-")
        try:
            script = os.path.join(ROOT, "bin", "key-broker-add")
            r = subprocess.run([sys.executable, script, "demo", "--prefix", d, "--with-key=null",
                                "--host", "api.example.com", "--path-prefix", "/v1/",
                                "--max-requests-per-day", "50", "--credit-field", "usage.cost",
                                "--credit-max-per-day", "2.5"],
                               input=FAKE_KEY + "\n", capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertNotIn(FAKE_KEY, r.stdout + r.stderr)
            cred = d + "/etc/key-broker/creds/demo.cred"
            self.assertNotIn(FAKE_KEY.encode(), open(cred, "rb").read())
            self.assertEqual(os.stat(cred).st_mode & 0o777, 0o600)
            cfg = json.load(open(d + "/etc/key-broker/aliases/demo.json"))
            self.assertEqual(cfg["hosts"], ["api.example.com"])
            self.assertEqual(cfg["credit"], {"fields": ["usage.cost"], "max_per_day": 2.5})
            for f in (d + "/etc/key-broker/aliases/demo.json",):
                self.assertNotIn(FAKE_KEY, open(f).read())
            self.assertIn("LoadCredentialEncrypted=demo:/etc/key-broker/creds/demo.cred",
                          open(d + "/etc/systemd/system/key-broker.service.d/cred-demo.conf").read())
            dec = subprocess.run(["systemd-creds", "decrypt", "--name=demo", cred, "-"], capture_output=True, text=True)
            self.assertEqual(dec.stdout, FAKE_KEY, dec.stderr)
            bad = subprocess.run([sys.executable, script, "Bad Name", "--prefix", d, "--host", "x.com"],
                                 input="k\n", capture_output=True, text=True)
            self.assertNotEqual(bad.returncode, 0)
        finally:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
