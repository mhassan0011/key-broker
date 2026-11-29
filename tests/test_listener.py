"""Tests for base-URL mode: a loopback-only TCP listener bound to one alias. Fake key, fake upstream.
Run:  python3 -m unittest discover -s tests -v
"""
import http.client
import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from test_broker import FAKE_KEY, ROOT, Rig, Upstream

TOKEN = "kbt-0123456789abcdef0123456789abcdef"


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_port(port):
    for _ in range(60):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


class ListenerTests(unittest.TestCase):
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
            for secret in (FAKE_KEY, TOKEN):
                self.assertNotIn(secret, audit)
                self.assertNotIn(secret.encode(), r.outputs)

    def rig(self, listen=True, token=TOKEN, expect_up=True, **kw):
        lp = free_port() if listen else None
        if lp:
            kw["listen_port"] = lp
        r = Rig(self.port, token=token, **kw)
        r.lport = lp
        self.rigs.append(r)
        if lp and expect_up:
            self.assertTrue(wait_port(lp), "listener did not come up")
        else:
            time.sleep(0.5)
        return r

    def call(self, r, method="POST", path="/v1/chat", body=b'{"hi":1}', headers=None, token=TOKEN, host=None):
        c = http.client.HTTPConnection("127.0.0.1", r.lport, timeout=10)
        h = {"Content-Type": "application/json"}
        if token:
            h["Authorization"] = "Bearer " + token
        h.update(headers or {})
        if host:
            h["Host"] = host
        c.request(method, path, body=body, headers=h)
        resp = c.getresponse()
        data = resp.read()
        c.close()
        return resp, data

    # --- happy path
    def test_key_injected_client_auth_stripped_path_verbatim(self):
        r = self.rig()
        resp, data = self.call(r, path="/v1/chat?x=1")
        self.assertEqual(resp.status, 200)
        got = Upstream.seen[0]
        self.assertEqual(got["path"], "/v1/chat?x=1")           # no alias segment in base-URL mode
        self.assertEqual(got["headers"]["Authorization"], "Bearer " + FAKE_KEY)
        self.assertEqual(json.loads(got["body"]), {"hi": 1})
        self.assertEqual(got["headers"]["Host"], "127.0.0.1:%d" % self.port)

    def test_listener_off_by_default(self):
        r = self.rig(listen=False)
        self.assertEqual(r.proc.poll(), None)
        self.assertEqual(r.req("fake", "GET", "/v1/a").status, 200)

    def test_bound_to_loopback_only(self):
        sys.path.insert(0, os.path.join(ROOT, "lib"))
        import broker
        srv = broker.TcpServer(free_port(), None, None, None)
        try:
            self.assertEqual(srv.server_address[0], "127.0.0.1")
        finally:
            srv.server_close()

    # --- token and host checks
    def test_missing_or_wrong_token_refused(self):
        r = self.rig()
        for tok in (None, "wrong-token", TOKEN + "x", TOKEN[:-1]):
            resp, data = self.call(r, token=tok)
            self.assertEqual(resp.status, 401, tok)
            self.assertEqual(json.loads(data)["error"], "bad_token")
        self.assertEqual(Upstream.seen, [])

    def test_foreign_host_header_refused(self):
        r = self.rig()                                      # DNS-rebinding defence
        for host in ("evil.example", "evil.example:%d" % r.lport, "127.0.0.1:1"):
            resp, _ = self.call(r, host=host)
            self.assertEqual(resp.status, 403, host)
        resp, _ = self.call(r, host="localhost:%d" % r.lport)
        self.assertEqual(resp.status, 200)
        self.assertEqual(len(Upstream.seen), 1)

    def test_no_token_file_means_no_listener(self):
        r = self.rig(token=None, expect_up=False)
        self.assertFalse(wait_port(r.lport))
        self.assertEqual(r.req("fake", "GET", "/v1/a").status, 200)          # unix side unaffected

    def test_caller_allowlist_alias_gets_no_listener(self):
        r = self.rig(allowed_callers=[os.path.realpath(sys.executable)], expect_up=False)
        self.assertFalse(wait_port(r.lport))

    def test_bad_ports_are_not_bound(self):
        for bad in (80, 70000, "x", 0, True):
            r = self.rig(listen=False, listen_port=bad)
            self.assertEqual(r.proc.poll(), None, bad)
            self.assertEqual(r.req("fake", "GET", "/v1/a").status, 200, bad)

    def test_port_in_use_does_not_stop_unix_side(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        try:
            r = self.rig(listen=False, listen_port=s.getsockname()[1])
            self.assertEqual(r.req("fake", "GET", "/v1/a").status, 200)
        finally:
            s.close()

    # --- same alias rules as the unix socket
    def test_path_prefix_and_traversal(self):
        r = self.rig()
        for path, code in (("/other", 403), ("/v1/../admin", 400), ("/v1/%2e%2e/admin", 400), ("/v1/%252e%252e/x", 400)):
            resp, _ = self.call(r, path=path)
            self.assertEqual(resp.status, code, path)
        self.assertEqual(Upstream.seen, [])

    def test_absolute_form_target_refused(self):
        r = self.rig()
        resp, _ = self.call(r, path="http://evil.example/v1/chat")
        self.assertEqual(resp.status, 400)
        self.assertEqual(Upstream.seen, [])

    def test_host_override_header_ignored_on_listener(self):
        r = self.rig(hosts=["127.0.0.1:%d" % self.port, "localhost:%d" % self.port])
        resp, _ = self.call(r, headers={"X-Key-Broker-Host": "localhost:%d" % self.port})
        self.assertEqual(resp.status, 200)
        self.assertEqual(Upstream.seen[0]["headers"]["Host"], "127.0.0.1:%d" % self.port)

    def test_request_cap_and_credit_cap(self):
        r = self.rig(max_requests_per_day=2)
        self.call(r)
        self.call(r)
        resp, data = self.call(r)
        self.assertEqual((resp.status, json.loads(data)["error"]), (429, "request_cap"))
        r2 = self.rig(credit={"fields": ["usage.cost"], "max_per_day": 1.0})
        self.call(r2)
        self.call(r2)
        resp, data = self.call(r2)
        self.assertEqual((resp.status, json.loads(data)["error"]), (429, "credit_cap"))

    def test_caps_shared_between_unix_and_tcp(self):
        r = self.rig(max_requests_per_day=2)
        r.req("fake", "GET", "/v1/a")
        self.call(r)
        resp, _ = self.call(r)
        self.assertEqual(resp.status, 429)

    def test_reflected_key_scrubbed(self):
        r = self.rig()
        resp, data = self.call(r, method="GET", path="/v1/echo", body=None)
        self.assertNotIn(FAKE_KEY.encode(), data)
        self.assertIn(b"[REDACTED]", data)
        self.assertNotIn(FAKE_KEY, json.dumps(dict(resp.getheaders())))

    def test_sse_streams_incrementally_and_counts_credit(self):
        r = self.rig(credit={"fields": ["usage.cost"], "max_per_day": 0.2})
        c = http.client.HTTPConnection("127.0.0.1", r.lport, timeout=10)
        c.request("GET", "/v1/sse", headers={"Authorization": "Bearer " + TOKEN})
        resp = c.getresponse()
        t0 = time.time()
        first = resp.readline()
        t_first = time.time() - t0
        rest = resp.read()
        t_all = time.time() - t0
        c.close()
        self.assertIn(b'"n": 0', first)
        self.assertIn(b"[DONE]", rest)
        self.assertLess(t_first, t_all)                     # first event arrived before the stream ended
        time.sleep(0.3)
        resp2, data = self.call(r, method="GET", path="/v1/a", body=None)
        self.assertEqual((resp2.status, json.loads(data)["error"]), (429, "credit_cap"))

    def test_chunked_request_refused(self):
        r = self.rig()
        s = socket.create_connection(("127.0.0.1", r.lport))
        s.sendall(("POST /v1/chat HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nAuthorization: Bearer %s\r\n"
                   "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n" % (r.lport, TOKEN)).encode())
        self.assertIn(b" 411 ", s.recv(200))
        s.close()
        self.assertEqual(Upstream.seen, [])

    def test_token_never_forwarded_even_with_custom_auth_header(self):
        r = self.rig(header="x-api-key", format="{key}")
        self.call(r)
        h = {k.lower(): v for k, v in Upstream.seen[0]["headers"].items()}
        self.assertEqual(h["x-api-key"], FAKE_KEY)
        self.assertNotIn("authorization", h)
        self.assertNotIn(TOKEN, json.dumps(h))

    def test_other_auth_schemes_refused_and_refusals_cost_no_cap(self):
        r = self.rig(max_requests_per_day=1)
        for hdr in ("Basic " + TOKEN, TOKEN, "Bearer"):
            resp, _ = self.call(r, token=None, headers={"Authorization": hdr})
            self.assertEqual(resp.status, 401, hdr)
        resp, _ = self.call(r)                              # the one allowed request is still there
        self.assertEqual(resp.status, 200)

    def test_connection_cap_and_idle_timeout(self):
        sys.path.insert(0, os.path.join(ROOT, "lib"))
        import broker
        self.assertGreaterEqual(broker.Handler.timeout, 1)
        self.assertLessEqual(broker.TcpServer.MAX_CONNECTIONS, 256)

    def test_audit_marks_tcp_and_has_no_secrets(self):
        r = self.rig()
        self.call(r, path="/v1/chat?secret=in-query", body=b'{"p":"TOP-SECRET-BODY"}')
        self.call(r, token="wrong")
        ok, bad = r.audit_lines()
        self.assertEqual(ok["via"], "tcp")
        self.assertEqual(ok["alias"], "fake")
        self.assertEqual(bad["outcome"], "denied:bad_token")
        raw = open(r.audit).read()
        for leak in ("TOP-SECRET-BODY", "in-query", FAKE_KEY, TOKEN, "wrong"):
            self.assertNotIn(leak, raw)


class TokenWriteTests(unittest.TestCase):
    def load(self):
        import importlib.util
        from importlib.machinery import SourceFileLoader
        path = os.path.join(ROOT, "bin", "key-broker-add")
        spec = importlib.util.spec_from_loader("kba", SourceFileLoader("kba", path))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_write_private_refuses_symlink_and_fixes_mode(self):
        kba = self.load()
        d = tempfile.mkdtemp(prefix="kbw-")
        try:
            victim = os.path.join(d, "victim")
            open(victim, "w").write("keep")
            link = os.path.join(d, "tok")
            os.symlink(victim, link)
            with self.assertRaises(OSError):
                kba.write_private(link, "secret")
            self.assertEqual(open(victim).read(), "keep")
            plain = os.path.join(d, "plain")
            open(plain, "w").close()
            os.chmod(plain, 0o644)
            kba.write_private(plain, "secret")
            self.assertEqual(os.stat(plain).st_mode & 0o777, 0o600)
            kba.write_as_user(None, os.path.join(d, "new/dir/t"), "x")
            self.assertEqual(open(os.path.join(d, "new/dir/t")).read(), "x\n")
        finally:
            shutil.rmtree(d, ignore_errors=True)


class AddScriptTests(unittest.TestCase):
    def test_listen_port_writes_config_token_and_user_copy(self):
        if not shutil.which("systemd-creds") or not os.environ.get("KB_TEST_SYSTEMD_CREDS"):
            self.skipTest("uses systemd-creds (may raise a polkit prompt); set KB_TEST_SYSTEMD_CREDS=1 to run")
        d = tempfile.mkdtemp(prefix="kbadd-")
        try:
            script = os.path.join(ROOT, "bin", "key-broker-add")
            out = os.path.join(d, "home", "oc.token")
            r = subprocess.run([sys.executable, script, "oc", "--prefix", d,
                                "--with-key=null", "--host", "openrouter.ai", "--path-prefix", "/api/",
                                "--listen-port", "18790", "--token-out", out],
                               input=FAKE_KEY + "\n", capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            cfg = json.load(open(d + "/etc/key-broker/aliases/oc.json"))
            self.assertEqual(cfg["listen_port"], 18790)
            tok = open(out).read().strip()
            self.assertGreaterEqual(len(tok), 32)
            self.assertEqual(os.stat(out).st_mode & 0o777, 0o600)
            rootcopy = d + "/etc/key-broker/creds/oc.token"
            self.assertEqual(open(rootcopy).read().strip(), tok)
            self.assertEqual(os.stat(rootcopy).st_mode & 0o777, 0o600)
            self.assertIn("LoadCredential=oc.token:/etc/key-broker/creds/oc.token",
                          open(d + "/etc/systemd/system/key-broker.service.d/cred-oc.conf").read())
            self.assertNotIn(tok, r.stdout + r.stderr)
            self.assertNotIn(FAKE_KEY, r.stdout + r.stderr + open(d + "/etc/key-broker/aliases/oc.json").read())
            nohome = subprocess.run([sys.executable, script, "oc3", "--prefix", d, "--with-key=null", "--host", "x.com",
                                     "--listen-port", "18791"], input="k\n", capture_output=True, text=True)
            self.assertEqual(nohome.returncode, 0, nohome.stderr)            # no --token-out under --prefix: defaults inside it
            for bad in ("80", "70000"):
                b = subprocess.run([sys.executable, script, "oc2", "--prefix", d, "--with-key=null", "--host", "x.com",
                                    "--listen-port", bad, "--token-out", out + "2"],
                                   input="k\n", capture_output=True, text=True)
                self.assertNotEqual(b.returncode, 0, bad)
        finally:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
