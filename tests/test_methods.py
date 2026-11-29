"""Tests for the per-alias method list and a custom key header (Brave style: X-Subscription-Token, no Bearer)."""
import http.client
import http.server
import json
import threading
import unittest

from test_broker import FAKE_KEY, Rig, Upstream
from test_listener import TOKEN, free_port, wait_port


class MethodTests(unittest.TestCase):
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

    def rig(self, **kw):
        lp = free_port()
        r = Rig(self.port, token=TOKEN, listen_port=lp, methods=["GET"], header="X-Subscription-Token",
                format="{key}", **kw)
        r.lport = lp
        self.addCleanup(r.stop)
        self.assertTrue(wait_port(lp))
        return r

    def call(self, r, method="GET", path="/v1/web/search?q=x"):
        c = http.client.HTTPConnection("127.0.0.1", r.lport, timeout=10)
        c.request(method, path, body=b"{}" if method == "POST" else None,
                  headers={"Authorization": "Bearer " + TOKEN})
        resp = c.getresponse()
        data = resp.read()
        c.close()
        return resp, data

    def test_custom_header_injected_without_bearer(self):
        r = self.rig()
        resp, _ = self.call(r)
        self.assertEqual(resp.status, 200)
        h = Upstream.seen[0]["headers"]
        self.assertEqual(h["X-Subscription-Token"], FAKE_KEY)
        self.assertNotIn("Authorization", h)               # listener token not forwarded

    def test_post_refused_and_not_counted(self):
        r = self.rig(max_requests_per_day=2)
        resp, data = self.call(r, "POST")
        self.assertEqual(resp.status, 405)
        self.assertEqual(Upstream.seen, [])
        self.assertEqual(self.call(r)[0].status, 200)       # cap of 2 untouched by the refused POST
        self.assertEqual(self.call(r)[0].status, 200)

    def test_wrong_path_refused(self):
        r = self.rig()
        self.assertEqual(self.call(r, path="/other/x")[0].status, 403)

    def test_cap_trips(self):
        r = self.rig(max_requests_per_day=2)
        codes = [self.call(r)[0].status for _ in range(3)]
        self.assertEqual(codes, [200, 200, 429])

    def test_methods_validated(self):
        import sys, os
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "lib"))
        import broker
        with self.assertRaises(ValueError):
            broker.Alias.validate({"alias": "a", "hosts": ["x.com"], "methods": ["GE T"]})
        broker.Alias.validate({"alias": "a", "hosts": ["x.com"], "methods": ["get"]})


if __name__ == "__main__":
    unittest.main()
