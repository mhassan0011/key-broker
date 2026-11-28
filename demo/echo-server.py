#!/usr/bin/python3
"""Demo upstream: listens on 127.0.0.1:18765 and answers every request with the headers it received, as JSON.
Run as a normal user.  If DEMO_RECEIVED_LOG is set, the received headers are also appended there (one JSON line
per request) so the demo check can prove what really arrived, even though the broker scrubs the reply.
"""
import http.server
import json
import os
import sys

PORT = int(os.environ.get("DEMO_PORT", "18765"))
LOG = os.environ.get("DEMO_RECEIVED_LOG")


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *a):
        pass

    def _go(self):
        hdrs = dict(self.headers)
        if LOG:
            with open(LOG, "a") as f:
                f.write(json.dumps({"path": self.path, "headers": hdrs}) + "\n")
        out = json.dumps({"you_sent": hdrs, "path": self.path}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    do_GET = do_POST = _go


if __name__ == "__main__":
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", PORT), H)
    print("echo server on 127.0.0.1:%d" % PORT, file=sys.stderr, flush=True)
    srv.serve_forever()
