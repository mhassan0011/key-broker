"""Client for key-broker: call an API through the broker without ever holding its key.

    import sys; sys.path.insert(0, "/usr/local/lib/key-broker")
    import kb
    r = kb.request("openrouter", "POST", "/api/v1/chat/completions",
                   json={"model": "...", "messages": [...]})
    print(r.status, r.json())
"""
import http.client
import json as _json
import os
import socket
import urllib.parse

SOCKET = os.environ.get("KEY_BROKER_SOCKET", "/run/key-broker/broker.sock")


class BrokerRefused(Exception):
    """The broker turned the request away (unknown alias, host/path not allowed, cap reached...)."""
    def __init__(self, status, code, message):
        super().__init__("%s (%s)" % (message, code))
        self.status, self.code = status, code


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout):
        super().__init__("key-broker", timeout=timeout)
        self._path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self._path)


class Response:
    def __init__(self, conn, resp, stream):
        self._conn, self._resp = conn, resp
        self.status = resp.status
        self.headers = dict(resp.getheaders())
        self._content = None
        if not stream:
            self._content = resp.read()
            conn.close()

    @property
    def content(self):
        if self._content is None:
            self._content = self._resp.read()
            self._conn.close()
        return self._content

    @property
    def text(self):
        return self.content.decode("utf-8", "replace")

    def json(self):
        return _json.loads(self.content)

    def iter_lines(self):
        """For stream=True: yield decoded lines as they arrive (e.g. server-sent events)."""
        buf = b""
        while True:
            chunk = self._resp.read1(8192)
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                yield line.decode("utf-8", "replace").rstrip("\r")
        if buf:
            yield buf.decode("utf-8", "replace")
        self._conn.close()

    def ok(self):
        return 200 <= self.status < 400


def request(alias, method, path, *, json=None, data=None, params=None, headers=None,
            host=None, stream=False, timeout=120, socket_path=None):
    """Send one request through the broker. `path` is the upstream path, e.g. "/api/v1/models".
    `host` picks one of the alias's other allowed hosts. Raises BrokerRefused if the broker says no."""
    headers = dict(headers or {})
    body = data
    if json is not None:
        body = _json.dumps(json).encode()
        headers.setdefault("Content-Type", "application/json")
    if isinstance(body, str):
        body = body.encode()
    if host:
        headers["X-Key-Broker-Host"] = host
    url = "/%s/%s" % (alias, path.lstrip("/"))
    if params:
        url += "?" + urllib.parse.urlencode(params, doseq=True)
    conn = _UnixConnection(socket_path or SOCKET, timeout)
    conn.request(method.upper(), url, body=body, headers=headers)
    resp = conn.getresponse()
    if resp.getheader("X-Key-Broker-Refused"):
        info = {}
        try:
            info = _json.loads(resp.read())
        except ValueError:
            pass
        conn.close()
        raise BrokerRefused(resp.status, info.get("error", "refused"), info.get("message", "refused"))
    return Response(conn, resp, stream)
