#!/usr/bin/env python3
# mock_pypi_union.py: two canned PyPI indexes and a failing one behind one host,
# for the pypi-virtual-remote-union tier (artifact-keeper#6748)
#
#   /a/simple/<pkg>/   index "a", pypi.org-shaped (`simple/` prefix)
#   /b/<pkg>/          index "b", PyTorch-shaped (flat, no `simple/`), its local
#                      version wheel percent-encoded as download.pytorch.org does
#   /down/...          503 for everything, a member that is down
#   /files/<a|b>/<fn>  the wheel bytes, distinct per index
#   /__readyz          readiness probe
#
# Both indexes list the same `shared` wheel with different bytes, so the oracle
# can tell which member a listing and a download came from.
#
# stdlib only, MOCK_PORT (default 80), MOCK_PKG (default uniontorch).
import hashlib
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("MOCK_PORT", "80"))
PKG = os.environ.get("MOCK_PKG", "uniontorch")

A_ONLY = f"{PKG}-2.6.0-py3-none-any.whl"
SHARED = f"{PKG}-2.5.0-py3-none-any.whl"
B_ONLY = f"{PKG}-2.6.0+cu124-py3-none-any.whl"

FILES = {
    "a": {
        A_ONLY: f"INDEX-A::{A_ONLY}".encode(),
        SHARED: f"INDEX-A::{SHARED}".encode(),
    },
    "b": {
        B_ONLY: f"INDEX-B::{B_ONLY}".encode(),
        SHARED: f"INDEX-B::{SHARED}".encode(),
    },
}


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def index(which: str) -> bytes:
    lines = ["<!DOCTYPE html>", "<html><body>"]
    for fn, body in FILES[which].items():
        # "a" links absolute (pypi.org's files host), "b" root-relative (PyTorch)
        host = "http://mock-pypi" if which == "a" else ""
        href = f"{host}/files/{which}/{urllib.parse.quote(fn)}#sha256={sha(body)}"
        lines.append(f'<a href="{href}" data-requires-python="&gt;=3.8">{fn}</a><br/>')
    lines.append("</body></html>")
    return ("\n".join(lines) + "\n").encode()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send(self, code, ctype, body):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/__readyz":
            return self._send(200, "text/plain", b"ok")
        if path.startswith("/down/"):
            return self._send(503, "text/plain", b"down")
        if path == f"/a/simple/{PKG}/":
            return self._send(200, "text/html", index("a"))
        if path == f"/b/{PKG}/":
            return self._send(200, "text/html", index("b"))
        parts = path.split("/")
        if len(parts) == 4 and parts[1] == "files" and parts[2] in FILES:
            body = FILES[parts[2]].get(urllib.parse.unquote(parts[3]))
            if body is not None:
                return self._send(200, "application/octet-stream", body)
        return self._send(404, "text/plain", b"not found")

    do_HEAD = do_GET

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
