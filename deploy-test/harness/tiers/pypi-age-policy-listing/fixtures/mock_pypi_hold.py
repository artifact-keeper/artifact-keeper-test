#!/usr/bin/env python3
# =============================================================================
# mock_pypi_hold.py - canned PyPI upstream for the pypi-age-policy-listing tier
# (artifact-keeper#7177)
# =============================================================================
# A stdlib-only PyPI upstream serving one project, `heldpkg`, the shape of the
# report: an old release and one uploaded an hour ago.
#
#   1.0.0   uploaded 400 days ago   heldpkg-1.0.0-py3-none-any.whl
#   1.1.0   uploaded 1 hour ago     heldpkg-1.1.0-py3-none-any.whl
#
# Warehouse JSON (/pypi/heldpkg/json) carries both upload times. The simple
# index is HTML (PEP 503, no upload times, like pypi.org) by default and PEP
# 691 JSON (with PEP 700 `upload-time`) when the Accept header asks for it.
# Each file is served with a `Last-Modified` of its upload time, which is what
# the Package Age Policy hold measures from. GET /__log returns the request
# paths seen so far.
# =============================================================================
import hashlib
import io
import json
import os
import zipfile
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("MOCK_PORT", "80"))
HOST = os.environ.get("MOCK_HOST", "mock-pypi")
PROJECT = "heldpkg"
TAG = "py3-none-any"

NOW = datetime.now(timezone.utc)
RELEASES = {
    "1.0.0": NOW - timedelta(days=400),
    "1.1.0": NOW - timedelta(hours=1),
}


def _wheel(version: str) -> bytes:
    buf = io.BytesIO()
    info = f"{PROJECT}-{version}.dist-info"
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{PROJECT}/__init__.py", f"VERSION = '{version}'\n")
        zf.writestr(
            f"{info}/METADATA",
            f"Metadata-Version: 2.1\nName: {PROJECT}\nVersion: {version}\n",
        )
        zf.writestr(
            f"{info}/WHEEL",
            f"Wheel-Version: 1.0\nGenerator: dtf-mock\nRoot-Is-Purelib: true\nTag: {TAG}\n",
        )
        zf.writestr(f"{info}/RECORD", "")
    return buf.getvalue()


FILES = {f"{PROJECT}-{v}-{TAG}.whl": (v, _wheel(v)) for v in RELEASES}
SHA = {fn: hashlib.sha256(b).hexdigest() for fn, (_, b) in FILES.items()}


def _iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _warehouse_json() -> bytes:
    releases = {
        v: [
            {
                "filename": fn,
                "packagetype": "bdist_wheel",
                "digests": {"sha256": SHA[fn]},
                "size": len(b),
                "upload_time": _iso(RELEASES[v])[:19],
                "upload_time_iso_8601": _iso(RELEASES[v]),
                "url": f"http://{HOST}/files/{fn}",
                "yanked": False,
            }
        ]
        for fn, (v, b) in FILES.items()
    }
    return json.dumps(
        {"info": {"name": PROJECT, "version": "1.1.0"}, "releases": releases,
         "urls": releases["1.1.0"]}
    ).encode("utf-8")


def _simple_html() -> bytes:
    lines = ["<!DOCTYPE html>", "<html><body>", f"<h1>Links for {PROJECT}</h1>"]
    for fn in FILES:
        lines.append(f'<a href="http://{HOST}/files/{fn}#sha256={SHA[fn]}">{fn}</a><br/>')
    lines.append("</body></html>")
    return ("\n".join(lines) + "\n").encode("utf-8")


def _simple_json() -> bytes:
    return json.dumps(
        {
            "meta": {"api-version": "1.1"},
            "name": PROJECT,
            "versions": list(RELEASES),
            "files": [
                {
                    "filename": fn,
                    "url": f"http://{HOST}/files/{fn}",
                    "hashes": {"sha256": SHA[fn]},
                    "size": len(b),
                    "upload-time": _iso(RELEASES[v]),
                }
                for fn, (v, b) in FILES.items()
            ],
        }
    ).encode("utf-8")


WAREHOUSE = _warehouse_json()
SIMPLE_HTML = _simple_html()
SIMPLE_JSON = _simple_json()
LOG = []


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send(self, code, ctype, body, last_modified=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        if last_modified is not None:
            self.send_header("Last-Modified", format_datetime(last_modified, usegmt=True))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/__readyz":
            self._send(200, "text/plain", b"ok")
            return
        if path == "/__log":
            self._send(200, "text/plain", ("\n".join(LOG) + "\n").encode("utf-8"))
            return
        LOG.append(f"GET {path} accept={self.headers.get('Accept', '')}")
        if path.startswith("/files/"):
            entry = FILES.get(path[len("/files/"):])
            if entry is None:
                self._send(404, "text/plain", b"not found")
            else:
                version, body = entry
                self._send(200, "application/octet-stream", body, RELEASES[version])
            return
        parts = [p for p in path.split("/") if p]
        if len(parts) == 3 and parts[0] == "pypi" and parts[2] == "json":
            if parts[1].lower() == PROJECT:
                self._send(200, "application/json", WAREHOUSE)
            else:
                self._send(404, "application/json", b'{"message": "Not Found"}')
            return
        if parts and parts[-1].lower() == PROJECT:
            if "application/vnd.pypi.simple.v1+json" in self.headers.get("Accept", ""):
                self._send(200, "application/vnd.pypi.simple.v1+json", SIMPLE_JSON)
            else:
                self._send(200, "text/html; charset=utf-8", SIMPLE_HTML)
            return
        self._send(404, "text/plain", b"not found")

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
