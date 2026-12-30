"""A Composer upstream shaped like the October CMS gateway (artifact-keeper#6767).

* `GET /packages.json` advertises `metadata-url: /gateway/p2/%package%.json`,
  a subpath of the host root, and every `/p2/...` at the root is a 404.
* Every metadata document (`/gateway/p2/<vendor>/<pkg>.json`) builds the
  archive again: the same files with other zip header timestamps, so a new
  sha1, published under a new URL with a signature in its query string.
* `GET /gateway/dl/<file>?sig=<n>` serves build n, and 403 without the
  signature it was published with.

Control endpoints for the oracle: `/__readyz`, `/__stats` (documents built,
archive downloads, refused downloads) and `/__build/<n>` (build n's bytes).
"""
import hashlib
import io
import json
import os
import re
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

PACKAGE = os.environ.get("MOCK_PACKAGE", "dtf/gw")
VERSION = "1.0.0"
REFERENCE = "6767676767676767676767676767676767676767"

LOCK = threading.Lock()
BUILDS = {}
STATS = {"documents": 0, "downloads": 0, "refused": 0}


def build_archive(n):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in (
            ("composer.json", json.dumps({"name": PACKAGE, "type": "library", "license": "MIT"})),
            ("src/Gateway.php", "<?php\nnamespace Dtf;\nclass Gateway {}\n"),
        ):
            info = zipfile.ZipInfo(name, date_time=(2020, 1, 1 + n % 28, n % 24, n % 60, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data)
    return buf.getvalue()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, status, body=b"", ctype="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path
        if path == "/__readyz":
            return self.send(200, b"ok", "text/plain")
        if path == "/__stats":
            with LOCK:
                return self.send(200, json.dumps(STATS).encode())
        m = re.fullmatch(r"/__build/(\d+)", path)
        if m:
            with LOCK:
                body = BUILDS.get(int(m.group(1)))
            return self.send(200, body, "application/zip") if body else self.send(404)
        if path == "/packages.json":
            return self.send(200, json.dumps({"metadata-url": "/gateway/p2/%package%.json"}).encode())
        if path == f"/gateway/p2/{PACKAGE}~dev.json":
            return self.send(200, json.dumps({"packages": {PACKAGE: []}}).encode())
        if path == f"/gateway/p2/{PACKAGE}.json":
            with LOCK:
                STATS["documents"] += 1
                n = STATS["documents"]
                BUILDS[n] = build_archive(n)
                sha1 = hashlib.sha1(BUILDS[n]).hexdigest()
            host = self.headers.get("Host", "127.0.0.1")
            dist = f"http://{host}/gateway/dl/{PACKAGE.replace('/', '-')}-{VERSION}-{n}.zip?sig={n}"
            doc = {"minified": "composer/2.0", "packages": {PACKAGE: [{
                "name": PACKAGE, "version": VERSION, "type": "library", "license": ["MIT"],
                "autoload": {"psr-4": {"Dtf\\": "src/"}},
                "dist": {"type": "zip", "url": dist, "reference": REFERENCE, "shasum": sha1},
            }]}}
            return self.send(200, json.dumps(doc).encode())
        m = re.fullmatch(r"/gateway/dl/.+-(\d+)\.zip", path)
        if m:
            n = int(m.group(1))
            sig = parse_qs(url.query).get("sig", [""])[0]
            with LOCK:
                body = BUILDS.get(n)
                ok = body is not None and sig == str(n)
                STATS["downloads" if ok else "refused"] += 1
            return self.send(200, body, "application/zip") if ok else self.send(403, b"bad signature")
        return self.send(404, b"not found", "text/plain")


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("MOCK_PORT", "80"))), Handler).serve_forever()
