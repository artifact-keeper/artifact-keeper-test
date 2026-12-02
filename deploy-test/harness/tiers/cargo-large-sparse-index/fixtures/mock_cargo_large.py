#!/usr/bin/env python3
"""A Cargo sparse registry whose one index file is past 8 MiB (artifact-keeper#6621).

Serves, built once at start (identical bytes on every run):
  /config.json                                    dl points back at this mock
  /dt/f-/dtf-long-index                           NDJSON index, past 8 MiB
  /api/v1/crates/dtf-long-index/<v>/download      the crate bytes
Versions 0.0.0 .. 0.0.N pad the file; 1.0.0 carries the cksum of its bytes,
1.0.1 carries a cksum that names other bytes.

Control endpoints (read by the oracle with docker exec):
  /__readyz         ok once the index is built
  /__manifest       sizes, sha256 of the index and of each crate
  /__hits?path=P    GETs seen for P
"""
import hashlib
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

NAME = "dtf-long-index"
INDEX_PATH = "/dt/f-/" + NAME
PAD_PAST = 8 * 1024 * 1024 + 512 * 1024
SELF = os.environ.get("MOCK_SELF", "http://127.0.0.1")

CRATES = {
    "1.0.0": b"dtf-long-index 1.0.0 crate bytes\n" * 64,
    "1.0.1": b"dtf-long-index 1.0.1 crate bytes\n" * 64,
}


def line(vers, cksum):
    return json.dumps(
        {
            "name": NAME,
            "vers": vers,
            "deps": [],
            "cksum": cksum,
            "features": {},
            "yanked": False,
        },
        separators=(",", ":"),
    )


def build_index():
    lines, size, n = [], 0, 0
    while size <= PAD_PAST:
        entry = line(f"0.0.{n}", "0" * 64)
        lines.append(entry)
        size += len(entry) + 1
        n += 1
    lines.append(line("1.0.0", hashlib.sha256(CRATES["1.0.0"]).hexdigest()))
    lines.append(line("1.0.1", hashlib.sha256(b"other bytes").hexdigest()))
    return ("\n".join(lines) + "\n").encode()


INDEX = build_index()
CONFIG = json.dumps({"dl": SELF + "/api/v1/crates", "api": SELF}).encode()
MANIFEST = json.dumps(
    {
        "index_path": INDEX_PATH,
        "index_bytes": len(INDEX),
        "index_sha256": hashlib.sha256(INDEX).hexdigest(),
        "index_lines": INDEX.count(b"\n"),
        "crates": {v: hashlib.sha256(b).hexdigest() for v, b in CRATES.items()},
    }
).encode()
HITS = {}
LOCK = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def send(self, status, body, ctype="application/octet-stream"):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path
        if path == "/__readyz":
            return self.send(200, b"ok", "text/plain")
        if path == "/__manifest":
            return self.send(200, MANIFEST, "application/json")
        if path == "/__hits":
            want = parse_qs(url.query).get("path", [""])[0]
            with LOCK:
                count = HITS.get(want, 0)
            return self.send(200, json.dumps({"count": count}).encode(), "application/json")
        with LOCK:
            HITS[path] = HITS.get(path, 0) + 1
        if path == "/config.json":
            return self.send(200, CONFIG, "application/json")
        if path == INDEX_PATH:
            return self.send(200, INDEX, "text/plain")
        prefix = f"/api/v1/crates/{NAME}/"
        if path.startswith(prefix) and path.endswith("/download"):
            body = CRATES.get(path[len(prefix) : -len("/download")])
            if body is not None:
                return self.send(200, body, "application/x-tar")
        self.send(404, b"not found", "text/plain")


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("MOCK_PORT", "80"))), Handler).serve_forever()
