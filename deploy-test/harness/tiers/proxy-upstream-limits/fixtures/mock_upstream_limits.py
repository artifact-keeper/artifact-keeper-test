#!/usr/bin/env python3
# =============================================================================
# mock_upstream_limits.py - an upstream that reports what it actually sent
# =============================================================================
# The proxy-upstream-limits tier (artifact-keeper#6400) needs to know how many
# body bytes the backend really took from its upstream, and whether the
# backend kept reading after its client went away. This server holds an
# in-memory file table the oracle fills over a control API, serves each file
# with an honest Content-Length or chunked, optionally trickled, and counts
# the body bytes it managed to write per path.
#
#   PUT  /__file?path=<p>[&chunked=1][&chunk=<bytes>][&trickle_ms=<n>]
#        store the request body at <p>. chunked=1 serves it with
#        Transfer-Encoding: chunked and no Content-Length; chunk is the write
#        size (default 65536); trickle_ms sleeps that long between writes.
#   GET  /__stats?path=<p>   {"path","get","bytes_sent","in_flight","aborted",
#                             "completed"}: body bytes written for <p> (all
#                             GETs), GETs still writing, GETs whose peer went
#                             away before the end, GETs that wrote it all.
#   GET  /__readyz           container healthcheck.
#   GET/HEAD <p>             the stored body (200 + ETag), 404 when absent.
#
# Stdlib only, single file, stock python image. MOCK_PORT (default 80).
# =============================================================================
import hashlib
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

PORT = int(os.environ.get("MOCK_PORT", "80"))
LOCK = threading.Lock()
FILES = {}  # path -> dict(body, chunked, chunk, trickle_ms, etag)
STATS = {}  # path -> counters


def stats(p):
    return STATS.setdefault(p, {"get": 0, "bytes_sent": 0, "in_flight": 0,
                                "aborted": 0, "completed": 0})


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _json(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _serve(self, head):
        p = urlsplit(self.path).path
        with LOCK:
            f = FILES.get(p)
        if f is None:
            return self._json(404, {"errors": [{"detail": "not found"}]})
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("ETag", f["etag"])
        if f["chunked"]:
            self.send_header("Transfer-Encoding", "chunked")
        else:
            self.send_header("Content-Length", str(len(f["body"])))
        self.end_headers()
        if head:
            return
        with LOCK:
            s = stats(p)
            s["get"] += 1
            s["in_flight"] += 1
        body, step, pause = f["body"], f["chunk"], f["trickle_ms"] / 1000.0
        ok = True
        try:
            for off in range(0, len(body), step):
                piece = body[off:off + step]
                if f["chunked"]:
                    self.wfile.write(b"%x\r\n" % len(piece) + piece + b"\r\n")
                else:
                    self.wfile.write(piece)
                self.wfile.flush()
                with LOCK:
                    stats(p)["bytes_sent"] += len(piece)
                if pause:
                    time.sleep(pause)
            if f["chunked"]:
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            ok = False
            self.close_connection = True
        with LOCK:
            s = stats(p)
            s["in_flight"] -= 1
            s["completed" if ok else "aborted"] += 1

    def do_HEAD(self):  # noqa: N802
        self._serve(True)

    def do_GET(self):  # noqa: N802
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        if url.path == "/__readyz":
            data = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(data)
            return
        if url.path == "/__stats":
            p = q.get("path", [""])[0]
            with LOCK:
                c = dict(stats(p))
            c["path"] = p
            return self._json(200, c)
        return self._serve(False)

    def do_PUT(self):  # noqa: N802
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        if url.path != "/__file":
            return self._json(405, {"error": "PUT only on /__file"})
        p = q.get("path", [""])[0]
        if not p.startswith("/") or p.startswith("/__"):
            return self._json(400, {"error": "path must be absolute and not a control path"})
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n) if n else b""
        entry = {
            "body": body,
            "chunked": q.get("chunked", ["0"])[0] == "1",
            "chunk": max(1, int(q.get("chunk", ["65536"])[0])),
            "trickle_ms": int(q.get("trickle_ms", ["0"])[0]),
            "etag": '"' + hashlib.sha256(body).hexdigest()[:24] + '"',
        }
        with LOCK:
            FILES[p] = entry
            STATS.pop(p, None)
        return self._json(200, {"path": p, "bytes": len(body)})


if __name__ == "__main__":
    ThreadingHTTPServer.daemon_threads = True
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
