#!/usr/bin/env python3
# A mirror that keeps answering one saved repomd.xml and forwards every other
# GET to the backend, as a caching proxy or a slow client holding an old
# repomd.xml would. Usage: held_repomd.py UPSTREAM PORT REPOMD LOG PIDFILE
import os
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

UPSTREAM, PORT, REPOMD, LOG, PIDFILE = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.split("?")[0].endswith("/repodata/repomd.xml"):
            with open(REPOMD, "rb") as f:
                status, ctype, body = 200, "application/xml", f.read()
        else:
            try:
                with urllib.request.urlopen(UPSTREAM + self.path, timeout=60) as r:
                    status, ctype, body = r.status, r.headers.get("Content-Type", ""), r.read()
            except urllib.error.HTTPError as e:
                status, ctype, body = e.code, "text/plain", e.read()
            except (urllib.error.URLError, OSError) as e:
                status, ctype, body = 502, "text/plain", str(e).encode()
        with open(LOG, "a") as f:
            f.write(f"{status} {self.path}\n")
        self.send_response(status)
        self.send_header("Content-Type", ctype or "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
with open(PIDFILE, "w") as f:
    f.write(str(os.getpid()))
server.serve_forever()
