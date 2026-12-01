#!/usr/bin/env python3
# =============================================================================
# mock_nexus_dates.py: a Nexus 3-shaped migration SOURCE whose assets carry
#                      scripted blobCreated / lastModified / lastDownloaded
#                      (artifact-keeper#6519)
# =============================================================================
# A real Nexus stamps blobCreated at upload and lastDownloaded at the last
# fetch, so a tier against one can only compare against "a few seconds ago".
# This mock serves any date the oracle picks, including Nexus 3.68's duplicated
# `blobCreated` key, a lastModified older than blobCreated (NEXUS-31391) and a
# date in the future, and the oracle can change them between two runs.
#
# Files come from MOCK_CATALOG_DIR/<repo>/<path> (the oracle `docker cp`s them
# in). Dates come from MOCK_CATALOG_DIR/_dates.json, re-read on every request:
#
#   { "<repo>/<path>": { "blobCreated": ["<iso>" | null, ...],
#                        "lastModified": "<iso>" | null,
#                        "lastDownloaded": "<iso>" | null } }
#
# Each blobCreated entry is emitted as its own `blobCreated` key, in order.
#
#   GET /service/rest/v1/status/writable     connection test (ping)
#   GET /service/rest/v1/status              version
#   GET /service/rest/v1/repositories        MOCK_REPOS, all hosted
#   GET /service/rest/v1/components          one component per file, 10 a page
#   GET /service/rest/v1/assets              every asset, 10 a page
#   GET /repository/{repo}/{path}            download
#   GET /__readyz                            container healthcheck
#
# Stdlib only, single file, stock python image.
#   MOCK_PORT          listen port (default 80)
#   MOCK_REPOS         `name:format[,name:format...]`
#   MOCK_CATALOG_DIR   root holding one directory per repository
# =============================================================================
import hashlib
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PORT = int(os.environ.get("MOCK_PORT", "80"))
SPEC = os.environ.get("MOCK_REPOS", "nxd-on:raw,nxd-off:raw,nxd-conda:conda")
ROOT = os.path.realpath(os.environ.get("MOCK_CATALOG_DIR", "/srv/catalog"))
PAGE = 10

REPOS = {}
for part in SPEC.split(","):
    key, _, fmt = part.strip().partition(":")
    if key:
        REPOS[key] = fmt or "raw"
        os.makedirs(os.path.join(ROOT, key), exist_ok=True)


def dates():
    try:
        with open(os.path.join(ROOT, "_dates.json"), "rb") as fh:
            return json.load(fh) or {}
    except (OSError, ValueError):
        return {}


def repo_file(repo, rel):
    base = os.path.realpath(os.path.join(ROOT, repo))
    full = os.path.realpath(os.path.join(base, rel))
    if not full.startswith(base + os.sep) or not os.path.isfile(full):
        return None
    return full


def files(repo):
    base = os.path.join(ROOT, repo)
    out = []
    for dirpath, _dirs, names in os.walk(base):
        for name in names:
            out.append(os.path.relpath(os.path.join(dirpath, name), base).replace(os.sep, "/"))
    return sorted(out)


def asset_json(repo, fmt, path, when):
    """One asset as raw JSON text, so blobCreated can repeat like Nexus 3.68."""
    with open(os.path.join(ROOT, repo, path), "rb") as fh:
        body = fh.read()
    fields = [
        ("id", f"{repo}:{path}"),
        ("path", path),
        ("downloadUrl", f"http://mock-nexus/repository/{repo}/{path}"),
        ("format", fmt),
        ("checksum", {"sha1": hashlib.sha1(body).hexdigest(),
                      "sha256": hashlib.sha256(body).hexdigest()}),
        ("contentType", "application/octet-stream"),
        ("fileSize", len(body)),
        ("lastModified", when.get("lastModified")),
        ("lastDownloaded", when.get("lastDownloaded")),
    ]
    for value in when.get("blobCreated") or []:
        fields.append(("blobCreated", value))
    return "{" + ",".join(json.dumps(k) + ":" + json.dumps(v) for k, v in fields) + "}"


def component_json(repo, fmt, path, asset):
    name = path.rsplit("/", 1)[-1]
    group = "/" + path.rsplit("/", 1)[0] if "/" in path else "/"
    head = {"id": f"{repo}:{path}", "repository": repo, "format": fmt,
            "group": group if fmt == "raw" else None,
            "name": path if fmt == "raw" else name.split("-", 1)[0],
            "version": None if fmt == "raw" else "1.0-0"}
    inner = ",".join(json.dumps(k) + ":" + json.dumps(v) for k, v in head.items())
    return "{" + inner + ',"assets":[' + asset + "]}"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        print("[mock-nexus-dates] " + (fmt % args), flush=True)

    def send(self, code, body, ctype="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def listing(self, endpoint, q):
        repo = (q.get("repository") or [""])[0]
        if repo not in REPOS:
            return self.send(404, "")
        fmt = REPOS[repo]
        when = dates()
        items = []
        for path in files(repo):
            a = asset_json(repo, fmt, path, when.get(f"{repo}/{path}") or {})
            items.append(a if endpoint == "assets" else component_json(repo, fmt, path, a))
        page = int((q.get("continuationToken") or ["0"])[0] or 0)
        chunk = items[page * PAGE:(page + 1) * PAGE]
        nxt = str(page + 1) if (page + 1) * PAGE < len(items) else None
        self.send(200, '{"items":[' + ",".join(chunk) + '],"continuationToken":' + json.dumps(nxt) + "}")

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        p = u.path
        if p == "/__readyz":
            return self.send(200, "ok", "text/plain")
        if p == "/service/rest/v1/status/writable":
            return self.send(200, "", "text/plain")
        if p == "/service/rest/v1/status":
            return self.send(200, json.dumps({"edition": "OSS", "version": "3.68.1-02"}))
        if p == "/service/rest/v1/repositories":
            return self.send(200, json.dumps([
                {"name": r, "format": f, "type": "hosted", "url": f"http://mock-nexus/repository/{r}"}
                for r, f in REPOS.items()
            ]))
        if p == "/service/rest/v1/components":
            return self.listing("components", q)
        if p == "/service/rest/v1/assets":
            return self.listing("assets", q)
        if p.startswith("/repository/"):
            repo, _, rel = p[len("/repository/"):].partition("/")
            full = repo_file(repo, rel) if repo in REPOS else None
            if full:
                with open(full, "rb") as fh:
                    return self.send(200, fh.read(), "application/octet-stream")
        return self.send(404, "")


if __name__ == "__main__":
    print(f"[mock-nexus-dates] repos={REPOS} root={ROOT}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
