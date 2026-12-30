#!/usr/bin/env python3
# =============================================================================
# mock_agepolicy_listings.py - canned NuGet V3 and Terraform registry upstream
# for the nuget-terraform-age-policy-listing tier (artifact-keeper#7232)
# =============================================================================
# A stdlib-only upstream dated like nuget.org and registry.terraform.io: every
# listing carries a `Last-Modified` of now (they move on every publish, and
# registry.terraform.io dates each document of a provider with its newest
# release), each package file carries its own upload time.
#
#   NuGet `agepkg`        1.0.0 uploaded 400 days ago, 2.0.0 an hour ago
#     /v3/index.json, /v3/flatcontainer/agepkg/index.json,
#     /v3/registration/agepkg/index.json and its page    Last-Modified now
#     /v3/flatcontainer/agepkg/<v>/agepkg.<v>.nupkg      its upload time
#
#   Terraform provider `dtfage/agep` (linux_amd64)   1.0.0 old, 2.0.0 young
#     /v1/providers/dtfage/agep/versions and
#     /v1/providers/dtfage/agep/<v>/download/linux/amd64  Last-Modified now
#     /archives/terraform-provider-agep_<v>_linux_amd64.zip its upload time
#   Terraform module `dtfage/agem/aws`
#     /v1/modules/dtfage/agem/aws/versions                Last-Modified now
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
BASE = "http://" + os.environ.get("MOCK_HOST", "mock-agepolicy")

NOW = datetime.now(timezone.utc)
RELEASES = {"1.0.0": NOW - timedelta(days=400), "2.0.0": NOW - timedelta(hours=1)}


def _zip(entries) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, body in entries.items():
            zf.writestr(name, body)
    return buf.getvalue()


def _nupkg(v: str) -> bytes:
    nuspec = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">'
        f"<metadata><id>agepkg</id><version>{v}</version><authors>dtf</authors>"
        "<description>DTF age policy fixture</description></metadata></package>\n"
    )
    return _zip({"agepkg.nuspec": nuspec, "lib/netstandard2.0/_._": ""})


def _json(doc) -> bytes:
    return json.dumps(doc).encode("utf-8")


FLAT = f"{BASE}/v3/flatcontainer/"
REG = f"{BASE}/v3/registration/"
PAGE = f"{REG}agepkg/page/1.0.0/2.0.0.json"

NUPKG = {v: _nupkg(v) for v in RELEASES}
ARCHIVE = {
    v: _zip({f"terraform-provider-agep_v{v}": f"inert fixture {v}\n"}) for v in RELEASES
}

PAGE_DOC = {
    "@id": PAGE,
    "count": len(RELEASES),
    "lower": "1.0.0",
    "upper": "2.0.0",
    "parent": f"{REG}agepkg/index.json",
    "items": [
        {
            "@id": f"{REG}agepkg/{v}.json",
            "catalogEntry": {"@id": f"{REG}agepkg/{v}.json", "id": "agepkg", "version": v,
                             "listed": True, "published": t.isoformat()},
            "packageContent": f"{FLAT}agepkg/{v}/agepkg.{v}.nupkg",
            "registration": f"{REG}agepkg/index.json",
        }
        for v, t in RELEASES.items()
    ],
}

LISTINGS = {
    "/v3/index.json": {
        "version": "3.0.0",
        "resources": [
            {"@id": FLAT, "@type": "PackageBaseAddress/3.0.0"},
            {"@id": REG, "@type": "RegistrationsBaseUrl"},
            {"@id": REG, "@type": "RegistrationsBaseUrl/3.6.0"},
        ],
    },
    "/v3/flatcontainer/agepkg/index.json": {"versions": list(RELEASES)},
    "/v3/registration/agepkg/index.json": {
        "count": 1,
        "items": [{"@id": PAGE, "count": len(RELEASES), "lower": "1.0.0", "upper": "2.0.0"}],
    },
    "/v3/registration/agepkg/page/1.0.0/2.0.0.json": PAGE_DOC,
    "/v1/providers/dtfage/agep/versions": {
        "versions": [
            {"version": v, "protocols": ["5.0"], "platforms": [{"os": "linux", "arch": "amd64"}]}
            for v in RELEASES
        ]
    },
    "/v1/modules/dtfage/agem/aws/versions": {
        "modules": [{"versions": [{"version": v} for v in RELEASES]}]
    },
}
for _v in RELEASES:
    _fn = f"terraform-provider-agep_{_v}_linux_amd64.zip"
    LISTINGS[f"/v1/providers/dtfage/agep/{_v}/download/linux/amd64"] = {
        "protocols": ["5.0"],
        "os": "linux",
        "arch": "amd64",
        "filename": _fn,
        "download_url": f"{BASE}/archives/{_fn}",
        "shasum": hashlib.sha256(ARCHIVE[_v]).hexdigest(),
    }

FILES = {}
for _v, _t in RELEASES.items():
    FILES[f"/v3/flatcontainer/agepkg/{_v}/agepkg.{_v}.nupkg"] = (NUPKG[_v], _t)
    FILES[f"/archives/terraform-provider-agep_{_v}_linux_amd64.zip"] = (ARCHIVE[_v], _t)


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
        elif path in LISTINGS:
            self._send(200, "application/json", _json(LISTINGS[path]), datetime.now(timezone.utc))
        elif path in FILES:
            body, uploaded = FILES[path]
            self._send(200, "application/octet-stream", body, uploaded)
        else:
            self._send(404, "text/plain", b"not found")

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
