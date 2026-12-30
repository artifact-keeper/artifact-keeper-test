"""An upstream whose package files can be switched between good and corrupt
(artifact-keeper#7320).

One server answers four formats, each publishing the digest of its GOOD file in
its own metadata while the file route serves GOOD or CORRUPT bytes:

* npm: packument `/dtf-vmd` (`dist.integrity` SHA-512 and `dist.shasum`),
  tarball `/dtf-vmd/-/dtf-vmd-1.0.0.tgz`
* Maven: `com/example/vmd/vmd/1.0.0/vmd-1.0.0.{pom,jar}` with `.sha1` sidecars
  and `maven-metadata.xml`; only the jar is switched
* Cargo: `config.json` whose `dl` names another path prefix (`/dl/...`, a
  split download host in miniature), sparse index `dt/f-/dtf-vmd` with the
  `cksum`, crate under `/dl/dtf-vmd/1.0.0/download`
* OCI: `/v2/dtf/vmd` manifest `1.0` with one config and one layer blob; only
  the layer is switched

Control endpoints for the oracle: `/__readyz`, `/__mode?set=good|corrupt`
(answers the current mode) and `/__good/<npm|maven|cargo|oci>` (the good
bytes).
"""
import base64
import gzip
import hashlib
import io
import json
import os
import tarfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

LOCK = threading.Lock()
STATE = {"mode": os.environ.get("MOCK_MODE", "corrupt")}


def targz(files):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tf:
        for name, data in files:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 1577836800
            tf.addfile(info, io.BytesIO(data))
    return gzip.compress(raw.getvalue(), mtime=0)


def npm_tarball(marker):
    pkg = json.dumps({"name": "dtf-vmd", "version": "1.0.0", "main": "index.js"}).encode()
    return targz([("package/package.json", pkg),
                  ("package/index.js", f"module.exports = '{marker}';\n".encode())])


def crate(marker):
    toml = b'[package]\nname = "dtf-vmd"\nversion = "1.0.0"\nedition = "2021"\n'
    return targz([("dtf-vmd-1.0.0/Cargo.toml", toml),
                  ("dtf-vmd-1.0.0/src/lib.rs",
                   f'pub fn marker() -> &\'static str {{ "{marker}" }}\n'.encode())])


def jar(marker):
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        info = zipfile.ZipInfo("META-INF/vmd.txt", date_time=(2020, 1, 1, 0, 0, 0))
        z.writestr(info, marker)
    return buf.getvalue()


def layer(marker):
    return targz([("vmd.txt", marker.encode())])


FILES = {
    fmt: {"good": build("good-7320"), "corrupt": build("corrupt-7320")}
    for fmt, build in (("npm", npm_tarball), ("maven", jar), ("cargo", crate), ("oci", layer))
}
POM = (b'<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>'
       b'<groupId>com.example.vmd</groupId><artifactId>vmd</artifactId>'
       b'<version>1.0.0</version><packaging>jar</packaging></project>')
MAVEN_METADATA = (b'<metadata><groupId>com.example.vmd</groupId><artifactId>vmd</artifactId>'
                  b'<versioning><latest>1.0.0</latest><release>1.0.0</release><versions>'
                  b'<version>1.0.0</version></versions><lastUpdated>20200101000000</lastUpdated>'
                  b'</versioning></metadata>')
OCI_CONFIG = json.dumps({"architecture": "amd64", "os": "linux",
                         "rootfs": {"type": "layers", "diff_ids": []}}).encode()


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def sha1(b):
    return hashlib.sha1(b).hexdigest()


def manifest():
    good = FILES["oci"]["good"]
    return json.dumps({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                   "digest": f"sha256:{sha256(OCI_CONFIG)}", "size": len(OCI_CONFIG)},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "digest": f"sha256:{sha256(good)}", "size": len(good)}],
    }).encode()


MAVEN_DIR = "/com/example/vmd/vmd"
MAVEN_JAR = f"{MAVEN_DIR}/1.0.0/vmd-1.0.0.jar"
MAVEN_POM = f"{MAVEN_DIR}/1.0.0/vmd-1.0.0.pom"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, status, body=b"", ctype="application/octet-stream", headers=()):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def switched(self, fmt):
        with LOCK:
            return FILES[fmt][STATE["mode"]]

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path
        host = self.headers.get("Host", "127.0.0.1")
        if path == "/__readyz":
            return self.send(200, b"ok", "text/plain")
        if path == "/__mode":
            want = parse_qs(url.query).get("set", [""])[0]
            with LOCK:
                if want in ("good", "corrupt"):
                    STATE["mode"] = want
                return self.send(200, STATE["mode"].encode(), "text/plain")
        if path.startswith("/__good/") and path[8:] in FILES:
            return self.send(200, FILES[path[8:]]["good"])

        # npm
        if path == "/dtf-vmd":
            good = FILES["npm"]["good"]
            dist = {"tarball": f"http://{host}/dtf-vmd/-/dtf-vmd-1.0.0.tgz",
                    "integrity": "sha512-" + base64.b64encode(hashlib.sha512(good).digest()).decode(),
                    "shasum": sha1(good)}
            doc = {"name": "dtf-vmd", "dist-tags": {"latest": "1.0.0"},
                   "versions": {"1.0.0": {"name": "dtf-vmd", "version": "1.0.0", "dist": dist}},
                   "time": {"1.0.0": "2020-01-01T00:00:00.000Z"}}
            return self.send(200, json.dumps(doc).encode(), "application/json")
        if path == "/dtf-vmd/-/dtf-vmd-1.0.0.tgz":
            return self.send(200, self.switched("npm"))

        # Maven
        if path == f"{MAVEN_DIR}/maven-metadata.xml":
            return self.send(200, MAVEN_METADATA, "application/xml")
        if path == MAVEN_POM:
            return self.send(200, POM, "application/xml")
        if path == MAVEN_POM + ".sha1":
            return self.send(200, sha1(POM).encode(), "text/plain")
        if path == MAVEN_JAR:
            return self.send(200, self.switched("maven"), "application/java-archive")
        if path == MAVEN_JAR + ".sha1":
            return self.send(200, sha1(FILES["maven"]["good"]).encode(), "text/plain")

        # Cargo
        if path == "/config.json":
            return self.send(200, json.dumps({
                "dl": f"http://{host}/dl/{{crate}}/{{version}}/download",
                "api": f"http://{host}"}).encode(), "application/json")
        if path == "/dt/f-/dtf-vmd":
            line = {"name": "dtf-vmd", "vers": "1.0.0", "deps": [], "features": {},
                    "cksum": sha256(FILES["cargo"]["good"]), "yanked": False}
            return self.send(200, (json.dumps(line) + "\n").encode(), "text/plain")
        if path == "/dl/dtf-vmd/1.0.0/download":
            return self.send(200, self.switched("cargo"), "application/x-tar")

        # OCI
        if path == "/v2/" or path == "/v2":
            return self.send(200, b"{}", "application/json")
        if path == "/v2/dtf/vmd/manifests/1.0":
            body = manifest()
            return self.send(200, body, "application/vnd.oci.image.manifest.v1+json",
                             [("Docker-Content-Digest", f"sha256:{sha256(body)}")])
        if path == f"/v2/dtf/vmd/blobs/sha256:{sha256(OCI_CONFIG)}":
            return self.send(200, OCI_CONFIG)
        if path == f"/v2/dtf/vmd/blobs/sha256:{sha256(FILES['oci']['good'])}":
            return self.send(200, self.switched("oci"))

        return self.send(404, b"not found", "text/plain")


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("MOCK_PORT", "80"))), Handler).serve_forever()
