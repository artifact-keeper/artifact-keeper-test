"""Count a warm Maven JAR read once regardless of the optional checksum. Exit 10 identifies the reported regression."""

import collections
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile


env = os.environ
base = env["BASE_URL"].rstrip("/")
mock = f"http://localhost:{env['TRIVY_PORT']}"
fixture = f"ak-dtf{env['DTF_SLOT']}-mock-files"
addr = subprocess.check_output(
    ["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", fixture],
    text=True,
).strip()
if not addr:
    raise RuntimeError("missing fixture address")
up = "http://" + addr
client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
token = env["ADMIN_TOKEN"]
suffix = env["DTF_SLOT"] + "x" + env["RUN_ID"].rsplit("-", 1)[-1]


def check(ok, detail):
    if not ok:
        raise AssertionError(detail)


def request(url, method="GET", data=None, allowed=(200,)):
    headers = {}
    if isinstance(data, dict):
        headers["Content-Type"] = "application/json"
        data = json.dumps(data).encode()
    if url.startswith(base + "/"):
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        response = client.open(req, timeout=45)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        check(response.status in allowed, f"{method} {urllib.parse.urlsplit(url).path}: HTTP {response.status}")
        return response.status, response.headers, response.read()


def get_json(url):
    return json.loads(request(url)[2])


def put(path, data, mime="application/json"):
    if isinstance(data, dict):
        data = json.dumps(data).encode()
    query = urllib.parse.urlencode({"path": path, "ctype": mime})
    saved = json.loads(request(mock + "/__file?" + query, "PUT", data)[2])
    check(saved["bytes"] == len(data), "fixture size mismatch")


def counts(path):
    return get_json(mock + "/__requests?" + urllib.parse.urlencode({"path": path}))["get"]


def remote(key, fmt, root):
    request(base + "/api/v1/repositories", "POST", {
        "key": key, "name": key, "format": fmt, "repo_type": "remote",
        "is_public": True, "upstream_url": up + root,
    }, (200, 201))


def archive(name, body):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as stream:
        stream.writestr(name, body)
    return data.getvalue()


def counters(repo):
    raw = request(base + "/api/v1/admin/metrics")[2].decode()
    values = collections.Counter()
    for line in raw.splitlines():
        if line.startswith("ak_proxy_cache_lookups_total{"):
            labels = dict(re.findall(r'(\w+)="([^"]*)"', line))
            if labels.get("repository") == repo:
                values[labels["result"]] += int(float(line.split("}", 1)[1].split()[0]))
    return values


def verify(code):
    sidecar = code == 200
    key = f"maven{code}x{suffix}"
    root = "/" + key
    path = "/org/example/demo/1.0.0/demo-1.0.0.jar"
    origin = root + path
    jar = archive("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\n\r\n")
    sha1 = hashlib.sha1(jar, usedforsecurity=False).hexdigest()
    put(origin, jar, "application/java-archive")
    if sidecar:
        put(origin + ".sha1", sha1.encode(), "text/plain")
    elif code == 403:
        query = urllib.parse.urlencode({"path": origin + ".sha1", "code": code})
        request(mock + "/__status?" + query, "POST", b"")
    remote(key, "maven", root)
    url = f"{base}/maven/{key}{path}"
    check(request(url)[2] == jar, "cold body differs")
    # Streaming fills and the upstream sidecar fetch complete asynchronously.
    for _ in range(40):
        if counts(origin + ".sha1"):
            break
        time.sleep(0.25)
    cold = counters(key)
    # Wait for the streamed JAR to be served from cache before measuring.
    # A hit with the requested header is also a control for sidecar publication.
    time.sleep(0.5)
    for _ in range(25):
        time.sleep(0.2)
        start = counters(key)
        _, headers, content = request(url)
        if (content == jar and counters(key)["hit"] > start["hit"]
                and headers.get("X-Checksum-SHA1") == (sha1 if sidecar else None)):
            break
    else:
        raise AssertionError("JAR did not become a cache hit with the expected checksum header")
    check(cold["miss"] >= 1, f"primary miss absent: {cold}")
    before = (counts(origin), counts(origin + ".sha1"))
    check(before[0] == 1 and before[1] >= 1, f"cold request counts {before}")
    print(f"Maven upstream checksum HTTP {code}: cold counters {dict(cold)}, origin GETs {before}")
    deltas = []
    for i in range(1, 4):
        previous = counters(key)
        status, headers, body = request(url)
        check(body == jar, "warm body differs")
        check(headers.get("X-Checksum-SHA1") == (sha1 if sidecar else None),
              "wrong checksum header on warm read")
        now = counters(key)
        change = now.copy()
        change.subtract(previous)
        delta = {k: v for k, v in change.items() if v}
        after = (counts(origin), counts(origin + ".sha1"))
        print(f"Warm GET {i}: HTTP {status}, header present={sidecar}, delta {delta}, origin GETs {after}")
        check(before == after, "a warm read reached the origin")
        deltas.append(delta)
    if any(delta != {"hit": 1} for delta in deltas):
        sys.exit(10)


if __name__ == "__main__":
    verify(int(sys.argv[1]))
