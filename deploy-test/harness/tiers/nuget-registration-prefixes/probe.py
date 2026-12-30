"""Keep NuGet registration pages and package links distinct when feed bases overlap. Exit 10 identifies the reported regression."""

import io
import json
import os
import subprocess
import sys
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


def verify(layout):
    key = "nuget" + layout + suffix
    root = "/" + layout + "/v3"
    reg = root if layout == "reverse" else root + "/registration"
    pkg = root if layout == "nested" else root + "/packages"
    doc = root + "/index.json"
    page = "/probe/page/1.0.0/2.0.0.json"
    artifact = "/probe/1.0.0/probe.1.0.0.nupkg"
    put(doc, {"version": "3.0.0", "resources": [
        {"@id": up + reg + "/", "@type": "RegistrationsBaseUrl/3.6.0"},
        {"@id": up + pkg + "/", "@type": "PackageBaseAddress/3.0.0"}]})
    put(reg + "/probe/index.json", {"count": 1, "items": [
        {"@id": up + reg + page, "count": 1, "lower": "1.0.0", "upper": "2.0.0"}]})
    put(reg + page, {"@id": up + reg + page, "count": 1, "items": [
        {"catalogEntry": {"id": "Probe", "version": "1.0.0"}, "packageContent": up + pkg + artifact}]})
    nupkg = archive("Probe.nuspec", "<package><metadata><id>Probe</id><version>1.0.0</version>"
                    "<authors>test</authors><description>Probe</description></metadata></package>")
    put(pkg + artifact, nupkg, "application/octet-stream")
    remote(key, "nuget", doc)
    proxy = f"{base}/nuget/{key}/v3"
    index = get_json(proxy + "/registration/probe/index.json")
    link = index["items"][0]["@id"]
    correct = proxy + "/registration" + page
    wrong = proxy + "/flatcontainer/registration" + page
    check(link in (correct, wrong), "unexpected registration URL")
    status, _, body = request(link, allowed=(200, 404))
    print(f"{layout}: {urllib.parse.urlsplit(link).path} returned HTTP {status}")
    broken = layout == "nested" and link == wrong and status == 404
    if broken:
        # Distinguish the reported misroute from an unavailable registration page.
        page_doc = get_json(correct)
    else:
        check(link == correct and status == 200, "wrong registration route or page status")
        page_doc = json.loads(body)
    package = page_doc["items"][0]["packageContent"]
    check(package == proxy + "/flatcontainer" + artifact, "wrong package link")
    check(request(package)[2] == nupkg, "downloaded package differs")
    check(counts(reg + page) and counts(pkg + artifact), "expected page and package at origin")
    print("Registration route and package both returned HTTP 200, exact package bytes verified")
    if broken:
        sys.exit(10)


if __name__ == "__main__":
    verify(sys.argv[1])
