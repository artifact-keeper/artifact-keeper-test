"""Small npm publishes and a wheel. Record the digests before sending any bytes."""

import base64
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import zipfile

work = Path(sys.argv[1])
registry = sys.argv[2]
digests = {}


def npm(version, **fields):
    name = "dtf-node"
    filename = f"{name}-{version}.tgz"
    package = dict(name=name, version=version, **fields)
    data = json.dumps(package).encode()
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as archive:
        entry = tarfile.TarInfo("package/package.json")
        entry.size = len(data)
        archive.addfile(entry, io.BytesIO(data))
    tarball = stream.getvalue()
    digests[version] = hashlib.sha256(tarball).hexdigest()
    package["dist"] = {"tarball": f"{registry}/{name}/-/{filename}"}
    publish = {
        "name": name,
        "dist-tags": {"latest": version},
        "versions": {version: package},
        "_attachments": {
            filename: {
                "data": base64.b64encode(tarball).decode(),
                "length": len(tarball),
                "content_type": "application/octet-stream",
            }
        },
    }
    (work / f"{version}.json").write_text(json.dumps(publish))


# A dependency named "license" does not license this older version.
npm("1.0.0", dependencies={"license": "^1"})
npm(
    "2.0.0",
    description="Hosted npm evidence",
    author={"name": "Node Author"},
    homepage="https://example.test/node",
    license="MIT",
    dependencies={"dtf-lib": "^3.0.0"},
    scripts={"test": "echo private-script-marker"},
)

# The documentation link comes only from the upload form.
wheel = work / "dtfproof-3.0.0-py3-none-any.whl"
info = "dtfproof-3.0.0.dist-info"
files = {
    "dtfproof/__init__.py": b"",
    f"{info}/METADATA": b"""Metadata-Version: 2.1
Name: dtfproof
Version: 3.0.0
Summary: Hosted PyPI evidence
Author: Wheel Author
License: Apache-2.0
Requires-Dist: dtflib>=2

""",
    f"{info}/WHEEL": b"Wheel-Version: 1.0\nGenerator: dtf\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
}
with zipfile.ZipFile(wheel, "w") as archive:
    records = []
    for path, data in files.items():
        archive.writestr(path, data)
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")
        records.append(f"{path},sha256={digest},{len(data)}\n")
    records.append(f"{info}/RECORD,,\n")
    archive.writestr(f"{info}/RECORD", "".join(records))
digests["3.0.0"] = hashlib.sha256(wheel.read_bytes()).hexdigest()
(work / "digests.json").write_text(json.dumps(digests))
