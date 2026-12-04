#!/usr/bin/env python3
# =============================================================================
# build_helmoci.py OUTDIR: a Helm chart in Artifactory's Helm OCI layout
# =============================================================================
# Writes, under OUTDIR, the files of one Artifactory `helmoci` repository:
#
#   dtfcat-helmoci/   (packageType helmoci)
#     dtfchart/0.1.0/manifest.json       OCI image manifest, Helm media types
#     dtfchart/0.1.0/sha256__<config>    the Helm config blob (Chart.yaml as JSON)
#     dtfchart/0.1.0/sha256__<chart>     the chart layer (a real chart .tgz)
#
# That is the layout Artifactory keeps a `helm push oci://` in, the same as
# its Docker layout (`<image>/<tag>/manifest.json`, `sha256__<hex>` blobs).
# The chart is a real one (Chart.yaml, values.yaml, a template) that `helm`
# can read, and every timestamp is pinned, so the bytes are identical on
# every run and image.
#
# Prints one JSON line: {"manifest": sha256, "config": sha256, "chart": sha256}.
# Stdlib only.
# =============================================================================
import gzip
import hashlib
import io
import json
import os
import sys
import tarfile

EPOCH = 1767225600  # 2026-01-01T00:00:00Z
REPO = "dtfcat-helmoci"
CHART = "dtfchart"
VERSION = "0.1.0"

CHART_YAML = f"""apiVersion: v2
name: {CHART}
description: DTF Helm OCI migration fixture (artifact-keeper 5264)
type: application
version: {VERSION}
appVersion: "1.0.0"
""".encode()

VALUES_YAML = b"replicaCount: 1\nmessage: dtf-helmoci-5264\n"

TEMPLATE = b"""apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ .Release.Name }}-dtfchart
data:
  message: {{ .Values.message | quote }}
"""


def chart_tgz():
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.GNU_FORMAT) as t:
        for name, body in (
            (f"{CHART}/Chart.yaml", CHART_YAML),
            (f"{CHART}/values.yaml", VALUES_YAML),
            (f"{CHART}/templates/configmap.yaml", TEMPLATE),
        ):
            info = tarfile.TarInfo(name)
            info.size = len(body)
            info.mtime = EPOCH
            info.mode = 0o644
            info.uname = info.gname = "root"
            t.addfile(info, io.BytesIO(body))
    return gzip.compress(raw.getvalue(), mtime=0)


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)


def main(out):
    chart = chart_tgz()
    # Helm's config blob is Chart.yaml's metadata as JSON.
    config = json.dumps(
        {
            "name": CHART,
            "version": VERSION,
            "description": "DTF Helm OCI migration fixture (artifact-keeper 5264)",
            "apiVersion": "v2",
            "appVersion": "1.0.0",
            "type": "application",
        },
        separators=(",", ":"),
    ).encode()
    chart_d = hashlib.sha256(chart).hexdigest()
    config_d = hashlib.sha256(config).hexdigest()
    manifest = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.cncf.helm.config.v1+json",
                "digest": "sha256:" + config_d,
                "size": len(config),
            },
            "layers": [
                {
                    "mediaType": "application/vnd.cncf.helm.chart.content.v1.tar+gzip",
                    "digest": "sha256:" + chart_d,
                    "size": len(chart),
                }
            ],
            "annotations": {
                "org.opencontainers.image.title": CHART,
                "org.opencontainers.image.version": VERSION,
            },
        },
        separators=(",", ":"),
    ).encode()

    tag = os.path.join(out, REPO, CHART, VERSION)
    write(os.path.join(tag, "manifest.json"), manifest)
    write(os.path.join(tag, "sha256__" + config_d), config)
    write(os.path.join(tag, "sha256__" + chart_d), chart)
    print(
        json.dumps(
            {
                "manifest": hashlib.sha256(manifest).hexdigest(),
                "config": config_d,
                "chart": chart_d,
            }
        )
    )


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: build_helmoci.py OUTDIR")
    main(sys.argv[1])
