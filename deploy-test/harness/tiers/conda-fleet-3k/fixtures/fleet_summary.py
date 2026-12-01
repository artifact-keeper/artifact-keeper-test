#!/usr/bin/env python3
"""conda-fleet-3k: reduce one fleet run to results/<run>/summary.json.

Usage: fleet_summary.py RUN_DIR

RUN_DIR holds what the oracle collected for the run:
  run.json            the run's definition (name, lock, installers, client,
                      via, concurrency, nofile, pool_max, pg_max_connections)
  installers/*.json   one line per installer (fixtures/install.sh)
  metrics.before      backend Prometheus text before the fleet started
  metrics.after       the same after the last installer finished
  samples.tsv         one line per second while the fleet ran:
                      epoch pg_total pg_active rss_kib fds pool_active http_conns
  snmp.before/after   the backend's /proc/net/snmp (Tcp PassiveOpens)
  rss.idle            the backend's VmRSS in KiB before the fleet started

Writes RUN_DIR/summary.json; prints it.
"""
import glob
import json
import os
import re
import sys

PKG_ROUTE = re.compile(r'^/conda/[:{]repo_key\}?/[:{]subdir\}?/[:{]filename\}?$')
LINE = re.compile(r'^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{[^}]*\})?\s+(\S+)')
LABEL = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"')


def parse(path):
    out = []
    try:
        with open(path) as fh:
            for raw in fh:
                if raw.startswith("#"):
                    continue
                m = LINE.match(raw.strip())
                if not m:
                    continue
                labels = dict(LABEL.findall(m.group(2) or ""))
                try:
                    value = float(m.group(3))
                except ValueError:
                    continue
                out.append((m.group(1), labels, value))
    except OSError:
        pass
    return out


def total(series, name, pred=lambda l: True):
    return sum(v for n, l, v in series if n == name and pred(l))


def delta(before, after, name, pred=lambda l: True):
    return total(after, name, pred) - total(before, name, pred)


def package_get(l):
    return l.get("method") == "GET" and bool(PKG_ROUTE.match(l.get("path", "")))


def quantile(buckets, q):
    """Linear interpolation inside the bucket that holds quantile q."""
    buckets = sorted(buckets)
    if not buckets or buckets[-1][1] <= 0:
        return None
    n = buckets[-1][1]
    rank = q * n
    prev_le, prev_c = 0.0, 0.0
    for le, c in buckets:
        if c >= rank:
            if le == float("inf"):
                return prev_le
            if c == prev_c:
                return le
            return prev_le + (le - prev_le) * (rank - prev_c) / (c - prev_c)
        prev_le, prev_c = le, c
    return buckets[-1][0]


def snmp_passive(path):
    try:
        rows = [l.split() for l in open(path) if l.startswith("Tcp:")]
        return int(rows[1][rows[0].index("PassiveOpens")])
    except (OSError, IndexError, ValueError):
        return None


def main():
    d = sys.argv[1]
    run = json.load(open(os.path.join(d, "run.json")))
    inst = []
    for p in sorted(glob.glob(os.path.join(d, "installers", "*.json"))):
        # The log tail can end inside a multi-byte character: decode leniently.
        try:
            with open(p, "rb") as fh:
                inst.append(json.loads(fh.read().decode("utf-8", errors="replace")))
        except (OSError, ValueError):
            inst.append({"id": os.path.basename(p), "rc": -1, "tail": "unreadable result file"})
    before = parse(os.path.join(d, "metrics.before"))
    after = parse(os.path.join(d, "metrics.after"))

    # Package GET latency: the histogram's delta over the run.
    b = {}
    for n, l, v in after:
        if n == "ak_http_request_duration_seconds_bucket" and package_get(l) and l.get("status") == "200":
            le = float("inf") if l["le"] == "+Inf" else float(l["le"])
            b[le] = b.get(le, 0.0) + v
    for n, l, v in before:
        if n == "ak_http_request_duration_seconds_bucket" and package_get(l) and l.get("status") == "200":
            le = float("inf") if l["le"] == "+Inf" else float(l["le"])
            b[le] = b.get(le, 0.0) - v
    buckets = [(le, c) for le, c in b.items()]
    pkg_gets = max((c for le, c in buckets if le == float("inf")), default=0.0)
    within_500ms = sum(c for le, c in buckets if le == 0.5)

    status = lambda pred: delta(before, after, "ak_http_responses_total", pred)
    s5xx = status(lambda l: l.get("status", "").startswith("5"))
    s503 = status(lambda l: l.get("status") == "503")
    pkg_503 = status(lambda l: l.get("status") == "503" and package_get(l))

    samples = []
    try:
        for line in open(os.path.join(d, "samples.tsv")):
            f = line.split()
            if len(f) >= 7:
                samples.append([float(x) if x not in ("", "-") else None for x in f[:7]])
    except OSError:
        pass

    def peak(i):
        vals = [s[i] for s in samples if s[i] is not None]
        return max(vals) if vals else None

    try:
        rss_idle = float(open(os.path.join(d, "rss.idle")).read().strip())
    except (OSError, ValueError):
        rss_idle = None
    rss_peak = peak(3)
    p0, p1 = snmp_passive(os.path.join(d, "snmp.before")), snmp_passive(os.path.join(d, "snmp.after"))

    walls = sorted(i.get("wall", 0) for i in inst)
    opens = sorted(i.get("active_opens", 0) for i in inst)
    ok = [i for i in inst if i.get("rc") == 0 and i.get("linked") == i.get("expect")]
    s = {
        "run": run,
        "installers": len(inst),
        "succeeded": len(ok),
        "failed": [{k: i.get(k) for k in ("id", "rc", "linked", "tail")} for i in inst if i not in ok][:5],
        "wall_s": {"min": walls[0] if walls else None, "p50": walls[len(walls) // 2] if walls else None,
                   "max": walls[-1] if walls else None},
        "emfile": sum(i.get("emfile", 0) for i in inst),
        "package_gets": int(pkg_gets),
        "package_get_p50_ms": round(1000 * (quantile(buckets, 0.50) or 0), 1) if pkg_gets else None,
        "package_get_p95_ms": round(1000 * (quantile(buckets, 0.95) or 0), 1) if pkg_gets else None,
        "package_get_p99_ms": round(1000 * (quantile(buckets, 0.99) or 0), 1) if pkg_gets else None,
        "package_gets_within_500ms": int(within_500ms),
        "http_5xx": int(s5xx),
        "http_503": int(s503),
        "package_503": int(pkg_503),
        "db_requests_shed": int(delta(before, after, "ak_db_requests_shed_total")),
        "conda_package_shed": int(delta(before, after, "ak_conda_package_requests_shed_total")),
        "backstop_shed": int(delta(before, after, "ak_http_requests_shed_total")),
        "open_files_limit": total(after, "ak_process_open_files_limit") or None,
        "db_pool_acquire_failures": int(delta(before, after, "ak_db_pool_connection_failures_total")),
        "pool_max": run.get("pool_max"),
        "pool_active_peak": peak(5),
        "pg_max_connections": run.get("pg_max_connections"),
        "pg_connections_peak": peak(1),
        "pg_active_peak": peak(2),
        "rss_idle_mib": round(rss_idle / 1024, 1) if rss_idle else None,
        "rss_peak_mib": round(rss_peak / 1024, 1) if rss_peak else None,
        "rss_increase_mib": round((rss_peak - rss_idle) / 1024, 1) if rss_peak and rss_idle else None,
        "backend_fds_peak": peak(4),
        "http_connections_open_peak": peak(6),
        "backend_passive_opens": (p1 - p0) if p0 is not None and p1 is not None else None,
        "installer_active_opens": {"min": opens[0] if opens else None, "max": opens[-1] if opens else None,
                                   "sum": sum(opens)},
        "samples": len(samples),
    }
    for extra in ("mutation.json",):
        p = os.path.join(d, extra)
        if os.path.exists(p):
            try:
                s[extra.split(".")[0]] = json.load(open(p))
            except ValueError:
                pass
    with open(os.path.join(d, "summary.json"), "w") as fh:
        json.dump(s, fh, indent=1, sort_keys=True)
    print(json.dumps(s, sort_keys=True))


if __name__ == "__main__":
    main()
