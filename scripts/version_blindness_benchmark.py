#!/usr/bin/env python3
"""Reproduce docs/version-blindness.json from real package-lock.json files.

Usage: version_blindness_benchmark.py LOCKFILE... [--sample 800] [--seed N]
Fetches npm dist-tags for a seeded sample of locked entries (network).
Convenience sample of public repos, not a prevalence estimate.
"""
import argparse, collections, concurrent.futures, json, random
import urllib.parse, urllib.request

def entries(path):
    data = json.load(open(path)); out = []
    for p, e in (data.get("packages") or {}).items():
        if not p or not isinstance(e, dict) or e.get("link") or "node_modules/" not in p:
            continue
        name = e.get("name") or p.rsplit("node_modules/", 1)[1].strip("/")
        if e.get("version"):
            out.append((name, e["version"]))
    return out

def latest(name):
    url = "https://registry.npmjs.org/-/package/" + urllib.parse.quote(name, safe="@") + "/dist-tags"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "unforkable-audit-benchmark"})
        with urllib.request.urlopen(req, timeout=20) as r:
            return name, json.load(r).get("latest")
    except Exception:
        return name, None

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("locks", nargs="+")
    ap.add_argument("--sample", type=int, default=800); ap.add_argument("--seed", type=int, default=20261224)
    a = ap.parse_args()
    per = [entries(p) for p in a.locks]
    flat = [x for es in per for x in es]
    distinct = sum(len({n for n, v in es}) for es in per)
    multi = sum(1 for es in per for n in {n for n, v in es}
                if len({v for nn, v in es if nn == n}) > 1)
    sample = random.Random(a.seed).sample(flat, min(a.sample, len(flat)))
    with concurrent.futures.ThreadPoolExecutor(24) as ex:
        lat = dict(ex.map(latest, sorted({n for n, v in sample})))
    ok = [(n, v) for n, v in sample if lat.get(n)]
    diff = [(n, v) for n, v in ok if v != lat[n]]
    print(json.dumps({"lockfiles": len(a.locks), "entries": len(flat),
                      "distinct_packages_summed": distinct,
                      "multi_version_packages": multi,
                      "multi_version_share": round(multi / distinct, 4) if distinct else None,
                      "sample_entries": len(sample), "resolved": len(ok),
                      "locked_not_latest": len(diff),
                      "locked_not_latest_share": round(len(diff) / len(ok), 4) if ok else None,
                      "examples": [[n, v, lat[n]] for n, v in diff[:15]]}, indent=2))

if __name__ == "__main__":
    main()
