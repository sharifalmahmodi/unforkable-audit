"""Core data model.

The snapshot is plain JSON (dicts/lists/strings) so it round-trips exactly.
Every fact that matters carries an evidence state; ``unknown`` is a first-class
result, never silently converted to "safe" and never hidden in a score.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone

SCHEMA_VERSION = 1
EVIDENCE_STATES = ("observed", "inferred", "unknown", "not_checked")
SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_time(value):
    """Parse an ISO-8601 / RFC-3339 timestamp to aware datetime, or None."""
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    # Python 3.10 fromisoformat rejects a trailing Z/z, nanosecond fractions
    # and colon-less offsets, all of which public APIs legitimately emit.
    normalized = re.sub(r"\.(\d+)", lambda m: "." + (m.group(1)[:6]).ljust(6, "0"), text, count=1)
    normalized = re.sub(r"[Zz]$", "+00:00", normalized)
    normalized = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", normalized)
    for fmt_text in (normalized, text):
        try:
            dt = datetime.fromisoformat(fmt_text)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%d", "%b %d %H:%M:%S %Y %Z",
                "%Y-%m-%dT%H:%M:%SZ"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def source_record(url, body: bytes, fetched_at=None, status=200):
    """Provenance for one fetch: URL, time and hash -- never the raw body."""
    return {"url": url, "fetched_at": fetched_at or utcnow_iso(),
            "sha256": sha256_bytes(body) if body is not None else None,
            "status": status}


def evidence(field, state, value=None, note="", source_url=None):
    if state not in EVIDENCE_STATES:
        raise ValueError(f"invalid evidence state: {state!r}")
    return {"field": field, "state": state, "value": value, "note": note,
            "source_url": source_url}


def empty_package(ecosystem, name):
    return {
        "ecosystem": ecosystem, "name": name,
        "id": f"package:{ecosystem}:{name}",
        "registry": {}, "repo": None, "repo_url_raw": None,
        "domain": None, "requested_versions": [],
        "baselines": {"scorecard": None, "contributors": None},
        "evidence": [], "sources": [], "errors": [],
    }


def add_evidence(pkg, field, state, value=None, note="", source_url=None):
    pkg["evidence"].append(evidence(field, state, value, note, source_url))


def evidence_state(pkg, field, default="not_checked"):
    for item in pkg.get("evidence", []):
        if item["field"] == field:
            return item["state"]
    return default


def make_snapshot(packages, options=None, created_at=None, tool_version="0.1.0"):
    pkgs = sorted(packages, key=lambda p: (p["ecosystem"], p["name"].lower()))
    return {"schema_version": SCHEMA_VERSION, "tool": "unforkable-audit",
            "tool_version": tool_version, "created_at": created_at or utcnow_iso(),
            "options": dict(options or {}), "packages": pkgs}


def validate_snapshot(data):
    """Reject malformed snapshots with ValueError (CLI exit 2), never let a
    hand-edited or truncated snapshot crash analysis with a traceback or,
    worse, be silently read as healthy. Extra fields are tolerated so older
    and supplemented snapshots keep replaying."""
    if not isinstance(data, dict):
        raise ValueError("snapshot must be a JSON object")
    if data.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(f"unsupported snapshot schema_version: {data.get('schema_version')!r}")
    if parse_time(data.get("created_at")) is None:
        raise ValueError("snapshot.created_at must be an ISO-8601 timestamp "
                         "(analysis is dated by it; today is never substituted)")
    if not isinstance(data.get("packages"), list):
        raise ValueError("snapshot.packages must be a list")
    if "options" in data and not isinstance(data["options"], dict):
        raise ValueError("snapshot.options must be an object")

    def need(cond, what):
        if not cond:
            raise ValueError(f"malformed snapshot: {what}")

    def opt_str(v):
        return v is None or isinstance(v, str)

    for pkg in data["packages"]:
        need(isinstance(pkg, dict), "each package must be an object")
        need(isinstance(pkg.get("ecosystem"), str) and pkg["ecosystem"],
             "each package needs a string ecosystem")
        need(isinstance(pkg.get("name"), str) and pkg["name"],
             "each package needs a string name")
        who = f"{pkg['ecosystem']}:{pkg['name']}"
        for key, default in (("registry", {}), ("repo", None), ("domain", None),
                             ("baselines", {"scorecard": None, "contributors": None}),
                             ("evidence", []), ("sources", []), ("errors", []),
                             ("requested_versions", []), ("repo_url_raw", None)):
            pkg.setdefault(key, default)
        pkg.setdefault("id", f"package:{pkg['ecosystem']}:{pkg['name']}")
        need(isinstance(pkg["id"], str), f"{who} id must be a string")
        need(isinstance(pkg["registry"], dict), f"{who} registry must be an object")
        need(pkg["repo"] is None or isinstance(pkg["repo"], dict), f"{who} repo must be an object or null")
        need(pkg["domain"] is None or isinstance(pkg["domain"], dict), f"{who} domain must be an object or null")
        need(isinstance(pkg["baselines"], dict), f"{who} baselines must be an object")
        need(opt_str(pkg["repo_url_raw"]), f"{who} repo_url_raw must be a string or null")
        reg = pkg["registry"]
        pubs = reg.get("publishers")
        need(pubs is None or (isinstance(pubs, list) and all(
            isinstance(x, dict) and isinstance(x.get("name"), str) for x in pubs)),
            f"{who} registry.publishers must be a list of objects with a name")
        prov = reg.get("provenance")
        need(prov is None or isinstance(prov, dict), f"{who} registry.provenance must be an object or null")
        if isinstance(prov, dict):
            pp = prov.get("publishers")
            need(pp is None or (isinstance(pp, list) and all(isinstance(x, dict) for x in pp)),
                 f"{who} provenance.publishers must be a list of objects")
            cf = prov.get("checked_files")
            need(cf is None or isinstance(cf, list), f"{who} provenance.checked_files must be a list")
        for field in ("latest_version", "latest_release_at", "homepage",
                      "repository_url", "deprecated_message", "registry_organization"):
            v = reg.get(field)
            need(opt_str(v) or (field == "latest_version" and isinstance(v, (int, float))),
                 f"{who} registry.{field} must be a string or null")
        repo = pkg["repo"] or {}
        need(opt_str(repo.get("full_name")), f"{who} repo.full_name must be a string or null")
        wf = repo.get("workflows")
        need(wf is None or (isinstance(wf, list) and all(isinstance(x, dict) for x in wf)),
             f"{who} repo.workflows must be a list of objects or null")
        domain = pkg["domain"]
        if domain is not None:
            need(isinstance(domain.get("hostname"), str) and isinstance(domain.get("registrable"), str),
                 f"{who} domain needs hostname and registrable strings")
            for field in ("rdap", "dns", "tls"):
                need(domain.get(field) is None or isinstance(domain[field], dict),
                     f"{who} domain.{field} must be an object or null")
        for field in ("scorecard", "contributors"):
            v = pkg["baselines"].get(field)
            need(v is None or isinstance(v, dict), f"{who} baselines.{field} must be an object or null")
        need(isinstance(pkg["evidence"], list), f"{who} evidence must be a list")
        for item in pkg["evidence"]:
            need(isinstance(item, dict) and isinstance(item.get("field"), str)
                 and item.get("state") in EVIDENCE_STATES,
                 f"{who} evidence items need a field and a valid state")
            item.setdefault("note", "")
            item.setdefault("value", None)
            item.setdefault("source_url", None)
            need(isinstance(item["note"], str), f"{who} evidence note must be a string")
        need(isinstance(pkg["sources"], list) and all(
            isinstance(x, dict) and isinstance(x.get("url"), str) for x in pkg["sources"]),
            f"{who} sources must be a list of objects with a url")
        for x in pkg["sources"]:
            x.setdefault("fetched_at", None)
            x.setdefault("sha256", None)
            need(opt_str(x["sha256"]), f"{who} source sha256 must be a string or null")
        need(isinstance(pkg["errors"], list), f"{who} errors must be a list")
        need(isinstance(pkg["requested_versions"], list) and all(
            isinstance(v, str) for v in pkg["requested_versions"]),
            f"{who} requested_versions must be a list of strings")
    return data

def dump_json(data) -> str:
    """Deterministic JSON: sorted keys, stable separators, trailing newline."""
    return json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def unknown_rates(packages):
    """Share of evidence fields in each state, overall and per field."""
    counts, per_field = {}, {}
    for pkg in packages:
        for item in pkg.get("evidence", []):
            counts[item["state"]] = counts.get(item["state"], 0) + 1
            bucket = per_field.setdefault(item["field"], {})
            bucket[item["state"]] = bucket.get(item["state"], 0) + 1
    total = sum(counts.values())
    def rates(c):
        t = sum(c.values())
        return {s: (round(c.get(s, 0) / t, 4) if t else 0.0) for s in EVIDENCE_STATES}
    return {"total_evidence": total, "counts": {s: counts.get(s, 0) for s in EVIDENCE_STATES},
            "rates": rates(counts),
            "per_field": {f: {"counts": {s: c.get(s, 0) for s in EVIDENCE_STATES},
                              "rates": rates(c)} for f, c in sorted(per_field.items())}}
