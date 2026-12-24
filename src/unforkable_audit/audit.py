"""Orchestration: collect a snapshot, or analyse one offline."""
from __future__ import annotations

from . import __version__
from .collectors import (fetch_domain, fetch_domain_doh, fetch_github, fetch_npm, fetch_pypi,
                        fetch_scorecard, record_repository_identity)
from .graph import build_graph
from .http_client import FetchError
from .models import add_evidence, empty_package, make_snapshot, unknown_rates
from .rules import evaluate


def collect(client, pairs, domains=False, scorecard=False, contributors=False,
            codeowners=True, github_token=None, created_at=None, github=True,
            domains_doh=False, requested_versions=None):
    packages = []
    for ecosystem, name in pairs:
        pkg = empty_package(ecosystem, name)
        pkg["requested_versions"] = list((requested_versions or {}).get(
            (ecosystem, name), []))
        if pkg["requested_versions"]:
            add_evidence(pkg, "requested_version", "observed",
                         pkg["requested_versions"],
                         "exact version(s) named by the input lockfile/pins; "
                         "registry findings judge the latest version, not "
                         "necessarily this one (UA028 when they differ)")
        try:
            (fetch_npm if ecosystem == "npm" else fetch_pypi)(client, pkg)
        except (FetchError, ValueError) as exc:
            pkg["errors"].append(f"registry check failed: {exc}")
            add_evidence(pkg, "publish_authority", "unknown", None, f"registry: {exc}")
            add_evidence(pkg, "repository", "unknown", None, "registry check failed")
            packages.append(pkg)
            continue
        if pkg["registry"]:
            if github:
                fetch_github(client, pkg, token=github_token, codeowners=codeowners,
                             contributors=contributors)
            else:
                record_repository_identity(pkg)
            if scorecard:
                fetch_scorecard(client, pkg)
            else:
                add_evidence(pkg, "scorecard", "not_checked", None, "enable with --scorecard")
            if domains:
                fetch_domain(client, pkg)
            elif domains_doh:
                fetch_domain_doh(client, pkg)
            else:
                add_evidence(pkg, "dns_resolution", "not_checked", None,
                             "enable with --domains or --domains-doh")
                add_evidence(pkg, "domain_expiry", "not_checked", None, "enable with --domains")
                add_evidence(pkg, "tls_expiry", "not_checked", None, "enable with --domains")
        packages.append(pkg)
    options = {"domains": domains, "domains_doh": domains_doh, "scorecard": scorecard, "contributors": contributors,
               "codeowners": codeowners, "github": github, "http_requests": getattr(client, "request_count", None),
               "cache_hits": getattr(client, "cache_hits", None)}
    return make_snapshot(packages, options=options, created_at=created_at,
                         tool_version=__version__)


def analyse(snapshot, drill_result=None):
    """Pure function of the snapshot: same snapshot in, same report out."""
    findings = evaluate(snapshot)
    by_severity, by_state, by_rule = {}, {}, {}
    for f in findings:
        by_severity[f["severity"]] = by_severity.get(f["severity"], 0) + 1
        by_state[f["state"]] = by_state.get(f["state"], 0) + 1
        by_rule[f["rule_id"]] = by_rule.get(f["rule_id"], 0) + 1
    packages = snapshot["packages"]
    return {
        "tool": "unforkable-audit", "tool_version": snapshot.get("tool_version"),
        "snapshot_created_at": snapshot.get("created_at"),
        "schema_version": snapshot.get("schema_version"),
        "options": snapshot.get("options", {}),
        "summary": {
            "packages": len(packages),
            "by_ecosystem": {e: sum(1 for p in packages if p["ecosystem"] == e)
                             for e in sorted({p["ecosystem"] for p in packages})},
            "findings": len(findings), "by_severity": by_severity,
            "by_evidence_state": by_state, "by_rule": dict(sorted(by_rule.items())),
            "evidence": unknown_rates(packages),
            "errors": sum(len(p.get("errors", [])) for p in packages),
            "note": "No single score is computed: unknown evidence stays visible.",
        },
        "findings": findings, "packages": packages,
        "graph": build_graph(packages), "drill": drill_result,
    }
