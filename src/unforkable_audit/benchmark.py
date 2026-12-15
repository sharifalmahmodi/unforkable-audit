"""Benchmark analysis from a stored snapshot (no network, no invented numbers).

Question: what does the continuity graph show that two named baselines do not?
  A. Contributor concentration proxy (top-1 human share, if --contributors ran)
  B. OpenSSF Scorecard via deps.dev (if --scorecard ran)

"Additional" is defined narrowly and mechanically below, before results are
seen: a continuity finding (publish authority / release path / domain / repo
ownership) on a package where the baseline was present and did NOT already
flag concentration/risk by the stated threshold. Packages missing a baseline
are counted separately, never as wins. This measures *additional signals*,
not correctness -- correctness needs the manual validation sample.
"""
from __future__ import annotations

from .models import unknown_rates
from .rules import evaluate

CONTINUITY_RULES = {"UA001", "UA002", "UA003", "UA004", "UA005", "UA007", "UA008",
                    "UA010", "UA012", "UA013", "UA014", "UA015", "UA016", "UA019",
                    "UA022", "UA023", "UA024", "UA026", "UA027"}
CONCENTRATION_THRESHOLD = 0.5   # top-1 human contributor share
SCORECARD_THRESHOLD = 5.0       # overall Scorecard score below this = flagged


def benchmark(snapshot):
    findings = evaluate(snapshot)
    by_package = {}
    for f in findings:
        by_package.setdefault(f["package_id"], []).append(f)
    rows, counts = [], {"packages": 0, "with_scorecard": 0, "with_contributors": 0,
                        "continuity_findings": 0, "additional_vs_scorecard": 0,
                        "additional_vs_contributors": 0, "observed_critical_or_high": 0}
    for pkg in snapshot["packages"]:
        counts["packages"] += 1
        mine = [f for f in by_package.get(pkg["id"], []) if f["rule_id"] in CONTINUITY_RULES]
        counts["continuity_findings"] += len(mine)
        counts["observed_critical_or_high"] += sum(
            1 for f in mine if f["state"] == "observed" and f["severity"] in ("high", "critical"))
        card = (pkg.get("baselines") or {}).get("scorecard")
        contrib = (pkg.get("baselines") or {}).get("contributors")
        def number(v):
            return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None
        score = number((card or {}).get("overall_score") if isinstance(card, dict) else None)
        share = number((contrib or {}).get("top1_human_share")
                       if isinstance(contrib, dict) else None)
        if score is not None:
            counts["with_scorecard"] += 1
        if share is not None:
            counts["with_contributors"] += 1
        add_card = bool(mine) and score is not None and score >= SCORECARD_THRESHOLD
        add_contrib = bool(mine) and share is not None and share < CONCENTRATION_THRESHOLD
        counts["additional_vs_scorecard"] += len(mine) if add_card else 0
        counts["additional_vs_contributors"] += len(mine) if add_contrib else 0
        rows.append({"package_id": pkg["id"], "ecosystem": pkg["ecosystem"], "name": pkg["name"],
                     "continuity_rules": sorted(f["rule_id"] for f in mine),
                     "scorecard_overall": score, "top1_human_share": share,
                     "additional_vs_scorecard": add_card,
                     "additional_vs_contributors": add_contrib})
    return {"snapshot_created_at": snapshot.get("created_at"),
            "definitions": {"continuity_rules": sorted(CONTINUITY_RULES),
                            "concentration_threshold": CONCENTRATION_THRESHOLD,
                            "scorecard_threshold": SCORECARD_THRESHOLD,
                            "additional": "continuity finding where the baseline was present "
                                          "and did not flag the package by its threshold; "
                                          "missing baselines never count as additional"},
            "counts": counts, "evidence": unknown_rates(snapshot["packages"]),
            "collection_options": snapshot.get("options") or {},
            "http_requests": (snapshot.get("options") or {}).get("http_requests"),
            "cache_hits": (snapshot.get("options") or {}).get("cache_hits"),
            "limits": ["Additional signals are not validated correctness; run the manual "
                       "sample before claiming precision.",
                       "Contributor share covers returned contributors only (max 100).",
                       "PyPI direct Owner/Maintainer roles are public in JSON; organization "
                       "team-derived access is not enumerated."],
            "rows": rows}
