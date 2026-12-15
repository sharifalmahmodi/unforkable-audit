"""Removal drill: what happens to the *observed* path if a node disappears?

"Breaks" means the publicly observed path breaks. A private succession plan,
a second credential, or registry support recovery may still exist -- the drill
says so instead of pretending to know. Components (publish / repository /
domain) are reported separately so a broken homepage is never dressed up as a
broken publish path.
"""
from __future__ import annotations

from .graph import (account_id, attested_workflow_id, build_graph, package_id,
                    repo_id, workflow_id)
from .models import parse_time


def _component(status, reason):
    return {"status": status, "reason": reason}


def _publish(pkg, removed):
    if f"registry:{pkg['ecosystem']}" in removed or package_id(pkg) in removed:
        return _component("breaks", "the registry or the package name itself was removed")
    reg = pkg.get("registry") or {}
    publishers = [account_id(pkg["ecosystem"], p["name"]) for p in reg.get("publishers") or []]
    attested = [w for w in (attested_workflow_id(p) for p in
                            (reg.get("provenance") or {}).get("publishers") or []) if w]
    organization = reg.get("registry_organization")
    org_id = f"org:{pkg['ecosystem']}:{organization}" if organization else None
    if publishers:
        remaining = [p for p in publishers if p not in removed]
        if organization and (not remaining or org_id in removed):
            return _component("unknown", "direct accounts and/or the listed registry "
                              "organization were removed, but organization teams, "
                              "team-derived access and recovery are not enumerated")
        if not remaining:
            return _component("breaks", "every listed publish-capable account was removed; "
                              "private recovery may exist but is not public")
        if len(remaining) < len(publishers):
            return _component("remains", f"{len(remaining)} listed publisher account(s) remain")
        return _component("remains", "listed publisher accounts are unaffected")
    if organization:
        return _component("unknown", "a registry organization is listed, but its teams "
                          "and team-derived publish access are not enumerated")
    if attested:
        if all(w in removed for w in attested):
            return _component("breaks", "the attested release workflow was removed; "
                              "other publish authority is not public")
        return _component("unknown", "an attested workflow exists, but full publish "
                          "authority is not public")
    return _component("unknown", "publish authority is not publicly observable")


def _repository(pkg, removed):
    repo = pkg.get("repo") or {}
    if not repo.get("full_name"):
        return _component("unknown", "no audited GitHub repository")
    if repo.get("missing"):
        return _component("breaks", "listed repository already returns 404")
    if repo.get("archived"):
        return _component("breaks", "repository is already archived (read-only)")
    if repo.get("disabled"):
        return _component("breaks", "repository is already disabled on GitHub")
    owner_id = (f"org:github:{repo['owner']}" if repo.get("owner_type") == "Organization"
                else account_id("github", repo.get("owner"))) if repo.get("owner") else None
    if repo_id(repo["full_name"]) in removed or (owner_id and owner_id in removed):
        return _component("breaks", "repository or its public owner was removed; "
                          "collaborators/succession are not public")
    workflows = [workflow_id(repo["full_name"], w["path"])
                 for w in repo.get("workflows") or [] if w.get("path")]
    hit = [w for w in workflows if w in removed]
    if hit and len(hit) == len(workflows):
        return _component("breaks", "every observed workflow was removed")
    if hit:
        return _component("unknown", "a workflow was removed, but which workflow "
                          "ships releases is not attested")
    if repo.get("state_checked") is False:
        return _component("unknown", "repository identity is as listed in registry "
                          "metadata; its state and workflows were not checked")
    if repo.get("workflows") is None:
        return _component("unknown", "workflows could not be checked")
    if not repo.get("workflows"):
        return _component("remains", "repository is unaffected; no Actions "
                          "workflows were observed in the first place")
    return _component("remains", "repository and observed workflows are unaffected")


def _domain(pkg, removed, now=None):
    domain = pkg.get("domain")
    if not domain:
        return _component("not_checked", "no project-owned domain was checked")
    if f"domain:{domain['registrable']}" in removed or \
            f"certificate:{domain['hostname']}" in removed:
        return _component("breaks", "homepage domain/certificate was removed "
                          "(docs and links, not the registry name itself)")
    for field, label in (("rdap", "homepage domain registration"),
                         ("tls", "homepage TLS certificate")):
        expiry = parse_time((domain.get(field) or {}).get("expires_at"))
        if now is not None and expiry is not None and expiry < now:
            return _component("breaks", f"{label} was already expired at snapshot time")
    dns = domain.get("dns") or {}
    if dns.get("resolves") is False:
        return _component("breaks", "homepage DNS already had no usable address "
                          "at snapshot time")
    if dns.get("resolves") is None and dns:
        return _component("unknown", "homepage DNS could not be established")
    return _component("remains", "domain is unaffected")


def run_drill(snapshot, remove_ids):
    removed = {str(x).strip() for x in remove_ids if str(x).strip()}
    if not removed:
        raise ValueError("drill needs at least one node id to remove")
    known = {n["id"] for n in build_graph(snapshot["packages"])["nodes"]}
    now = parse_time(snapshot.get("created_at"))
    results = []
    for pkg in snapshot["packages"]:
        parts = {"publish": _publish(pkg, removed), "repository": _repository(pkg, removed),
                  "domain": _domain(pkg, removed, now)}
        statuses = [p["status"] for p in parts.values()]
        overall = ("breaks" if "breaks" in statuses else
                   "unknown" if "unknown" in statuses else "remains")
        results.append({"package_id": package_id(pkg), "ecosystem": pkg["ecosystem"],
                        "name": pkg["name"], "overall": overall, "components": parts})
    summary = {s: sum(1 for r in results if r["overall"] == s)
               for s in ("breaks", "remains", "unknown")}
    return {"removed": sorted(removed),
            "removed_not_in_graph": sorted(removed - known),
            "summary": summary, "results": results,
            "note": "'Breaks' describes the publicly observed path only; private "
                    "succession or registry recovery may exist."}
