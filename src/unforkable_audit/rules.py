"""Deterministic, explained rules. No LLM, no magic score.

Language is structural and respectful: a finding describes how authority is
arranged in public records, never the worth or reliability of a maintainer.
Thresholds are stated here and in ``explain`` output so they can be disputed.
"""
from __future__ import annotations

from .graph import account_id, attested_workflow_id, package_id, repo_id
from .models import SEVERITY_RANK, evidence_state, parse_time

DOMAIN_WARN_DAYS = 90
TLS_WARN_DAYS = 30
STALE_DAYS = 730

RULES = {
 "UA001": ("Single publish-capable account listed", "high",
   "The registry publicly lists exactly one publish-capable account for this package "
   "name (npm maintainer, or a non-organization PyPI Owner/Maintainer role). If that "
   "account becomes unavailable, a fix in a fork may not reach existing users under "
   "the same name. The account may still be shared or backed by a private plan; for "
   "scoped npm packages, organisation team access the registry document does not show "
   "may also exist -- that access is Unknown, not absent. Organization-owned PyPI "
   "projects never get this rule from a direct-role count alone.",
   "Add a second trusted publisher account, or document a succession plan with the project."),
 "UA002": ("Exactly two publish-capable accounts listed", "low",
   "Two listed accounts is better than one, but losing one leaves a single point of failure.",
   "Consider a third publisher or a documented recovery path for critical packages."),
 "UA003": ("Sole listed publisher looks like an automation account", "medium",
   "Name-only inference: the sole listed account looks like a bot/CI account. A whole team "
   "may control its workflow -- or nobody may still hold its credentials. Verify, do not assume.",
   "Confirm who controls the automation and its credentials; add a human-recoverable path."),
 "UA004": ("Complete publish authority not publicly observable", "medium",
   "The public record does not establish the complete publish path: for example a "
   "PyPI organization is listed without its teams or team-derived access, ownership "
   "is missing/empty, no PyPI Owner is listed, or the npm document lists no "
   "maintainer accounts (including an oversize-packument fallback without an exact "
   "search-index match). Direct roles that are shown remain "
   "in the snapshot. Unknown is not safe and not unsafe; it is unmeasured.",
   "Ask the project (or record internally) who can publish and administer; prefer trusted publishing."),
 "UA005": ("No provenance attestation on the checked latest release", "low",
   "The checked latest file/version carries no public attestation. This does not prove "
   "that no trusted publisher is configured, only that this release is unattested.",
   "Adopt trusted publishing / provenance so the release path is publicly verifiable."),
 "UA006": ("Attested release publisher observed", "info",
   "A latest release carries a public attestation naming its publisher/workflow.",
   "Keep the attested workflow protected (CODEOWNERS + branch protection)."),
 "UA007": ("Source repository is archived", "high",
   "GitHub reports the listed repository as archived (read-only).",
   "Plan a maintained replacement or an internal mirror with a named owner."),
 "UA008": ("No repository URL in registry metadata", "medium",
   "Without a listed repository, the fix path cannot be traced from the package.",
   "Record the real source repository internally; suggest the project add it to metadata."),
 "UA009": ("Repository URL is not a parseable GitHub repository", "low",
   "The listed URL may be another host, a homepage, or malformed. v1 only audits GitHub repos.",
   "Verify the source location manually and record it."),
 "UA010": ("Repository owned by a single user account", "low",
   "The public owner is a user, not an organisation. Collaborators and private succession "
   "are not public, so this is a structural note, not a judgement.",
   "For critical dependencies, note a contact and a mirror plan; org ownership helps continuity."),
 "UA011": ("Repository owned by an organisation", "info",
   "Organisation ownership usually allows more than one person to administer the repository, "
   "though membership is not fully public.",
   "No action required from this signal alone."),
 "UA012": ("No GitHub Actions workflows observed", "low",
   "Releases may be manual or use another CI system; the release path is not visible on GitHub.",
   "Document how releases are produced if the package is critical."),
 "UA013": ("Workflows exist but the release path is unknown", "low",
   "Workflows are present, but no attestation links one of them to publishing, so which "
   "path ships a fix cannot be observed.",
   "Prefer attested/trusted publishing; protect workflow files with CODEOWNERS."),
 "UA014": ("Homepage domain expires within 90 days", "medium",
   "RDAP expiration is near. Auto-renewal may exist privately; expiry would break docs/links "
   "and could enable impersonation.",
   "Confirm auto-renewal and registrar lock with the domain owner."),
 "UA015": ("TLS certificate expires within 30 days", "medium",
   "The certificate presented by the homepage expires soon. Automated renewal may handle it.",
   "Confirm automated renewal and monitoring."),
 "UA016": ("TLS certificate expired", "high",
   "The recorded certificate expiry is in the past.",
   "Renew the certificate and automate renewal."),
 "UA017": ("No release in over two years", "medium",
   "Staleness is not abandonment: mature software may need no releases. It does mean the "
   "release path is untested.",
   "Check whether the project is finished, maintained elsewhere, or needs a mirror."),
 "UA018": ("Package is deprecated", "high",
   "The registry metadata marks the latest version deprecated.",
   "Migrate to the recommended replacement or pin and mirror deliberately."),
 "UA019": ("Attested repository differs from listed repository", "medium",
   "The attestation names a different repository than registry metadata. Monorepos and "
   "renames can explain this; it should be explained, not ignored.",
   "Verify which repository actually ships releases."),
 "UA021": ("Repository state unknown", "medium",
   "GitHub could not be checked (rate limit, timeout or error). Reported as Unknown, "
   "never as healthy.",
   "Re-run later or with a GITHUB_TOKEN; do not treat this package as audited."),
 "UA022": ("Homepage domain expired", "critical",
   "RDAP expiration is in the past (grace periods may still apply).",
   "Renew immediately if you own it; if it is a dependency, treat links as untrusted."),
 "UA023": ("Listed GitHub repository not found", "high",
   "GitHub returned 404: missing, private, or renamed without a working redirect.",
   "Find the current source location; mirror the version you depend on."),
 "UA024": ("Homepage domain does not resolve", "medium",
   "DNS resolution failed at audit time. Transient failures are possible.",
   "Re-check; if persistent, treat project links as broken and verify the source."),
 "UA025": ("Latest PyPI files are yanked", "medium",
   "All files of the latest version in the JSON response are yanked.",
   "Pin a known-good version and check the project's release notes."),
 "UA026": ("One PyPI owner account listed", "medium",
   "Several direct accounts can upload releases, but PyPI lists only one Owner. "
   "Maintainers cannot manage collaborators, so project administration and recovery "
   "still have a single listed account. This rule is not used for organization-owned "
   "projects, whose team access is not enumerated in JSON.",
   "Add a second trusted PyPI Owner or document an organization/recovery path."),
 "UA028": ("Installed version differs from audited latest version", "low",
   "The input lockfile/pins name exact version(s) that are not the registry "
   "latest. Deprecation (UA018), yanked files (UA025), staleness (UA017) and "
   "provenance (UA005/UA006) in this report judge the latest version, so they "
   "may not describe the copy actually installed; several installed copies "
   "at different versions are listed together. Measured 2026-12-24 on 10 "
   "real public lockfiles: 58.8% of sampled locked entries were not latest "
   "and 11.3% of distinct packages were installed at multiple versions "
   "(docs/version-blindness.json).",
   "Read latest-based findings as upgrade-path evidence; check the installed "
   "version's own deprecation/yank/provenance before acting on them."),
 "UA027": ("Listed GitHub repository is disabled", "high",
   "GitHub reports the listed repository as disabled (for example a policy or "
   "legal action); it is not a working fix path while disabled.",
   "Find the current source location; mirror the version you depend on."),
}


def _finding(rule_id, pkg, state, detail, node_ids=()):
    title, severity, _why, remediation = RULES[rule_id]
    return {"rule_id": rule_id, "title": title, "severity": severity, "state": state,
            "package_id": package_id(pkg), "ecosystem": pkg["ecosystem"],
            "name": pkg["name"], "detail": detail, "remediation": remediation,
            "node_ids": list(node_ids)}


def _days_until(value, now):
    dt = parse_time(value)
    return None if dt is None else (dt - now).total_seconds() / 86400


def evaluate_package(pkg, now):
    findings = []
    reg, repo, domain = pkg.get("registry") or {}, pkg.get("repo") or {}, pkg.get("domain")
    add = lambda *a, **k: findings.append(_finding(*a, **k))  # noqa: E731
    publishers = reg.get("publishers") or []
    if pkg["ecosystem"] == "npm" and reg:
        ids = [account_id("npm", p["name"]) for p in publishers]
        if len(publishers) == 1:
            add("UA001", pkg, "observed",
                f"npm lists one maintainer account: {publishers[0]['name']}.", ids)
            if publishers[0].get("bot_like"):
                add("UA003", pkg, "inferred",
                    f"'{publishers[0]['name']}' matches a conservative automation-name pattern.", ids)
        elif len(publishers) == 2:
            add("UA002", pkg, "observed",
                "npm lists two maintainer accounts: " + ", ".join(p["name"] for p in publishers) + ".", ids)
        elif not publishers:
            add("UA004", pkg, "unknown",
                "The snapshot lists no npm maintainer accounts for this package "
                "(missing from the registry document, or an oversize-packument "
                "fallback without an exact search-index match); publish "
                "authority is Unknown, not absent.")
    if pkg["ecosystem"] == "pypi" and reg:
        ids = [account_id("pypi", p["name"]) for p in publishers]
        organization = reg.get("registry_organization")
        if organization:
            add("UA004", pkg, "unknown",
                f"PyPI lists organization {organization} and {len(publishers)} direct "
                "Owner/Maintainer account(s), but JSON does not enumerate teams, "
                "members, or team-derived access; the direct count is a lower bound.",
                [f"org:pypi:{organization}", *ids])
        elif not publishers:
            add("UA004", pkg, "unknown",
                "The snapshot contains no usable PyPI ownership roles or organization "
                "for this project; publish authority is Unknown.")
        else:
            owners = [p for p in publishers if p.get("role") == "Owner"]
            if len(publishers) == 1:
                add("UA001", pkg, "observed",
                    f"PyPI lists one direct {publishers[0].get('role') or 'publish-capable'} "
                    f"account and no organization: {publishers[0]['name']}.", ids)
                if publishers[0].get("bot_like"):
                    add("UA003", pkg, "inferred",
                        f"'{publishers[0]['name']}' matches a conservative automation-name pattern.", ids)
            elif len(publishers) == 2:
                add("UA002", pkg, "observed",
                    "PyPI lists two direct publish-capable accounts and no organization: "
                    + ", ".join(f"{p['name']} ({p.get('role')})" for p in publishers) + ".", ids)
            if len(publishers) >= 2 and len(owners) == 1:
                add("UA026", pkg, "observed",
                    f"PyPI lists {len(publishers)} direct publish-capable accounts but "
                    f"only one Owner: {owners[0]['name']}.",
                    [account_id("pypi", owners[0]["name"])])
            if not owners:
                add("UA004", pkg, "unknown",
                    "PyPI lists direct Maintainer account(s) but no Owner and no "
                    "organization; project administration/recovery is Unknown.", ids)
        if reg.get("yanked"):
            add("UA025", pkg, "observed", "All latest files returned by PyPI JSON are yanked.")
    provenance = reg.get("provenance")
    attested = (provenance or {}).get("publishers") or []
    if provenance is not None and evidence_state(pkg, "provenance") == "observed":
        if attested:
            labels = ", ".join(str(p.get("repository") or p.get("kind")) for p in attested)
            add("UA006", pkg, "observed", f"Attested publisher: {labels}.",
                [w for w in (attested_workflow_id(p) for p in attested) if w])
            seen = set()
            for pub in attested:
                other = pub.get("repository") if isinstance(pub, dict) else None
                if (isinstance(other, str) and repo.get("full_name")
                        and other.lower() != repo["full_name"].lower()
                        and other.lower() not in seen):
                    seen.add(other.lower())
                    add("UA019", pkg, "observed",
                        f"Attestation repository {other} != listed {repo['full_name']}.")
        elif provenance.get("checked_files"):
            add("UA005", pkg, "observed",
                "No attestation for checked latest release file(s): "
                + ", ".join(str(f) for f in provenance["checked_files"]) + ".")
    requested = pkg.get("requested_versions") or []
    latest_version = reg.get("latest_version")
    def _norm(v):
        return str(v).strip().lower().lstrip("v").replace("_", "-")
    if requested and latest_version and any(
            _norm(v) != _norm(latest_version) for v in requested):
        add("UA028", pkg, "observed",
            f"Input names version(s) {', '.join(requested)}; registry latest "
            f"audited here is {latest_version}. Latest-based findings "
            "(deprecation, yanked, staleness, provenance) may not describe "
            "the installed copy" +
            ("; multiple installed versions collapse into this one entry."
             if len(requested) > 1 else "."))
    if reg.get("deprecated"):
        add("UA018", pkg, "observed", reg.get("deprecated_message") or "Marked deprecated.")
    age = _days_until(reg.get("latest_release_at"), now)
    if age is not None and age < -STALE_DAYS:
        add("UA017", pkg, "observed",
            f"Latest release {reg['latest_release_at']} ({int(-age)} days before the snapshot).")
    # repository
    repo_state = evidence_state(pkg, "repository")
    if reg and not pkg.get("repo_url_raw") and repo_state == "observed":
        add("UA008", pkg, "observed", "Registry metadata lists no repository URL.")
    elif repo.get("missing"):
        add("UA023", pkg, "observed", f"GitHub returned 404 for {repo['full_name']}.",
            [repo_id(repo["full_name"])])
    elif pkg.get("repo_url_raw") and repo_state == "unknown":
        # Distinguish "not GitHub" from "GitHub could not be checked" by the
        # note. A failed GitHub check keeps the registry-listed identity in
        # the snapshot (so Scorecard still runs), so repo may be present
        # here with every state field unchecked -- still UA021, never healthy.
        note = next((e.get("note") or "" for e in pkg.get("evidence", [])
                     if e.get("field") == "repository"), "")
        if "not a parseable" in note and not repo:
            add("UA009", pkg, "unknown", f"Listed repository: {pkg['repo_url_raw']}")
        else:
            add("UA021", pkg, "unknown", note or "GitHub check did not complete.",
                [repo_id(repo["full_name"])] if repo.get("full_name") else [])
    if repo.get("full_name") and not repo.get("missing"):
        rid = repo_id(repo["full_name"])
        if repo.get("archived"):
            add("UA007", pkg, "observed", f"{repo['full_name']} is archived.", [rid])
        if repo.get("disabled"):
            add("UA027", pkg, "observed", f"{repo['full_name']} is disabled on GitHub.", [rid])
        if repo.get("owner_type") == "Organization":
            add("UA011", pkg, "observed", f"Owned by organisation {repo.get('owner')}.",
                [f"org:github:{repo.get('owner')}"])
        elif repo.get("owner_type") == "User" and repo.get("owner"):
            # Explicit type only: a registry-listed owner login (--no-github)
            # must never be reported as a user account.
            add("UA010", pkg, "observed", f"Owned by user account {repo['owner']}.",
                [account_id("github", repo["owner"])])
        workflows = repo.get("workflows")
        if workflows is not None:
            if not workflows:
                add("UA012", pkg, "observed", "GitHub lists no Actions workflows.", [rid])
            elif not attested:
                add("UA013", pkg, "unknown",
                    f"{len(workflows)} workflow(s) exist; none is attested as the release path.", [rid])
    # domain / TLS
    if domain:
        did = f"domain:{domain['registrable']}"
        days = _days_until((domain.get("rdap") or {}).get("expires_at"), now)
        if days is not None and days < 0:
            add("UA022", pkg, "observed", f"{domain['registrable']} RDAP expiry "
                f"{domain['rdap']['expires_at']} is in the past.", [did])
        elif days is not None and days <= DOMAIN_WARN_DAYS:
            add("UA014", pkg, "observed",
                f"{domain['registrable']} expires in {int(days)} days ({domain['rdap']['expires_at']}).", [did])
        tls_days = _days_until((domain.get("tls") or {}).get("expires_at"), now)
        if tls_days is not None and tls_days < 0:
            add("UA016", pkg, "observed", f"TLS for {domain['hostname']} expired "
                f"{domain['tls']['expires_at']}.", [did])
        elif tls_days is not None and tls_days <= TLS_WARN_DAYS:
            add("UA015", pkg, "observed",
                f"TLS for {domain['hostname']} expires in {int(tls_days)} days.", [did])
        if (domain.get("dns") or {}).get("resolves") is False:
            resolution = (domain.get("dns") or {}).get("resolution")
            detail = {"nxdomain": f"{domain['hostname']} was NXDOMAIN in public DNS "
                                  "at audit time (one DoH resolver).",
                      "no_address": f"{domain['hostname']} exists in public DNS but "
                                    "had no A/AAAA address at audit time "
                                    "(one DoH resolver)."}.get(
                          resolution,
                          f"{domain['hostname']} did not resolve at audit time.")
            add("UA024", pkg, "observed", detail, [did])
    return findings


def evaluate(snapshot):
    now = parse_time(snapshot.get("created_at"))
    if now is None:
        # Never substitute today: that would make offline replay of the same
        # snapshot change over time. validate_snapshot rejects this earlier.
        raise ValueError("snapshot.created_at must be an ISO-8601 timestamp")
    findings = []
    for pkg in snapshot["packages"]:
        findings.extend(evaluate_package(pkg, now))
    return sorted(findings, key=lambda f: (-SEVERITY_RANK[f["severity"]], f["rule_id"],
                                           f["ecosystem"], f["name"].lower()))


def explain(rule_id):
    rule_id = str(rule_id).strip().upper()
    if rule_id not in RULES:
        raise KeyError(rule_id)
    title, severity, why, remediation = RULES[rule_id]
    return {"rule_id": rule_id, "title": title, "severity": severity,
            "why_it_matters": why, "remediation": remediation,
            "thresholds": {"domain_warn_days": DOMAIN_WARN_DAYS, "tls_warn_days": TLS_WARN_DAYS,
                           "stale_days": STALE_DAYS}}
