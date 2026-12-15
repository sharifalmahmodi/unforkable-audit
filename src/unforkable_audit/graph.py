"""Continuity graph.

Identities are NEVER merged across platforms by similar names:
``account:npm:alice`` and ``account:github:alice`` are different nodes unless
a public source explicitly links them (v1 collects no such link, so they stay
separate). One account may also represent a team or a bot; the graph records
accounts, not humans.
"""
from __future__ import annotations


def package_id(pkg):
    return pkg.get("id") or f"package:{pkg['ecosystem']}:{pkg['name']}"


def account_id(platform, name):
    return f"account:{platform}:{name}"


def repo_id(full_name):
    return f"repo:github:{full_name}"


def workflow_id(full_name, path):
    return f"workflow:github:{full_name}:{path}"


def attested_workflow_id(publisher):
    """Node id for a PEP 740 attested workflow claim, or None."""
    if not isinstance(publisher, dict):
        return None
    repo, workflow = publisher.get("repository"), publisher.get("workflow")
    if not isinstance(repo, str) or not isinstance(workflow, str) or not repo or not workflow:
        return None
    path = workflow if workflow.startswith(".github/") else f".github/workflows/{workflow}"
    return workflow_id(repo, path)


def build_graph(packages):
    nodes, edges, edge_keys = {}, [], set()

    def node(node_id, kind, label, **attrs):
        nodes.setdefault(node_id, {"id": node_id, "kind": kind, "label": label, **attrs})
        return node_id

    def edge(src, dst, kind, state="observed"):
        key = (src, dst, kind, state)  # set, not list scan: large lockfiles
        if key not in edge_keys:
            edge_keys.add(key)
            edges.append({"from": src, "to": dst, "kind": kind, "state": state})

    for pkg in packages:
        reg, repo, domain = pkg.get("registry") or {}, pkg.get("repo") or {}, pkg.get("domain")
        pid = node(package_id(pkg), "package", f"{pkg['ecosystem']}:{pkg['name']}",
                   ecosystem=pkg["ecosystem"])
        rid = node(f"registry:{pkg['ecosystem']}", "registry", pkg["ecosystem"])
        edge(pid, rid, "published_on")
        if reg.get("latest_version"):
            rel = node(f"release:{pkg['ecosystem']}:{pkg['name']}@{reg['latest_version']}",
                       "release", str(reg["latest_version"]))
            edge(pid, rel, "latest_release")
        for pub in reg.get("publishers") or []:
            aid = node(account_id(pkg["ecosystem"], pub["name"]), "account", pub["name"],
                       platform=pkg["ecosystem"], bot_like=bool(pub.get("bot_like")))
            edge(aid, pid, "can_publish_as_listed")
        if reg.get("registry_organization"):
            oid = node(f"org:{pkg['ecosystem']}:{reg['registry_organization']}", "org",
                       reg["registry_organization"], platform=pkg["ecosystem"])
            edge(oid, pid, "owns_as_listed")
        for pub in (reg.get("provenance") or {}).get("publishers") or []:
            wid = attested_workflow_id(pub)
            if wid:
                node(wid, "workflow", wid.split(":", 3)[-1])
                edge(wid, pid, "attested_publisher")
        if repo.get("full_name"):
            # None stays None: an unchecked repository (--no-github) is not
            # "not archived" and not "not missing".
            rep = node(repo_id(repo["full_name"]), "repo", repo["full_name"],
                       archived=repo.get("archived"), missing=repo.get("missing"),
                       state_checked=repo.get("state_checked"))
            edge(pid, rep, "source_repository_as_listed")
            if repo.get("owner") and repo.get("owner_type") in ("User", "Organization"):
                if repo.get("owner_type") == "Organization":
                    oid = node(f"org:github:{repo['owner']}", "org", repo["owner"])
                else:
                    oid = node(account_id("github", repo["owner"]), "account", repo["owner"],
                               platform="github")
                edge(oid, rep, "owns")
            for wf in repo.get("workflows") or []:
                if wf.get("path"):
                    wid = node(workflow_id(repo["full_name"], wf["path"]), "workflow",
                               wf.get("name") or wf["path"])
                    edge(rep, wid, "has_workflow")
        if domain:
            did = node(f"domain:{domain['registrable']}", "domain", domain["registrable"])
            edge(pid, did, "homepage_domain")
            if (domain.get("tls") or {}).get("expires_at"):
                cid = node(f"certificate:{domain['hostname']}", "certificate",
                           domain["hostname"], expires_at=domain["tls"]["expires_at"])
                edge(did, cid, "tls_certificate")
    return {"nodes": [nodes[k] for k in sorted(nodes)],
            "edges": sorted(edges, key=lambda e: (e["from"], e["to"], e["kind"]))}
