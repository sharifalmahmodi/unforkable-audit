import json

from unforkable_audit.http_client import HttpClient
from unforkable_audit.models import add_evidence, empty_package, make_snapshot

NOW = "2026-12-15T12:00:00Z"


def fake_client(routes, **kw):
    """routes: substring -> (status, obj_or_bytes[, headers]) or Exception."""
    calls = []

    def transport(url, headers, timeout):
        calls.append((url, headers))
        for key, value in routes.items():
            if key in url:
                if isinstance(value, Exception):
                    raise value
                status, body = value[0], value[1]
                hdrs = value[2] if len(value) > 2 else {}
                if not isinstance(body, bytes):
                    body = json.dumps(body).encode()
                return status, hdrs, body
        return 404, {}, b"{}"

    client = HttpClient(transport=transport, min_interval=0, **kw)
    client.calls = calls
    return client


def npm_pkg(name="widget", publishers=("alice",), repo=True, workflows=("ci.yml",),
            latest="2026-11-01T00:00:00Z", deprecated=False, owner="alice",
            owner_type="User", archived=False, provenance=None, domain=None,
            repo_url="https://github.com/alice/widget"):
    pkg = empty_package("npm", name)
    pkg["registry"] = {"latest_version": "1.0.0", "latest_release_at": latest,
                       "deprecated": deprecated, "deprecated_message": "use other" if deprecated else None,
                       "homepage": None, "repository_url": repo_url,
                       "publishers": [{"name": p, "bot_like": "bot" in p} for p in publishers],
                       "provenance": provenance if provenance is not None
                       else {"publishers": [], "checked_files": ["1.0.0"]}}
    pkg["repo_url_raw"] = repo_url
    add_evidence(pkg, "publish_authority", "observed", list(publishers))
    add_evidence(pkg, "provenance", "observed", pkg["registry"]["provenance"])
    if repo:
        pkg["repo"] = {"full_name": f"{owner}/{name}", "owner": owner, "owner_type": owner_type,
                       "archived": archived, "pushed_at": latest, "default_branch": "main",
                       "homepage": None, "codeowners": None,
                       "workflows": [{"name": w, "path": f".github/workflows/{w}", "state": "active"}
                                     for w in workflows] if workflows is not None else None}
        add_evidence(pkg, "repository", "observed", pkg["repo"]["full_name"])
    elif repo_url is None:
        add_evidence(pkg, "repository", "observed", None, "no repository URL in registry metadata")
    pkg["domain"] = domain
    return pkg


def pypi_pkg(name="widget", attested=False, repo=True):
    pkg = npm_pkg(name=name, publishers=(), repo=repo,
                  provenance=({"publishers": [{"kind": "GitHub", "repository": f"alice/{name}",
                                                "workflow": "release.yml", "environment": None}],
                               "checked_files": [f"{name}-1.0.tar.gz"]} if attested
                              else {"publishers": [], "checked_files": [f"{name}-1.0.tar.gz"]}))
    pkg["ecosystem"] = "pypi"
    pkg["id"] = f"package:pypi:{name}"
    pkg["evidence"] = [e for e in pkg["evidence"] if e["field"] != "publish_authority"]
    add_evidence(pkg, "publish_authority", "unknown", None, "PyPI JSON does not expose owners")
    return pkg


def snap(*packages, **kw):
    return make_snapshot(list(packages), created_at=NOW, **kw)


def rule_ids(findings):
    return [f["rule_id"] for f in findings]
