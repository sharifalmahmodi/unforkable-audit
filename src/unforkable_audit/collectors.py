"""Read-only collectors for npm, PyPI (+PEP 740), GitHub, deps.dev, RDAP/DNS/TLS.

Pure ``parse_*`` functions turn API JSON into normalized facts, so schema
changes and edge cases are testable offline. Fetch functions only add
provenance and classify failures as Unknown -- a failed check is never
reported as a passing one.
"""
from __future__ import annotations

import ipaddress
import re
import socket
import ssl
from urllib.parse import quote, urlencode, urlparse, urlunparse

from .http_client import (FetchError, SSRFError, github_token_from_env,
                          validate_public_hostname)
from .models import add_evidence, parse_time, source_record

NPM_REGISTRY = "https://registry.npmjs.org"
PYPI = "https://pypi.org"
GITHUB_API = "https://api.github.com"
DEPS_DEV = "https://api.deps.dev"
DOH_RESOLVER = "https://cloudflare-dns.com/dns-query"  # fixed, TLS-verified
SHARED_HOSTS = {"github.com", "github.io", "gitlab.com", "gitlab.io", "bitbucket.org",
                "npmjs.com", "pypi.org", "readthedocs.io", "readthedocs.org",
                "sourceforge.net", "codeberg.org", "pages.dev", "netlify.app",
                "vercel.app", "herokuapp.com", "js.org", "pythonhosted.org",
                "pypi.python.org"}
_BOT_PATTERNS = (re.compile(r"\[bot\]$", re.I), re.compile(r"(^|[-_.])bot($|[-_.])", re.I),
                 re.compile(r"^(github-actions|dependabot|renovate|release-please|"
                            r"semantic-release|changesets?|greenkeeper|snyk-bot|"
                            r"npm-?automation|ci|automation)([-_.].*)?$", re.I))
# A small heuristic, NOT the Public Suffix List (stdlib has none): common
# two-label public suffixes only. An unlisted suffix can make the RDAP query
# name one label too short, which RDAP answers as unknown/404, never healthy.
_TWO_LABEL_SUFFIXES = {"co.uk", "org.uk", "ac.uk", "com.au", "net.au", "org.au",
                       "co.jp", "or.jp", "com.br", "co.in", "com.cn", "co.nz",
                       "org.nz", "com.mx", "co.kr", "com.tr", "co.il", "com.eg",
                       "com.sa", "com.pk", "com.bd", "com.ph", "com.my", "com.sg",
                       "com.hk", "com.tw", "co.za", "co.ke", "com.ng", "co.id",
                       "com.vn", "com.ar", "com.co", "com.pe", "com.ua", "com.ru",
                       "com.pl", "co.th", "com.np", "org.in", "net.in", "gov.uk"}


def _d(value):
    return value if isinstance(value, dict) else {}


def _s(value):
    return value if isinstance(value, str) and value else None


def _clean_url(value):
    """Registry-supplied URL safe to store: embedded credentials, query and
    fragment are dropped, so a token pasted into package metadata can never
    land in a snapshot or report. Identity (scheme/host/path) is kept."""
    text = _s(value)
    if not text:
        return None
    text = text.strip()
    if "://" not in text:
        return text.split("?")[0].split("#")[0]
    try:
        parts = urlparse(text)
        host = parts.hostname
        if not host:
            return text.split("?")[0].split("#")[0]
        netloc = f"[{host}]" if ":" in host else host
        if parts.port:
            netloc += f":{parts.port}"
        return urlunparse((parts.scheme, netloc, parts.path, "", "", ""))
    except ValueError:
        return text.split("?")[0].split("#")[0]


def is_bot_like(name):
    """Conservative, name-only heuristic. Always reported as *inferred*."""
    return bool(name) and any(p.search(str(name)) for p in _BOT_PATTERNS)


def parse_github_repo(url, shorthand=True):
    """Return (owner, repo) or None. Handles https/git+/ssh/shorthand forms.

    Host and scheme are case-insensitive (owner/repo case is preserved).
    ``shorthand=False`` disables the bare npm ``owner/repo`` form, which is
    not a PyPI convention and would guess a repository from arbitrary text.
    """
    if not url or not isinstance(url, str):
        return None
    text = url.strip()
    text = re.sub(r"^git\+", "", text, flags=re.I)
    match = re.match(r"^(?:git@github\.com:|ssh://(?:git@)?github\.com(?::\d+)?/|"
                     r"git://github\.com(?::\d+)?/|"
                     r"https?://(?:www\.)?github\.com(?::\d+)?/)([^/\s]+)/([^/\s#?]+)",
                     text, re.I)
    if not match:
        match = re.match(r"^github:([^/\s]+)/([^/\s#?]+)$", text, re.I)
    if (not match and shorthand and re.match(r"^[\w.-]+/[\w.-]+$", text)
            and "." not in text.split("/")[0]):
        match = re.match(r"^([^/]+)/(.+)$", text)  # npm shorthand owner/repo
    if not match:
        return None
    owner, repo = match.group(1), re.sub(r"\.git$", "", match.group(2))
    if owner in (".", "..") or repo in (".", "..", ""):
        return None
    return owner, repo


def _repo_url(value):
    if isinstance(value, dict):
        return _clean_url(value.get("url"))
    return _clean_url(value)


# ---------------------------------------------------------------- npm
def parse_npm(data):
    if not isinstance(data, dict) or "name" not in data:
        raise ValueError("npm response missing 'name' (schema change?)")
    latest = _s(_d(data.get("dist-tags")).get("latest"))
    versions = _d(data.get("versions"))
    latest_meta = _d(versions.get(latest)) if latest else {}
    times = _d(data.get("time"))
    deprecated = latest_meta.get("deprecated")
    attestations = _d(_d(latest_meta.get("dist")).get("attestations"))
    return {
        "latest_version": latest,
        "latest_release_at": _s(times.get(latest)) if latest else None,
        "created_at": _s(times.get("created")), "modified_at": _s(times.get("modified")),
        "deprecated": bool(deprecated),
        "deprecated_message": deprecated[:500] if isinstance(deprecated, str) else None,
        "homepage": _clean_url(data.get("homepage") or latest_meta.get("homepage")),
        "repository_url": _repo_url(data.get("repository")),
        "publishers": _npm_publishers(data.get("maintainers")),
        # npm provenance: dist.attestations on the latest version, if published
        # with --provenance. Absence in public metadata is an observation about
        # that version, not proof about how the project could publish.
        "provenance": ({"publishers": [{"kind": "npm-attestation",
                                         "url": _clean_url(attestations.get("url"))}],
                        "checked_files": [latest]}
                       if attestations
                       else {"publishers": [], "checked_files": [latest] if latest else []}),
        "description": (data.get("description") or "")[:300]
                       if isinstance(data.get("description"), str) else "",
    }

def _npm_publishers(maintainers, name_keys=("name",)):
    publishers = []
    for m in maintainers if isinstance(maintainers, list) else []:
        if isinstance(m, dict):
            name = next((m.get(k) for k in name_keys if _s(m.get(k))), None)
        else:
            name = _s(m)
        if name and name not in [x["name"] for x in publishers]:
            # Emails are deliberately dropped: accounts, not contact details.
            publishers.append({"name": name, "bot_like": is_bot_like(name)})
    return publishers


def parse_npm_latest(data, search_package=None):
    """Oversize-packument fallback: /<pkg>/latest plus, only on an exact
    name+version match, the npm search-index record.

    Field provenance, exactly:
    - latest version, deprecation, homepage, repository, description and
      ``dist.attestations``: the registry version document (``/latest``).
    - current listed maintainer accounts and the latest release time: the
      npm search index, and ONLY if its exact-name record carries the same
      version as ``/latest``. The search index can lag the registry, so a
      version mismatch (or no exact record) leaves both Unknown.
    - The version document's own ``maintainers`` are deliberately NOT used
      as current publish authority: they are the list frozen into that
      version. In this project's 2026-12-15 benchmark cache they differed
      from the current top-level list for 13 of 108 collected npm packages
      (for example a stale version still naming former maintainers).
    - Missing by construction: the full ``time`` history, created/modified
      timestamps, other dist-tags and every other version. Staleness can
      only be judged when the search date was accepted above.
    """
    if not isinstance(data, dict) or not data.get("name") or not data.get("version"):
        raise ValueError("npm /latest response missing 'name'/'version' (schema change?)")
    latest = data["version"]
    matched = (isinstance(search_package, dict)
               and search_package.get("name") == data["name"]
               and search_package.get("version") == latest)
    deprecated = data.get("deprecated")
    return {
        "latest_version": latest,
        "latest_release_at": _s(search_package.get("date")) if matched else None,
        "created_at": None, "modified_at": None,
        "deprecated": bool(deprecated),
        "deprecated_message": deprecated[:500] if isinstance(deprecated, str) else None,
        "homepage": _clean_url(data.get("homepage")),
        "repository_url": _repo_url(data.get("repository")),
        "publishers": (_npm_publishers(search_package.get("maintainers"),
                                       name_keys=("username", "name"))
                       if matched else []),
        "provenance": ({"publishers": [{"kind": "npm-attestation",
                                         "url": _clean_url(_d(_d(data.get("dist"))
                                                              .get("attestations")).get("url"))}],
                        "checked_files": [latest]}
                       if _d(_d(data.get("dist")).get("attestations"))
                       else {"publishers": [], "checked_files": [latest]}),
        "description": (data.get("description") or "")[:300]
                       if isinstance(data.get("description"), str) else "",
        "metadata_document": "latest+search-fallback",
        "fallback": {
            "reason": "full packument exceeded the response size cap",
            "version_document_fields": ["latest_version", "deprecated", "homepage",
                                        "repository_url", "description", "provenance"],
            "search_index_fields": (["publishers", "latest_release_at"] if matched
                                    else []),
            "search_exact_name_and_version_match": bool(matched),
            "version_maintainers_not_used": True,
            "missing": ["time history", "created_at", "modified_at",
                        "other dist-tags", "other versions"],
        },
    }


def _record_npm_evidence(pkg, url, authority_note, authority_url=None,
                         release_note="", release_url=None):
    names = [p["name"] for p in pkg["registry"]["publishers"]]
    add_evidence(pkg, "publish_authority", "observed" if names else "unknown", names,
                 authority_note, authority_url or url)
    add_evidence(pkg, "latest_release",
                 "observed" if pkg["registry"]["latest_release_at"] else "unknown",
                 pkg["registry"]["latest_release_at"], release_note,
                 release_url or url)
    add_evidence(pkg, "deprecation", "observed", pkg["registry"]["deprecated"],
                 source_url=url)
    add_evidence(pkg, "provenance", "observed", pkg["registry"]["provenance"],
                 "dist.attestations on the latest npm version (present or absent)", url)
    return pkg


def fetch_npm_fallback(client, pkg, oversize_error):
    """Responsible fallback for a packument over the size cap.

    Two small registry requests instead of raising the cap or streaming a
    64 MB+ document: ``/<pkg>/latest`` and one exact-name search-index
    lookup. Abbreviated install metadata was rejected for this job: it
    still carries every version, and carries neither maintainers nor
    repository/homepage. Rate limits and other failures never fall back.
    """
    latest_url = f"{NPM_REGISTRY}/{quote(pkg['name'], safe='@')}/latest"
    status, data, body = client.get_json(latest_url)
    pkg["sources"].append(source_record(latest_url, body, status=status))
    if status != 200 or data is None:
        raise FetchError(f"npm /latest fallback returned HTTP {status} "
                         f"after oversize packument ({oversize_error})", status=status)
    query = urlencode({"text": pkg["name"], "size": 25})
    search_url = f"{NPM_REGISTRY}/-/v1/search?{query}"
    search_package = None
    try:
        s_status, s_data, s_body = client.get_json(search_url)
        pkg["sources"].append(source_record(search_url, s_body, status=s_status))
        if s_status == 200 and isinstance(s_data, dict):
            objects = s_data.get("objects")
            search_package = next(
                (o["package"] for o in objects if isinstance(o, dict)
                 and _d(o.get("package")).get("name") == pkg["name"]), None) \
                if isinstance(objects, list) else None
    except FetchError as exc:
        if exc.rate_limited:
            raise
        pkg["errors"].append(f"npm search-index fallback failed: {exc}")
    pkg["registry"] = parse_npm_latest(data, search_package)
    pkg["repo_url_raw"] = pkg["registry"]["repository_url"]
    matched = pkg["registry"]["fallback"]["search_exact_name_and_version_match"]
    return _record_npm_evidence(
        pkg, latest_url,
        ("full packument exceeded the size cap; maintainer accounts are from "
         "the npm search index (exact name and version match with /latest), "
         "which can lag the registry -- not the packument top-level list, and "
         "not the version document's frozen maintainer list. Accounts, not "
         "proven humans" if matched else
         "full packument exceeded the size cap and the npm search index had "
         "no exact name+version record, so current maintainer accounts are "
         "Unknown; the /latest version document's frozen maintainer list "
         "was deliberately not used as current authority"),
        authority_url=search_url if matched else latest_url,
        release_note=("latest release time from the npm search index (exact "
                      "name and version match); full time history, created "
                      "and modified are missing in the fallback" if matched else
                      "no release time in the /latest version document and no "
                      "exact search-index match; staleness is Unknown"),
        release_url=search_url if matched else latest_url)


def fetch_npm(client, pkg):
    url = f"{NPM_REGISTRY}/{quote(pkg['name'], safe='@')}"
    try:
        status, data, body = client.get_json(url)
    except FetchError as exc:
        if not exc.oversize:
            raise
        return fetch_npm_fallback(client, pkg, exc)
    pkg["sources"].append(source_record(url, body, status=status))
    if status == 404:
        pkg["errors"].append("npm package not found (HTTP 404)")
        add_evidence(pkg, "publish_authority", "unknown", note="package not found", source_url=url)
        return pkg
    if status != 200 or data is None:
        raise FetchError(f"npm registry returned HTTP {status}", status=status)
    pkg["registry"] = parse_npm(data)
    pkg["repo_url_raw"] = pkg["registry"]["repository_url"]
    return _record_npm_evidence(
        pkg, url,
        "npm maintainers as publicly listed: publish-capable accounts, "
        "not proof of who the humans behind them are")

# ---------------------------------------------------------------- PyPI
def parse_pypi(data):
    if not isinstance(data, dict) or not isinstance(data.get("info"), dict):
        raise ValueError("PyPI response missing 'info' (schema change?)")
    info = data["info"]
    urls = [u for u in data.get("urls") or [] if isinstance(u, dict)] \
        if isinstance(data.get("urls"), list) else []
    project_urls = {str(k): _clean_url(v) for k, v in _d(info.get("project_urls")).items()
                    if _clean_url(v)}
    by_key = {k.lower(): v for k, v in project_urls.items()}
    # A GitHub-parseable source wins; otherwise a listed non-GitHub source
    # (GitLab, Codeberg, a project server) is retained as the repository URL
    # so it is reported as "not a GitHub repository v1 can audit" (UA009),
    # never as the false "no repository URL" (UA008). Bare owner/repo text is
    # not a PyPI convention and is never guessed into a GitHub identity.
    source_keys = ("source", "source code", "repository", "github", "code")
    repo = next((by_key[k] for k in (*source_keys, "homepage")
                 if k in by_key and parse_github_repo(by_key[k], shorthand=False)), None)
    if not repo:
        repo = next((v for v in project_urls.values()
                     if parse_github_repo(v, shorthand=False)), None)
    if not repo:
        repo = next((by_key[k] for k in source_keys
                     if k in by_key and "://" in by_key[k]), None)
    uploads = [_s(u.get("upload_time_iso_8601")) or _s(u.get("upload_time")) for u in urls]
    # Current PyPI JSON publicly carries ownership.roles (direct Owner /
    # Maintainer accounts) and ownership.organization. Author/maintainer
    # credits in info are self-declared upload metadata and are deliberately
    # not used as publish authority. The JSON does not enumerate an
    # organization's teams, members, or team-derived project access, so an
    # organization project has a lower bound, not a complete account list.
    ownership = data.get("ownership") if isinstance(data.get("ownership"), dict) else None
    publishers, by_name = [], {}
    for item in (ownership or {}).get("roles") or []:
        if not isinstance(item, dict):
            continue
        user, role = item.get("user"), str(item.get("role") or "").strip().title()
        if not isinstance(user, str) or not user.strip() or role not in ("Owner", "Maintainer"):
            continue
        user = user.strip()
        if user in by_name:
            if role == "Owner":
                by_name[user]["role"] = "Owner"
            continue
        by_name[user] = {"name": user, "role": role, "bot_like": is_bot_like(user)}
        publishers.append(by_name[user])
    organization = (ownership or {}).get("organization")
    organization = organization.strip() if isinstance(organization, str) and organization.strip() else None
    return {
        "latest_version": _s(info.get("version")) or (
            str(info["version"]) if isinstance(info.get("version"), (int, float)) else None),
        # Compare parsed instants, not strings (offsets/formats may differ).
        "latest_release_at": max(
            (u for u in uploads if u),
            key=lambda u: (parse_time(u) is not None, parse_time(u)), default=None),
        "created_at": None, "modified_at": None, "deprecated": False,
        "deprecated_message": None,
        "homepage": by_key.get("homepage") or _clean_url(info.get("home_page")),
        "repository_url": repo, "project_urls": project_urls,
        "publishers": publishers, "provenance": None,
        "registry_organization": organization,
        "ownership_present": ownership is not None,
        "latest_files": [u["filename"] for u in urls if _s(u.get("filename"))][:10],
        # urls holds dicts only: a malformed list can never read as all-yanked.
        "yanked": bool(urls) and all(u.get("yanked") for u in urls),
        "description": (info.get("summary") or "")[:300]
                       if isinstance(info.get("summary"), str) else "",
    }


def parse_provenance(data):
    """PEP 740 provenance -> publisher kind/claims, or None if no bundles."""
    if not isinstance(data, dict):
        return None
    bundles = data.get("attestation_bundles")
    publishers = []
    for bundle in bundles if isinstance(bundles, list) else []:
        if not isinstance(bundle, dict):
            continue
        pub = _d(bundle.get("publisher"))
        # Live PyPI flattens claims into the publisher object (verified
        # 2026-12-15); tolerate a nested "claims" object too.
        claims = {**pub, **_d(pub.get("claims"))}
        publishers.append({"kind": _s(pub.get("kind")),
                           "repository": _s(claims.get("repository")),
                           "workflow": _s(claims.get("workflow")),
                           "environment": _s(claims.get("environment"))})
    return {"publishers": publishers} if publishers else None


def _record_pypi_authority(pkg, url):
    reg = pkg["registry"]
    authority = {"organization": reg.get("registry_organization"),
                 "direct_accounts": [p["name"] for p in reg["publishers"]],
                 "direct_roles": {p["name"]: p["role"] for p in reg["publishers"]}}
    if reg.get("registry_organization"):
        add_evidence(pkg, "publish_authority", "unknown", authority,
                     "PyPI JSON ownership lists an organization and any direct "
                     "Owner/Maintainer accounts, but does not enumerate teams, "
                     "members, or team-derived access; the direct list is a "
                     "lower bound and complete publish authority is Unknown", url)
    elif reg["publishers"]:
        add_evidence(pkg, "publish_authority", "observed", authority,
                     "PyPI JSON ownership.roles: direct Owner/Maintainer "
                     "accounts (both roles can upload releases; only Owners "
                     "manage collaborators). Accounts, not proven humans; "
                     "trusted-publisher configuration is separate", url)
    else:
        add_evidence(pkg, "publish_authority", "unknown", authority,
                     "PyPI JSON contained no usable ownership roles or "
                     "organization for this project; publish authority is Unknown", url)


def fetch_pypi(client, pkg, provenance_files=3):
    url = f"{PYPI}/pypi/{quote(pkg['name'], safe='')}/json"
    status, data, body = client.get_json(url)
    pkg["sources"].append(source_record(url, body, status=status))
    if status == 404:
        pkg["errors"].append("PyPI project not found (HTTP 404)")
        add_evidence(pkg, "publish_authority", "unknown", note="project not found", source_url=url)
        return pkg
    if status != 200 or data is None:
        raise FetchError(f"PyPI returned HTTP {status}", status=status)
    pkg["registry"] = parse_pypi(data)
    pkg["repo_url_raw"] = pkg["registry"]["repository_url"]
    _record_pypi_authority(pkg, url)
    add_evidence(pkg, "latest_release",
                 "observed" if pkg["registry"]["latest_release_at"] else "unknown",
                 pkg["registry"]["latest_release_at"], source_url=url)
    add_evidence(pkg, "deprecation", "not_checked", None,
                 "PyPI has no registry-wide deprecation flag in JSON", url)
    _fetch_provenance(client, pkg, limit=provenance_files)
    return pkg


def _fetch_provenance(client, pkg, limit=3):
    reg = pkg["registry"]
    files = (reg.get("latest_files") or [])[:limit]
    if not reg.get("latest_version") or not files:
        add_evidence(pkg, "provenance", "unknown", None, "no latest files to check")
        return
    checked = []
    for filename in files:
        url = (f"{PYPI}/integrity/{quote(pkg['name'], safe='')}"
               f"/{quote(str(reg['latest_version']), safe='')}"
               f"/{quote(filename, safe='')}/provenance")
        try:
            status, data, body = client.get_json(url)
        except FetchError as exc:
            add_evidence(pkg, "provenance", "unknown", None, f"integrity API: {exc}", url)
            return
        pkg["sources"].append(source_record(url, body, status=status))
        checked.append(filename)
        if status == 200:
            parsed = parse_provenance(data)
            if parsed:
                reg["provenance"] = {**parsed, "file": filename, "checked_files": checked}
                add_evidence(pkg, "provenance", "observed", parsed,
                             "PEP 740 attestation on a latest file", url)
                return
        elif status not in (404,):
            add_evidence(pkg, "provenance", "unknown", None,
                         f"integrity API returned HTTP {status}", url)
            return
    reg["provenance"] = {"publishers": [], "checked_files": checked}
    add_evidence(pkg, "provenance", "observed", {"publishers": [], "checked_files": checked},
                 "no attestation for the checked latest file(s); this is not proof "
                 "that no trusted publisher is configured")


# ---------------------------------------------------------------- GitHub
def parse_github_repo_data(data):
    if not isinstance(data, dict) or "full_name" not in data:
        raise ValueError("GitHub repo response missing 'full_name' (schema change?)")
    if not _s(data.get("full_name")):
        raise ValueError("GitHub repo response missing 'full_name' (schema change?)")
    owner = _d(data.get("owner"))
    # Explicit booleans only: a missing field is Unknown (None), never False.
    flag = lambda k: data[k] if isinstance(data.get(k), bool) else None  # noqa: E731
    return {"full_name": data["full_name"], "owner": _s(owner.get("login")),
            "owner_type": _s(owner.get("type")), "archived": flag("archived"),
            "disabled": flag("disabled"), "fork": flag("fork"),
            "pushed_at": _s(data.get("pushed_at")), "default_branch": _s(data.get("default_branch")),
            "homepage": _clean_url(data.get("homepage")), "html_url": _clean_url(data.get("html_url")),
            "workflows": None, "codeowners": None, "state_checked": True,
            "identity_source": "github"}


def parse_workflows(data):
    items = (data or {}).get("workflows") if isinstance(data, dict) else None
    if not isinstance(items, list):
        raise ValueError("GitHub workflows response missing 'workflows' list")
    return [{"name": _s(w.get("name")), "path": _s(w.get("path")), "state": _s(w.get("state"))}
            for w in items if isinstance(w, dict)]


def parse_contributors(data):
    if not isinstance(data, list):
        raise ValueError("GitHub contributors response must be a list")
    def count(v):
        return max(0, int(v)) if isinstance(v, (int, float)) and not isinstance(v, bool) else 0
    people = [{"login": _s(c.get("login")), "contributions": count(c.get("contributions")),
               "bot_like": is_bot_like(c.get("login") or "") or c.get("type") == "Bot"}
              for c in data if isinstance(c, dict)]
    people.sort(key=lambda p: -p["contributions"])
    total = sum(p["contributions"] for p in people)
    humans = [p for p in people if not p["bot_like"]]
    human_total = sum(p["contributions"] for p in humans)
    return {"returned": len(people), "truncated": len(people) >= 100,
            "top": people[:10],
            "top1_share": round(people[0]["contributions"] / total, 4) if people and total else None,
            "top1_human_share": (round(humans[0]["contributions"] / human_total, 4)
                                 if humans and human_total else None),
            "note": "contribution counts among returned contributors only; "
                    "a concentration proxy, not publish authority"}


def _gh_headers(token):
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _repository_from_registry(pkg):
    """(owner, repo) parsed from registry metadata, recording the no-URL and
    unparseable cases as evidence. Returns None in those cases."""
    parsed = parse_github_repo(pkg.get("repo_url_raw"))
    if not pkg.get("repo_url_raw"):
        add_evidence(pkg, "repository", "observed", None, "no repository URL in registry metadata")
        add_evidence(pkg, "workflows", "not_checked", None, "no repository to check")
        return None
    if not parsed:
        add_evidence(pkg, "repository", "unknown", pkg["repo_url_raw"],
                     "repository URL is not a parseable GitHub repository")
        add_evidence(pkg, "workflows", "not_checked", None, "repository not on GitHub / unparseable")
        return None
    return parsed


def _registry_identity(owner, repo):
    """Identity as listed in registry metadata; every GitHub state field None."""
    return {"full_name": f"{owner}/{repo}", "owner": None,
            "owner_login_as_listed": owner, "owner_type": None,
            "archived": None, "disabled": None, "missing": None, "fork": None,
            "pushed_at": None, "default_branch": None, "homepage": None,
            "html_url": None, "workflows": None, "codeowners": None,
            "state_checked": False, "identity_source": "registry"}


def record_repository_identity(pkg):
    """--no-github: record the repository identity exactly as listed in
    registry metadata, with no GitHub API call.

    The identity (owner/repo as listed) is Observed *from the registry*;
    whether that repository exists, is archived, who owns it (user or
    organisation) and what workflows it has are all Not checked -- never
    guessed, so no missing/archived/owner finding can come from this path.
    deps.dev Scorecard lookup can still use the listed full_name.
    """
    parsed = _repository_from_registry(pkg)
    if not parsed:
        return pkg
    owner, repo = parsed
    pkg["repo"] = _registry_identity(owner, repo)
    add_evidence(pkg, "repository", "observed", f"{owner}/{repo}",
                 "repository identity as listed in registry metadata; "
                 "GitHub was not called (--no-github), so existence is unverified")
    add_evidence(pkg, "repository_state", "not_checked", None,
                 "archived/missing/owner type need the GitHub API (--no-github)")
    add_evidence(pkg, "workflows", "not_checked", None, "GitHub not called (--no-github)")
    add_evidence(pkg, "codeowners", "not_checked", None, "GitHub not called (--no-github)")
    add_evidence(pkg, "contributors", "not_checked", None, "GitHub not called (--no-github)")
    return pkg


def fetch_github(client, pkg, token=None, codeowners=True, contributors=False):
    parsed = _repository_from_registry(pkg)
    if not parsed:
        return pkg
    owner, repo = parsed
    headers = _gh_headers(token if token is not None else github_token_from_env())
    base = f"{GITHUB_API}/repos/{quote(owner, safe='')}/{quote(repo, safe='')}"
    try:
        status, data, body = client.get_json(base, headers=headers)
    except FetchError as exc:  # rate limit / timeout -> Unknown, never "fine"
        # Keep the registry-listed identity (state unchecked) so independent
        # lookups such as deps.dev Scorecard are not coupled to GitHub's
        # rate limit. Rules still report the state as Unknown (UA021).
        pkg["repo"] = _registry_identity(owner, repo)
        add_evidence(pkg, "repository", "unknown", f"{owner}/{repo}", f"GitHub: {exc}", base)
        add_evidence(pkg, "workflows", "unknown", None, f"GitHub: {exc}", base)
        add_evidence(pkg, "codeowners", "unknown", None, f"GitHub: {exc}", base)
        add_evidence(pkg, "contributors", "unknown" if contributors else "not_checked",
                     None, f"GitHub: {exc}" if contributors else "enable with --contributors", base)
        pkg["errors"].append(f"GitHub repository check failed: {exc}")
        return pkg
    pkg["sources"].append(source_record(base, body, status=status))
    if status == 404:
        add_evidence(pkg, "repository", "observed", f"{owner}/{repo}",
                     "GitHub returned 404 (missing, renamed without redirect, or private)", base)
        pkg["repo"] = {"full_name": f"{owner}/{repo}", "missing": True, "workflows": None,
                       "codeowners": None, "state_checked": True,
                       "identity_source": "registry"}
        add_evidence(pkg, "workflows", "not_checked", None, "repository not found")
        return pkg
    if status != 200 or data is None:
        pkg["repo"] = _registry_identity(owner, repo)
        add_evidence(pkg, "repository", "unknown", f"{owner}/{repo}",
                     f"GitHub returned HTTP {status}", base)
        add_evidence(pkg, "workflows", "unknown", None, f"GitHub returned HTTP {status}", base)
        add_evidence(pkg, "codeowners", "unknown", None, f"GitHub returned HTTP {status}", base)
        add_evidence(pkg, "contributors", "unknown" if contributors else "not_checked",
                     None, f"GitHub returned HTTP {status}" if contributors
                     else "enable with --contributors", base)
        return pkg
    try:
        pkg["repo"] = parse_github_repo_data(data)
    except ValueError as exc:  # schema change: Unknown, never a crashed audit
        pkg["repo"] = _registry_identity(owner, repo)
        add_evidence(pkg, "repository", "unknown", f"{owner}/{repo}", f"GitHub: {exc}", base)
        add_evidence(pkg, "workflows", "unknown", None, f"GitHub: {exc}", base)
        pkg["errors"].append(f"GitHub repository check failed: {exc}")
        return pkg
    add_evidence(pkg, "repository", "observed", pkg["repo"]["full_name"], source_url=base)
    _github_extra(client, pkg, base, headers, codeowners, contributors)
    return pkg


def _github_extra(client, pkg, base, headers, codeowners, contributors):
    url = base + "/actions/workflows?per_page=100"
    try:
        status, data, body = client.get_json(url, headers=headers)
        pkg["sources"].append(source_record(url, body, status=status))
        if status == 200:
            pkg["repo"]["workflows"] = parse_workflows(data)
            total = _d(data).get("total_count")
            note = (f"first {len(pkg['repo']['workflows'])} of {total} workflows "
                    "(one API page)" if isinstance(total, int)
                    and total > len(pkg["repo"]["workflows"]) else "")
            add_evidence(pkg, "workflows", "observed",
                         [w["path"] for w in pkg["repo"]["workflows"]], note, url)
        else:
            add_evidence(pkg, "workflows", "unknown", None, f"GitHub returned HTTP {status}", url)
    except (FetchError, ValueError) as exc:
        add_evidence(pkg, "workflows", "unknown", None, f"GitHub workflows: {exc}", url)
    if codeowners:
        url = base + "/contents/.github/CODEOWNERS"
        try:
            status, _data, body = client.get_json(url, headers=headers)
            pkg["sources"].append(source_record(url, body, status=status))
            if status == 200:
                pkg["repo"]["codeowners"] = True
                add_evidence(pkg, "codeowners", "observed", True,
                             ".github/CODEOWNERS exists; branch protection is not public", url)
            elif status == 404:
                add_evidence(pkg, "codeowners", "unknown", None,
                             "no .github/CODEOWNERS found (root/docs not checked, "
                             "to stay frugal with the API)", url)
            else:
                add_evidence(pkg, "codeowners", "unknown", None,
                             f"GitHub returned HTTP {status}", url)
        except FetchError as exc:
            add_evidence(pkg, "codeowners", "unknown", None, f"GitHub: {exc}", url)
    else:
        add_evidence(pkg, "codeowners", "not_checked", None, "disabled by option")
    if contributors:
        url = base + "/contributors?per_page=100"
        try:
            status, data, body = client.get_json(url, headers=headers)
            pkg["sources"].append(source_record(url, body, status=status))
            if status == 200:
                pkg["baselines"]["contributors"] = parse_contributors(data)
                add_evidence(pkg, "contributors", "observed",
                             pkg["baselines"]["contributors"]["top1_human_share"],
                             pkg["baselines"]["contributors"]["note"], url)
            else:
                add_evidence(pkg, "contributors", "unknown", None,
                             f"GitHub returned HTTP {status}", url)
        except (FetchError, ValueError) as exc:
            add_evidence(pkg, "contributors", "unknown", None, f"GitHub: {exc}", url)
    else:
        add_evidence(pkg, "contributors", "not_checked", None, "enable with --contributors")


# ---------------------------------------------------------------- deps.dev
def parse_deps_dev(data):
    if not isinstance(data, dict):
        raise ValueError("deps.dev response must be an object")
    card = data.get("scorecard")
    if not isinstance(card, dict):
        return None
    raw = card.get("checks")
    checks = {c["name"]: c.get("score") for c in raw if isinstance(c, dict) and _s(c.get("name"))} \
        if isinstance(raw, list) else {}
    score = card.get("overallScore")
    return {"overall_score": score if isinstance(score, (int, float))
            and not isinstance(score, bool) else None,
            "date": _s(card.get("date")), "checks": checks,
            "repo": _s(_d(data.get("projectKey")).get("id"))}


def fetch_scorecard(client, pkg):
    repo = pkg.get("repo") or {}
    if not repo.get("full_name") or repo.get("missing"):
        add_evidence(pkg, "scorecard", "not_checked", None, "no GitHub repository")
        return pkg
    project = quote(f"github.com/{repo['full_name']}", safe="")
    url = f"{DEPS_DEV}/v3/projects/{project}"
    try:
        status, data, body = client.get_json(url)
    except FetchError as exc:
        add_evidence(pkg, "scorecard", "unknown", None, f"deps.dev: {exc}", url)
        return pkg
    pkg["sources"].append(source_record(url, body, status=status))
    if status == 200:
        try:
            pkg["baselines"]["scorecard"] = parse_deps_dev(data)
        except ValueError as exc:
            add_evidence(pkg, "scorecard", "unknown", None, f"deps.dev: {exc}", url)
            return pkg
        state = "observed" if pkg["baselines"]["scorecard"] else "unknown"
        add_evidence(pkg, "scorecard", state,
                     (pkg["baselines"]["scorecard"] or {}).get("overall_score"),
                     "OpenSSF Scorecard via deps.dev" if state == "observed"
                     else "deps.dev has no Scorecard for this project", url)
    else:
        add_evidence(pkg, "scorecard", "unknown", None, f"deps.dev returned HTTP {status}", url)
    return pkg


# ---------------------------------------------------------------- domain
def registrable_domain(hostname):
    host = (hostname or "").strip().rstrip(".").lower()
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in _TWO_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def homepage_host(pkg):
    for candidate in ((pkg.get("registry") or {}).get("homepage"),
                      (pkg.get("repo") or {}).get("homepage")):
        if candidate and isinstance(candidate, str):
            try:
                host = urlparse(candidate if "://" in candidate
                                else "https://" + candidate).hostname
            except ValueError:
                continue  # malformed homepage is skipped, never a crash
            if not host:
                continue
            try:
                ipaddress.ip_address(host.strip("[]"))
                continue  # an IP literal has no registrable domain to audit
            except ValueError:
                pass
            host = host.lower()
            if registrable_domain(host) in SHARED_HOSTS or host in SHARED_HOSTS:
                continue
            try:
                # Syntax only, no resolution: rejects single labels
                # ("unknown"), private/loopback IPs and internal suffixes
                # before any domain mode can act on the name.
                validate_public_hostname(host, resolve=False)
            except FetchError:
                continue
            return host
    return None


def parse_rdap(data):
    if not isinstance(data, dict):
        raise ValueError("RDAP response must be an object")
    raw = data.get("events")
    events = {e["eventAction"]: _s(e.get("eventDate")) for e in raw
              if isinstance(e, dict) and _s(e.get("eventAction"))} \
        if isinstance(raw, list) else {}
    status = data.get("status")
    return {"expires_at": events.get("expiration"), "registered_at": events.get("registration"),
            "status": [str(x) for x in status] if isinstance(status, list) else [],
            "handle": _s(data.get("handle"))}


def check_dns(hostname, resolver=None):
    seen = {}
    base = resolver or (lambda h: sorted({i[4][0] for i in socket.getaddrinfo(h, 443)}))

    def once(host):
        # One lookup, validated and counted: a second resolution could
        # return different (unvalidated) answers.
        if host not in seen:
            seen[host] = base(host)
        return seen[host]

    host = validate_public_hostname(hostname, resolve=True, resolver=once)
    return {"resolves": True, "address_count": len(seen.get(host) or [])}


def check_tls(hostname, timeout=8, connector=None):
    validate_public_hostname(hostname, resolve=True)
    if connector is not None:
        cert = connector(hostname)
    else:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as tls:
                cert = tls.getpeercert()
    cert = _d(cert)
    not_after = _s(cert.get("notAfter"))
    parsed = parse_time(not_after) if not_after else None
    issuer = {}
    for rdn in cert.get("issuer") or []:
        for item in rdn if isinstance(rdn, (list, tuple)) else []:
            if isinstance(item, (list, tuple)) and len(item) == 2:
                issuer[str(item[0])] = item[1]
    return {"expires_at": parsed.isoformat().replace("+00:00", "Z") if parsed else not_after,
            "issuer": issuer.get("organizationName") or issuer.get("commonName")}


def fetch_domain(client, pkg, dns_fn=None, tls_fn=None):
    host = homepage_host(pkg)
    if not host:
        add_evidence(pkg, "dns_resolution", "not_checked", None,
                     "no project-owned homepage domain (shared hosts are skipped)")
        add_evidence(pkg, "domain_expiry", "not_checked", None,
                     "no project-owned homepage domain (shared hosts are skipped)")
        add_evidence(pkg, "tls_expiry", "not_checked", None, "no project-owned homepage domain")
        return pkg
    domain = {"hostname": host, "registrable": registrable_domain(host),
              "rdap": None, "dns": None, "tls": None}
    pkg["domain"] = domain
    url = f"https://rdap.org/domain/{quote(domain['registrable'], safe='')}"
    try:
        status, data, body = client.get_json(url, stop_host_on_403=True)
        pkg["sources"].append(source_record(url, body, status=status))
        if status == 200:
            domain["rdap"] = parse_rdap(data)
            add_evidence(pkg, "domain_expiry",
                         "observed" if domain["rdap"]["expires_at"] else "unknown",
                         domain["rdap"]["expires_at"], "RDAP expiration event", url)
        else:
            add_evidence(pkg, "domain_expiry", "unknown", None, f"RDAP returned HTTP {status}", url)
    except (FetchError, ValueError) as exc:
        add_evidence(pkg, "domain_expiry", "unknown", None, f"RDAP: {exc}", url)
    try:
        domain["dns"] = (dns_fn or check_dns)(host)
    except SSRFError as exc:
        # A safety refusal (e.g. a fake-IP proxy mapping the host to
        # 198.18/15) says nothing about whether the domain resolves in
        # public DNS. Unknown, never "does not resolve" (no UA024).
        domain["dns"] = {"resolves": None, "status": "unknown",
                         "error": f"DNS check refused for safety: {str(exc)[:200]}"}
    except FetchError as exc:
        if "DNS resolution" in str(exc):
            domain["dns"] = {"resolves": False, "error": str(exc)[:200]}
        else:
            domain["dns"] = {"resolves": None, "status": "unknown",
                             "error": str(exc)[:200]}
    except OSError as exc:  # genuine resolution failure (gaierror etc.)
        domain["dns"] = {"resolves": False, "error": str(exc)[:200]}
    except Exception as exc:  # anything else is Unknown, not a finding
        domain["dns"] = {"resolves": None, "status": "unknown",
                         "error": str(exc)[:200]}
    dns = domain["dns"] or {}
    add_evidence(pkg, "dns_resolution",
                 "unknown" if dns.get("resolves") is None else "observed",
                 dns.get("resolves"),
                 dns.get("error") or "local DNS resolution at audit time")
    try:
        domain["tls"] = (tls_fn or check_tls)(host)
        add_evidence(pkg, "tls_expiry", "observed" if domain["tls"].get("expires_at") else "unknown",
                     domain["tls"].get("expires_at"), "TLS certificate presented on :443")
    except Exception as exc:
        add_evidence(pkg, "tls_expiry", "unknown", None, f"TLS check failed: {str(exc)[:200]}")
    return pkg


# ------------------------------------------------- domain DNS via DoH only
_DNS_TYPES = {1: "A", 5: "CNAME", 28: "AAAA"}


def parse_doh(responses):
    """Cloudflare DoH JSON for A+AAAA -> one honest resolution record.

    ``responses`` maps "A"/"AAAA" to the parsed JSON (or None on failure).
    Address values are deliberately not stored (counts and record types
    only), so a report is not a ready-made address map. Semantics:
    addresses -> resolves; NXDOMAIN on every answered query -> the name
    does not exist in public DNS; NOERROR with no address on every
    answered query -> the name exists but has no A/AAAA address; any
    SERVFAIL/REFUSED/timeout shape -> Unknown, never "does not resolve".
    This is what one public resolver answered, not local resolution, and
    it says nothing about RDAP expiry or the TLS certificate served.
    """
    statuses, counts, cnames, ttls = {}, {}, [], []
    for qtype, data in responses.items():
        if (not isinstance(data, dict) or not isinstance(data.get("Status"), int)
                or isinstance(data.get("Status"), bool) or data.get("TC")):
            statuses[qtype] = None  # malformed or truncated: Unknown
            continue
        statuses[qtype] = data["Status"]
        answers = data.get("Answer")
        for ans in answers if isinstance(answers, list) else []:
            if not isinstance(ans, dict):
                continue
            kind = _DNS_TYPES.get(ans.get("type"))
            if kind in ("A", "AAAA"):
                counts[kind] = counts.get(kind, 0) + 1
                if isinstance(ans.get("TTL"), int):
                    ttls.append(ans["TTL"])
            elif kind == "CNAME" and ans.get("data"):
                target = str(ans["data"]).rstrip(".").lower()
                if target not in cnames:
                    cnames.append(target)
    answered = [s for s in statuses.values() if s is not None]
    if counts:
        resolution, resolves = "addresses", True
    elif answered and len(answered) == len(statuses) and all(s == 3 for s in answered):
        resolution, resolves = "nxdomain", False
    elif answered and len(answered) == len(statuses) and all(s == 0 for s in answered):
        resolution, resolves = "no_address", False
    else:
        resolution, resolves = "unknown", None
    return {"resolves": resolves, "resolution": resolution,
            "address_counts": counts, "cname_targets": cnames,
            "min_ttl": min(ttls) if ttls else None,
            "dns_status": statuses, "resolver": "cloudflare-dns.com (DoH JSON)",
            "note": "one public DNS-over-HTTPS resolver's answer; no "
                    "connection was made to the target host, and this is "
                    "not local resolution, RDAP expiry, or TLS evidence"}


def fetch_domain_doh(client, pkg):
    """--domains-doh: public DNS only, through a fixed TLS-verified resolver.

    The target hostname is user-influenced, so it is never connected to,
    never locally resolved, and only ever sent as a query parameter to the
    one fixed resolver host after public-hostname syntax validation. That
    keeps the SSRF guard intact on networks whose local resolver returns
    fake-IP ranges. RDAP expiry and TLS expiry stay Not checked: a DoH
    answer is not a registration record, and a certificate-transparency
    entry would not be the certificate currently served, so neither is
    substituted here.
    """
    host = homepage_host(pkg)
    if not host:
        add_evidence(pkg, "dns_resolution", "not_checked", None,
                     "no project homepage domain (shared/invalid hosts are skipped)")
        add_evidence(pkg, "domain_expiry", "not_checked", None,
                     "DoH mode does not check RDAP")
        add_evidence(pkg, "tls_expiry", "not_checked", None,
                     "DoH mode never connects to the target host")
        return pkg
    domain = {"hostname": host, "registrable": registrable_domain(host),
              "rdap": None, "dns": None, "tls": None}
    pkg["domain"] = domain
    responses, urls, query_errors = {}, [], {}
    for qtype in ("A", "AAAA"):
        url = f"{DOH_RESOLVER}?{urlencode({'name': host, 'type': qtype})}"
        urls.append(url)
        try:
            status, data, body = client.get_json(
                url, headers={"Accept": "application/dns-json"})
            pkg["sources"].append(source_record(url, body, status=status))
            responses[qtype] = data if status == 200 else None
            if status != 200:
                query_errors[qtype] = f"HTTP {status}"
        except FetchError as exc:
            if exc.rate_limited:
                responses[qtype] = None
                query_errors[qtype] = str(exc)[:300]
                domain["dns"] = parse_doh({**responses, "AAAA": None}
                                          if qtype == "A" else responses)
                domain["dns"]["query_errors"] = query_errors
                add_evidence(pkg, "dns_resolution", "unknown", None,
                             f"DoH resolver rate limited; hard stop: {exc}", url)
                add_evidence(pkg, "domain_expiry", "not_checked", None,
                             "DoH mode does not check RDAP")
                add_evidence(pkg, "tls_expiry", "not_checked", None,
                             "DoH mode never connects to the target host")
                return pkg
            responses[qtype] = None
            query_errors[qtype] = str(exc)[:300]
    domain["dns"] = parse_doh(responses)
    if query_errors:
        domain["dns"]["query_errors"] = query_errors
    state = "unknown" if domain["dns"]["resolves"] is None else "observed"
    add_evidence(pkg, "dns_resolution", state, domain["dns"]["resolution"],
                 domain["dns"]["note"], urls[0])
    add_evidence(pkg, "domain_expiry", "not_checked", None,
                 "DoH mode does not check RDAP; domain expiry is unmeasured")
    add_evidence(pkg, "tls_expiry", "not_checked", None,
                 "DoH mode never connects to the target host; the served "
                 "TLS certificate is unmeasured")
    return pkg
