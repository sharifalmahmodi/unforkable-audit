"""Input parsing: --package specs, list files, package-lock.json, requirements.txt."""
from __future__ import annotations

import json
import re

ECOSYSTEMS = ("npm", "pypi")
_PEP503 = re.compile(r"[-_.]+")
_REQ_NAME = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9]|[A-Za-z0-9])")
# Legacy npm names may contain capitals (JSONStream), so case is preserved;
# anything that could smuggle a path, query or control character into a
# registry URL is rejected here and percent-encoded again by collectors.
_NPM_NAME = re.compile(r"^(@[A-Za-z0-9][A-Za-z0-9._-]*/)?[A-Za-z0-9][A-Za-z0-9._-]*$")
_PYPI_NAME = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9]|[A-Za-z0-9])$")


def normalize_pypi(name):
    return _PEP503.sub("-", name).lower()


def normalize(ecosystem, name):
    name = name.strip()
    return normalize_pypi(name) if ecosystem == "pypi" else name


def parse_package_spec(spec):
    if ":" not in spec:
        raise ValueError(f"package must look like npm:name or pypi:name, got {spec!r}")
    ecosystem, name = spec.split(":", 1)
    ecosystem = ecosystem.strip().lower()
    if ecosystem not in ECOSYSTEMS:
        raise ValueError(f"unsupported ecosystem {ecosystem!r} (use npm or pypi)")
    name = name.strip()
    pattern = _NPM_NAME if ecosystem == "npm" else _PYPI_NAME
    if not pattern.match(name):
        raise ValueError(f"invalid package name in {spec!r}")
    return ecosystem, normalize(ecosystem, name)


def dedupe(pairs):
    seen, out = set(), []
    for eco, name in pairs:
        key = (eco, name.lower())
        if key not in seen:
            seen.add(key)
            out.append((eco, name))
    return sorted(out, key=lambda p: (p[0], p[1].lower()))


def parse_list_file(text):
    pairs = []
    for lineno, line in enumerate(text.lstrip("\ufeff").splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        try:
            pairs.append(parse_package_spec(line))
        except ValueError as exc:
            raise ValueError(f"line {lineno}: {exc}") from exc
    return dedupe(pairs)


def _name_from_lock_path(path):
    """'node_modules/a/node_modules/@scope/b' -> '@scope/b'."""
    marker = "node_modules/"
    if marker not in path:
        return None
    tail = path.rsplit(marker, 1)[1].strip("/")
    return tail or None


def parse_package_lock(text):
    """npm lockfile v1 (dependencies tree), v2/v3 (packages map).

    Skips the root package, workspace links and non-registry entries without a
    resolvable name. Returns deduped ('npm', name) pairs.
    """
    try:
        data = json.loads(text.lstrip("\ufeff"))
    except ValueError as exc:
        raise ValueError(f"package-lock.json is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("package-lock.json must be a JSON object")
    names = []
    packages = data.get("packages")
    if isinstance(packages, dict) and packages:
        for path, entry in packages.items():
            if path == "" or not isinstance(entry, dict):
                continue  # root
            if entry.get("link") or entry.get("inBundle") or "node_modules/" not in path:
                continue  # workspace symlink / bundled copy, not fetched separately
            name = entry.get("name") if isinstance(entry.get("name"), str) else None
            name = name or _name_from_lock_path(path)
            if name and _NPM_NAME.match(name):
                names.append(name)
    else:
        def walk(deps):
            if not isinstance(deps, dict):
                return
            for name, entry in deps.items():
                if isinstance(entry, dict):
                    if not entry.get("bundled") and _NPM_NAME.match(str(name)):
                        names.append(str(name))
                    walk(entry.get("dependencies"))
                elif _NPM_NAME.match(str(name)):
                    names.append(str(name))
        walk(data.get("dependencies"))
    return dedupe([("npm", n) for n in names])


def parse_requirements(text):
    """Names only. Options, URLs/VCS lines, hashes and editable installs are
    skipped safely (never fetched); extras, pins and markers are stripped."""
    pairs, skipped = [], []
    logical = []
    for raw in text.lstrip("\ufeff").splitlines():
        line = raw.strip()
        if logical and logical[-1].endswith("\\"):
            logical[-1] = logical[-1][:-1] + line
        else:
            logical.append(line)
    for line in logical:
        line = re.split(r"\s#", line, maxsplit=1)[0].strip() if not line.startswith("#") else ""
        if not line:
            continue
        if (line.startswith("-") or "://" in line or "@" in line.split(";",1)[0]
                or re.match(r"^[A-Za-z]:[\\\\/]", line)
                or line.startswith(("git+", "hg+", "svn+", "bzr+", ".", "/", "~", "\\"))):
            skipped.append(line.split()[0])
            continue
        match = _REQ_NAME.match(line)
        if not match:
            skipped.append(line.split()[0])
            continue
        pairs.append(("pypi", normalize_pypi(match.group(1))))
    return dedupe(pairs)


def collect_inputs(specs=(), list_texts=(), lock_texts=(), requirement_texts=()):
    pairs = [parse_package_spec(s) for s in specs]
    for text in list_texts:
        pairs += parse_list_file(text)
    for text in lock_texts:
        pairs += parse_package_lock(text)
    for text in requirement_texts:
        pairs += parse_requirements(text)
    return dedupe(pairs)
