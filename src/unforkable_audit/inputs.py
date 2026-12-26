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


_VERSION_OK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.!+_-]*$")


def _add_version(versions, ecosystem, name, version):
    if isinstance(version, str) and _VERSION_OK.match(version.strip()):
        key = (ecosystem, name)
        versions.setdefault(key, [])
        if version.strip() not in versions[key]:
            versions[key].append(version.strip())


def parse_package_lock_versions(text):
    """{(ecosystem, name): [locked versions]} mirroring parse_package_lock's
    skip rules. Nested copies at several versions are all kept: collapsing
    them silently was the version-blindness gap (docs/version-blindness.json).
    """
    try:
        data = json.loads(text.lstrip("\ufeff"))
    except ValueError as exc:
        raise ValueError(f"package-lock.json is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("package-lock.json must be a JSON object")
    versions = {}
    packages = data.get("packages")
    if isinstance(packages, dict) and packages:
        for path, entry in packages.items():
            if path == "" or not isinstance(entry, dict):
                continue
            if entry.get("link") or entry.get("inBundle") or "node_modules/" not in path:
                continue
            name = entry.get("name") if isinstance(entry.get("name"), str) else None
            name = name or _name_from_lock_path(path)
            if name and _NPM_NAME.match(name):
                _add_version(versions, "npm", name, entry.get("version"))
    else:
        def walk(deps):
            if not isinstance(deps, dict):
                return
            for name, entry in deps.items():
                if isinstance(entry, dict):
                    if not entry.get("bundled") and _NPM_NAME.match(str(name)):
                        _add_version(versions, "npm", str(name), entry.get("version"))
                    walk(entry.get("dependencies"))
        walk(data.get("dependencies"))
    return {k: sorted(v) for k, v in versions.items()}


def parse_requirements_versions(text):
    """Exact pins only (== / ===): a range does not name an installed version."""
    versions = {}
    logical = []
    for raw in text.lstrip("\ufeff").splitlines():
        line = raw.strip()
        if logical and logical[-1].endswith("\\"):
            logical[-1] = logical[-1][:-1] + line
        else:
            logical.append(line)
    for line in logical:
        line = re.split(r"\s#", line, maxsplit=1)[0].strip() if not line.startswith("#") else ""
        if not line or line.startswith("-") or "://" in line:
            continue
        match = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*"
                         r"([A-Za-z0-9][A-Za-z0-9.!+_-]*)(?:\s*;.*)?$", line)
        if match:
            _add_version(versions, "pypi", normalize_pypi(match.group(1)), match.group(2))
    return {k: sorted(v) for k, v in versions.items()}


def collect_inputs_with_versions(specs=(), list_texts=(), lock_texts=(),
                                 requirement_texts=(), uv_texts=(), poetry_texts=(),
                                 yarn_texts=(), pnpm_texts=()):
    """(pairs, {(ecosystem, name): [requested versions]}).

    Specs/list entries may carry an exact version as npm:name@1.2.3 /
    pypi:name==1.2.3; plain names record no version (never guessed).
    """
    versions = {}
    plain_specs = []
    for spec in specs:
        ecosystem, _, rest = spec.partition(":")
        m = re.match(r"^(.+)(?:@|===?)([A-Za-z0-9][A-Za-z0-9.!+_-]*)$", rest.strip())
        if m and ecosystem.strip().lower() in ECOSYSTEMS:
            eco, name = parse_package_spec(f"{ecosystem.strip()}:{m.group(1)}")
            _add_version(versions, eco, name, m.group(2))
            plain_specs.append(f"{eco}:{name}")
        else:
            plain_specs.append(spec)
    pairs = collect_inputs(specs=plain_specs, list_texts=list_texts,
                           lock_texts=lock_texts, requirement_texts=requirement_texts)
    for text in lock_texts:
        for key, vs in parse_package_lock_versions(text).items():
            for v in vs:
                _add_version(versions, key[0], key[1], v)
    for text in requirement_texts:
        for key, vs in parse_requirements_versions(text).items():
            for v in vs:
                _add_version(versions, key[0], key[1], v)
    extra_pairs = []
    for texts, parser in ((uv_texts, parse_toml_lock), (poetry_texts, parse_toml_lock),
                          (yarn_texts, parse_yarn_lock), (pnpm_texts, parse_pnpm_lock)):
        for text in texts:
            found_pairs, found_versions = parser(text)
            extra_pairs += found_pairs
            for (eco, name), vs in found_versions.items():
                for v in vs:
                    _add_version(versions, eco, name, v)
    pairs = dedupe(pairs + extra_pairs)
    # npm names are case-preserving but dedupe is case-insensitive: re-key.
    by_lower = {(e, n.lower()): vs for (e, n), vs in versions.items()}
    return pairs, {(e, n): sorted(by_lower.get((e, n.lower()), []))
                   for e, n in pairs if by_lower.get((e, n.lower()))}


# --- Lockfile coverage (0.3.0): uv.lock, poetry.lock, yarn.lock, pnpm-lock.yaml
# Narrow parsers, no TOML/YAML dependency: each format's package entries have a
# stable, line-oriented shape. Non-registry entries (editable/virtual/git/
# directory/workspace/link) are skipped, never fetched or guessed.

def _pairs_and_versions(ecosystem, name_versions):
    versions = {}
    for name, version in name_versions:
        _add_version(versions, ecosystem, name, version)
    pairs = dedupe([(ecosystem, n) for n, _ in name_versions])
    return pairs, {k: sorted(v) for k, v in versions.items()}


def parse_toml_lock(text):
    """uv.lock / poetry.lock: [[package]] blocks with name + version.

    Skips non-registry sources: uv `source = { editable|virtual|git|
    directory = ... }`, poetry `[package.source] type = "git"|"directory"|
    "file"`. Returns (pairs, versions) like collect_inputs_with_versions.
    """
    found = []
    blocks = re.split(r"(?m)^\[\[package\]\]\s*$", text.lstrip("\ufeff"))[1:]
    for block in blocks:
        # Only the package's own table: stop at the next table header that is
        # not [package.source] (dependencies etc. carry their own name keys).
        head = re.split(r"(?m)^\[(?!package\.source\])", block, maxsplit=1)[0]
        name = re.search(r'(?m)^name\s*=\s*"([^"]+)"', head)
        version = re.search(r'(?m)^version\s*=\s*"([^"]+)"', head)
        if not name or not version:
            continue
        if re.search(r"(?m)^source\s*=\s*\{\s*(editable|virtual|git|directory)\b", head):
            continue
        src_type = re.search(r'(?ms)^\[package\.source\]\s*.*?^type\s*=\s*"([^"]+)"', head)
        if src_type and src_type.group(1) in ("git", "directory", "file"):
            continue
        norm = normalize_pypi(name.group(1))
        if _PYPI_NAME.match(norm):
            found.append((norm, version.group(1)))
    return _pairs_and_versions("pypi", found)


def _yarn_name_from_key(key):
    """'@scope/name@^1.0' / 'name@npm:^1.0' -> package name or None."""
    key = key.strip().strip('"')
    m = re.match(r"^(@[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*"
                 r"|[A-Za-z0-9][A-Za-z0-9._-]*)@", key)
    return m.group(1) if m and _NPM_NAME.match(m.group(1)) else None


def parse_yarn_lock(text):
    """yarn.lock v1 and Berry. Berry: only `resolution: "name@npm:version"`
    (workspace:/portal:/link:/patch: resolutions are not registry copies).
    v1: entry headers + `version "x"`; git/tarball `resolved` lines skipped.
    """
    found = []
    if "__metadata:" in text or re.search(r'(?m)^\s+resolution:\s*"', text):
        for m in re.finditer(r'(?m)^\s+resolution:\s*"((?:@[^/"]+/)?[^@"]+)@npm:([^"]+)"', text):
            if _NPM_NAME.match(m.group(1)):
                found.append((m.group(1), m.group(2)))
        return _pairs_and_versions("npm", found)
    # v1: blocks separated by blank lines; header line(s) end with ':'
    for block in re.split(r"\n\s*\n", text.lstrip("\ufeff")):
        lines = [ln for ln in block.splitlines() if ln.strip() and not ln.startswith("#")]
        if not lines or not lines[0].rstrip().endswith(":"):
            continue
        version = re.search(r'(?m)^\s+version\s+"([^"]+)"', block)
        if not version:
            continue
        if re.search(r'(?m)^\s+resolved\s+"[^"]*(git\+|github\.com/[^"]*\.tgz)', block):
            continue
        first_key = lines[0].rstrip()[:-1].split(",")[0]
        name = _yarn_name_from_key(first_key)
        if name:
            found.append((name, version.group(1)))
    return _pairs_and_versions("npm", found)


def parse_pnpm_lock(text):
    """pnpm-lock.yaml: `snapshots:` keys (v9) or `packages:` keys (v6,
    `/name@version:`). Peer suffixes `(...)` are stripped; link:/file:
    versions never appear as snapshot keys and are refused if present.
    """
    found = []
    section = None
    for line in text.lstrip("\ufeff").splitlines():
        if re.match(r"^(snapshots|packages):\s*$", line):
            section = line.split(":")[0]
            continue
        if re.match(r"^[A-Za-z]", line):
            section = None
            continue
        if section is None:
            continue
        m = re.match(r"^  '?/?((?:@[^/']+/)?[^'@\s]+)@([^':(\s]+)(?:\([^)]*\))?'?:\s*(\{\})?$", line)
        if m and _NPM_NAME.match(m.group(1)) and not m.group(2).startswith(("link:", "file:")):
            found.append((m.group(1), m.group(2)))
    return _pairs_and_versions("npm", found)


LOCKFILE_PARSERS = {"uv": parse_toml_lock, "poetry": parse_toml_lock,
                    "yarn": parse_yarn_lock, "pnpm": parse_pnpm_lock}
