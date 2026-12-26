"""Lockfile-coverage benchmark (0.3.0): extracted (name, version) pairs per format.

Usage: python scripts/lockfile_coverage_benchmark.py uv=path/to/uv.lock \
           poetry=... yarn=... pnpm=...
Prints one JSON object: per file, distinct packages and (name, version)
pairs the 0.3.0 parsers recover. Legacy 0.2.0 numbers (measured live on
the unmodified release, 2026-12-26) are in docs/lockfile-coverage.json.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from unforkable_audit.inputs import LOCKFILE_PARSERS  # noqa: E402


def main(argv):
    out = {}
    for arg in argv:
        kind, _, path = arg.partition("=")
        if kind not in LOCKFILE_PARSERS or not path:
            raise SystemExit(f"expected kind=path with kind in {sorted(LOCKFILE_PARSERS)}, got {arg!r}")
        pairs, versions = LOCKFILE_PARSERS[kind](Path(path).read_text(encoding="utf-8"))
        out[path] = {"kind": kind, "packages": len(pairs),
                     "name_version_pairs": sum(len(v) for v in versions.values())}
    print(json.dumps(out, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
