"""CLI. Exit codes: 0 ok · 1 findings at/above --fail-on · 2 usage/input error."""
from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

from . import __version__
from .audit import analyse, collect
from .benchmark import benchmark
from .drill import run_drill
from .http_client import HttpClient
from .inputs import collect_inputs_with_versions
from .models import SEVERITIES, SEVERITY_RANK, dump_json, validate_snapshot
from .reports import to_html, to_json, to_markdown
from .rules import RULES, explain


def _read(path):
    # utf-8-sig: a BOM from a Windows editor must not eat the first package.
    return Path(path).read_text(encoding="utf-8-sig")


def load_snapshot(path):
    try:
        return validate_snapshot(json.loads(_read(path)))
    except ValueError as exc:
        raise ValueError(f"invalid snapshot {path}: {exc}") from exc


def _write_text(path, text):
    """Write *text*, creating parent directories (nested --save-snapshot,
    --output and Action out-dir paths must work from a clean checkout)."""
    path = Path(path)
    if path.parent and str(path.parent) not in ("", "."):
        path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _write_reports(report, out_dir, fmt):
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    written = []
    if fmt in ("all", "html"):
        _write_text(out / "report.html", to_html(report)); written.append("report.html")
    if fmt in ("all", "json"):
        _write_text(out / "report.json", to_json(report)); written.append("report.json")
    if fmt in ("all", "markdown"):
        _write_text(out / "report.md", to_markdown(report)); written.append("report.md")
    return written


def _exit_for(report, fail_on):
    if not fail_on:
        return 0
    return 1 if any(SEVERITY_RANK[f["severity"]] >= SEVERITY_RANK[fail_on]
                    for f in report["findings"]) else 0


def _report_options(p):
    p.add_argument("--out-dir", default="unforkable-audit-report")
    p.add_argument("--format", choices=("all", "html", "json", "markdown"), default="all")
    p.add_argument("--fail-on", choices=SEVERITIES, default=None,
                   help="exit 1 if a finding is at or above this severity")
    p.add_argument("--remove", action="append", default=[], metavar="NODE_ID",
                   help="also run a removal drill for this node id (repeatable)")


def build_parser():
    parser = argparse.ArgumentParser(
        prog="unforkable-audit",
        description="Read-only continuity audit of the assets you cannot fork: package "
                    "name, publish authority, repository, release workflow, domain.")
    parser.add_argument("--version", action="version",
                        version=f"unforkable-audit {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    a = sub.add_parser("audit", help="collect public evidence (or rerun --snapshot offline)")
    a.add_argument("--package", action="append", default=[], metavar="npm:name|pypi:name")
    a.add_argument("--list", action="append", default=[], metavar="FILE")
    a.add_argument("--package-lock", action="append", default=[], metavar="FILE")
    a.add_argument("--requirements", action="append", default=[], metavar="FILE")
    a.add_argument("--uv-lock", action="append", default=[], metavar="FILE",
                   help="uv.lock (PyPI packages with locked versions)")
    a.add_argument("--poetry-lock", action="append", default=[], metavar="FILE",
                   help="poetry.lock (PyPI packages with locked versions)")
    a.add_argument("--yarn-lock", action="append", default=[], metavar="FILE",
                   help="yarn.lock, v1 or Berry (npm packages with locked versions)")
    a.add_argument("--pnpm-lock", action="append", default=[], metavar="FILE",
                   help="pnpm-lock.yaml (npm packages with locked versions)")
    a.add_argument("--snapshot", metavar="FILE", help="offline rerun from a saved snapshot (no network)")
    a.add_argument("--save-snapshot", metavar="FILE")
    a.add_argument("--domains", action="store_true", help="also check RDAP/DNS/TLS (slower)")
    a.add_argument("--domains-doh", action="store_true",
                   help="public DNS only, via a fixed DNS-over-HTTPS resolver: no "
                        "connection to the target host, RDAP/TLS stay Not checked. "
                        "For networks whose local resolver returns fake-IP ranges")
    a.add_argument("--scorecard", action="store_true", help="OpenSSF Scorecard baseline via deps.dev")
    a.add_argument("--contributors", action="store_true", help="contributor concentration proxy")
    a.add_argument("--no-codeowners", action="store_true")
    a.add_argument("--no-github", action="store_true",
                   help="make no GitHub API calls: repository identity is recorded as "
                        "listed in registry metadata, repository state/workflows/"
                        "CODEOWNERS/contributors are Not checked, and --scorecard "
                        "still works via deps.dev. For bulk runs under the "
                        "unauthenticated GitHub limit (60 requests/hour)")
    a.add_argument("--cache-dir", default=".unforkable-cache")
    a.add_argument("--no-cache", action="store_true")
    a.add_argument("--min-interval", type=float, default=0.25,
                   help="minimum seconds between HTTP requests to the same host")
    a.add_argument("--timeout", type=float, default=15)
    _report_options(a)
    r = sub.add_parser("report", help="rebuild reports from a snapshot, offline")
    r.add_argument("--snapshot", required=True)
    _report_options(r)
    d = sub.add_parser("drill", help="removal drill from a snapshot, offline")
    d.add_argument("--snapshot", required=True)
    d.add_argument("--remove", action="append", required=True, metavar="NODE_ID")
    d.add_argument("--output", metavar="FILE", help="write JSON here instead of stdout")
    e = sub.add_parser("explain", help="explain one rule, e.g. UA001")
    e.add_argument("rule_id")
    sub.add_parser("rules", help="list all rules")
    b = sub.add_parser("benchmark", help="baseline comparison from a stored snapshot, offline")
    b.add_argument("--snapshot", required=True)
    b.add_argument("--output", metavar="FILE")
    return parser


def main(argv=None, client=None, stdout=None, stderr=None):
    out, err = stdout or sys.stdout, stderr or sys.stderr
    args = build_parser().parse_args(argv)
    try:
        if args.command == "rules":
            for rid, (title, severity, _w, _r) in sorted(RULES.items()):
                print(f"{rid}  {severity:<8} {title}", file=out)
            return 0
        if args.command == "explain":
            try:
                info = explain(args.rule_id)
            except KeyError:
                print(f"error: unknown rule {args.rule_id!r} (try: unforkable-audit rules)", file=err)
                return 2
            print(f"{info['rule_id']} — {info['title']} [{info['severity']}]\n\n"
                  f"Why it matters: {info['why_it_matters']}\n\n"
                  f"Remediation: {info['remediation']}\n\nThresholds: {info['thresholds']}", file=out)
            return 0
        if args.command in ("drill", "benchmark"):
            snapshot = load_snapshot(args.snapshot)
            result = run_drill(snapshot, args.remove) if args.command == "drill" else benchmark(snapshot)
            text = dump_json(result)
            if args.output:
                _write_text(args.output, text)
                print(f"wrote {args.output}", file=out)
            else:
                print(text, end="", file=out)
            return 0
        if args.command == "audit":
            if args.domains and args.domains_doh:
                print("error: --domains and --domains-doh are different domain "
                      "modes; choose one", file=err)
                return 2
            if not (math.isfinite(args.timeout) and args.timeout > 0
                    and math.isfinite(args.min_interval) and args.min_interval >= 0):
                print("error: --timeout must be a positive number and "
                      "--min-interval a non-negative number", file=err)
                return 2
            if args.snapshot and (args.package or args.list or args.package_lock
                                  or args.requirements or args.uv_lock or args.poetry_lock
                                  or args.yarn_lock or args.pnpm_lock or args.save_snapshot
                                  or args.domains or args.domains_doh or args.scorecard
                                  or args.contributors or args.no_github
                                  or args.no_codeowners):
                print("error: --snapshot replays offline; collection options "
                      "and package inputs cannot be combined with it", file=err)
                return 2
        if args.command == "report" or (args.command == "audit" and args.snapshot):
            snapshot = load_snapshot(args.snapshot)
        else:
            pairs, requested_versions = collect_inputs_with_versions(
                specs=args.package,
                list_texts=[_read(p) for p in args.list],
                lock_texts=[_read(p) for p in args.package_lock],
                requirement_texts=[_read(p) for p in args.requirements],
                uv_texts=[_read(p) for p in args.uv_lock],
                poetry_texts=[_read(p) for p in args.poetry_lock],
                yarn_texts=[_read(p) for p in args.yarn_lock],
                pnpm_texts=[_read(p) for p in args.pnpm_lock])
            if not pairs:
                print("error: no packages given (use --package, --list, --package-lock, "
                      "--requirements, --uv-lock, --poetry-lock, --yarn-lock, "
                      "--pnpm-lock, or --snapshot)", file=err)
                return 2
            http = client or HttpClient(cache_dir=None if args.no_cache else args.cache_dir,
                                        min_interval=args.min_interval, timeout=args.timeout)
            snapshot = collect(http, pairs, domains=args.domains, scorecard=args.scorecard,
                               contributors=args.contributors,
                               codeowners=not args.no_codeowners,
                               github=not args.no_github,
                               domains_doh=args.domains_doh,
                               requested_versions=requested_versions)
            if args.save_snapshot:
                _write_text(args.save_snapshot, dump_json(snapshot))
                print(f"snapshot: {args.save_snapshot}", file=out)
        drill_result = run_drill(snapshot, args.remove) if args.remove else None
        report = analyse(snapshot, drill_result=drill_result)
        written = _write_reports(report, args.out_dir, args.format)
        s = report["summary"]
        print(f"{s['packages']} package(s), {s['findings']} finding(s), "
              f"unknown evidence {s['evidence']['rates']['unknown'] * 100:.1f}% "
              f"(no score computed)", file=out)
        print("wrote " + ", ".join(f"{args.out_dir}/{w}" for w in written), file=out)
        return _exit_for(report, args.fail_on)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=err)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
