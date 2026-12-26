# Unforkable Audit

**Find the parts of your software supply chain you cannot fork — before the only person who can ship a fix disappears.**

Code can be forked. The package name, the publish rights, the release workflow, the domain and the trust attached to them cannot. A correct fix in a fork does not reach existing users if nobody can publish it under the name they already depend on.

Unforkable Audit is a read-only, stdlib-only Python CLI that joins the public signals about those assets into one dated, replayable piece of evidence — and shows what it could **not** see instead of hiding it in a score.

- Package name and registry: npm maintainers as publicly listed; PyPI direct Owner/Maintainer roles, organization, and PEP 740 provenance.
- Repository and owner: GitHub owner type, archival, default branch, Actions workflows, `.github/CODEOWNERS`.
- Release path: attested publisher/workflow when a public attestation exists; *unknown* when it does not.
- Domain (opt-in): RDAP expiry, DNS resolution, TLS certificate expiry for project-owned homepages.
- A **removal drill**: remove an account, workflow or domain node and see which observed paths break, remain, or were never observable.

There is no single continuity score, deliberately. A green number built on unknown publish authority would be worse than no number.

## Quickstart

Requires Python 3.10 or newer (CI matrix: 3.10, 3.11, 3.12). Standard
library only — no dependencies, no token required.

```bash
git clone <this-repository> && cd unforkable-audit

# A few packages
PYTHONPATH=src python -m unforkable_audit audit \
  --package npm:left-pad --package pypi:requests \
  --save-snapshot snapshot.json --out-dir report

# Your own lockfile / requirements
PYTHONPATH=src python -m unforkable_audit audit --package-lock package-lock.json \
  --save-snapshot snapshot.json --out-dir report
PYTHONPATH=src python -m unforkable_audit audit --requirements requirements.txt --domains \
  --save-snapshot snapshot.json --out-dir report
# ...or uv.lock / poetry.lock / yarn.lock / pnpm-lock.yaml, same shape:
PYTHONPATH=src python -m unforkable_audit audit --uv-lock uv.lock \
  --save-snapshot snapshot.json --out-dir report

# Replay the exact same report offline, no network
PYTHONPATH=src python -m unforkable_audit report --snapshot snapshot.json --out-dir report

# Removal drill (node ids appear in report.json under "graph")
PYTHONPATH=src python -m unforkable_audit drill --snapshot snapshot.json \
  --remove account:npm:some-maintainer

PYTHONPATH=src python -m unforkable_audit rules
PYTHONPATH=src python -m unforkable_audit explain UA001
```

Open `report/report.html`. JSON and Markdown are written alongside it.

Optional: `--no-github` makes no GitHub API calls (repository identity as listed in registry metadata; state/workflows Not checked) for bulk runs under the unauthenticated 60-requests/hour limit, `--scorecard` adds the OpenSSF Scorecard baseline via deps.dev, `--contributors` adds a contributor-concentration proxy, `--domains` adds RDAP/DNS/TLS, `--domains-doh` adds public DNS only through a fixed resolver without connecting to targets, `--fail-on high` makes CI exit 1. `GITHUB_TOKEN` in the environment raises GitHub rate limits; it is never logged, cached or written to any report. Exit codes: `0` ok, `1` findings at/above `--fail-on`, `2` usage/input error.

A GitHub Action is included (`action.yml`); reports are private build artefacts by default — think before publishing a map of your own single points of failure.

## Evidence states

Every field and every finding carries one of four states:

| State | Meaning |
|---|---|
| **Observed** | A public source said so, at the snapshot time. Source URL, fetch time and SHA-256 of the response are stored. |
| **Inferred** | A stated, conservative heuristic (for example, an account name that looks like automation). Never presented as fact. |
| **Unknown** | Checked, but the answer is not public or the check failed (rate limit, timeout, PyPI organization team access). Unknown is not safe. |
| **Not checked** | Out of scope for this run (for example domains without `--domains`). |

Identities are never merged across platforms by similar names: `account:npm:alice` and `account:github:alice` stay separate nodes. Accounts are not humans — one account may be a team, a bot, or a person who left.

## How it works

```
inputs (specs, list, package-lock.json v1-v3, requirements.txt,
        uv.lock, poetry.lock, yarn.lock v1/Berry, pnpm-lock.yaml)
  -> collectors (npm, PyPI + PEP 740, GitHub, deps.dev, RDAP/DNS/TLS or DoH-only DNS)
     read-only, cached, throttled, timed out, rate-limit aware, SSRF-guarded
  -> dated snapshot (normalized facts + source URL/time/SHA-256, no raw bodies)
  -> graph (package, registry, account, repo, org, workflow, domain, certificate, release)
  -> deterministic explained rules (UA001...; no LLM in the judgement path)
  -> removal drill + HTML/JSON/Markdown reports
```

The snapshot is the contract: analysis is a pure function of it, thresholds are evaluated against the snapshot date, and re-running it offline produces byte-identical reports.

## Alternatives, honestly

The components of this problem are well studied and partly solved. This project does not claim to be first, and it does not replace any of these:

| Tool / field | What it does well | What it does not answer |
|---|---|---|
| [OpenSSF Scorecard](https://github.com/ossf/scorecard) | Repository security practices, at scale | Who can publish the package name; domain continuity; removal drills |
| [Criticality Score](https://github.com/ossf/criticality_score) | How critical a project is | Whether a fix can still be shipped to existing users |
| Bus/truck-factor tools (git-truck, truckfactor, CodeScene) | Knowledge concentration in code | Publish authority — many contributors can still mean one publisher |
| Certificate/domain monitors (cert-manager, Keyfactor, DigiCert) | Renewal and PKI operations | The link from a domain to the packages and users that trust it |
| Business-continuity platforms (Fusion, ServiceNow BCM, Everbridge) | Enterprise continuity programmes | A free, neutral, lockfile-first audit a small team can run in minutes |
| Census / Alpha-Omega / ecosyste.ms research | Measured publish-rights risk across ecosystems | A tool you can point at *your* lockfile and replay |

The narrow gap this project tests is the join: publish authority + release path + repository + domain, with explicit unknowns, a removal drill, and a replayable benchmark. Whether that join adds real signal over Scorecard and contributor concentration is an empirical question — see the proof gate below, not a marketing claim.

## 0.2.0 — installed version vs audited latest (UA028)

Until 0.2.0 the inputs discarded versions: a lockfile's nested copies
collapsed to one name, requirement pins were stripped, and deprecation,
yanked-file, staleness and provenance findings judged the registry
**latest** version with no signal that you may run a different one.
Measured 2026-12-24 on 10 real public `package-lock.json` files
(11,653 entries; convenience sample, not prevalence): **58.8%** of a
seeded 800-entry sample was locked at a version that is not latest
(322 at a different major), and **11.3%** of distinct packages were
installed at multiple versions in one lockfile
([`docs/version-blindness.json`](docs/version-blindness.json),
reproduce with `scripts/version_blindness_benchmark.py`).

0.2.0 carries `requested_versions` from lockfiles, exact `==`/`===`
requirements pins and versioned specs (`npm:name@1.2.3`,
`pypi:name==1.2.3`) into the snapshot and report, and **UA028** flags
every package whose installed version(s) differ from the audited
latest. Per-version deprecation/yank/provenance collectors are not in
0.2.0 — UA028 makes the gap visible instead of hiding it. Old snapshots
without `requested_versions` still replay.

![UA028 version-blindness benchmark output](docs/screenshots/05-version-blindness.png)

## 0.3.0 — lockfile coverage (uv, poetry, yarn, pnpm)

Until 0.3.0 the only lockfile input was `package-lock.json`. Pointing
the existing flags at the other mainstream lockfiles was worse than an
error: measured 2026-12-26 on five real public files (ruff `uv.lock`,
poetry `poetry.lock`, react `yarn.lock` v1, berry `yarn.lock`, astro
`pnpm-lock.yaml`), 0.2.0 recovered **zero** (name, version) pairs
through any route, and the requirements route silently invented
20–90 garbage package names per file (`build-constraints`, `importers`,
…). 0.3.0 adds `--uv-lock`, `--poetry-lock`, `--yarn-lock` (v1 and
Berry) and `--pnpm-lock`, recovering **81/81, 77/77, 2048/2048,
1867/1867 and 2220/2220** ground-truth pairs respectively, with locked
versions flowing into UA028. Non-registry entries (editable, virtual,
git, directory, workspace, link) are skipped, never fetched
([`docs/lockfile-coverage.json`](docs/lockfile-coverage.json),
reproduce with `scripts/lockfile_coverage_benchmark.py`).

![0.3.0 lockfile-coverage benchmark output](docs/screenshots/06-lockfile-coverage.png)

## Benchmark

Fresh pre-registered run, 2026-12-15 — **proof gate: NOT YET**. Full
numbers, definitions and failure cases:
[`benchmark/RESULTS.md`](benchmark/RESULTS.md) and
[`benchmark/failure-cases.md`](benchmark/failure-cases.md). The derived v2
history is retained in `RESULTS.md` below the v3 section.

- 222 curated stratified packages (npm 110, PyPI 112; **not** random or
  prevalence). V3 recollected registry, Scorecard and DoH fields from a
  fresh empty cache under `benchmark/design-v3.md`, frozen before bulk
  collection: **222/222 registry records**, 433 snapshot findings, UA001
  62 (npm 31, PyPI 31), UA018 9. PyPI `ownership.roles`/`organization`
  was pre-registered this time; 27 organization projects keep Unknown
  complete authority because team-derived access is not in the JSON.
- Supplements are separate dated benchmark files, not merged into the HTML
  snapshot report. Direct `repos.ecosyste.ms` records: archived state
  observed for 204/209 repositories, `archived_true` 7 repositories /
  7 packages, record ages reported with no frozen staleness threshold
  (archived records 0.848-15.821 days since last sync). Workflows and
  CODEOWNERS are `not_available` in bulk — no documented explicit field,
  and metadata file lists are not absence proof.
- RDAP via the IANA bootstrap: 28/72 domains observed, 44 Unknown (61.11%;
  32 registry HTTP 403s with no retry loops, 12 with no HTTPS bootstrap
  base), critical expiry 0 among observed. Certificate-transparency
  context: 20/74 hosts observed, 72.97% Unknown, and explicitly **not**
  served TLS. Served TLS was not checked; no homepage host was connected
  to.
- Scorecard was present for 190/222, all dated 2026-08-24; the contributor
  proxy was present for 204/209 repositories. Frozen critical findings:
  78 package x type on 69 packages. Additional candidates at collection time
  (human validation since: see addendum): 59 where Scorecard was present, 38 strict against
  the contributor proxy, 28 strict where both baselines were present, and
  archived 0 additional vs Scorecard because all 7 already had
  Maintained = 0. Missing baselines never counted as wins.
- Request accounting: 764 snapshot + 553 supplement = 1,317 requests, zero
  `api.github.com` requests. Offline replay of the v3 snapshot was
  byte-identical and matches the delivered report; the offline suite is
  239 tests, and a locally built wheel installed into a clean virtual
  environment passed a local smoke test (not a published package).
- Real headless screenshots of the v3 snapshot report:
  [`docs/screenshots/01-benchmark-overview-v3.png`](docs/screenshots/01-benchmark-overview-v3.png)
  (findings-level screenshots are not published, for the same dual-use reason).
  They show the snapshot report; supplement evidence is in the benchmark
  JSON.

No superiority claim follows from this. Alpha-Omega/ecosyste.ms already
measured publish accounts at ecosystem scale; this tests a replayable
per-lockfile join with explicit unknowns and a removal drill.

The per-package snapshot and validation detail are deliberately not
published (dual-use: a ready-made single-publisher target list, and raw
cache bodies may contain maintainer emails). Aggregate numbers, hashes,
definitions and failure cases are published; the exact v3 snapshot cannot
be replayed from the public bundle. See
[`benchmark/VALIDATION-ADDENDUM-2026-12-16.md`](benchmark/VALIDATION-ADDENDUM-2026-12-16.md)
for the human validation actually done (71/78 critical checked, all true;
census incomplete, so the frozen gate stays NOT YET), the separate agent
validation (zero human credit), and the narrowed claimed scope: the
benchmark did not measure bulk workflows/CODEOWNERS or served TLS, and no
benchmark claim is made for them.

Frozen v3 definitions are in `benchmark/design-v3.md` and
`benchmark/manifest-v3-2026-12-15.json`; v1/v2 definitions remain in
`benchmark/design.md`, `benchmark/manifest-2026-12-15.json`, and
`benchmark/manifest-supplement-2026-12-15.json`.

**Proof gate: NOT YET** under the frozen design. Human validation checked
71/78 critical findings (all true, including all 28 strict
both-baselines additional candidates, with npm checked via secondary
pages); the 7 archived items and part of the sample remain human-unchecked,
and bulk workflows/CODEOWNERS and served TLS were not benchmark-measured.
Details and the narrowed release scope:
[`benchmark/VALIDATION-ADDENDUM-2026-12-16.md`](benchmark/VALIDATION-ADDENDUM-2026-12-16.md).

## What v1 does not solve

- It does **not** transfer ownership, grant publish rights, renew domains, or fund maintenance.
- **PyPI organization access is incomplete in JSON.** Direct Owner/Maintainer roles and the organization slug are public, but teams, members and team-derived access are not enumerated, so an organization project's direct count is only a lower bound. PEP 740 attestations help only where they exist; absence of an attestation on a checked file is not proof that no trusted publisher is configured.
- Private succession plans, repository collaborators, branch protection, registrar auto-renewal and contracts are invisible. A finding means "the public path looks like this", never "this maintainer is unreliable".
- Bot accounts can hide a whole team; organisation accounts can hide one person. Monorepos, renames and shared homepages produce signals that need human explanation.
- npm and PyPI only; GitHub repositories only (a listed GitLab/Codeberg/other source is reported as such, not audited and not called missing). CODEOWNERS is checked at `.github/CODEOWNERS` only, to stay frugal with the API; workflows and contributor share cover one API page (100) each, with truncation noted in the evidence.
- Input parsing is deliberately narrow: `requirements.txt` include files (`-r`), direct URL/VCS references and local paths are skipped, never followed or fetched; bundled and workspace-linked lockfile entries are skipped. Registrable domains use a small two-label-suffix heuristic, not the full Public Suffix List, so an unlisted suffix can leave RDAP Unknown.
- External APIs can be down, rate-limited, stale or changed, and private data stays private: those paths are reported as Unknown/Not checked, never guessed and never guaranteed.
- A package with no findings is not proven safe, maintained, or continuous.

Findings describe structure, not people. Most single-publisher packages are gifts maintained by one person; the useful response is a second publisher, a mirror, funding, or a thank-you — not shaming.

## Security and privacy

Read-only by design: GET requests to public registry/API hosts, RDAP, and (with `--domains`) DNS/TLS handshakes. HTTPS only; private, loopback, link-local, reserved, shared/CGNAT, numeric-IP-form and single-label hosts are refused before connecting, including after DNS resolution and on redirects (for the six fixed registry/API/resolver hosts the tool itself chooses, TLS verification establishes identity instead, because fake-IP proxies legitimately map them to non-global ranges; user-influenced hosts always get the full check); non-standard ports and embedded credentials are refused; responses are size-capped; requests are throttled, cached and timed out, and rate limits are respected by stopping, not retrying in a loop. Known limit: DNS is re-resolved at connect time, so rebinding TOCTOU is reduced, not mathematically eliminated — one reason the tool only fetches a short list of public hosts.

No tokens in logs, cache keys or reports; an Authorization header is stripped if a redirect leaves its host, and credentials or query strings pasted into registry homepage/repository URLs are dropped before storage. Maintainer email addresses returned by registries are dropped, not stored. Snapshots store normalized facts plus source URL, time and hash — not raw response bodies. Keep your own reports private unless you have decided otherwise.

## Development

```bash
PYTHONPATH=src python -m unittest discover -s tests -v   # fully offline
```

**AI-assisted development disclosure:** this project was built with substantial AI assistance, directed and reviewed by its author. The tests, evidence states and proof gate exist precisely so that no claim here has to be taken on trust — run them.

## License

MIT. See [LICENSE](LICENSE).
