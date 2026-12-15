# Unforkable Audit — Benchmark & Validation Design (pre-registered, 2026-12-15)

Status: **design only. No collection run, no findings, no public claim.** Input: `benchmark-packages.txt` (222 packages: npm 110, PyPI 112). Freeze its SHA-256, tool version/commit, definitions below, and collection date in a snapshot manifest *before* seeing results. This curated stratified set tests the tool; it is **not** a random/prevalence sample of npm or PyPI — always report by ecosystem × stratum.

Hypothesis (from decision memo): on a dated snapshot, Unforkable identifies documented single points of continuity in publish authority / release path / domain that do not appear from OpenSSF Scorecard and a bus-factor/contributor proxy alone, with ≥95% manual precision for critical **Observed** findings, and Unknown shown rather than converted to a pass.

## 1. Responsible collection plan

Read-only, public data, no accounts created, no maintainer contact, no downloads of package tarballs/wheels, no install scripts executed.

| Source | Calls per package (max) | What is taken |
|---|---|---|
| npm registry `registry.npmjs.org/<name>` (abbreviated metadata if sufficient; full packument only if maintainers/attestations missing) | 1 | maintainers, dist-tags/latest, time, repository, homepage, deprecated, latest version `_npmUser`/trusted-publisher and `dist.attestations` presence |
| npm attestations `/-/npm/v1/attestations/<pkg>@<version>` | 0–1, only if attestation advertised | provenance repo/workflow identity (latest only) |
| PyPI JSON `pypi.org/pypi/<name>/json` | 1 | info, project_urls, releases/upload times, yanked, requires; **roles/owners are not fully public here → publish authority usually Unknown unless provenance/other public evidence** |
| PyPI Simple JSON / Integrity provenance (PEP 740) | 0–2, latest release, one file only, only if provenance URL present | trusted publisher repository/workflow |
| deps.dev API v3 (package/version + project) | 1 + 1 per *distinct* repo | repo link + link type, advisories, licenses, cached OpenSSF Scorecard checks/date, stars/forks |
| OpenSSF Scorecard API | 0–1 per distinct repo, only if deps.dev has no Scorecard | precomputed weekly result; never run Scorecard ourselves against GitHub in v1 |
| GitHub REST | **0 by default**; optional ≤2 per distinct repo with token (repo metadata; contents of `.github/workflows` listing OR CODEOWNERS — pick pre-registered) | archived/disabled, owner type, pushed_at, default branch, workflow presence |
| RDAP (via rdap.org/bootstrap) | 0–1 per *distinct official domain* | expiry, status, registrar |
| DNS + TLS | 0–1 resolution + 1 TLS handshake per distinct official domain | A/AAAA/CNAME, cert notAfter/issuer/SAN. No port scanning, port 443 only, SNI = domain |

Estimated ceiling: ~222 registry + ≤~150 provenance + ~222 deps.dev version + ~180 distinct-repo + ≤~100 domain sets ≈ **<1,000 requests total**, before cache. Domain rule: only a domain from registry `homepage`/project_urls that is not github.com, docs hosts shared by many projects (readthedocs.io, github.io), or a URL shortener; otherwise domain = Unknown/Not checked with reason. Never infer the official domain from the package name.

Throttling/cache: single process, concurrency ≤2, ≥1 s between requests to the same host (RDAP ≥2 s), descriptive User-Agent with project name and contact URL, 10 s timeout, max 2 retries with exponential backoff **only** on 5xx/network, honour `Retry-After`, **hard stop for that host on 429 or rate-limit 403** (record Unknown: rate_limited; resume next day from cache, do not rotate IPs/tokens). Cache every raw response (or licence-permitted summary) keyed by URL+date with SHA-256, fetched_at, status, headers relevant to rate limits; offline rerun reads cache only and must fail loudly on cache miss. Strip any token from logs/reports.

### GitHub rate-limit problem and solution
Unauthenticated GitHub REST = **60 requests/hour per IP**; authenticated personal token = 5,000/hour (source: https://docs.github.com/api/article?pathname=/en/rest/using-the-rest-api/rate-limits-for-the-rest-api ). 222 packages × several GitHub calls would take many hours and fail mid-run. Solution, in order: (1) **default benchmark needs no GitHub token** — Scorecard and repo metadata come precomputed from deps.dev/Scorecard API (deps.dev aggregates Scorecard without consuming GitHub quota: https://www.systemshardening.com/articles/cross-cutting/openssf-scorecard-risk-scoring/ ; weekly Scorecard scan omits some checks, e.g. Contributors/CI-Tests/Dependency-Update-Tool, which must be recorded as baseline-missing, not zero); (2) deduplicate monorepo repos; (3) optional user-supplied read-only token (`GITHUB_TOKEN`, never required, never stored in snapshot) enables ≤2 calls/distinct repo (~360 calls, well inside 5,000/hr) for archived/workflow fields deps.dev lacks; (4) if no token, those fields are **Not checked**, not guessed — and the gate cannot claim them. Report which mode produced the snapshot.

Provenance references: npm `_npmUser.trustedPublisher` / `dist.attestations.provenance`, PyPI PEP 740 provenance URL per file — https://www.xalgorix.com/blog/dependency-provenance-downgrade-ci-npm-pypi and https://nesbitt.io/2026/10/30/signing-and-attestations-across-package-registries.html

## 2. Evidence states and critical findings

Every field: **Observed** (directly in a named public source, with URL+timestamp+hash), **Inferred** (deterministic rule over observed fields; rule id shown), **Unknown** (checked, source does not reveal it), **Not checked** (out of scope/no token/rate-limited/skipped, with reason).

Pre-registered critical Observed finding types (only these enter the ≥95% precision gate):
1. `npm_single_maintainer_account`: npm maintainers array length == 1. Wording is *account*, never *person* (could be org/bot/shared).
2. `repo_archived`: repo archived/disabled = true in source.
3. `domain_expired_or_expiring_30d` / `tls_expired_or_expiring_14d`: dates from RDAP/cert, computed against snapshot date.
4. `package_deprecated_or_yanked_latest`: explicit registry flag.
5. `no_provenance_latest` is **not** critical alone (common, opt-in history) — informational. Trusted-publishing presence is a mitigating Observed fact, not proof of multiple humans.

Anything about human bus factor, succession, private owners, branch protection not publicly visible, or PyPI owner count = Inferred/Unknown, never critical Observed.

## 3. Baselines — what they can and cannot see

- **Baseline A, OpenSSF Scorecard (deps.dev/Scorecard API, scan date recorded):** repo security practices — Maintained, Code-Review, Branch-Protection (often inconclusive), Dangerous-Workflow, Token-Permissions, Signed-Releases, Vulnerabilities, etc. It does **not** list npm/PyPI publish accounts, package-name ownership, domain/RDAP/TLS expiry, or who can ship a fix to existing users. Missing Scorecard = baseline Unknown, counted separately.
- **Baseline B, bus-factor/contributor proxy:** contributor concentration if available from a precomputed public source; if none is responsibly available without bulk GitHub calls, use Scorecard Maintained + repo activity as an explicitly-labelled *weak proxy* and say so. It measures who wrote/reviewed code, not publish rights: many contributors + one npm account, or one contributor + org trusted publishing, are exactly the disagreements to count.
- **Baseline C (context only):** separate domain/TLS check — shows integration, not novelty.

**Definition of “additional documented finding”:** a critical Observed finding (types 1–4) for a package where (a) it is manually validated true, (b) neither baseline output contains the same fact or an equivalent flag (Scorecard Maintained=0 is *not* equivalent to single npm account or domain expiry; archived repo may overlap Maintained — count archived as additional only if Scorecard missing/inconclusive or Maintained >0), and (c) evidence URL+timestamp is in the snapshot. Count unique package×finding-type, report overlaps in a 2×2 table, and never count Unknowns or Inferred findings as additional.

## 4. Unknown-rate denominators

Report per ecosystem × stratum × field: `Unknown / (Observed+Inferred+Unknown)` — Not checked excluded from denominator but reported as its own rate over all 222. Fields: publish authority, provenance, repo identity, repo archived, release workflow, domain, RDAP expiry, TLS expiry, Scorecard availability. Also report package-level: % packages with ≥1 critical field Unknown. A low unknown rate achieved by guessing is a failure; PyPI publish-authority Unknown is expected to be high and must be headline honesty, not hidden.

## 5. Manual validation protocol

Decision memo asks 200-package manual check *or statistical justification for smaller*. Justified design: **census of all critical Observed findings** (precision is about findings, so sampling them would weaken the gate) **plus** a stratified random sample of 60 packages (seed fixed in manifest, ~30/ecosystem, proportional by stratum, min 3/stratum/ecosystem) checked for false negatives and Unknown correctness, **plus** all packages where tool and baseline disagree on repo identity. If critical findings >150, validate all of types 2–4 and a seed-random 100 of type 1, and state this before unblinding counts.

Validator works from `validation-checklist.md`, independently of tool code (registry web page / fresh API call in browser, RDAP lookup, cert viewer), blind to tool severity where practical, within 7 days of snapshot (record validation date; a maintainer added after snapshot = “changed since snapshot”, not tool error, if snapshot raw evidence proves original). Each finding: true / false / changed-since / unverifiable, with evidence link and note. Second pass on all false/unverifiable by re-reading raw cached response.

**Precision = true / (true + false)** for critical Observed findings; changed-since and unverifiable excluded from denominator but counted and listed (if unverifiable >10% of critical findings, gate = NOT YET). Report Wilson 95% interval; with few findings, ≥95% point precision can still be weak evidence — say n plainly. Recall: only within the 60-package sample, `tool critical true / all critical facts validator found by checklist`, per finding type; no ecosystem recall claim.

## 6. Failure-case categories (publish, do not delete)

Bot/org account looks like single maintainer; trusted publishing hides humans behind CI; PyPI roles not public; monorepo many packages/one repo (correlated — also report distinct-repo counts); homepage not official domain; shared docs domain; CODEOWNERS present but branch protection invisible; bot commits mask inactivity; renamed/transferred/deprecated package, 404; repo URL in metadata wrong/unverified vs provenance-verified; RDAP blocked/no expiry; TLS handshake failure (not proof of expiry); rate limit/5xx; Scorecard missing/stale/inconclusive (-1); snapshot drift during collection; duplicate repo across ecosystems.

## 7. Gate

- **PASS (claims allowed, narrowly):** ≥200/222 packages collected with dated snapshot+hashes; critical Observed precision ≥95% with n and interval shown; ≥1 category of additional documented findings over both baselines (count, not adjective); unknown rates published per field; offline rerun from cache reproduces report byte-identical except generated-at; failure-case file published; no secrets; respectful aggregate reporting.
- **NOT YET:** precision ≥95% but n small, unverifiable >10%, GitHub fields Not checked yet claimed in scope, Scorecard missing for >40% of repos, or rerun not clean. Fix scope/collection, rerun as new snapshot version.
- **FAIL / narrow or kill:** precision <95% after bug fixes on a *fresh* snapshot (no tuning on validated set then re-claiming same set), no additional documented findings, Unknown swallows the core question for both ecosystems, or responsible collection is impossible. Publish the negative number honestly if anything is published.

No README superiority claim, no Hacker News, no “first/only”, before PASS. Prior art exists (Alpha-Omega/ecosyste.ms measured publish accounts) — cite it.

## 8. Respectful reporting

Aggregate by stratum first; named examples only for well-known packages where the fact is plainly public, neutrally worded (“one npm maintainer account was listed on <date>”), never “abandoned by X”, never a shame ranking or attack map, no maintainer emails/usernames in headline tables, no contact/spam, corrections invited. Private-by-default reports for users' own lockfiles. Security note: a list of single-publisher critical packages is dual-use — publish methodology, aggregates, and validated examples needed for reproducibility; consider withholding a ready-made target list beyond the already-public input, and state the choice.

## Sources
- https://docs.github.com/api/article?pathname=/en/rest/using-the-rest-api/rate-limits-for-the-rest-api
- https://www.systemshardening.com/articles/cross-cutting/openssf-scorecard-risk-scoring/
- https://www.xalgorix.com/blog/dependency-provenance-downgrade-ci-npm-pypi
- https://nesbitt.io/2026/10/30/signing-and-attestations-across-package-registries.html
- https://openssf.org/blog/2022/12/08/apples-and-apples-comparing-approaches-to-measuring-criticality-and-risk-at-the-openssf/
- https://www.prnewswire.com/news-releases/the-linux-foundation-and-harvards-lab-for-innovation-science-release-census-of-most-widely-used-open-source-application-libraries-301493812.html
