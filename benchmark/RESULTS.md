# Benchmark results — 2026-12-15, fresh v3 (v2 history retained below)

**Gate verdict: NOT YET.** V3 is a fresh pre-registered collection under
`benchmark/design-v3.md` (frozen 2026-12-15T15:48:31Z, before any v3 bulk
collection), not a derived snapshot. It closes the "derived same-day" and
post-hoc PyPI-ownership problems of v2, adds direct aggregator repository
state, registry RDAP expiry where a registry answered, and
certificate-transparency context. It still has no human manual-validation
pass, no bulk workflows/CODEOWNERS, and no served-TLS check, so it cannot
pass the frozen gate. No superiority or prevalence claim is made.

Numbers below are from `benchmark/analysis-v3.json` and
`benchmark/v3-collection-log.json`. The curated input is unchanged:
`packages.txt`, 222 stratified packages (npm 110, PyPI 112), **not a random
or prevalence sample**, SHA-256
`ab5bd311492ebae605c67235c799de3076eaea39b0bb31ec7638b8f39c59c4ff`.
Design SHA-256
`6f531340ea34ae2c07d0df5bdfb5e3b5f51284ff6535eb64aefa41db4729e04a`.

## What was collected, and what is in which file

- Fresh empty cache; tool audit with `--no-github --scorecard --domains-doh`,
  2026-12-15T15:58:39Z to 16:07:12Z. Snapshot
  `snapshot-v3-2026-12-15.json`, SHA-256
  `e99a1186411a843949f93df154d290d9d65f9c5033fa6d125252fda1088034d3`;
  report in `report-v3-2026-12-15/`. Registry, Scorecard and DoH fields were
  recollected in this run. `--contributors` was omitted because that flag is
  the GitHub contributors path; the contributor proxy was collected
  separately.
- Supplements, dated separately in their own files and **not merged into
  `report-v3-2026-12-15/report.html`**: `repositories-v3.json`,
  `rdap-v3.json`, `ct-context-v3.json`, `contributor-baseline-v3.json`.
  That is why the HTML report still shows `repository_state`,
  `domain_expiry` and `tls_expiry` as Not checked: those are snapshot
  fields, while the supplement evidence lives in the benchmark JSON and
  `analysis-v3.json`.
- Request accounting in `analysis-v3.json`: 764 snapshot HTTP requests
  (11 within-run cache hits) + 553 supplement requests = **1,317**, with
  **zero `api.github.com` requests**, no token/account, no contact, and no
  endpoint used to trigger a third party to sync GitHub on our behalf.
- Quality fixes were completed after the manifest freeze but before v3
  collection; design definitions were unchanged and UA027 is not a gate
  type (count in the v3 snapshot findings: 0). Source hashes immediately
  before collection are recorded in `v3-collection-log.json`.

## V3 collection outcome

| Measure | Fresh v3 |
|---|---:|
| Packages / registry records | **222/222** (npm 110, PyPI 112), no packages with errors |
| Repository identity as listed | 214 packages / 209 distinct repositories |
| Snapshot findings | 433 (high 71, medium 88, low 166, info 108; Observed 405, Inferred 1, Unknown 27) |
| Snapshot evidence | 1,234 Observed, 56 Unknown, 1,572 Not checked |
| UA001 one listed/direct publish-capable account | 62 (npm 31, PyPI 31) |
| UA018 deprecated latest | 9 (npm) |
| Scorecard present | 190/222 (npm 97, PyPI 93), all dated 2026-08-24 |
| Contributor proxy present | 204/209 repositories; 208 packages |
| Eligible homepage domain | 78 packages / 74 distinct hosts / 72 registrable domains |
| DoH (packages) | 73 addresses, 5 Unknown, 144 no eligible host; UA024 0 |

PyPI ownership was pre-registered this time (`ownership.roles` /
`ownership.organization`): ownership present 112/112, 228 Owner roles and
47 Maintainer roles, 27 organization projects (14 with no direct roles in
JSON) whose complete authority remains Unknown. Accounts are not humans,
and an organization direct count is a lower bound, never a single-publisher
finding.

Snapshot Unknown rates (Unknown / (Observed+Inferred+Unknown); Not checked
separate): publish_authority 27/222 (12.16%, the PyPI organizations),
scorecard 24/214 (11.21%, plus 8 Not checked), dns_resolution 5/78 (6.41%,
plus 144 Not checked), and 0 for latest_release, provenance, repository
identity and npm deprecation. Repository state, workflows, CODEOWNERS,
GitHub contributors, domain expiry and TLS expiry are Not checked in the
snapshot itself; supplement coverage is below.

## Supplements

### Repository archived state (aggregator, not live GitHub)

Direct `repos.ecosyste.ms` repository records for the 209 repositories as
listed: 204 HTTP 200 with an explicit `archived` boolean, 2 HTTP 404, and
3 transport errors from refused redirects (see `failure-cases.md`).
Archived evidence: **204 observed / 209, 5 Unknown (2.39%)**;
`archived_false` 197, **`archived_true` 7 repositories, 7 packages**
(npm 6, PyPI 1). The lookup/sync endpoint was never used.

`design-v3.md` froze **no staleness threshold**, so the frozen count applies
none and ages are reported as collected: all 204 observed records were
last synced 0.0-19.577 days before evaluation (median 3.7485), and the
7 `archived_true` records 0.848-15.821 days before. A post-hoc sensitivity
(not the frozen definition) leaves all 7 within 30, 90 and 365 days. An
aggregator boolean dated by `last_synced_at` is not live GitHub state;
404/missing is Unknown, never false or a missing repository.

Workflows and CODEOWNERS: **`not_available` / not checked in bulk.** The
documented repository schema has no explicit field that proves presence or
absence, and metadata file lists are not absence proof.

### RDAP domain expiry

IANA bootstrap once, then the HTTPS base listed verbatim for the TLD;
same-host redirects only; no target homepage host was resolved locally or
connected to. Of 72 distinct registrable domains: **28 observed, 44 Unknown
(61.11%)**. The Unknowns are 32 registry HTTP 403 responses (30
`rdap.publicinterestregistry.org`, 2 `rdap.identitydigital.services`; no
retry loops) and 12 domains with no HTTPS RDAP base in the IANA bootstrap
file. Among the 28 observed, days to expiry were 43.01-2,252.231 (median
222.6615), so **critical RDAP findings (expired or expiring within 30 days):
0 among observed** — and unmeasured for the other 44. Expiry does not show
renewal intent, grace periods, ownership or HTTPS health.

### Certificate-transparency context (not served TLS)

crt.sh exact-host context for 74 hosts: **20 observed context, 54 Unknown
(72.97%)**; 6 hosts had a current exact-host CT entry and 14 had observed
context with no current entry. HTTP outcomes were 22x200 (including 2 with
no exact-host entry returned), 42x502, 5x404 and 5 transport timeouts.
This is context only and never a gate finding: a logged certificate does
not prove the certificate currently served, revocation, SNI or HTTPS
health, and wildcard-only certificates were not collected. **Served TLS
remains not checked**; no homepage host was connected to.

### Contributor proxy and Scorecard

Contributor proxy (v2 definitions verbatim): 209 requested, 207 HTTP 200,
2 HTTP 404, **204/209 present**, covering 208 packages; 64 concentrated,
140 not flagged. Last sync ranged 2026-11-27 to 2026-12-15. Commit counts
are not knowledge, review, publish rights or availability.

Scorecard via deps.dev: present for **190/222**, every present record dated
**2026-08-24**, overall 1.9-9.4 (median 6.0), Maintained present for all
190. Missing baselines never count as wins.

## Frozen critical findings and unvalidated additional candidates

Frozen critical Observed, package x type: **78 findings on 69 distinct
packages** — UA001 62, UA018 9, `archived_true` 7, RDAP critical 0 among
observed, no yanked-latest finding in the snapshot rules output. Human
validation has **not** been done (agent checks = 0 human credit), so
precision cannot be computed yet and every "additional" number below is an
**unvalidated candidate**, not a manually validated additional finding.

| Comparison | Unvalidated candidates |
|---|---:|
| Scorecard present | **59** (UA001 50, UA018 9) |
| Archived vs Scorecard | **0 additional** — all 7 archived packages had Scorecard present with Maintained = 0, an overlap, not an addition |
| Contributor proxy, strict nonflagged | **38** (UA001 26, UA018 7, archived_true 5) |
| Both baselines present, strict | **28** (UA001 21, UA018 7) |
| Scorecard missing, never a win | 12 |
| Contributor proxy missing, never a win | 7 |

The archived result is the honest negative in this round: bulk archived
state was measured, and against Scorecard it added nothing in this curated
set because Maintained = 0 already covered all 7.

## Replay, tests and install smoke

Offline replay from the saved snapshot: two runs, byte-identical, and the
delivered report matches the replay. SHA-256: HTML
`0840c7a45caabba57d3c910eb2ec580140983207b9ffb575fef576905d79bef2`, JSON
`8154c9993ad14d09128701d352b7edc96dd5899b8c5f6588a1f7b3d15c1adc65`, Markdown
`53f48c95753fc34d2bc848c1b4672de735670ff150b746bc731af2ea64ee6192`.
Offline tests: **238 passed**. A locally built wheel was also installed
into a clean virtual environment with no index access and smoke-tested
(`--help`, `rules`, and an offline snapshot replay identical to the
delivered v3 report); that is a local install check, not a published
package.

Real headless screenshots of `report-v3-2026-12-15/report.html` are
`docs/screenshots/01-benchmark-overview-v3.png` and
`docs/screenshots/02-findings-v3.png`. They show the snapshot report
(2026-12-15T16:07:12Z, 222 packages, 433 findings); the supplements above
are not in that HTML.

## V3 gate

| Item | Status |
|---|---|
| >=200 packages collected, dated hashes | Pass — fresh 222/222 registry records |
| Human precision >=95% | Not yet — human validation not done, precision uncomputed |
| >=1 manually validated additional category over both baselines | Not yet — unvalidated candidates (59 Scorecard-present, 38 contributor strict, 28 both strict; archived 0 vs Scorecard), no human pass |
| Unknown rates published | Pass — snapshot and supplement Unknowns above |
| Byte-identical offline replay | Pass — two runs, delivered report matches |
| Failure cases | Pass — v3 cases in `failure-cases.md` |
| Every claimed scope measured | Not yet — workflows/CODEOWNERS `not_available`, served TLS not checked, RDAP 61.11% Unknown, CT context 72.97% Unknown |

**Verdict: NOT YET.** What is still owed is a human working the validation
census/sample, a responsible route to bulk workflows/CODEOWNERS, and a
served-TLS check from a network where connecting to target hosts is safe
and authorised — or a narrower claimed scope that excludes them. Until
then the additional counts stay candidates.

The dual-use and upload caveats in the v2 history below still apply to the
v3 snapshot, supplement and analysis JSON.

---

# Historical derived v2 — 2026-12-15 (retained, superseded by v3 above)

**Gate verdict: NOT YET.** V2 closes the two oversize npm packages, adds a
responsible contributor proxy for most repositories, checks public DNS
without weakening SSRF protection, corroborates the frozen critical findings
against second aggregators, and corrects a material PyPI parser error. It
still has no human manual-validation pass, no bulk GitHub
state/workflows/CODEOWNERS, and no RDAP or served-TLS expiry. It is also a
derived same-day snapshot, not a fresh same-instant collection. No
superiority, first/only, prevalence, decades-old, or great-company claim is
made.

## Versioning and integrity

- Input: `packages.txt`, 222 curated stratified packages (npm 110, PyPI 112),
  **not a random or prevalence sample**. SHA-256
  `ab5bd311492ebae605c67235c799de3076eaea39b0bb31ec7638b8f39c59c4ff`.
- Frozen design SHA-256
  `951070d7e4989c63dd6d7aa6482674f84125a460b6eea4887908ebd677e39082`.
- V1 `snapshot-2026-12-15.json`, created `2026-12-15T15:19:47Z`, SHA-256
  `db0ae084bcf6e9c031cdf9c7fc61f15259de51569b03bb0263115795bc399415`.
  It was not edited.
- Supplement definitions were frozen in
  `manifest-supplement-2026-12-15.json` at `2026-12-15T15:29:09Z`, after
  disclosed shape probes and before bulk supplement results.
- Derived V2 `snapshot-2026-12-15-v2.json`, timestamp
  `2026-12-15T15:39:29Z` (the last supplement collection), SHA-256
  `448721d75e52b458e1cf0643a69935fd7bb104b90cc05473734171bc05450e90`.
  Registry/Scorecard data for the original 220 packages was not recollected.
- Strengthening round: **zero `api.github.com` requests**, no token/account,
  no contact, no tarballs/wheels, single process, at least 1.0 s per host,
  cached, hard stop on 429/rate-limit 403. Request accounting is 444
  including 13 disclosed probes and one DoH attempt that exposed a transport
  crash before it was fixed: oversize 4, second source 39+39, contributors
  209, successful DoH run 139, probes 13, crashed attempt 1.

## Material correction: PyPI ownership is public

Code review found that current PyPI JSON contains
`ownership.roles` and `ownership.organization`
(https://docs.pypi.org/api/json/). V1 incorrectly ignored it and reported
PyPI publish authority as 112/112 Unknown. That v1 claim was wrong.

The correction reparsed the exact cached v1 PyPI bodies; every body hash
matched its v1 source record, and no new PyPI request was made. Self-declared
author/maintainer credits were not used. Because this was discovered after
the supplement manifest was frozen, it is **post-hoc and receives zero frozen
critical/additional gate credit**.

- Ownership present: 112/112; 228 Owner roles and 47 Maintainer roles.
- Non-organization: 85. Organization present: 27, of which 14 have no direct
  roles in JSON.
- Direct-role distribution: 0:14, 1:33, 2:23, 3:16, 4:7, 5:8, 6:6, 7:1,
  8:2, 9:1, 12:1.
- Product findings: 31 non-organization single direct accounts (UA001), 20
  exactly-two (UA002), 7 several publishers but one Owner (UA026), and 27
  organization projects whose complete authority is Unknown (UA004).
- PyPI JSON does not enumerate organization teams, members, or team-derived
  access. An organization direct count is a lower bound, never a single-
  publisher finding. Accounts are not proven humans, and trusted-publisher
  configuration is separate.

## Collection outcome

| Measure | V1 | Derived V2 |
|---|---:|---:|
| Packages | 222 | 222 |
| Registry records | 220/222 | **222/222** |
| Repository identity as listed | 212 packages / 207 repos | **214 packages / 209 repos** |
| Scorecard present | 190/222 | 190/222 |
| Contributor proxy present | 2 GitHub-subset repos | **204/209 repos; 208 packages** |
| Eligible homepage DNS | Not checked | **74 packages / 70 hosts** |
| Findings | 458 | 433 |
| Evidence | 1,066 Observed, 138 Unknown, 1,416 Not checked | 1,436 Observed, 64 Unknown, 1,584 Not checked |

The Not-checked count rises because DNS, contributor-proxy, RDAP and TLS are
now explicit fields for packages where they do not apply or were not measured;
it is not hidden in a score. Sixty packages have at least one Unknown field.

### Oversize npm fallback

The 64 MB+ packuments were not downloaded again. `/latest` supplied version,
deprecation, homepage, repository, description and attestations. One npm
search-index lookup supplied maintainer accounts and latest release time only
on an exact name+version match. The version document's frozen maintainers
were deliberately not used: in the v1 cache they differed from the current
top-level list for 13/108 collected npm packages. Search can lag; time
history, created/modified, other dist-tags and versions are missing.

- `@prisma/client` 7.10.1, search release time
  `2026-10-15T19:24:19.500Z`, 4 listed accounts, attested, repository as
  listed `prisma/orm`, no deps.dev Scorecard.
- `drizzle-orm` 0.45.4, search release time `2026-10-08T10:50:41.953Z`, 4
  listed accounts, attested, repository as listed
  `drizzle-team/drizzle-orm`, no deps.dev Scorecard.

Neither adds a frozen critical finding. Npm maintainer distribution is now
1:31, 2:32, 3:15, 4:12, 5:10, 6:5, 7:2, 8:1, 10:1, 11:1.

## Findings

433 findings: high 71, medium 88, low 166, info 108, critical severity 0;
Observed 405, Inferred 1, Unknown 27.

| Rule | npm | PyPI | Total |
|---|---:|---:|---:|
| UA001 one listed/direct publish-capable account | 31 | 31 post-hoc | 62 |
| UA002 exactly two | 32 | 20 | 52 |
| UA003 sole account looks like automation | 1 | 0 | 1 |
| UA004 complete authority Unknown | 0 | 27 | 27 |
| UA005 no attestation on checked latest | 56 | 58 | 114 |
| UA006 attested latest | 54 | 54 | 108 |
| UA008 no repository URL | 0 | 8 | 8 |
| UA017 no release in over two years | 22 | 18 | 40 |
| UA018 deprecated latest | 9 | 0 | 9 |
| UA019 attested repo differs from listed | 0 | 5 | 5 |
| UA026 one PyPI Owner among several publishers | 0 | 7 | 7 |

Frozen critical Observed remains **40**: npm UA001 31 + UA018 9. By stratum:
core UA001 12/UA018 1, scoped/org/monorepo UA001 6, active-mid UA001 6,
stale/legacy UA001 5/UA018 8, small utility UA001 2. Archived, RDAP-expiry
and TLS-expiry critical types were not evaluated in bulk; no yanked latest.

## Unknown rates

Design definition: Unknown/(Observed+Inferred+Unknown). Not checked is
separate.

| Field | npm Unknown | PyPI Unknown | Not checked |
|---|---:|---:|---|
| publish_authority | 0/110 | 27/112 (24.1%, organizations) | — |
| repository identity | 0/110 | 0/112 | — |
| latest_release | 0/110 | 0/112 | — |
| provenance | 0/110 | 0/112 | — |
| deprecation | 0/110 | n/a | PyPI 112 |
| scorecard | 13/110 (11.8%) | 11/104 (10.6%) | PyPI 8 |
| contributor_proxy | 6/110 (5.5%) | 0/104 | PyPI 8 |
| dns_resolution | 4/44 (9.1%) | 3/30 (10.0%) | npm 66, PyPI 82 |
| repository_state/codeowners/GitHub contributors | n/a | n/a | 214 with repo identity |
| workflows | n/a | n/a | 222 |
| domain_expiry/tls_expiry | n/a | n/a | 222 |

Full field and stratum data are in `analysis-2026-12-15-v2.json`.

## Second-source corroboration

Scope: 37 packages carrying the 40 frozen critical findings plus the two
oversize packages = 39. Ecosyste.ms Packages and deps.dev GetVersion both
returned HTTP 200 for 39/39.

- Ecosyste.ms exact maintainer login set: UA001 **31/31**, oversize **2/2**,
  all scope **39/39**.
- UA018 ecosyste.ms `status=deprecated` at the same latest version: **8/9**.
  Exception: `tslint`, same version 6.1.3, status null.
- UA018 deps.dev `isDeprecated=true`: **9/9**. Non-UA018 controls not
  deprecated: **30/30**.
- Ecosyste.ms latest-version lag: `@types/node` 26.6.11 vs snapshot 26.6.12,
  `@types/react` 19.3.3 vs 19.3.4, `mysql2` 3.26.7 vs 3.27.0. Maintainer
  sets still matched. Last-synced range was 2026-02-14 to 2026-12-15.

Aggregators ultimately derive from registries. This corroborates extraction
and current listing, not humans, organization team access, private
succession, or account usability.

Agent-read public pages (`public-page-spot-check-2026-12-15.json`): 6 pages,
4 current/recent agreements, 1 older scoped page that cannot corroborate the
snapshot instant, and 1 aggregator failure case (`click` displayed zero
maintainers while PyPI lists an organization). Human-validation credit: **0**.

## Baselines

### Scorecard

Present for 190/222 (npm 97, PyPI 93; 190/214 with repository identity), all
dated 2026-08-24, about 113 days before collection. Overall 1.9–9.4, median
6.0; Maintained present for all 190. Additional frozen critical findings
where Scorecard was present: **36** (UA001 27, UA018 9). Four had no
Scorecard and were not counted.

### Contributor proxy without GitHub

One commits.ecosyste.ms record per repository identity as listed: 209
requested, 207 HTTP 200, 2 HTTP 404, **204 present** by the frozen definition
(200, commits >0, committers >0, DDS non-null, committer counts). It covers
208 packages. Missing/incomplete: `DefinitelyTyped/DefinitelyTyped` and
`microsoft/TypeScript` (`too_large`, total_commits 0), `Marak/Faker.js`
(empty totals), and 404s for `jonschlinkert/is-odd` and `stevemao/left-pad`.
Renamed/wrong identities were not guessed.

Concentrated was frozen as top-1 share of all commits >=0.50 OR committers
<=2, bots included because per-committer bot flags were not stored. 64/204
repositories were concentrated and 140 were not. Median top-1 share 0.356,
median committers 266.5, median DDS 0.644; bot commit share median 0.016,
maximum 0.678. One present record's committer counts summed to one less than
total commits. Last sync ranged 2026-11-27 to 2026-12-15.

For the 40 frozen critical findings:

- Proxy present / literal additional: **36** (UA001 28, UA018 8).
- Present and concentration-flagged: 13.
- **Strict nonflagged additional: 23** (UA001 16, UA018 7).
- Proxy missing, never a win: 4.
- Both Scorecard and proxy present: 33 literal; **22 strict nonflagged**
  (UA001 15, UA018 7).

The literal number is near-trivial because a commits record never lists npm
publish accounts or deprecation; quote the strict 23/22 with definitions.
Commit counts are not knowledge, review, publish rights or availability;
bots, squashing, monorepos, identity splitting and historical concentration
matter.

The mechanical in-code harness reported 276 continuity findings and 141
additional vs Scorecard by its threshold definition, with zero GitHub
contributor records. That includes post-hoc/low/unknown rules and must not be
quoted as the design count.

Prior art remains: Alpha-Omega/ecosyste.ms already measured publish accounts
at ecosystem scale. The narrow tested gap is a replayable per-lockfile join,
explicit unknowns, publish/release/repository/domain signals, and a removal
drill.

## Domains

Cloudflare DoH JSON only, A+AAAA, fixed TLS-verified resolver. Homepage hosts
were syntax-validated, never locally resolved and never connected to. Address
values were not stored.

- 74 packages had an eligible host; 148 did not.
- 70 distinct hosts / 68 registrable domains.
- Hosts: 63 addresses, 0 NXDOMAIN, 0 no-address, **7 Unknown**.
- Packages: 67 addresses, 7 Unknown, 148 Not checked.
- UA024: 0. Incomplete/transport answers were not converted into broken DNS.
- RDAP expiry and served TLS expiry: **Not checked for 222/222**.

The VM fake-IP resolver makes dynamic RDAP hosts fail the SSRF guard, and a
certificate-transparency entry is not the certificate currently served.
Neither was substituted.

## Validation and GitHub subset

V1 same-API census: 40/40 literal critical facts, precision 1.000, Wilson
95% interval [0.9124, 1.000], false/changed/unverifiable 0/0/0. Extra
UA017+UA008 census 48/48; 60-package registry false-negative sample found 11
critical registry facts and missed 0. This verifies extraction, not human
ground truth. Six UA001 packages are scoped and 11 had attestation/trusted-
publishing context.

The earlier 10-package GitHub subset remains incomplete and rate-limited:
repository state for 3, workflows/contributors for 2, one archived repo, six
repository Unknown. No GitHub request was made in the strengthening round.

## Replay and tests

V2 report was generated three times into clean directories; HTML, JSON and
Markdown were byte-identical. SHA-256: HTML
`febdb44c2e911f8a307d1e2ba9cc7d143761a6be355b75880e2fba148a7c73ae`, JSON
`69fd7f670432d75f391d0946971bf3047a5b60ab048b54f1e8c4fa4086987f28`, Markdown
`fd2f682e87a028779d08e8082ba94ad9ecbbab5bacc41a0a3570371289212ada`.

Offline tests: **193 passed**.

## Gate

| Item | Status |
|---|---|
| >=200 packages, dated hashes | Pass — 222/222 registry records in derived v2 |
| Critical precision as specified | Not yet — same-API census and aggregators, no human validator; archived/RDAP/TLS unevaluated |
| Additional over both baselines | Evidence improved — 36 vs Scorecard, 23 strict vs contributor proxy, 22 strict where both present; still not a PASS without manual validation and full scope |
| Unknown rates | Pass |
| Offline replay | Pass — byte-identical |
| Failure cases | Pass |
| No secrets/respectful aggregates | Pass locally; upload choice still required |
| GitHub/RDAP/TLS scope | Not yet |

**Verdict: NOT YET.** A later authorized run needs a fresh snapshot, a human
working `validation-checklist.md`, a user-supplied read-only GitHub token or
another responsible route for state/workflows/CODEOWNERS, and a public-DNS
network for RDAP/direct TLS. PyPI ownership should be pre-registered in that
fresh design before results are seen.

## Dual-use and upload caveats

Snapshot/analysis JSON contains per-package public publish-account facts and
is dual-use. Before public upload, explicitly decide whether to publish it
as-is, aggregate it, or withhold ready-made target lists. `.unforkable-cache/`
must not be uploaded: it is gitignored and raw registry bodies may contain
maintainer emails. Supplement outputs omit maintainer/committer emails and
DNS address values. No shame ranking or contact was involved.
