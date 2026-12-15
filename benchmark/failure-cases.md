# Failure cases — 2026-12-15 v1, derived v2 and fresh v3

Published, not deleted. Aggregates first; named examples are well-known
packages and neutral public facts.

## Corrections and collection failures

1. **V1 missed public PyPI ownership.** Current PyPI JSON contains
   `ownership.roles` and `ownership.organization`; v1 ignored it and wrongly
   reported 112/112 publish authority Unknown. V2 reparsed the exact cached
   v1 bodies after hash verification. This was post-hoc, so PyPI findings get
   no frozen-gate credit. Organization teams and team-derived access are still
   not enumerated: 27 organization projects remain Unknown in complete
   authority, including 14 with no direct roles.
2. **Oversize npm packuments.** `@prisma/client` and `drizzle-orm` exceeded
   64 MB in v1. V2 used `/latest` plus exact name+version search-index match.
   The search index can lag, and time history/created/modified/other tags are
   missing. Version-document maintainers are frozen and differed from current
   top-level maintainers for 13/108 v1 npm packages, so they are never used
   as current authority. A mismatch leaves authority/date Unknown.
3. **GitHub rate limit and missing bulk state.** The earlier subset was
   rate-limited after 7 successful GitHub responses despite 41/60 quota
   initially read; the egress is evidently shared. The strengthening round
   made zero GitHub API requests. Bulk repository state, workflows,
   CODEOWNERS and GitHub contributors remain Not checked. A coupling bug also
   remains documented: in the GitHub path, a rate-limited repository check can
   lose the deps.dev Scorecard lookup.
4. **Contributor proxy gaps.** 204/209 repositories were present.
   `DefinitelyTyped/DefinitelyTyped` and `microsoft/TypeScript` were
   `too_large` with total_commits 0, `Marak/Faker.js` had empty totals, and
   `jonschlinkert/is-odd` and `stevemao/left-pad` returned 404 for identities
   as listed. Missing records never counted as wins and identities were not
   repaired by guessing. One present record's committer counts summed to one
   less than total commits.
5. **DoH transport/incomplete answers.** 7/70 hosts remained Unknown; none
   was called broken. The first DoH attempt crashed on
   `RemoteDisconnected`, exposing a transport-handling bug. It is now a
   `FetchError`, query errors are retained in future runs, and regression
   tests cover it. The crashed attempt is included in request accounting.
6. **RDAP/TLS still unmeasured.** The VM resolves public hosts to fake-IP
   198.18/15. SSRF protection was not weakened, dynamic RDAP hosts were not
   forced, no target TLS connection was made, and certificate transparency
   was not substituted for the served certificate.
7. **Stale/missing Scorecard.** All 190 present Scorecards were dated
   2026-08-24. Both oversize packages' listed repositories had no Scorecard.
   Missing baselines never counted as additional findings.
8. **Aggregator lag and disagreement.** Ecosyste.ms lagged latest version for
   `@types/node`, `@types/react`, and `mysql2`; `tslint` had the same latest
   version but null status rather than deprecated. A Socket page for an older
   `click` version displayed zero maintainers although PyPI lists an
   organization. Aggregator agreement is corroboration, not ground truth.

## Interpretation failure cases

9. **One listed account is not one person.** Npm accounts may be bots, shared
   accounts, or supplemented by scoped organization team access and trusted
   publishing. Six frozen UA001 packages are scoped; 11 had attestation or
   trusted-publishing context. PyPI direct accounts likewise are not proven
   humans.
10. **PyPI roles have different powers.** Maintainers can upload; Owners also
    manage collaborators. Seven non-organization projects had several direct
    publishers but one Owner. Trusted-publisher configuration, account
    usability, private recovery and succession remain separate unknowns.
11. **Commit concentration is not a bus factor.** Bots were included in the
    frozen proxy because per-committer flags were not stored; bot commit share
    reached 0.678. Squashing, monorepos, identity splitting, vendored code,
    review knowledge and historical contributors can all mislead. DDS was
    reported, not tuned as another threshold.
12. **Attested repository differs from listed repository (5).** Recognisable
    separate release repositories explain the observed cases. UA019 is a
    signal to explain, not an accusation of compromise.
13. **Monorepos are correlated.** 214 packages map to 209 distinct listed
    repositories. Package counts are not independent observations, and a
    repository-level proxy can be shared by several packages.
14. **Staleness is not abandonment.** 40 packages had no release in over two
    years, including mature software that may need none. The 730-day threshold
    is explicit so it can be disputed.
15. **No repository URL (8).** The fix path cannot be traced from registry
    metadata. A repository may exist elsewhere; the tool does not guess from
    the package name. V1 also retains only parseable GitHub URLs from PyPI
    metadata, so a non-GitHub-only source can be worded too strongly.
16. **Registry identity is unverified in bulk.** Repository existence,
    archival, owner type and workflows are Not checked. Renamed or wrong URLs
    survive into deps.dev and commits lookups, plausibly causing some missing
    baselines.
17. **Homepage is not necessarily official or project-owned.** Shared and
    invalid hosts are skipped, but registry homepages can be stale, delegated,
    or controlled by another party. DoH addresses do not prove ownership,
    HTTPS health, RDAP renewal, or content safety.
18. **Deprecated does not mean unused; attested does not mean safe.** Neither
    fact alone answers whether a fix can reach existing users.
19. **Validation is not human ground truth.** Same-API census, aggregators and
    agent-read pages catch extraction errors, not wrong registry data,
    compromised accounts, private succession, or team access. A human
    checklist pass is still owed.
20. **Derived v2 is not a fresh instant.** Most registry/Scorecard data came
    from v1 minutes earlier, supplements were collected afterward, and PyPI
    ownership was a post-hoc correction. A fresh pre-registered snapshot is
    required before stronger claims.

## What was not observed

No yanked-latest PyPI package, no DoH NXDOMAIN/no-address host, no bulk
archived/missing repository finding (not checked, not absent), no RDAP/TLS
expiry finding (not checked), no 404 package in the curated input, and no
rate limit from npm, PyPI, deps.dev, ecosyste.ms or Cloudflare DoH in the
supplement. GitHub was not called in the strengthening round.

## V3 failure cases (fresh collection, 2026-12-15)

21. **RDAP registries refused most queries.** Of 72 registrable domains,
    28 were observed and 44 remained Unknown (61.11%): 32 HTTP 403
    responses (30 from `rdap.publicinterestregistry.org`, 2 from
    `rdap.identitydigital.services`, with no retry loops) and 12 domains
    with no HTTPS RDAP base in the IANA bootstrap file. Critical RDAP
    findings were 0 among the 28 observed (nearest expiry 43.01 days);
    that says nothing about the 44 unmeasured domains. A 403 was recorded
    as Unknown, never as "not expiring".
22. **Certificate transparency was mostly unavailable.** crt.sh returned
    42x502, 5x404 and 5 transport timeouts across 74 exact hosts, plus
    2 HTTP 200 answers with no exact-host entry: 20 observed context,
    54 Unknown (72.97%). Even the observed context is not served TLS — a
    logged certificate does not prove what is currently served, revocation,
    SNI or HTTPS health, wildcard-only certificates were not collected,
    and served TLS remains not checked because no target host was
    connected to.
23. **Redirect refusals cost three repository records.** The direct
    `repos.ecosyste.ms` records for `jonschlinkert/is-odd`, `npm/inflight`
    and `stevemao/left-pad` ended in a refused redirect under the
    collector's same-host HTTPS-only rule, and two more repositories
    (`Marak/Faker.js`, `facebook/prop-types`) returned 404. Archived state
    is therefore 204 observed / 209 with 5 Unknown. The SSRF/redirect rule
    was kept rather than relaxed to complete the table, and a missing
    aggregator record is never a missing repository.
24. **DoH transport failures stayed Unknown.** 5 of the 78 packages with an
    eligible homepage domain had Unknown DNS resolution after the fixed
    Cloudflare DoH resolver connection closed without a response for at
    least one of the A/AAAA queries; 73 packages had addresses and UA024
    was 0. Incomplete answers were not converted into broken DNS, and
    address values were not stored.
25. **Aggregator staleness is real and was not thresholded away.**
    `design-v3.md` froze no staleness threshold for repository state.
    Observed `repos.ecosyste.ms` records were last synced 0.0-19.577 days
    before evaluation (median 3.7485; the 7 `archived_true` records
    0.848-15.821 days), the contributor proxy last synced 2026-11-27 to
    2026-12-15, and every present Scorecard (190/222) was dated
    2026-08-24. An aggregator `archived` boolean is dated aggregator
    state, not live GitHub state, and a repository can change after its
    last sync.
26. **Archived state added nothing over Scorecard here.** All 7
    `archived_true` packages had Scorecard present with Maintained = 0, so
    archived additional vs Scorecard is 0. Five archived findings were
    strict-nonflagged against the contributor proxy, but the both-baselines
    strict count (28) contains no archived finding. Measuring a scope and
    finding it redundant in this curated set is a result, not a win to
    reword.
27. **Workflows and CODEOWNERS are still `not_available`.** The documented
    `repos.ecosyste.ms` repository schema has no explicit field proving
    workflow or CODEOWNERS presence or absence, and metadata file lists
    are not absence proof. With zero `api.github.com` requests in v3, bulk
    release-workflow and CODEOWNERS state remains unmeasured.
28. **The v3 HTML report does not contain the supplements.**
    `report-v3-2026-12-15/report.html` is the registry/Scorecard/DoH
    snapshot report, so it shows repository state, domain expiry and TLS
    expiry as Not checked. Repository, RDAP, CT-context and contributor
    evidence lives in the separate supplement JSON files and
    `analysis-v3.json`. Screenshots of the report must not be presented as
    showing supplement coverage.
29. **Still no human ground truth.** V3 pre-registered PyPI ownership and
    recollected everything in scope from a fresh empty cache, but human
    validation is not done (agent checks = 0 human credit), precision is
    uncomputed, and the additional counts (59 Scorecard-present, 38
    contributor strict, 28 both strict) are unvalidated candidates.
    Registry and aggregator agreement catches extraction errors, not wrong
    registry data, compromised accounts, private succession or team
    access.

### What was not observed in v3

No critical RDAP domain among the 28 observed, no UA024 broken-DNS finding,
no yanked-latest finding in the snapshot rules output, no packages with
collection errors, and no `api.github.com` request at all. Served TLS,
bulk workflows/CODEOWNERS and live GitHub state were not checked, so their
absence from the findings is unmeasured scope, not a clean result.
