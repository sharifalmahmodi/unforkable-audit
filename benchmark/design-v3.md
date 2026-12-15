# Unforkable Audit v3 — fresh pre-registered proof design

Frozen: 2026-12-15T15:48:31Z UTC, before any v3 bulk collection. Input unchanged
`benchmark/packages.txt` (222 curated stratified packages; not prevalence).
No upload, contact or marketing in this round.

## Hard limits
- Zero api.github.com requests (unauthenticated scope rate-limited 2026-12-15); no token/account, no circumvention, no endpoint chosen to trigger a third party to sync GitHub on our behalf.
- Public fixed/official endpoints only; single process per host, >=1.0 s/host (>=2 s RDAP/crt.sh), descriptive UA, cache, hard stop that host on 429 or rate-limit 403, no retry loops.
- SSRF: never locally resolve or connect to user-influenced homepage hosts. RDAP hosts only HTTPS hosts taken verbatim from IANA bootstrap for the TLD; redirects refused unless same host. CT only crt.sh fixed host. No served-TLS connection in this network.
- No emails, tokens, DNS address values, tarballs/wheels stored.

## Fresh collection
Fresh empty cache; tool audit on all 222 with --no-github --scorecard --contributors --domains-doh (if contributors flag would call GitHub, omit it and record why). PyPI ownership pre-registered: ownership.roles/organization only; org complete authority Unknown; non-org single direct account is UA001, exactly two UA002, one Owner among several UA026. Accounts are not humans. Oversize npm fallback as already implemented. Snapshot labelled fresh only for fields actually recollected in this run; supplements dated separately.

## Critical Observed gate types (frozen)
1. UA001 npm one listed maintainer account OR PyPI non-org one direct publish-capable account.
2. UA018 deprecated latest / UA025 all latest PyPI files yanked.
3. Repository archived=true only if explicit boolean in repos.ecosyste.ms direct repository record (not lookup/sync endpoint), with last_synced_at recorded; stale/missing = Unknown/Not checked, never false. Workflows/CODEOWNERS counted only if a genuinely documented public field explicitly proves presence/absence; metadata file lists are not absence proof.
4. RDAP domain expired or expiring <=30 days from IANA-bootstrap registry RDAP expiration event, eligible registrable domains from fresh homepage rules. No bootstrap/no expiry = Unknown.
CT (crt.sh) is context only, NEVER gate TLS: latest CT not_after for exact host/wildcard does not prove certificate currently served, revocation, SNI or HTTPS health. Served TLS remains Not checked.

## Baselines / additional
Scorecard via deps.dev and contributor proxy as in v2 definitions if freshly available without GitHub; missing never a win. Additional = manually validated critical fact absent/equivalent-not-flagged per v2 strict definitions; archived additional only if Scorecard missing/inconclusive or Maintained>0, reported separately.

## Validation
Human census of all v3 critical Observed findings (if >150, all non-UA001 + seed-random 100 UA001, seed 20261215) plus stratified 60 false-negative sample (seed 20261215) prepared for Sharif. Agent checks = 0 human credit. Precision true/(true+false), Wilson 95%, changed/unverifiable listed; unverifiable >10% => NOT YET.

## Gate
PASS only if >=200 collected, human precision >=95%, >=1 additional category over both baselines, unknowns published, byte-identical offline replay, failure cases, and every claimed scope measured. Missing human validation, bulk workflows/CODEOWNERS, or served TLS if claimed => NOT YET. No first/only/millions/decades/guaranteed-success claim.
