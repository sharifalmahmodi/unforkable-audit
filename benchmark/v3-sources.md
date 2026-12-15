# V3 alternative sources — endpoint investigation

Preparation only, 2026-12-15. `collect_v3_supplements.py` is written and
dry-run tested; **no bulk collection was run**. One shape probe per source is
recorded in `v3-probes.json` (probe cache in `/tmp`, so the fresh
`.unforkable-cache/v3-supplements/` is untouched; subjects were
`ecosyste-ms/repos` and `example.org`, no benchmark repository or homepage).
Zero `api.github.com`, no token/account/contact/upload, no ecosyste.ms lookup
endpoint, no homepage host resolved or connected to.

## 1. repos.ecosyste.ms — direct record only

- Documented: OpenAPI at https://repos.ecosyste.ms/docs/api/v1/openapi.yaml,
  `GET /hosts/{hostName}/repositories/{repositoryName}`
  (`getHostRepository`), repository name URL-encoded (`%2F`). Repository
  schema documents `archived` and `fork` as booleans, plus `status`,
  `default_branch`, `pushed_at`, `last_synced_at`, `full_name`, `owner`,
  `previous_names`, and `metadata` **only as an object** (subfields
  undocumented).
- **Lookup is excluded.** `GET /repositories/lookup` is the on-demand
  discovery/sync route (secondary descriptions of the service say it enqueues
  a sync when the record is missing or stale); the OpenAPI itself documents no
  side effects either way. The direct record is the documented read, so it is
  the one used — with the residual honesty note that a client cannot prove a
  server never refreshes anything in the background.
- **Workflows/CODEOWNERS: `not_available`.** Neither word appears in the
  OpenAPI. The probe's undocumented `metadata.files` did contain a
  `codeowners: null` key; per design-v3 that is not a documented explicit
  field and a metadata file list is not absence proof, so it is stored
  verbatim as metadata and never converted into a CODEOWNERS/workflows fact.
- Probe (1 request): HTTP 200, explicit `archived: false`, `fork: false`,
  `status: null`, `default_branch: main`,
  `last_synced_at: 2026-12-13T09:56:33.023Z` (2.247 days old at probe time),
  `metadata.files` a string/null map.
- Rules in code: archived counts only as an explicit JSON boolean with a
  parseable `last_synced_at` and a case-insensitive identity match; 404,
  mismatch, missing boolean or missing sync time is Unknown, never `false`
  and never a missing repository. **No staleness threshold was frozen in
  design-v3.md, so none is invented**: `last_synced_age_days` is reported and
  the analysis must state any threshold it applies.

## 2. RDAP — IANA bootstrap, registry query unprobed

- Documented: RFC 9224 bootstrap (`https://data.iana.org/rdap/dns.json`),
  RFC 9082 `GET {base}domain/{domain}`, RFC 9083 domain object
  (`events[].eventAction = "expiration"`, `status`, `ldhName`).
- Probe (1 request, the bootstrap file only — one probe per source, so **no
  registry domain query was made**): HTTP 200, version 1.0, publication
  `2026-12-02T20:00:03Z`, 1,203 entries with an HTTPS base, no multi-label
  entries. Examples verbatim: `com` -> `https://rdap.verisign.com/com/v1/`,
  `dev` -> `https://pubapi.registry.google/rdap/`, `org` ->
  `https://rdap.publicinterestregistry.org/rdap/`, `io` -> **none**.
- Planning check (local, v2 inputs against the probed bootstrap, no domain
  queried): 56/68 v2 registrable domains have an HTTPS base; `io` (10),
  `rs` (1) and `sh` (1) have none and will be Unknown by design.
- Rules in code: bootstrap read once per run; longest matching entry; first
  HTTPS base IANA lists, host verbatim; same-host HTTPS redirects only, so a
  registry -> registrar cross-host redirect is refused and stays Unknown;
  >=2.0 s/host; entities/contacts dropped before caching; no base, refused
  redirect, non-200, `ldhName` mismatch or no expiration event is Unknown.
  Unmeasured until the bulk run: registry reachability from this network
  (the fake-IP resolver that blocked the product SSRF guard in v2 is not
  bypassed — RDAP hosts are official bootstrap hosts, homepage hosts are
  never resolved), redirect behaviour and ccTLD gaps.

## 3. crt.sh — CT context only, probe failed

- The JSON mode (`https://crt.sh/?q={exact host}&output=json&deduplicate=Y`)
  is a long-standing public UI output, **not a formally documented API**;
  fields used (`id`, `issuer_name`, `name_value`, `common_name`,
  `not_before`, `not_after`, `entry_timestamp`) are parsed defensively.
- Probe (1 request, `example.org`): **HTTP 502**, 150 bytes, recorded
  Unknown, not retried. crt.sh is known to answer 200 or 502 depending on
  load, so the part stays in the script exactly as tasked — failures are
  Unknown — but the bulk run may well return many Unknowns, and that must be
  published, not retried around.
- Rules in code: exact hostname only (no `%` search), answer re-filtered so a
  certificate counts only if the exact host is among its names; wildcard-only
  certificates are therefore **not** collected and an empty result says
  nothing about TLS; 10 MB cap (oversize = Unknown, never truncated);
  >=2.0 s/host; latest/current `not_after` summary; serial numbers dropped.
  Every row carries `served_tls: not_checked`.

## 4. commits.ecosyste.ms — v2 contributor proxy, fresh

- Documented: OpenAPI at https://commits.ecosyste.ms/docs/api/v1/openapi.yaml,
  same direct `GET /hosts/{hostName}/repositories/{repoName}`; lookup again
  excluded. Schema documents totals, bot totals, `dds`, past-year variants,
  `last_synced_at`, `status` (null, or `too_large`/`not_found`/`invalid`).
- V2 definitions reused verbatim: the `collect_supplement.py` normalizer
  (counts only, no names/logins/emails) and the `analyse_v2.py` proxy
  (present = 200, commits >0, committers >0, DDS non-null, counts;
  concentrated = top-1 share >=0.50 OR committers <=2, bots included).
- Probe (1 request): HTTP 200, 2,008 commits / 9 committers, DDS 0.248,
  present and concentrated (top-1 0.752), synced 2026-12-14.

## Script

Standard library only; pure parsers (`parse_*`, `classify_rdap`,
`summarize_ct`, `contributor_proxy`, `repository_state`) take plain data and
an explicit evaluation time and passed offline tests (explicit-boolean rule,
metadata-CODEOWNERS non-use, identity mismatch, v2 proxy, bootstrap
HTTPS-only/longest-suffix, RDAP entity stripping and expiry classes, CT
exact-only, client host guards). Inputs come only from the fresh snapshot's
`repo.full_name` and `domain.hostname`/`domain.registrable`; invalid values
are listed, never queried or repaired. Single process, >=1.0 s/host
ecosyste.ms and >=2.0 s/host RDAP/crt.sh, no retries, hard stop per host on
429 or rate-limit 403, size caps, normalized-only cache under
`.unforkable-cache/v3-supplements/` (gitignored), per-file request accounting
(requests, cache hits, redirects, statuses, stopped hosts), raw-body SHA-256
per row, snapshot SHA-256 per file, sorted deterministic JSON.

```
python3 benchmark/collect_v3_supplements.py SNAPSHOT.json --dry-run
python3 benchmark/collect_v3_supplements.py SNAPSHOT.json [--sources repositories,rdap,ct,contributors] [--now ISO8601]
```

Outputs: `benchmark/repositories-v3.json`, `rdap-v3.json`,
`ct-context-v3.json`, `contributor-baseline-v3.json`. A dry run makes no
request and writes nothing (RDAP domain URLs are unknowable until the real
run reads the bootstrap); on the v2 snapshot it reproduced the known
209 repositories / 70 exact hosts / 68 registrable domains, no invalid values.

## What this will and will not prove

Will, if the bulk run succeeds: a dated aggregator archived boolean (or
Unknown) per listed repository; a registry RDAP expiration event (or Unknown)
for bootstrap-covered domains, classified expired / <=30 days / not; CT
context where crt.sh answers; a fresh v2-definition contributor proxy.

Will not: live GitHub state, workflows, CODEOWNERS, branch protection or
contributors from GitHub; that a 404 repository or domain does not exist;
renewal intent, grace periods or domain ownership; the TLS certificate
currently served, revocation, SNI or HTTPS health; humans, knowledge, review
or publish rights behind commit counts; or anything about the 12/68 v2-style
domains with no bootstrap RDAP. Bulk workflows/CODEOWNERS and served TLS
therefore remain unmeasured scope for the v3 gate, exactly as design-v3 says.
