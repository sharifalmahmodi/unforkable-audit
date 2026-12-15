# Validation addendum — 2026-12-16 (post-hoc, transparent)

The frozen v3 gate in `design-v3.md` remains **NOT YET**. Nothing below
relabels agent work as human validation: the blank cells in the two human
CSVs are still blank, and agent checks carry **zero human credit**.

## Human validation actually done (Sharif, 15–16 Dec 2026)

- Critical census: **71 of 78 checked, all 71 `true`, 0 false** — all 62
  UA001 and all 9 UA018. Coverage 91.0%. Precision on the checked subset
  is 71/71 = 100% (Wilson 95% interval 94.9–100%), but the frozen design
  required the full census, and the 7 `archived_true` items were not
  human-checked (the field could not be found on his phone), so frozen-gate
  human precision is **not yet established**.
- Source caveat, recorded per row in the CSV: PyPI items via PyPI pages;
  npm items via secondary Snyk/Socket pages because npm and registry JSON
  would not open on his phone.
- False-negative sample: publisher + deprecated/Yanked checks `ok` for 36
  of 60 packages; no missed critical finding in those checks.
- Additional category: all **28 strict both-baselines candidates**
  (UA001 21, UA018 7; Scorecard present and additional-candidate, and the
  contributor proxy present and not concentrated) are among the 71
  human-checked `true` items. With the secondary-source caveat above, at
  least one manually validated additional category over both baselines is
  established. Archived added 0 vs Scorecard, as before.

## Agent validation, separate (2026-12-15T22:04–22:06Z)

Independent re-parse script `agent_validation_2026_12_16.py`, output
`agent-validation-2026-12-16.json`; public APIs only, no login, contact or
package download, throttled, hard stop per host on 429/403, zero
`api.github.com` requests, and the two RDAP hosts that returned 403 in the
original round were never re-queried. 100 requests total; no host stopped.

- 7 critical `archived_true`: **7/7 still `archived=true`** in direct
  repos.ecosyste.ms records (aggregator, not live GitHub).
- 24 remaining npm sample packages: **24/24 ok** (more than one listed
  maintainer account, latest not deprecated).
- 60 sample archived checks: **59 `archived=false`, 1 n-a** (no repository
  listed). No missed archived finding observed.
- 20 sample RDAP: **8 observed and >30 days to expiry, 12 Unknown**
  (7 on a previously-403 registry host, not re-queried; 5 with no HTTPS
  IANA bootstrap base). The sample is therefore not fully cleared for
  domain expiry.

## Code fix

Bare RDAP 403s (no rate-limit markers) previously did not stop the host.
The HTTP client now supports `stop_host_on_403`, the RDAP collector and the
benchmark supplement collector use it for RDAP hosts, and a regression test
proves the second domain is never requested. Suite: **239 tests OK**;
v3 offline replay byte-identical to the delivered report; locally built
wheel installed with `--no-index` into a clean venv and smoke-tested.

## Narrowed claimed scope for release

The benchmark measured registry publish authority, deprecation, aggregator
archived state, DoH, Scorecard/contributor baselines, and RDAP where a
registry answered (28/72). It did **not** measure bulk workflows/CODEOWNERS
or served TLS, and no benchmark claim is made for them; those remain
opt-in tool features (GitHub API / `--domains`) tested offline, not
benchmark-validated. CT context is not TLS evidence.

## Seven frozen-gate items

1. >=200 collected, dated hashes — **pass** (222/222).
2. Human precision >=95% — **not yet** (71/71 checked true; census 71/78).
3. >=1 manually validated additional category — **pass with caveat**
   (28 strict candidates human-true; npm via secondary pages).
4. Unknown rates published — **pass**.
5. Byte-identical offline replay — **pass** (re-verified 2026-12-16).
6. Failure cases — **pass**.
7. Every claimed scope measured — **not yet under the original scope**;
   satisfied only for the narrowed release scope above, which is a
   post-hoc amendment, not the frozen gate.

## Publication / dual-use decision

Do not publish `.unforkable-cache/` (raw registry bodies may contain
maintainer emails), the per-package snapshot/analysis/supplement JSON, the
human/agent validation detail files, or `packages.txt` as a ready-made
single-publisher target list. The clean release bundle contains code,
tests, aggregate benchmark documents and screenshots only. The cost is
stated plainly: outsiders can rerun the tool on their own lockfiles and
read aggregate numbers and hashes, but cannot replay the exact v3 snapshot
from the public bundle.

Name check 2026-12-16 (public GETs only): `github.com/sharifalmahmodi/unforkable-audit`
404 and PyPI `unforkable-audit` JSON 404 — no existing repo/package found;
this does not reserve the name or prove trademark availability.
