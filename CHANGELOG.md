# Changelog

## 0.2.0 — 2026-12-24
- Inputs keep exact versions: lockfile copies (including nested
  multi-version installs), `==`/`===` requirements pins, and versioned
  specs (`npm:name@1.2.3`, `pypi:name==1.2.3`) are recorded as
  `requested_versions` in the snapshot, evidence and HTML report.
- New rule UA028 (low): installed version(s) differ from the audited
  registry latest, so latest-based findings (UA005/UA006/UA017/UA018/
  UA025) may not describe the installed copy. Measured motivation:
  58.8% of sampled locked entries in 10 real public lockfiles were not
  latest; 11.3% of distinct packages were multi-version
  (docs/version-blindness.json).
- Old snapshots without `requested_versions` still validate and replay.

## 0.1.0 — 2026-12-16
- First public release. Proof gate NOT YET (see README/benchmark).
