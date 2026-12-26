# Changelog

## 0.3.0 — 2026-12-26
- Lockfile coverage: `--uv-lock`, `--poetry-lock`, `--yarn-lock`
  (v1 and Berry) and `--pnpm-lock` join `--package-lock` and
  `--requirements`, carrying locked versions into `requested_versions`
  (UA028) like package-lock already did. Non-registry entries
  (editable/virtual/git/directory/workspace/link) are skipped, never
  fetched. GitHub Action inputs `uv-lock`/`poetry-lock`/`yarn-lock`/
  `pnpm-lock` added.
- Measured motivation (docs/lockfile-coverage.json): on five real
  public lockfiles (ruff uv.lock, poetry poetry.lock, react yarn.lock
  v1, berry yarn.lock, astro pnpm-lock.yaml) 0.2.0 recovered zero
  (name, version) pairs through any existing route and invented
  20-90 garbage package names per file via the requirements route;
  0.3.0 recovers 81/81, 77/77, 2048/2048, 1867/1867 and 2220/2220
  ground-truth pairs respectively.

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
