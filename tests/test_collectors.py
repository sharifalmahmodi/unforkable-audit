import unittest

from _helpers import fake_client, npm_pkg
from unforkable_audit.collectors import (fetch_domain, fetch_github, fetch_npm,
                                         fetch_pypi, fetch_scorecard, homepage_host,
                                         is_bot_like, parse_contributors, parse_deps_dev,
                                         parse_github_repo, parse_npm, parse_provenance,
                                         parse_pypi, parse_rdap, registrable_domain)
from unforkable_audit.http_client import FetchError
from unforkable_audit.models import empty_package, evidence_state

NPM = {"name": "widget", "dist-tags": {"latest": "2.0.0"},
       "maintainers": [{"name": "alice", "email": "a@example.com"}, {"name": "alice"}],
       "repository": {"type": "git", "url": "git+https://github.com/alice/widget.git"},
       "homepage": "https://widget.example.com",
       "time": {"created": "2020-01-01T00:00:00Z", "2.0.0": "2026-11-01T00:00:00Z"},
       "versions": {"2.0.0": {"deprecated": "use widget2", "dist": {}}}}
PYPI = {"info": {"name": "widget", "version": "1.0", "summary": "s",
                 "project_urls": {"Source": "https://github.com/alice/widget",
                                  "Homepage": "https://widget.example.com"}},
        "urls": [{"filename": "widget-1.0.tar.gz", "upload_time_iso_8601": "2026-11-01T00:00:00Z"}]}
REPO = {"full_name": "alice/widget", "owner": {"login": "alice", "type": "User"},
        "archived": False, "pushed_at": "2026-11-02T00:00:00Z", "default_branch": "main"}


class TestParsing(unittest.TestCase):
    def test_npm_publishers_deduped_emails_dropped(self):
        reg = parse_npm(NPM)
        self.assertEqual(reg["publishers"], [{"name": "alice", "bot_like": False}])
        self.assertNotIn("example.com", str(reg["publishers"]))
    def test_npm_deprecated_and_time(self):
        reg = parse_npm(NPM)
        self.assertTrue(reg["deprecated"]); self.assertEqual(reg["latest_release_at"], "2026-11-01T00:00:00Z")
    def test_npm_attestation(self):
        data = {**NPM, "versions": {"2.0.0": {"dist": {"attestations": {"url": "https://x.example/a"}}}}}
        self.assertTrue(parse_npm(data)["provenance"]["publishers"])
    def test_npm_schema_change(self): self.assertRaises(ValueError, parse_npm, {"oops": 1})
    def test_pypi_repo_and_files(self):
        reg = parse_pypi(PYPI)
        self.assertEqual(reg["repository_url"], "https://github.com/alice/widget")
        self.assertEqual(reg["latest_files"], ["widget-1.0.tar.gz"]); self.assertEqual(reg["publishers"], [])
    def test_pypi_schema_change(self): self.assertRaises(ValueError, parse_pypi, {})
    def test_provenance_pep740(self):
        data = {"version": 1, "attestation_bundles": [{"publisher": {
            "kind": "GitHub", "claims": {"repository": "alice/widget", "workflow": "release.yml"}}}]}
        self.assertEqual(parse_provenance(data)["publishers"][0]["workflow"], "release.yml")
    def test_provenance_live_shape_flattened_claims(self):
        # Shape returned by pypi.org/integrity on 2026-12-15.
        data = {"version": 1, "attestation_bundles": [{"attestations": [], "publisher": {
            "environment": "publish", "kind": "GitHub",
            "repository": "alice/widget", "workflow": "publish.yml"}}]}
        pub = parse_provenance(data)["publishers"][0]
        self.assertEqual((pub["repository"], pub["workflow"], pub["environment"]),
                         ("alice/widget", "publish.yml", "publish"))
    def test_provenance_empty(self): self.assertIsNone(parse_provenance({"attestation_bundles": []}))
    def test_bot_names_conservative(self):
        for n in ("dependabot[bot]", "release-bot", "github-actions", "ci-bot"):
            self.assertTrue(is_bot_like(n), n)
        for n in ("robotics", "abbott", "alice", "botanist"):
            self.assertFalse(is_bot_like(n), n)
    def test_github_url_forms(self):
        for url in ("git+https://github.com/a/b.git", "git@github.com:a/b.git",
                    "https://github.com/a/b", "github:a/b", "a/b", "ssh://git@github.com/a/b.git"):
            self.assertEqual(parse_github_repo(url), ("a", "b"), url)
    def test_github_url_rejects_others(self):
        for url in ("https://gitlab.com/a/b", "", None, "https://example.com/a/b"):
            self.assertIsNone(parse_github_repo(url), url)
    def test_deps_dev(self):
        card = parse_deps_dev({"scorecard": {"overallScore": 7.1, "date": "2026-12-01",
                              "checks": [{"name": "Maintained", "score": 10}]}})
        self.assertEqual(card["checks"]["Maintained"], 10)
    def test_deps_dev_missing(self): self.assertIsNone(parse_deps_dev({}))
    def test_rdap(self):
        self.assertEqual(parse_rdap({"events": [{"eventAction": "expiration",
                              "eventDate": "2027-01-01T00:00:00Z"}]})["expires_at"],
                         "2027-01-01T00:00:00Z")
    def test_contributors_top1_excludes_bots_for_human_share(self):
        data = [{"login": "alice", "contributions": 80, "type": "User"},
                {"login": "bob", "contributions": 20, "type": "User"},
                {"login": "dependabot[bot]", "contributions": 100, "type": "Bot"}]
        out = parse_contributors(data)
        self.assertEqual(out["top1_human_share"], 0.8); self.assertEqual(out["top1_share"], 0.5)
    def test_registrable(self):
        self.assertEqual(registrable_domain("docs.widget.example.com"), "example.com")
        self.assertEqual(registrable_domain("docs.widget.co.uk"), "widget.co.uk")
    def test_homepage_skips_shared_hosts(self):
        pkg = npm_pkg(); pkg["registry"]["homepage"] = "https://alice.github.io/widget"
        self.assertIsNone(homepage_host(pkg))
        pkg["registry"]["homepage"] = "https://widget.example.com/docs"
        self.assertEqual(homepage_host(pkg), "widget.example.com")


class TestFetching(unittest.TestCase):
    def test_npm_fetch_provenance_record(self):
        pkg = fetch_npm(fake_client({"registry.npmjs.org": (200, NPM)}), empty_package("npm", "widget"))
        self.assertEqual(evidence_state(pkg, "publish_authority"), "observed")
        self.assertEqual(len(pkg["sources"][0]["sha256"]), 64)
        self.assertNotIn("body", pkg["sources"][0])
    def test_npm_404_is_unknown(self):
        pkg = fetch_npm(fake_client({}), empty_package("npm", "nope"))
        self.assertEqual(evidence_state(pkg, "publish_authority"), "unknown")
    def test_pypi_owners_unknown_and_no_attestation(self):
        pkg = fetch_pypi(fake_client({"pypi.org/pypi/": (200, PYPI)}), empty_package("pypi", "widget"))
        self.assertEqual(evidence_state(pkg, "publish_authority"), "unknown")
        self.assertEqual(evidence_state(pkg, "provenance"), "observed")
        self.assertEqual(pkg["registry"]["provenance"]["publishers"], [])
    def test_pypi_attested(self):
        prov = {"attestation_bundles": [{"publisher": {"kind": "GitHub", "claims": {
            "repository": "alice/widget", "workflow": "release.yml"}}}]}
        pkg = fetch_pypi(fake_client({"integrity": (200, prov), "pypi.org/pypi/": (200, PYPI)}),
                         empty_package("pypi", "widget"))
        self.assertEqual(pkg["registry"]["provenance"]["publishers"][0]["kind"], "GitHub")
    def test_pypi_integrity_500_is_unknown(self):
        pkg = fetch_pypi(fake_client({"integrity": (500, {}), "pypi.org/pypi/": (200, PYPI)}),
                         empty_package("pypi", "widget"))
        self.assertEqual(evidence_state(pkg, "provenance"), "unknown")
    def test_github_full(self):
        client = fake_client({"actions/workflows": (200, {"workflows": [
            {"name": "CI", "path": ".github/workflows/ci.yml", "state": "active"}]}),
            "CODEOWNERS": (200, {"name": "CODEOWNERS"}), "api.github.com": (200, REPO)})
        pkg = fetch_github(client, npm_pkg())
        self.assertEqual(pkg["repo"]["workflows"][0]["path"], ".github/workflows/ci.yml")
        self.assertTrue(pkg["repo"]["codeowners"])
    def test_github_rate_limit_is_unknown_never_healthy(self):
        pkg = npm_pkg(repo=False)
        fetch_github(fake_client({"api.github.com": (403, {}, {"x-ratelimit-remaining": "0"})}), pkg)
        self.assertEqual(evidence_state(pkg, "repository"), "unknown"); self.assertTrue(pkg["errors"])
    def test_github_timeout_is_unknown(self):
        pkg = npm_pkg(repo=False)
        fetch_github(fake_client({"api.github.com": FetchError("timeout", timeout=True)}), pkg)
        self.assertEqual(evidence_state(pkg, "workflows"), "unknown")
    def test_github_404_missing(self):
        pkg = npm_pkg(repo=False); fetch_github(fake_client({}), pkg)
        self.assertTrue(pkg["repo"]["missing"])
    def test_github_token_sent_but_never_recorded(self):
        client = fake_client({"api.github.com": (200, REPO)})
        pkg = fetch_github(client, npm_pkg(), token="SECRETTOKEN", codeowners=False)
        self.assertIn("SECRETTOKEN", str(client.calls))
        self.assertNotIn("SECRETTOKEN", str(pkg))
    def test_no_repo_url(self):
        pkg = npm_pkg(repo=False, repo_url=None); fetch_github(fake_client({}), pkg)
        self.assertEqual(evidence_state(pkg, "workflows"), "not_checked")
    def test_non_github_repo(self):
        pkg = npm_pkg(repo=False, repo_url="https://gitlab.com/a/b"); fetch_github(fake_client({}), pkg)
        self.assertEqual(evidence_state(pkg, "repository"), "unknown")
    def test_codeowners_404_is_unknown_not_absent(self):
        client = fake_client({"CODEOWNERS": (404, {}), "actions/workflows": (200, {"workflows": []}),
                              "api.github.com": (200, REPO)})
        pkg = fetch_github(client, npm_pkg())
        self.assertEqual(evidence_state(pkg, "codeowners"), "unknown")
    def test_contributors_optional(self):
        client = fake_client({"contributors": (200, [{"login": "a", "contributions": 3}]),
                              "actions/workflows": (200, {"workflows": []}),
                              "api.github.com": (200, REPO)})
        pkg = fetch_github(client, npm_pkg(), codeowners=False, contributors=True)
        self.assertEqual(pkg["baselines"]["contributors"]["top1_human_share"], 1.0)
    def test_scorecard_fetch(self):
        client = fake_client({"api.deps.dev": (200, {"scorecard": {"overallScore": 8.0, "checks": []}})})
        pkg = fetch_scorecard(client, npm_pkg())
        self.assertEqual(pkg["baselines"]["scorecard"]["overall_score"], 8.0)
        self.assertIn("github.com%2Falice%2Fwidget", client.calls[0][0])
    def test_domain_checks_injected(self):
        pkg = npm_pkg(); pkg["registry"]["homepage"] = "https://widget.example.com"
        client = fake_client({"rdap.org": (200, {"events": [
            {"eventAction": "expiration", "eventDate": "2027-01-20T00:00:00Z"}]})})
        fetch_domain(client, pkg, dns_fn=lambda h: {"resolves": True, "address_count": 1},
                     tls_fn=lambda h: {"expires_at": "2027-01-01T00:00:00Z", "issuer": "CA"})
        self.assertEqual(pkg["domain"]["registrable"], "example.com")
        self.assertEqual(evidence_state(pkg, "tls_expiry"), "observed")
    def test_domain_failure_is_unknown(self):
        pkg = npm_pkg(); pkg["registry"]["homepage"] = "https://widget.example.com"
        def boom(h): raise OSError("nope")
        fetch_domain(fake_client({}), pkg, dns_fn=boom, tls_fn=boom)
        self.assertEqual(evidence_state(pkg, "tls_expiry"), "unknown")
        self.assertFalse(pkg["domain"]["dns"]["resolves"])


if __name__ == "__main__":
    unittest.main()
