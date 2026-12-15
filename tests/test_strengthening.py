"""Oversize npm fallback and DoH-only DNS: offline, injected transports."""
import http.client
import unittest
from unittest.mock import patch

from _helpers import fake_client, npm_pkg, pypi_pkg, snap
from unforkable_audit.collectors import (fetch_domain_doh, fetch_npm,
                                         fetch_pypi, homepage_host, parse_doh,
                                         parse_npm_latest, parse_pypi)
from unforkable_audit.drill import run_drill
from unforkable_audit.graph import build_graph
from unforkable_audit.http_client import FetchError, HttpClient
from unforkable_audit.models import empty_package, evidence_state
from unforkable_audit.rules import evaluate

LATEST = {"name": "big", "version": "3.0.0", "description": "d",
          "homepage": "https://big.example.com",
          "repository": {"url": "git+https://github.com/alice/big.git"},
          # Frozen into the version: a former maintainer. Must never be
          # reported as current publish authority.
          "maintainers": [{"name": "former", "email": "f@example.com"}],
          "dist": {"attestations": {"url": "https://registry.npmjs.org/-/npm/v1/attestations/big@3.0.0"}}}
SEARCH = {"objects": [
    {"package": {"name": "big-other", "version": "3.0.0", "maintainers": []}},
    {"package": {"name": "big", "version": "3.0.0",
                 "date": "2026-11-01T00:00:00.000Z",
                 "maintainers": [{"username": "alice", "email": "a@example.com"},
                                 {"username": "alice"},
                                 {"username": "release-bot"}]}}]}


def oversize_client(routes):
    calls = []

    def transport(url, headers, timeout):
        calls.append((url, headers))
        if url.endswith("/big"):
            return 200, {}, b"x" * 5000
        for key, value in routes.items():
            if key in url:
                import json
                return value[0], {}, json.dumps(value[1]).encode()
        return 404, {}, b"{}"

    client = HttpClient(transport=transport, min_interval=0, max_bytes=2000)
    client.calls = calls
    return client


class TestNpmFallback(unittest.TestCase):
    def test_oversize_uses_latest_and_exact_search_match(self):
        client = oversize_client({"/latest": (200, LATEST), "/-/v1/search": (200, SEARCH)})
        pkg = fetch_npm(client, empty_package("npm", "big"))
        self.assertEqual([p["name"] for p in pkg["registry"]["publishers"]],
                         ["alice", "release-bot"])
        self.assertNotIn("former", str(pkg["registry"]["publishers"]))
        self.assertNotIn("example.com", str(pkg["registry"]["publishers"]))
        self.assertEqual(pkg["registry"]["latest_release_at"], "2026-11-01T00:00:00.000Z")
        self.assertEqual(pkg["registry"]["metadata_document"], "latest+search-fallback")
        self.assertIn("time history", pkg["registry"]["fallback"]["missing"])
        self.assertTrue(pkg["registry"]["fallback"]["version_maintainers_not_used"])
        self.assertEqual(evidence_state(pkg, "publish_authority"), "observed")
        note = pkg["evidence"][0]["note"]
        self.assertIn("search index", note); self.assertIn("can lag", note)
        self.assertEqual(len(pkg["sources"]), 2)

    def test_search_version_mismatch_leaves_authority_and_date_unknown(self):
        stale = {"objects": [{"package": {"name": "big", "version": "2.0.0",
                                          "date": "2020-01-01T00:00:00Z",
                                          "maintainers": [{"username": "alice"}]}}]}
        client = oversize_client({"/latest": (200, LATEST), "/-/v1/search": (200, stale)})
        pkg = fetch_npm(client, empty_package("npm", "big"))
        self.assertEqual(pkg["registry"]["publishers"], [])
        self.assertIsNone(pkg["registry"]["latest_release_at"])
        self.assertEqual(evidence_state(pkg, "publish_authority"), "unknown")
        self.assertEqual(evidence_state(pkg, "latest_release"), "unknown")
        # Version-document facts are still observed, and no UA001/UA017 can fire.
        self.assertEqual(pkg["registry"]["repository_url"],
                         "git+https://github.com/alice/big.git")
        ids = [f["rule_id"] for f in evaluate(snap(pkg))]
        self.assertNotIn("UA001", ids); self.assertNotIn("UA017", ids)

    def test_no_exact_search_record_is_unknown_not_guessed(self):
        client = oversize_client({"/latest": (200, LATEST),
                                  "/-/v1/search": (200, {"objects": []})})
        pkg = fetch_npm(client, empty_package("npm", "big"))
        self.assertEqual(evidence_state(pkg, "publish_authority"), "unknown")

    def test_rate_limit_never_falls_back(self):
        client = fake_client({"registry.npmjs.org": FetchError("rate limited", rate_limited=True)})
        with self.assertRaises(FetchError):
            fetch_npm(client, empty_package("npm", "big"))
        self.assertEqual(len(client.calls), 1)

    def test_latest_deprecated_and_no_attestation(self):
        reg = parse_npm_latest({**LATEST, "deprecated": "use other", "dist": {}})
        self.assertTrue(reg["deprecated"])
        self.assertEqual(reg["provenance"]["publishers"], [])
        self.assertIsNone(reg["created_at"]); self.assertIsNone(reg["modified_at"])

    def test_latest_schema_change(self):
        self.assertRaises(ValueError, parse_npm_latest, {"name": "big"})


def doh(status, answers=()):
    return {"Status": status, "Answer": list(answers)}


class TestDoh(unittest.TestCase):
    def test_addresses_counted_not_stored(self):
        out = parse_doh({"A": doh(0, [{"type": 5, "TTL": 60, "data": "cdn.example.net."},
                                      {"type": 1, "TTL": 60, "data": "203.0.113.7"}]),
                         "AAAA": doh(0)})
        self.assertTrue(out["resolves"]); self.assertEqual(out["address_counts"], {"A": 1})
        self.assertNotIn("203.0.113.7", str(out))
        self.assertEqual(out["cname_targets"], ["cdn.example.net"])

    def test_nxdomain_and_no_address_are_distinct(self):
        self.assertEqual(parse_doh({"A": doh(3), "AAAA": doh(3)})["resolution"], "nxdomain")
        self.assertEqual(parse_doh({"A": doh(0), "AAAA": doh(0)})["resolution"], "no_address")

    def test_servfail_or_missing_is_unknown_never_broken(self):
        for responses in ({"A": doh(2), "AAAA": doh(2)}, {"A": None, "AAAA": doh(3)},
                          {"A": doh(3), "AAAA": None}):
            out = parse_doh(responses)
            self.assertIsNone(out["resolves"], responses)

    def test_fetch_doh_only_calls_fixed_resolver(self):
        pkg = npm_pkg(); pkg["registry"]["homepage"] = "https://widget.example.com/docs"
        client = fake_client({"cloudflare-dns.com": (200, doh(0, [{"type": 1, "TTL": 30,
                                                                   "data": "203.0.113.7"}]))})
        fetch_domain_doh(client, pkg)
        self.assertTrue(all(u.startswith("https://cloudflare-dns.com/dns-query?")
                            for u, _h in client.calls))
        self.assertEqual(evidence_state(pkg, "dns_resolution"), "observed")
        self.assertEqual(evidence_state(pkg, "domain_expiry"), "not_checked")
        self.assertEqual(evidence_state(pkg, "tls_expiry"), "not_checked")
        self.assertIsNone(pkg["domain"]["tls"])

    def test_doh_nxdomain_finding_wording(self):
        pkg = npm_pkg(); pkg["registry"]["homepage"] = "https://gone.example.com"
        fetch_domain_doh(fake_client({"cloudflare-dns.com": (200, doh(3))}), pkg)
        findings = [f for f in evaluate(snap(pkg)) if f["rule_id"] == "UA024"]
        self.assertEqual(len(findings), 1)
        self.assertIn("NXDOMAIN", findings[0]["detail"])

    def test_shared_and_invalid_homepages_skipped(self):
        for home in ("https://alice.js.org/widget", "https://pythonhosted.org/widget",
                     "https://pypi.python.org/pypi/widget", "unknown",
                     "https://127.0.0.1/admin", "https://internal.local/x"):
            pkg = npm_pkg(); pkg["registry"]["homepage"] = home
            self.assertIsNone(homepage_host(pkg), home)

    def test_remote_disconnect_is_fetch_error_not_crash(self):
        class Opener:
            def open(self, req, timeout=None):
                raise http.client.RemoteDisconnected("closed without response")
        with patch("unforkable_audit.http_client.urllib.request.build_opener",
                   return_value=Opener()):
            with self.assertRaises(FetchError) as ctx:
                HttpClient(min_interval=0).get(
                    "https://cloudflare-dns.com/dns-query?name=example.com&type=A")
        self.assertFalse(ctx.exception.rate_limited)

    def test_doh_network_failure_is_unknown(self):
        pkg = npm_pkg(); pkg["registry"]["homepage"] = "https://widget.example.com"
        client = fake_client({"cloudflare-dns.com": FetchError("network error: closed")})
        fetch_domain_doh(client, pkg)
        self.assertEqual(evidence_state(pkg, "dns_resolution"), "unknown")
        self.assertIsNone(pkg["domain"]["dns"]["resolves"])
        self.assertIn("closed", pkg["domain"]["dns"]["query_errors"]["A"])

    def test_doh_rate_limit_is_unknown_and_stops(self):
        pkg = npm_pkg(); pkg["registry"]["homepage"] = "https://widget.example.com"
        client = fake_client({"cloudflare-dns.com": (429, {})})
        fetch_domain_doh(client, pkg)
        self.assertEqual(evidence_state(pkg, "dns_resolution"), "unknown")
        self.assertEqual(len(client.calls), 1)


def pypi_data(roles, organization=None):
    return {"info": {"name": "widget", "version": "1.0.0", "summary": "d",
                     "author": "Self Declared", "maintainer": "Also Declared",
                     "project_urls": {"Source": "https://github.com/alice/widget"}},
            "urls": [{"filename": "widget-1.0.0.tar.gz",
                      "upload_time_iso_8601": "2026-11-01T00:00:00Z", "yanked": False}],
            "ownership": {"roles": roles, "organization": organization}}


class TestPypiOwnership(unittest.TestCase):
    def test_direct_roles_parsed_credits_ignored_duplicates_upgraded(self):
        reg = parse_pypi(pypi_data([
            {"user": "alice", "role": "Maintainer"},
            {"user": "alice", "role": "Owner"},
            {"user": "bob", "role": "Maintainer"},
            {"user": "", "role": "Owner"}, {"user": "mallory", "role": "Admin"},
            "bad"]))
        self.assertEqual([(p["name"], p["role"]) for p in reg["publishers"]],
                         [("alice", "Owner"), ("bob", "Maintainer")])
        self.assertNotIn("Declared", str(reg["publishers"]))

    def test_fetch_non_org_observed_org_complete_authority_unknown(self):
        for org, state in ((None, "observed"), ("acme", "unknown")):
            client = fake_client({"/integrity/": (404, {}),
                                  "/pypi/widget/json": (200, pypi_data(
                                      [{"user": "alice", "role": "Owner"}], org))})
            pkg = fetch_pypi(client, empty_package("pypi", "widget"))
            self.assertEqual(evidence_state(pkg, "publish_authority"), state)
            self.assertEqual(pkg["registry"]["publishers"][0]["role"], "Owner")

    def _pkg(self, publishers, organization=None):
        pkg = pypi_pkg()
        pkg["registry"]["publishers"] = [
            {"name": n, "role": r, "bot_like": "bot" in n} for n, r in publishers]
        pkg["registry"]["registry_organization"] = organization
        pkg["registry"]["ownership_present"] = True
        return pkg

    def test_single_non_org_and_single_owner_rules(self):
        ids = [f["rule_id"] for f in evaluate(snap(self._pkg([("alice", "Owner")])))]
        self.assertIn("UA001", ids); self.assertNotIn("UA004", ids)
        ids = [f["rule_id"] for f in evaluate(snap(self._pkg(
            [("alice", "Owner"), ("bob", "Maintainer"), ("carol", "Maintainer")])))]
        self.assertIn("UA026", ids); self.assertNotIn("UA001", ids)

    def test_organization_direct_count_never_becomes_single_account(self):
        for publishers in ([], [("alice", "Owner")]):
            findings = evaluate(snap(self._pkg(publishers, "acme")))
            ids = [f["rule_id"] for f in findings]
            self.assertIn("UA004", ids); self.assertNotIn("UA001", ids)
            self.assertIn("lower bound", next(f["detail"] for f in findings
                                              if f["rule_id"] == "UA004"))

    def test_no_owner_is_unknown_administration(self):
        ids = [f["rule_id"] for f in evaluate(snap(self._pkg([("alice", "Maintainer")])))]
        self.assertIn("UA001", ids); self.assertIn("UA004", ids)

    def test_graph_and_drill_keep_org_access_unknown(self):
        pkg = self._pkg([("alice", "Owner")], "acme")
        self.assertIn("org:pypi:acme", {n["id"] for n in build_graph([pkg])["nodes"]})
        result = run_drill(snap(pkg), ["account:pypi:alice"])["results"][0]
        self.assertEqual(result["components"]["publish"]["status"], "unknown")

    def test_drill_domain_nxdomain_not_remains(self):
        pkg = npm_pkg(domain={"hostname": "gone.example.com", "registrable": "example.com",
                              "dns": {"resolves": False, "resolution": "nxdomain"},
                              "rdap": None, "tls": None})
        result = run_drill(snap(pkg), ["account:npm:nobody"])["results"][0]
        self.assertEqual(result["components"]["domain"]["status"], "breaks")


if __name__ == "__main__":
    unittest.main()
