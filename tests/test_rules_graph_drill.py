import unittest

from _helpers import npm_pkg, pypi_pkg, rule_ids, snap
from unforkable_audit.drill import run_drill
from unforkable_audit.graph import build_graph
from unforkable_audit.models import add_evidence, unknown_rates
from unforkable_audit.rules import RULES, evaluate, explain

DOMAIN = {"hostname": "widget.example.com", "registrable": "example.com",
          "rdap": {"expires_at": "2027-01-20T00:00:00Z"}, "dns": {"resolves": True},
          "tls": {"expires_at": "2026-12-25T00:00:00Z"}}


def ids(pkg): return rule_ids(evaluate(snap(pkg)))


class TestRules(unittest.TestCase):
    def test_single_publisher(self): self.assertIn("UA001", ids(npm_pkg()))
    def test_two_publishers(self):
        got = ids(npm_pkg(publishers=("a", "b"))); self.assertIn("UA002", got); self.assertNotIn("UA001", got)
    def test_many_publishers_no_finding(self):
        got = ids(npm_pkg(publishers=("a", "b", "c")))
        self.assertNotIn("UA001", got); self.assertNotIn("UA002", got)
    def test_bot_sole_is_inferred(self):
        f = [x for x in evaluate(snap(npm_pkg(publishers=("release-bot",)))) if x["rule_id"] == "UA003"]
        self.assertEqual(f[0]["state"], "inferred")
    def test_pypi_unknown_authority(self):
        f = [x for x in evaluate(snap(pypi_pkg())) if x["rule_id"] == "UA004"]
        self.assertEqual(f[0]["state"], "unknown")
    def test_no_provenance(self): self.assertIn("UA005", ids(pypi_pkg()))
    def test_attested(self):
        got = ids(pypi_pkg(attested=True)); self.assertIn("UA006", got); self.assertNotIn("UA013", got)
    def test_archived(self): self.assertIn("UA007", ids(npm_pkg(archived=True)))
    def test_no_repo(self): self.assertIn("UA008", ids(npm_pkg(repo=False, repo_url=None)))
    def test_user_vs_org(self):
        self.assertIn("UA010", ids(npm_pkg()))
        self.assertIn("UA011", ids(npm_pkg(owner_type="Organization")))
    def test_no_workflows(self): self.assertIn("UA012", ids(npm_pkg(workflows=())))
    def test_workflow_release_unknown(self): self.assertIn("UA013", ids(npm_pkg()))
    def test_workflows_unchecked_no_claim(self):
        got = ids(npm_pkg(workflows=None)); self.assertNotIn("UA012", got); self.assertNotIn("UA013", got)
    def test_domain_and_tls_expiring(self):
        got = ids(npm_pkg(domain=dict(DOMAIN))); self.assertIn("UA014", got); self.assertIn("UA015", got)
    def test_domain_expired(self):
        d = {**DOMAIN, "rdap": {"expires_at": "2026-01-01T00:00:00Z"}}
        self.assertIn("UA022", ids(npm_pkg(domain=d)))
    def test_tls_expired(self):
        d = {**DOMAIN, "tls": {"expires_at": "2026-01-01T00:00:00Z"}}
        self.assertIn("UA016", ids(npm_pkg(domain=d)))
    def test_dns_broken(self):
        self.assertIn("UA024", ids(npm_pkg(domain={**DOMAIN, "dns": {"resolves": False}})))
    def test_far_future_domain_quiet(self):
        d = {**DOMAIN, "rdap": {"expires_at": "2030-01-01T00:00:00Z"},
             "tls": {"expires_at": "2027-06-01T00:00:00Z"}}
        got = ids(npm_pkg(domain=d))
        self.assertFalse({"UA014", "UA015", "UA016", "UA022"} & set(got))
    def test_stale(self): self.assertIn("UA017", ids(npm_pkg(latest="2023-01-01T00:00:00Z")))
    def test_fresh_not_stale(self): self.assertNotIn("UA017", ids(npm_pkg()))
    def test_deprecated(self): self.assertIn("UA018", ids(npm_pkg(deprecated=True)))
    def test_attested_repo_mismatch(self):
        pkg = pypi_pkg(attested=True)
        pkg["registry"]["provenance"]["publishers"][0]["repository"] = "other/repo"
        self.assertIn("UA019", ids(pkg))
    def test_github_unknown(self):
        pkg = npm_pkg(repo=False)
        add_evidence(pkg, "repository", "unknown", "alice/widget", "GitHub: rate limited")
        self.assertIn("UA021", ids(pkg))
    def test_non_github(self):
        pkg = npm_pkg(repo=False, repo_url="https://gitlab.com/a/b")
        add_evidence(pkg, "repository", "unknown", pkg["repo_url_raw"],
                     "repository URL is not a parseable GitHub repository")
        self.assertIn("UA009", ids(pkg))
    def test_repo_404(self):
        pkg = npm_pkg(); pkg["repo"] = {"full_name": "alice/widget", "missing": True, "workflows": None}
        self.assertIn("UA023", ids(pkg))
    def test_every_finding_has_remediation_and_state(self):
        for f in evaluate(snap(npm_pkg(domain=dict(DOMAIN)), pypi_pkg("other"))):
            self.assertTrue(f["remediation"]); self.assertIn(f["state"],
                            ("observed", "inferred", "unknown", "not_checked"))
    def test_severity_sort_and_determinism(self):
        s = snap(pypi_pkg("b"), npm_pkg("a", deprecated=True))
        self.assertEqual(evaluate(s), evaluate(s))
        self.assertEqual(evaluate(s)[0]["severity"], "high")
    def test_explain_and_catalogue(self):
        self.assertEqual(explain("ua001")["rule_id"], "UA001")
        self.assertRaises(KeyError, explain, "UA999")
        self.assertGreaterEqual(len(RULES), 20)
    def test_reference_date_is_snapshot_not_today(self):
        # A 2023 snapshot must not call a 2023 release stale in 2026.
        from unforkable_audit.models import make_snapshot
        s = make_snapshot([npm_pkg(latest="2023-01-01T00:00:00Z")], created_at="2023-06-01T00:00:00Z")
        self.assertNotIn("UA017", rule_ids(evaluate(s)))


class TestGraphDrill(unittest.TestCase):
    def test_identities_never_merged_across_platforms(self):
        nodes = {n["id"] for n in build_graph([npm_pkg()])["nodes"]}
        self.assertIn("account:npm:alice", nodes); self.assertIn("account:github:alice", nodes)
    def test_graph_kinds(self):
        kinds = {n["kind"] for n in build_graph([npm_pkg(domain=dict(DOMAIN))])["nodes"]}
        self.assertTrue({"package", "registry", "account", "repo", "workflow",
                         "domain", "certificate", "release"} <= kinds)
    def test_org_node(self):
        nodes = {n["id"] for n in build_graph([npm_pkg(owner_type="Organization")])["nodes"]}
        self.assertIn("org:github:alice", nodes)
    def test_attested_workflow_edge(self):
        edges = build_graph([pypi_pkg(attested=True)])["edges"]
        self.assertTrue(any(e["kind"] == "attested_publisher" for e in edges))
    def test_drill_sole_publisher_breaks(self):
        d = run_drill(snap(npm_pkg()), ["account:npm:alice"])
        self.assertEqual(d["results"][0]["components"]["publish"]["status"], "breaks")
    def test_drill_one_of_two_remains(self):
        d = run_drill(snap(npm_pkg(publishers=("alice", "bob"))), ["account:npm:alice"])
        self.assertEqual(d["results"][0]["components"]["publish"]["status"], "remains")
    def test_drill_npm_alice_does_not_remove_github_alice(self):
        d = run_drill(snap(npm_pkg(publishers=("alice", "bob"))), ["account:npm:alice"])
        self.assertEqual(d["results"][0]["components"]["repository"]["status"], "remains")
    def test_drill_pypi_unknown(self):
        d = run_drill(snap(pypi_pkg()), ["account:github:someone-else"])
        self.assertEqual(d["results"][0]["overall"], "unknown")
    def test_drill_attested_workflow_breaks_observed(self):
        d = run_drill(snap(pypi_pkg(attested=True)),
                      ["workflow:github:alice/widget:.github/workflows/release.yml"])
        self.assertEqual(d["results"][0]["components"]["publish"]["status"], "breaks")
    def test_drill_domain_only_breaks_domain(self):
        d = run_drill(snap(npm_pkg(publishers=("a", "b"), domain=dict(DOMAIN))), ["domain:example.com"])
        c = d["results"][0]["components"]
        self.assertEqual(c["domain"]["status"], "breaks"); self.assertEqual(c["publish"]["status"], "remains")
    def test_drill_owner_breaks_repo(self):
        d = run_drill(snap(npm_pkg()), ["account:github:alice"])
        self.assertEqual(d["results"][0]["components"]["repository"]["status"], "breaks")
    def test_drill_one_of_many_workflows_unknown(self):
        d = run_drill(snap(npm_pkg(workflows=("ci.yml", "release.yml"))),
                      ["workflow:github:alice/widget:.github/workflows/ci.yml"])
        self.assertEqual(d["results"][0]["components"]["repository"]["status"], "unknown")
    def test_drill_unknown_node_reported(self):
        d = run_drill(snap(npm_pkg()), ["account:npm:ghost"])
        self.assertEqual(d["removed_not_in_graph"], ["account:npm:ghost"])
    def test_drill_archived_already_broken(self):
        d = run_drill(snap(npm_pkg(archived=True)), ["account:npm:ghost"])
        self.assertEqual(d["results"][0]["components"]["repository"]["status"], "breaks")
    def test_drill_requires_node(self): self.assertRaises(ValueError, run_drill, snap(npm_pkg()), [])
    def test_unknown_rates(self):
        rates = unknown_rates([pypi_pkg()])
        self.assertGreater(rates["rates"]["unknown"], 0)
        self.assertEqual(rates["per_field"]["publish_authority"]["rates"]["unknown"], 1.0)


if __name__ == "__main__":
    unittest.main()
