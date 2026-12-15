"""Regression tests: nested output paths, DNS refusal vs non-resolution,
--no-github, per-host rate-limit hard stop, gzip packuments."""
import gzip
import io
import json
import socket
import tempfile
import unittest
from pathlib import Path

from _helpers import fake_client, npm_pkg, rule_ids, snap
from unforkable_audit.audit import collect
from unforkable_audit.cli import main
from unforkable_audit.collectors import (fetch_domain, fetch_scorecard,
                                         record_repository_identity)
from unforkable_audit.drill import run_drill
from unforkable_audit.graph import build_graph
from unforkable_audit.http_client import FetchError, HttpClient, SSRFError
from unforkable_audit.models import dump_json, evidence_state
from unforkable_audit.rules import evaluate

NPM = {"name": "x", "dist-tags": {"latest": "1"}, "maintainers": [{"name": "a"}],
       "repository": {"url": "git+https://github.com/alice/x.git"},
       "time": {"1": "2026-11-01T00:00:00Z"}, "versions": {"1": {}}}


class TestNestedPaths(unittest.TestCase):
    def test_nested_snapshot_output_and_out_dir_created(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            out, err = io.StringIO(), io.StringIO()
            code = main(["audit", "--package", "npm:x", "--no-github",
                         "--save-snapshot", str(base / "a/b/c/snapshot.json"),
                         "--out-dir", str(base / "a/b/report")],
                        client=fake_client({"registry.npmjs.org": (200, NPM)}),
                        stdout=out, stderr=err)
            self.assertEqual(code, 0, err.getvalue())
            self.assertTrue((base / "a/b/c/snapshot.json").exists())
            self.assertTrue((base / "a/b/report/report.html").exists())
            # drill/benchmark --output in a not-yet-existing directory
            code = main(["benchmark", "--snapshot", str(base / "a/b/c/snapshot.json"),
                         "--output", str(base / "deep/deeper/results.json")],
                        stdout=io.StringIO(), stderr=err)
            self.assertEqual(code, 0, err.getvalue())
            self.assertTrue((base / "deep/deeper/results.json").exists())

    def test_action_style_nested_out_dir_snapshot_sibling(self):
        # action.yml writes "$UA_OUT-snapshot.json" before the report dir;
        # a nested out-dir must not fail on the missing parent.
        with tempfile.TemporaryDirectory() as d:
            base = Path(d) / "x/y"
            code = main(["audit", "--package", "npm:x", "--no-github",
                         "--out-dir", str(base / "report"),
                         "--save-snapshot", str(base / "report") + "-snapshot.json"],
                        client=fake_client({"registry.npmjs.org": (200, NPM)}),
                        stdout=io.StringIO(), stderr=io.StringIO())
            self.assertEqual(code, 0)
            self.assertTrue((base / "report-snapshot.json").exists())


class TestDnsRefusalIsUnknown(unittest.TestCase):
    def _domain_pkg(self, dns_fn):
        pkg = npm_pkg(); pkg["registry"]["homepage"] = "https://widget.example.com"
        fetch_domain(fake_client({}), pkg, dns_fn=dns_fn,
                     tls_fn=lambda h: (_ for _ in ()).throw(OSError("no tls")))
        return pkg

    def test_ssrf_fake_ip_refusal_is_unknown_not_unresolved(self):
        def refused(h):
            raise SSRFError(f"{h} resolves to a non-public address; refusing")
        pkg = self._domain_pkg(refused)
        self.assertIsNone(pkg["domain"]["dns"]["resolves"])
        self.assertEqual(pkg["domain"]["dns"]["status"], "unknown")
        self.assertNotIn("UA024", rule_ids(evaluate(snap(pkg))))

    def test_genuine_non_resolution_still_ua024(self):
        def gone(h):
            raise socket.gaierror("Name or service not known")
        pkg = self._domain_pkg(gone)
        self.assertFalse(pkg["domain"]["dns"]["resolves"])
        self.assertIn("UA024", rule_ids(evaluate(snap(pkg))))

    def test_dns_fetch_error_is_non_resolution_other_errors_unknown(self):
        pkg = self._domain_pkg(
            lambda h: (_ for _ in ()).throw(FetchError("DNS resolution failed for x")))
        self.assertFalse(pkg["domain"]["dns"]["resolves"])
        pkg = self._domain_pkg(lambda h: (_ for _ in ()).throw(RuntimeError("boom")))
        self.assertIsNone(pkg["domain"]["dns"]["resolves"])


class TestNoGithub(unittest.TestCase):
    def test_identity_from_registry_state_not_checked_no_calls(self):
        client = fake_client({"registry.npmjs.org": (200, NPM),
                              "api.deps.dev": (200, {"scorecard": {
                                  "overallScore": 8.0, "date": "2026-12-01",
                                  "checks": [{"name": "Maintained", "score": 10}]}})})
        s = collect(client, [("npm", "x")], scorecard=True, github=False,
                    contributors=True)
        pkg = s["packages"][0]
        self.assertFalse(any("api.github.com" in u for u, _h in client.calls))
        self.assertEqual(pkg["repo"]["full_name"], "alice/x")
        self.assertEqual(pkg["repo"]["identity_source"], "registry")
        self.assertIsNone(pkg["repo"]["archived"])
        self.assertIsNone(pkg["repo"]["missing"])
        self.assertIsNone(pkg["repo"]["owner_type"])
        self.assertEqual(evidence_state(pkg, "repository"), "observed")
        for field in ("repository_state", "workflows", "codeowners", "contributors"):
            self.assertEqual(evidence_state(pkg, field), "not_checked", field)
        # Scorecard still works via deps.dev using the listed full_name.
        self.assertEqual(pkg["baselines"]["scorecard"]["overall_score"], 8.0)
        self.assertFalse(s["options"]["github"])

    def test_no_false_missing_archived_or_owner_findings(self):
        pkg = npm_pkg(repo=False)
        pkg["evidence"] = [e for e in pkg["evidence"] if e["field"] != "repository"]
        record_repository_identity(pkg)
        ids = rule_ids(evaluate(snap(pkg)))
        for bad in ("UA007", "UA010", "UA011", "UA012", "UA013", "UA021", "UA023"):
            self.assertNotIn(bad, ids)
        node = next(n for n in build_graph([pkg])["nodes"] if n["kind"] == "repo")
        self.assertIsNone(node["archived"]); self.assertIsNone(node["missing"])
        self.assertFalse(any(n["id"] == "account:github:alice"
                             for n in build_graph([pkg])["nodes"]))

    def test_drill_unchecked_repo_unknown_but_removal_breaks(self):
        pkg = npm_pkg(repo=False, publishers=("alice", "bob"))
        pkg["evidence"] = [e for e in pkg["evidence"] if e["field"] != "repository"]
        record_repository_identity(pkg)
        snapshot = snap(pkg)
        out = run_drill(snapshot, ["account:npm:bob"])
        self.assertEqual(out["results"][0]["components"]["repository"]["status"], "unknown")
        out = run_drill(snapshot, ["repo:github:alice/widget"])
        self.assertEqual(out["results"][0]["components"]["repository"]["status"], "breaks")

    def test_no_github_no_repo_url_and_unparseable(self):
        pkg = npm_pkg(repo=False, repo_url=None)
        pkg["evidence"] = [e for e in pkg["evidence"] if e["field"] != "repository"]
        record_repository_identity(pkg)
        self.assertIsNone(pkg["repo"])
        self.assertIn("UA008", rule_ids(evaluate(snap(pkg))))
        pkg = npm_pkg(repo=False, repo_url="https://gitlab.com/a/b")
        record_repository_identity(pkg)
        self.assertEqual(evidence_state(pkg, "repository"), "unknown")


class TestHttpHardStopAndGzip(unittest.TestCase):
    def test_rate_limited_host_never_called_again(self):
        client = fake_client({"api.github.com": (429, {}), "pypi.org": (200, {})})
        with self.assertRaises(FetchError):
            client.get("https://api.github.com/repos/a/b")
        with self.assertRaises(FetchError) as ctx:
            client.get("https://api.github.com/repos/c/d")
        self.assertTrue(ctx.exception.rate_limited)
        self.assertEqual(client.request_count, 1)  # second call never hit the wire
        self.assertEqual(client.get("https://pypi.org/x")[0], 200)  # other hosts fine

    def test_throttle_is_per_host(self):
        slept = []
        client = HttpClient(transport=lambda u, h, t: (200, {}, b"{}"),
                            min_interval=10.0, sleep=slept.append,
                            clock=lambda: 0.0)
        client.get("https://pypi.org/a"); client.get("https://api.deps.dev/a")
        self.assertEqual(slept, [])
        client.get("https://pypi.org/b")
        self.assertTrue(slept)

    def test_gzip_response_decompressed(self):
        body = gzip.compress(json.dumps({"a": 1}).encode())
        client = fake_client({"registry.npmjs.org": (200, body,
                                                      {"Content-Encoding": "gzip"})})
        self.assertEqual(client.get_json("https://registry.npmjs.org/x")[1], {"a": 1})


if __name__ == "__main__":
    unittest.main()
