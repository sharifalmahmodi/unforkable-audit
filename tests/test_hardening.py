"""Quality-hardening regressions (2026-12-15 review). Fully offline.

Each test names a bug found in review: documented failure cases that were
code bugs (GitHub rate-limit coupling losing Scorecard, non-GitHub PyPI
source worded as no repository), SSRF/credential edges, malformed API and
snapshot shapes, cache corruption, CLI exit codes and replay determinism.
"""
import gzip
import io
import json
import tempfile
import unittest
import urllib.request
from pathlib import Path

from _helpers import fake_client, npm_pkg, pypi_pkg, snap
from unforkable_audit import cli
from unforkable_audit.benchmark import benchmark
from unforkable_audit.collectors import (fetch_domain, fetch_github,
                                         fetch_scorecard, homepage_host,
                                         parse_contributors, parse_deps_dev,
                                         parse_doh, parse_github_repo,
                                         parse_github_repo_data, parse_npm,
                                         parse_provenance, parse_pypi,
                                         parse_rdap, registrable_domain)
from unforkable_audit.drill import run_drill
from unforkable_audit.graph import build_graph
from unforkable_audit.http_client import (FetchError, HttpClient, SSRFError,
                                          _SafeRedirect, validate_public_hostname,
                                          validate_url)
from unforkable_audit.inputs import (parse_package_lock, parse_package_spec,
                                     parse_requirements)
from unforkable_audit.models import (empty_package, evidence_state, parse_time,
                                     validate_snapshot)
from unforkable_audit.reports import to_html, to_markdown
from unforkable_audit.audit import analyse
from unforkable_audit.rules import evaluate

REPO = {"full_name": "alice/widget", "owner": {"login": "alice", "type": "User"},
        "archived": False, "disabled": False, "fork": False,
        "pushed_at": "2026-11-01T00:00:00Z", "default_branch": "main",
        "homepage": None, "html_url": "https://github.com/alice/widget"}


def ids(pkg):
    return [f["rule_id"] for f in evaluate(snap(pkg))]


class TestDocumentedFailureCases(unittest.TestCase):
    def test_rate_limited_github_keeps_identity_and_scorecard(self):
        pkg = npm_pkg(repo=False)
        client = fake_client({
            "api.github.com": (403, {}, {"x-ratelimit-remaining": "0"}),
            "api.deps.dev": (200, {"scorecard": {"overallScore": 7.5, "checks": []}})})
        fetch_github(client, pkg)
        self.assertEqual(pkg["repo"]["full_name"], "alice/widget")
        self.assertIsNone(pkg["repo"]["archived"])          # unchecked, not False
        self.assertFalse(pkg["repo"]["state_checked"])
        self.assertIn("UA021", ids(pkg))                    # still Unknown
        self.assertNotIn("UA007", ids(pkg))
        fetch_scorecard(client, pkg)                        # no longer coupled
        self.assertEqual(pkg["baselines"]["scorecard"]["overall_score"], 7.5)
        self.assertEqual(evidence_state(pkg, "scorecard"), "observed")

    def test_github_500_and_schema_change_also_keep_identity(self):
        for routes in ({"api.github.com": (500, {})},
                       {"api.github.com": (200, {"unexpected": 1})},
                       {"api.github.com": (200, [1, 2])}):
            pkg = npm_pkg(repo=False)
            fetch_github(fake_client(routes), pkg)          # never a crash
            self.assertEqual(pkg["repo"]["full_name"], "alice/widget")
            self.assertIn("UA021", ids(pkg))

    def test_pypi_non_github_source_is_ua009_never_ua008(self):
        reg = parse_pypi({"info": {"version": "1.0", "project_urls": {
            "Source": "https://gitlab.com/alice/widget",
            "Homepage": "https://widget.example.com"}}, "urls": []})
        self.assertEqual(reg["repository_url"], "https://gitlab.com/alice/widget")
        pkg = pypi_pkg(repo=False)
        pkg["registry"] = reg
        pkg["repo_url_raw"] = reg["repository_url"]
        pkg["evidence"] = [e for e in pkg["evidence"] if e["field"] != "repository"]
        from unforkable_audit.collectors import record_repository_identity
        record_repository_identity(pkg)
        self.assertIn("UA009", ids(pkg))
        self.assertNotIn("UA008", ids(pkg))

    def test_pypi_github_source_still_wins_over_non_github(self):
        reg = parse_pypi({"info": {"version": "1", "project_urls": {
            "Source": "https://gitlab.com/a/b",
            "GitHub": "https://github.com/alice/widget"}}, "urls": []})
        self.assertEqual(reg["repository_url"], "https://github.com/alice/widget")

    def test_pypi_bare_owner_repo_text_not_guessed(self):
        reg = parse_pypi({"info": {"version": "1", "project_urls": {
            "Documentation": "alice/widget"}}, "urls": []})
        self.assertIsNone(reg["repository_url"])

    def test_npm_empty_publishers_is_unknown_finding(self):
        self.assertIn("UA004", ids(npm_pkg(publishers=())))


class TestSSRFAndCredentials(unittest.TestCase):
    def test_cgnat_shared_space_refused(self):
        self.assertRaises(SSRFError, validate_public_hostname, "100.64.0.1")

    def test_numeric_ip_forms_refused(self):
        for host in ("0177.0.0.1", "0x7f.0.0.1", "127.1.2.3.4", "::ffff:127.0.0.1"):
            self.assertRaises(SSRFError, validate_public_hostname, host)

    def test_malformed_hostnames_refused(self):
        for host in ("-bad.example.com", "a" * 64 + ".com", "ex_ample.com",
                     "a..b.com", "example.com:443", "exa mple.com"):
            self.assertRaises(SSRFError, validate_public_hostname, host)

    def test_malformed_url_port_and_ipv6_are_ssrf_errors(self):
        for url in ("https://pypi.org:abc/x", "https://pypi.org:99999/x",
                    "https://[::1/x"):
            self.assertRaises(SSRFError, validate_url, url)

    def test_redirect_strips_authorization_cross_host_only(self):
        handler = _SafeRedirect()
        req = urllib.request.Request("https://api.github.com/repos/a/b",
                                     headers={"Authorization": "Bearer x"})
        same = handler.redirect_request(req, None, 301, "M", {},
                                        "https://api.github.com/repos/a/c")
        self.assertTrue(any(k.lower() == "authorization" for k in same.headers))
        # pypi.org is a fixed trusted host, so no DNS happens in this test.
        other = handler.redirect_request(req, None, 301, "M", {},
                                         "https://pypi.org/elsewhere")
        self.assertFalse(any(k.lower() == "authorization" for k in other.headers))

    def test_registry_url_credentials_and_query_never_stored(self):
        reg = parse_npm({"name": "w", "dist-tags": {"latest": "1"},
                         "versions": {"1": {}}, "maintainers": [{"name": "a"}],
                         "homepage": "https://u:p@widget.example.com/x?t=secret#f",
                         "repository": {"url": "git+https://tok@github.com/alice/widget.git?x=1"}})
        self.assertNotIn("secret", str(reg))
        self.assertNotIn("tok@", str(reg))
        self.assertEqual(parse_github_repo(reg["repository_url"]), ("alice", "widget"))

    def test_homepage_ip_literal_and_malformed_skipped(self):
        pkg = npm_pkg(); pkg["registry"]["homepage"] = "https://8.8.8.8/docs"
        pkg["repo"]["homepage"] = "https://[::1/broken"
        self.assertIsNone(homepage_host(pkg))


class TestMalformedApiShapes(unittest.TestCase):
    def test_npm_shapes(self):
        reg = parse_npm({"name": "w", "dist-tags": "oops", "versions": [],
                         "time": "x", "maintainers": "alice", "description": 5,
                         "homepage": 7, "repository": 9})
        self.assertEqual(reg["publishers"], [])   # a string is not five people
        reg = parse_npm({"name": "w", "dist-tags": {"latest": "1"},
                         "versions": {"1": {"dist": "x", "deprecated": True}},
                         "maintainers": [{"name": 3}, {"name": "a"}, "b", None]})
        self.assertEqual([p["name"] for p in reg["publishers"]], ["a", "b"])
        self.assertTrue(reg["deprecated"])

    def test_pypi_shapes_and_yanked(self):
        reg = parse_pypi({"info": {"version": "1", "project_urls": ["x"],
                                   "summary": 3}, "urls": ["junk", 4]})
        self.assertFalse(reg["yanked"])           # malformed is not all-yanked
        reg = parse_pypi({"info": {"version": "1"}, "urls": [{"yanked": True}]})
        self.assertTrue(reg["yanked"])
        reg = parse_pypi({"info": {"version": "1", "project_urls": {
            "homepage": "https://w.example.com"}}, "urls": []})
        self.assertEqual(reg["homepage"], "https://w.example.com")

    def test_provenance_deps_rdap_contributors_shapes(self):
        self.assertIsNone(parse_provenance({"attestation_bundles": "x"}))
        self.assertEqual(parse_provenance({"attestation_bundles": [
            {"publisher": "x"}]})["publishers"][0]["kind"], None)
        self.assertIsNone(parse_deps_dev({"scorecard": "x"}))
        card = parse_deps_dev({"scorecard": {"overallScore": "9", "checks": "x"},
                               "projectKey": "x"})
        self.assertIsNone(card["overall_score"])
        self.assertIsNone(parse_rdap({"events": "x", "status": "x"})["expires_at"])
        c = parse_contributors([{"login": "a", "contributions": "many"},
                                {"login": "b", "contributions": -3}, "junk"])
        self.assertIsNone(c["top1_share"])

    def test_github_missing_flags_are_none_not_false(self):
        repo = parse_github_repo_data({"full_name": "a/b", "owner": "x"})
        self.assertIsNone(repo["archived"]); self.assertIsNone(repo["disabled"])

    def test_disabled_repo_finding_and_drill(self):
        pkg = npm_pkg(); pkg["repo"]["disabled"] = True
        self.assertIn("UA027", ids(pkg))
        result = run_drill(snap(pkg), ["account:npm:nobody"])
        self.assertEqual(result["results"][0]["components"]["repository"]["status"],
                         "breaks")

    def test_codeowners_500_not_worded_as_absent(self):
        pkg = npm_pkg(repo=False)
        client = fake_client({"/contents/": (500, {}),
                              "/actions/workflows": (200, {"workflows": []}),
                              "api.github.com": (200, REPO)})
        fetch_github(client, pkg)
        note = next(e["note"] for e in pkg["evidence"] if e["field"] == "codeowners")
        self.assertIn("500", note)

    def test_workflows_truncation_noted(self):
        pkg = npm_pkg(repo=False)
        client = fake_client({"/actions/workflows": (200, {"total_count": 140, "workflows": [
            {"name": "ci", "path": ".github/workflows/ci.yml", "state": "active"}]}),
            "api.github.com": (200, REPO)})
        fetch_github(client, pkg, codeowners=False)
        note = next(e["note"] for e in pkg["evidence"] if e["field"] == "workflows")
        self.assertIn("140", note)

    def test_scorecard_schema_change_unknown(self):
        pkg = npm_pkg()
        fetch_scorecard(fake_client({"api.deps.dev": (200, [1])}), pkg)
        self.assertEqual(evidence_state(pkg, "scorecard"), "unknown")

    def test_doh_truncated_is_unknown(self):
        out = parse_doh({"A": {"Status": 0, "TC": True, "Answer": []},
                         "AAAA": {"Status": 0, "Answer": []}})
        self.assertIsNone(out["resolves"])

    def test_domain_mode_records_dns_evidence(self):
        pkg = npm_pkg(); pkg["registry"]["homepage"] = "https://widget.example.com"
        fetch_domain(fake_client({"rdap.org": (404, {})}), pkg,
                     dns_fn=lambda h: {"resolves": True, "address_count": 1},
                     tls_fn=lambda h: {"expires_at": "2027-06-01T00:00:00Z", "issuer": "CA"})
        self.assertEqual(evidence_state(pkg, "dns_resolution"), "observed")

    def test_registrable_common_suffixes(self):
        self.assertEqual(registrable_domain("docs.widget.co.il"), "widget.co.il")
        self.assertEqual(registrable_domain("docs.widget.com"), "widget.com")

    def test_github_url_case_and_ssh_port(self):
        self.assertEqual(parse_github_repo("https://GitHub.COM/Alice/Widget"),
                         ("Alice", "Widget"))
        self.assertEqual(parse_github_repo("ssh://git@github.com:22/a/b.git"), ("a", "b"))


class TestHttpCacheAndTransport(unittest.TestCase):
    def client(self, tmp, body=b"{}"):
        calls = []
        def transport(url, headers, timeout):
            calls.append(url); return 200, {}, body
        c = HttpClient(transport=transport, cache_dir=tmp, min_interval=0)
        c.calls = calls; return c

    def test_corrupt_cache_entries_are_misses(self):
        with tempfile.TemporaryDirectory() as tmp:
            c = self.client(tmp)
            url = "https://pypi.org/pypi/w/json"
            for junk in ("[]", '{"url": 1}', "not json",
                         json.dumps({"url": url, "stored_at": "soon",
                                     "status": 200, "body": "{}"}),
                         json.dumps({"url": url, "stored_at": 99999999999,
                                     "status": 200, "body": "{}"}),
                         json.dumps({"url": url, "stored_at": 0, "status": 200})):
                c._cache_path(url).parent.mkdir(parents=True, exist_ok=True)
                c._cache_path(url).write_text(junk)
                self.assertEqual(c.get(url)[0], 200)   # refetched, never a crash
            self.assertGreaterEqual(len(c.calls), 6)

    def test_unwritable_cache_degrades(self):
        with tempfile.TemporaryDirectory() as tmp:
            blocker = Path(tmp) / "file"; blocker.write_text("x")
            c = self.client(str(blocker / "cache"))
            self.assertEqual(c.get("https://pypi.org/x")[0], 200)

    def test_oversize_429_still_hard_stops_host(self):
        c = HttpClient(transport=lambda u, h, t: (429, {}, b"x" * 500),
                       min_interval=0, max_bytes=100)
        with self.assertRaises(FetchError) as ctx:
            c.get("https://pypi.org/a")
        self.assertTrue(ctx.exception.rate_limited)
        with self.assertRaises(FetchError) as ctx2:
            c.get("https://pypi.org/b")
        self.assertTrue(ctx2.exception.rate_limited)

    def test_truncated_gzip_is_fetch_error(self):
        buf = io.BytesIO()
        with gzip.GzipFile(fileobj=buf, mode="wb") as gz:
            gz.write(b'{"a": 1}' * 100)
        body = buf.getvalue()[:20]
        c = HttpClient(transport=lambda u, h, t: (200, {"Content-Encoding": "gzip"}, body),
                       min_interval=0)
        self.assertRaises(FetchError, c.get, "https://pypi.org/x")

    def test_json_bom_accepted(self):
        c = HttpClient(transport=lambda u, h, t: (200, {}, b'\xef\xbb\xbf{"a": 1}'),
                       min_interval=0)
        self.assertEqual(c.get_json("https://pypi.org/x")[1], {"a": 1})


class TestInputsAndTime(unittest.TestCase):
    def test_spec_validation(self):
        for bad in ("pypi:../etc", "npm:a/b/c", "npm:@scope", "pypi:a b",
                    "npm:a?x=1", "pypi:-lead", "npm:a\\b"):
            self.assertRaises(ValueError, parse_package_spec, bad)
        self.assertEqual(parse_package_spec("npm:JSONStream"), ("npm", "JSONStream"))
        self.assertEqual(parse_package_spec("npm:@types/node"), ("npm", "@types/node"))

    def test_lock_bundled_and_bad_names_skipped(self):
        text = json.dumps({"packages": {
            "": {"name": "root"},
            "node_modules/a": {"version": "1"},
            "node_modules/b": {"version": "1", "inBundle": True},
            "node_modules/c": {"name": 5, "version": "1"}}})
        self.assertEqual(parse_package_lock(text), [("npm", "a"), ("npm", "c")])

    def test_requirements_bom_direct_refs_and_paths(self):
        text = ("﻿requests==2\npkg@file:///x\nother @ https://x/y\n"
                "C:\\local\\pkg\nflask>=2 ; python_version>'3'\n")
        self.assertEqual(parse_requirements(text),
                         [("pypi", "flask"), ("pypi", "requests")])

    def test_parse_time_api_forms(self):
        for text in ("2026-12-15T12:00:00z", "2026-12-15T12:00:00.123456789Z",
                     "2026-12-15T12:00:00+0000", "2026-12-15T12:00:00.5+03:00",
                     "Jan  5 00:00:00 2027 GMT"):
            self.assertIsNotNone(parse_time(text), text)
        self.assertIsNone(parse_time("not a date"))


class TestSnapshotAndReplay(unittest.TestCase):
    def test_malformed_snapshots_are_value_errors(self):
        good = json.loads(json.dumps(snap(npm_pkg())))
        cases = []
        for mutate in (
                lambda d: d.pop("created_at"),
                lambda d: d.update(created_at="whenever"),
                lambda d: d["packages"][0].update(name=5),
                lambda d: d["packages"][0].update(registry=[]),
                lambda d: d["packages"][0].update(repo="x"),
                lambda d: d["packages"][0].update(domain={"hostname": "x"}),
                lambda d: d["packages"][0]["registry"].update(publishers="alice"),
                lambda d: d["packages"][0]["registry"].update(provenance="x"),
                lambda d: d["packages"][0].update(evidence=[{"field": "x",
                                                             "state": "fine"}]),
                lambda d: d["packages"][0].update(sources=[{"no": "url"}]),
                lambda d: d["packages"][0].update(baselines={"scorecard": "x"})):
            data = json.loads(json.dumps(good)); mutate(data); cases.append(data)
        for data in cases:
            self.assertRaises(ValueError, validate_snapshot, data)

    def test_evaluate_never_substitutes_today(self):
        data = snap(npm_pkg()); data["created_at"] = None
        self.assertRaises(ValueError, evaluate, data)

    def test_benchmark_non_numeric_baselines_missing_not_crash(self):
        pkg = npm_pkg()
        pkg["baselines"] = {"scorecard": {"overall_score": "9"},
                            "contributors": {"top1_human_share": True}}
        out = benchmark(snap(pkg))
        self.assertEqual(out["counts"]["with_scorecard"], 0)
        self.assertEqual(out["counts"]["additional_vs_scorecard"], 0)

    def test_markdown_untrusted_text(self):
        pkg = npm_pkg(deprecated=True)
        pkg["registry"]["deprecated_message"] = "<script>x</script> | a\nb \\ c"
        md = to_markdown(analyse(snap(pkg)))
        self.assertNotIn("<script>", md)
        self.assertIn("&lt;script&gt;", md)
        row = next(l for l in md.splitlines() if "UA018" in l)
        self.assertIn("\\|", row)
        html = to_html(analyse(snap(pkg)))
        self.assertNotIn("<script>x", html)

    def test_graph_large_and_deduped(self):
        pkgs = [npm_pkg(name=f"w{i}", owner="alice") for i in range(300)]
        graph = build_graph(pkgs)
        keys = [(e["from"], e["to"], e["kind"]) for e in graph["edges"]]
        self.assertEqual(len(keys), len(set(keys)))

    def test_drill_registry_and_expired_domain(self):
        pkg = npm_pkg(domain={"hostname": "w.example.com", "registrable": "example.com",
                              "rdap": {"expires_at": "2026-01-01T00:00:00Z"},
                              "dns": {"resolves": True}, "tls": None})
        out = run_drill(snap(pkg), ["registry:npm"])
        parts = out["results"][0]["components"]
        self.assertEqual(parts["publish"]["status"], "breaks")
        self.assertEqual(parts["domain"]["status"], "breaks")  # already expired


class TestCLIHardening(unittest.TestCase):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        return cli.main(list(argv), stdout=out, stderr=err), out.getvalue(), err.getvalue()

    def test_version(self):
        with self.assertRaises(SystemExit) as ctx:
            cli.build_parser().parse_args(["--version"])
        self.assertEqual(ctx.exception.code, 0)

    def test_conflicting_and_bad_numeric_options_exit2(self):
        self.assertEqual(self.run_cli("audit", "--domains", "--domains-doh",
                                      "--package", "npm:a")[0], 2)
        for argv in (("audit", "--timeout", "0", "--package", "npm:a"),
                     ("audit", "--timeout", "nan", "--package", "npm:a"),
                     ("audit", "--min-interval", "-1", "--package", "npm:a")):
            self.assertEqual(self.run_cli(*argv)[0], 2)

    def test_snapshot_plus_collection_options_exit2(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "s.json"
            path.write_text(json.dumps(snap(npm_pkg())))
            self.assertEqual(self.run_cli("audit", "--snapshot", str(path),
                                          "--package", "npm:a")[0], 2)
            self.assertEqual(self.run_cli("audit", "--snapshot", str(path),
                                          "--out-dir", str(Path(tmp) / "r"))[0], 0)

    def test_malformed_snapshot_file_exit2_not_traceback(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "s.json"
            data = snap(npm_pkg()); data["packages"][0]["registry"] = []
            path.write_text(json.dumps(data))
            code, _out, err = self.run_cli("report", "--snapshot", str(path),
                                           "--out-dir", str(Path(tmp) / "r"))
            self.assertEqual(code, 2); self.assertIn("invalid snapshot", err)

    def test_explain_lowercase_and_new_rule(self):
        code, out, _ = self.run_cli("explain", "ua027")
        self.assertEqual(code, 0); self.assertIn("disabled", out)


if __name__ == "__main__":
    unittest.main()
