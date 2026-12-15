import io
import json
import tempfile
import unittest
from pathlib import Path

from _helpers import fake_client, npm_pkg, pypi_pkg, snap
from unforkable_audit.audit import analyse, collect
from unforkable_audit.benchmark import benchmark
from unforkable_audit.cli import main
from unforkable_audit.drill import run_drill
from unforkable_audit.models import dump_json, validate_snapshot
from unforkable_audit.reports import to_html, to_json, to_markdown


class TestReports(unittest.TestCase):
    def setUp(self):
        self.snapshot = snap(npm_pkg(), pypi_pkg("other"))
        self.report = analyse(self.snapshot, run_drill(self.snapshot, ["account:npm:alice"]))

    def test_no_magic_score(self):
        self.assertNotIn("score", {k for k in self.report["summary"] if k != "note"})
        self.assertIn("No single score", to_html(self.report).replace("no single score", "No single score"))
    def test_html_escaping(self):
        pkg = npm_pkg(name='x<script>alert(1)</script>')
        html = to_html(analyse(snap(pkg)))
        self.assertNotIn("<script>alert(1)</script>", html); self.assertIn("&lt;script&gt;", html)
    def test_html_has_unknown_and_drill(self):
        html = to_html(self.report)
        for text in ("Unknown", "Removal drill", "Limits", "UA001", "Remediation"):
            self.assertIn(text, html)
    def test_markdown_escapes_pipes(self):
        pkg = npm_pkg(deprecated=True); pkg["registry"]["deprecated_message"] = "a|b"
        self.assertIn("a\\|b", to_markdown(analyse(snap(pkg))))
    def test_json_roundtrip(self):
        self.assertEqual(json.loads(to_json(self.report))["summary"]["packages"], 2)
    def test_snapshot_roundtrip_deterministic(self):
        text = dump_json(self.snapshot)
        again = validate_snapshot(json.loads(text))
        self.assertEqual(dump_json(again), text)
        self.assertEqual(to_html(analyse(again)), to_html(analyse(self.snapshot)))
    def test_snapshot_schema_rejected(self):
        self.assertRaises(ValueError, validate_snapshot, {"schema_version": 99, "packages": []})
        self.assertRaises(ValueError, validate_snapshot, {"schema_version": 1, "packages": [{}]})
    def test_empty_snapshot_reports(self):
        self.assertIn("not proof", to_html(analyse(snap())))


class TestBenchmark(unittest.TestCase):
    def test_missing_baseline_never_counts_as_additional(self):
        out = benchmark(snap(npm_pkg()))
        self.assertEqual(out["counts"]["additional_vs_scorecard"], 0)
        self.assertGreater(out["counts"]["continuity_findings"], 0)
    def test_additional_vs_good_scorecard(self):
        pkg = npm_pkg(); pkg["baselines"]["scorecard"] = {"overall_score": 9.0, "checks": {}}
        pkg["baselines"]["contributors"] = {"top1_human_share": 0.2}
        out = benchmark(snap(pkg))
        self.assertGreater(out["counts"]["additional_vs_scorecard"], 0)
        self.assertGreater(out["counts"]["additional_vs_contributors"], 0)
    def test_flagged_baseline_not_additional(self):
        pkg = npm_pkg(); pkg["baselines"]["scorecard"] = {"overall_score": 2.0, "checks": {}}
        self.assertEqual(benchmark(snap(pkg))["counts"]["additional_vs_scorecard"], 0)
    def test_definitions_stated(self):
        self.assertIn("concentration_threshold", benchmark(snap(npm_pkg()))["definitions"])


class TestCollect(unittest.TestCase):
    def test_registry_failure_recorded_not_crash(self):
        from unforkable_audit.http_client import FetchError
        s = collect(fake_client({"registry.npmjs.org": FetchError("timeout", timeout=True)}),
                    [("npm", "x")], created_at="2026-12-15T00:00:00Z")
        self.assertTrue(s["packages"][0]["errors"])
    def test_options_record_requests(self):
        s = collect(fake_client({}), [("npm", "x")])
        self.assertIn("http_requests", s["options"])


class TestCLI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.snapshot_path = self.dir / "snap.json"
        self.snapshot_path.write_text(dump_json(snap(npm_pkg(), pypi_pkg("other"))))
    def tearDown(self): self.tmp.cleanup()
    def run_cli(self, *argv, **kw):
        out, err = io.StringIO(), io.StringIO()
        return main(list(argv), stdout=out, stderr=err, **kw), out.getvalue(), err.getvalue()

    def test_rules(self):
        code, out, _ = self.run_cli("rules"); self.assertEqual(code, 0); self.assertIn("UA001", out)
    def test_explain(self):
        code, out, _ = self.run_cli("explain", "UA004")
        self.assertEqual(code, 0); self.assertIn("Unknown", out)
    def test_explain_unknown_exit2(self):
        self.assertEqual(self.run_cli("explain", "UA999")[0], 2)
    def test_report_offline_writes_all(self):
        code, out, _ = self.run_cli("report", "--snapshot", str(self.snapshot_path),
                                    "--out-dir", str(self.dir / "r"))
        self.assertEqual(code, 0)
        for name in ("report.html", "report.json", "report.md"):
            self.assertTrue((self.dir / "r" / name).exists(), name)
    def test_fail_on_high_exit1(self):
        code, _, _ = self.run_cli("report", "--snapshot", str(self.snapshot_path),
                                  "--out-dir", str(self.dir / "r"), "--fail-on", "high")
        self.assertEqual(code, 1)
    def test_fail_on_critical_exit0(self):
        code, _, _ = self.run_cli("report", "--snapshot", str(self.snapshot_path),
                                  "--out-dir", str(self.dir / "r"), "--fail-on", "critical")
        self.assertEqual(code, 0)
    def test_audit_snapshot_no_network_client_needed(self):
        code, _, _ = self.run_cli("audit", "--snapshot", str(self.snapshot_path),
                                  "--out-dir", str(self.dir / "r"), "--format", "json")
        self.assertEqual(code, 0); self.assertFalse((self.dir / "r" / "report.html").exists())
    def test_drill_cli(self):
        code, out, _ = self.run_cli("drill", "--snapshot", str(self.snapshot_path),
                                    "--remove", "account:npm:alice")
        self.assertEqual(json.loads(out)["summary"]["breaks"], 1); self.assertEqual(code, 0)
    def test_benchmark_cli(self):
        code, out, _ = self.run_cli("benchmark", "--snapshot", str(self.snapshot_path))
        self.assertEqual(json.loads(out)["counts"]["packages"], 2)
    def test_no_packages_exit2(self): self.assertEqual(self.run_cli("audit")[0], 2)
    def test_bad_spec_exit2(self): self.assertEqual(self.run_cli("audit", "--package", "bogus")[0], 2)
    def test_missing_file_exit2(self):
        self.assertEqual(self.run_cli("report", "--snapshot", str(self.dir / "nope.json"))[0], 2)
    def test_audit_with_fake_client_and_snapshot(self):
        npm = {"name": "x", "dist-tags": {"latest": "1"}, "maintainers": [{"name": "a"}],
               "time": {"1": "2026-11-01T00:00:00Z"}, "versions": {"1": {}}}
        code, out, _ = self.run_cli("audit", "--package", "npm:x", "--out-dir", str(self.dir / "r"),
                                    "--save-snapshot", str(self.dir / "s.json"),
                                    client=fake_client({"registry.npmjs.org": (200, npm)}))
        self.assertEqual(code, 0); self.assertTrue((self.dir / "s.json").exists())
    def test_usage_error_exit2(self):
        with self.assertRaises(SystemExit) as ctx:
            main(["nonsense"])
        self.assertEqual(ctx.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
