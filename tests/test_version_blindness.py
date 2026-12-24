"""UA028: installed version vs audited latest (0.2.0).

Measured before the fix on 10 real public lockfiles (docs/version-blindness.json):
58.8% of sampled locked entries were not the registry latest and 11.3% of
distinct packages were installed at multiple versions, while inputs discarded
every version and latest-based findings were presented without that caveat.
"""
import json
import unittest

from _helpers import NOW, npm_pkg
from unforkable_audit.inputs import (collect_inputs_with_versions,
                                     parse_package_lock_versions,
                                     parse_requirements_versions)
from unforkable_audit.models import make_snapshot, validate_snapshot
from unforkable_audit.rules import evaluate

LOCK = json.dumps({"lockfileVersion": 3, "packages": {
    "": {"name": "root", "version": "0.0.0"},
    "node_modules/widget": {"version": "1.0.0"},
    "node_modules/a/node_modules/widget": {"version": "2.0.0"},
    "node_modules/@scope/tool": {"version": "3.1.4"},
    "node_modules/linked": {"version": "9.9.9", "link": True},
}})


def ids(pkg):
    return [f["rule_id"] for f in evaluate(make_snapshot([pkg], created_at=NOW))]


class TestVersionInputs(unittest.TestCase):
    def test_lock_keeps_every_installed_version(self):
        versions = parse_package_lock_versions(LOCK)
        self.assertEqual(versions[("npm", "widget")], ["1.0.0", "2.0.0"])
        self.assertEqual(versions[("npm", "@scope/tool")], ["3.1.4"])
        self.assertNotIn(("npm", "linked"), versions)

    def test_requirements_exact_pins_only(self):
        versions = parse_requirements_versions(
            "requests==2.32.3\nurllib3>=2.0\nflask[async]===3.0.0 ; python_version>'3.9'\n")
        self.assertEqual(versions, {("pypi", "requests"): ["2.32.3"],
                                    ("pypi", "flask"): ["3.0.0"]})

    def test_spec_versions_including_scoped(self):
        pairs, versions = collect_inputs_with_versions(
            specs=["npm:@scope/tool@3.1.4", "pypi:requests==2.32.3", "npm:left-pad"])
        self.assertEqual(versions[("npm", "@scope/tool")], ["3.1.4"])
        self.assertEqual(versions[("pypi", "requests")], ["2.32.3"])
        self.assertNotIn(("npm", "left-pad"), versions)
        self.assertIn(("npm", "left-pad"), pairs)


class TestUA028(unittest.TestCase):
    def test_differs_from_latest(self):
        pkg = npm_pkg()  # latest_version 1.0.0
        pkg["requested_versions"] = ["0.9.0"]
        self.assertIn("UA028", ids(pkg))

    def test_multi_version_detail(self):
        pkg = npm_pkg()
        pkg["requested_versions"] = ["1.0.0", "2.0.0"]
        finding = next(f for f in evaluate(make_snapshot([pkg], created_at=NOW))
                       if f["rule_id"] == "UA028")
        self.assertIn("multiple installed versions", finding["detail"])

    def test_same_as_latest_is_quiet(self):
        pkg = npm_pkg()
        pkg["requested_versions"] = ["1.0.0"]
        self.assertNotIn("UA028", ids(pkg))

    def test_no_requested_version_is_quiet(self):
        self.assertNotIn("UA028", ids(npm_pkg()))

    def test_snapshot_validation(self):
        pkg = npm_pkg()
        pkg["requested_versions"] = "1.0.0"
        with self.assertRaises(ValueError):
            validate_snapshot(make_snapshot([pkg], created_at=NOW))
        pkg["requested_versions"] = ["1.0.0"]
        validate_snapshot(make_snapshot([pkg], created_at=NOW))
        del pkg["requested_versions"]  # old snapshots still replay
        validate_snapshot(make_snapshot([pkg], created_at=NOW))


if __name__ == "__main__":
    unittest.main()
