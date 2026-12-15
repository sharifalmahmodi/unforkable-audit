import json
import unittest

from unforkable_audit.inputs import (collect_inputs, dedupe, normalize_pypi,
                                     parse_list_file, parse_package_lock,
                                     parse_package_spec, parse_requirements)


class TestSpecs(unittest.TestCase):
    def test_npm(self): self.assertEqual(parse_package_spec("npm:left-pad"), ("npm", "left-pad"))
    def test_scoped(self): self.assertEqual(parse_package_spec("npm:@types/node"), ("npm", "@types/node"))
    def test_pypi_normalised(self): self.assertEqual(parse_package_spec("pypi:Flask_Login"), ("pypi", "flask-login"))
    def test_missing_colon(self): self.assertRaises(ValueError, parse_package_spec, "left-pad")
    def test_bad_ecosystem(self): self.assertRaises(ValueError, parse_package_spec, "crates:serde")
    def test_empty_name(self): self.assertRaises(ValueError, parse_package_spec, "npm:")
    def test_space_in_name(self): self.assertRaises(ValueError, parse_package_spec, "npm:a b")
    def test_pep503(self): self.assertEqual(normalize_pypi("A._-B"), "a-b")
    def test_dedupe_case_insensitive(self):
        self.assertEqual(dedupe([("npm", "A"), ("npm", "a"), ("pypi", "a")]),
                         [("npm", "A"), ("pypi", "a")])
    def test_list_comments_and_blanks(self):
        self.assertEqual(parse_list_file("# c\n\nnpm:a  # note\npypi:B\n"),
                         [("npm", "a"), ("pypi", "b")])
    def test_list_error_names_line(self):
        with self.assertRaisesRegex(ValueError, "line 2"):
            parse_list_file("npm:a\nbogus\n")


class TestLockfile(unittest.TestCase):
    def test_v3_skips_root_and_links(self):
        data = {"lockfileVersion": 3, "packages": {
            "": {"name": "app"}, "node_modules/a": {}, "node_modules/@s/b": {},
            "node_modules/local": {"link": True}, "packages/x": {"name": "x-ws"}}}
        self.assertEqual(parse_package_lock(json.dumps(data)),
                         [("npm", "@s/b"), ("npm", "a")])
    def test_nested_node_modules(self):
        data = {"packages": {"": {}, "node_modules/a/node_modules/@s/b": {}, "node_modules/a": {}}}
        self.assertIn(("npm", "@s/b"), parse_package_lock(json.dumps(data)))
    def test_v3_dedupes_versions(self):
        data = {"packages": {"": {}, "node_modules/a": {"version": "1"},
                             "node_modules/b/node_modules/a": {"version": "2"}}}
        self.assertEqual(parse_package_lock(json.dumps(data)), [("npm", "a")])
    def test_v1_tree(self):
        data = {"lockfileVersion": 1, "dependencies": {
            "a": {"version": "1", "dependencies": {"b": {"version": "2"}}}, "c": {}}}
        self.assertEqual(parse_package_lock(json.dumps(data)),
                         [("npm", "a"), ("npm", "b"), ("npm", "c")])
    def test_v1_bundled_skipped(self):
        data = {"dependencies": {"a": {"bundled": True}, "b": {}}}
        self.assertEqual(parse_package_lock(json.dumps(data)), [("npm", "b")])
    def test_invalid_json(self): self.assertRaises(ValueError, parse_package_lock, "{nope")
    def test_not_object(self): self.assertRaises(ValueError, parse_package_lock, "[]")
    def test_empty(self): self.assertEqual(parse_package_lock("{}"), [])


class TestRequirements(unittest.TestCase):
    def test_pins_extras_markers(self):
        text = "requests[security]==2.32.3\nUrllib3>=2 ; python_version>'3.9'\nflask\n"
        self.assertEqual(parse_requirements(text),
                         [("pypi", "flask"), ("pypi", "requests"), ("pypi", "urllib3")])
    def test_options_and_urls_skipped_never_fetched(self):
        text = ("-r other.txt\n--index-url https://evil.example/simple\n"
                "git+https://github.com/a/b.git#egg=b\n-e .\n./local\nreal==1\n")
        self.assertEqual(parse_requirements(text), [("pypi", "real")])
    def test_comments(self):
        self.assertEqual(parse_requirements("# only\npkg==1 # pinned\n"), [("pypi", "pkg")])
    def test_hash_continuation(self):
        text = "pkg==1 \\\n    --hash=sha256:abc\n"
        self.assertEqual(parse_requirements(text), [("pypi", "pkg")])
    def test_dedupe_normalised(self):
        self.assertEqual(parse_requirements("Flask_Login\nflask-login\n"), [("pypi", "flask-login")])
    def test_collect_inputs_merges(self):
        pairs = collect_inputs(specs=["npm:a"], requirement_texts=["b==1\n"],
                               list_texts=["npm:a\n"])
        self.assertEqual(pairs, [("npm", "a"), ("pypi", "b")])


if __name__ == "__main__":
    unittest.main()
