"""0.3.0 lockfile coverage: uv.lock, poetry.lock, yarn.lock, pnpm-lock.yaml."""
import unittest

from unforkable_audit.inputs import (collect_inputs_with_versions,
                                     parse_pnpm_lock, parse_toml_lock,
                                     parse_yarn_lock)

UV = '''
version = 1
[[package]]
name = "ruff"
version = "0.1.0"
source = { editable = "." }
[[package]]
name = "anyio"
version = "4.0.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "idna" }]
[[package]]
name = "anyio"
version = "3.7.1"
source = { registry = "https://pypi.org/simple" }
[[package]]
name = "gitdep"
version = "0.1.0"
source = { git = "https://github.com/x/y" }
'''

POETRY = '''
[[package]]
name = "AnyIO"
version = "4.0.0"
[package.dependencies]
idna = ">=2.8"
[[package]]
name = "localdep"
version = "0.1.0"
[package.source]
type = "directory"
url = "../localdep"
'''

YARN_V1 = '''# yarn lockfile v1

"@scope/pkg@^1.0.0", "@scope/pkg@^1.1.0":
  version "1.2.3"
  resolved "https://registry.yarnpkg.com/@scope/pkg/-/pkg-1.2.3.tgz#abc"

accepts@^1.3.8:
  version "1.3.8"
  resolved "https://registry.yarnpkg.com/accepts/-/accepts-1.3.8.tgz#def"

gitdep@git+https://github.com/x/y.git:
  version "0.0.1"
  resolved "git+https://github.com/x/y.git#abc"
'''

YARN_BERRY = '''__metadata:
  version: 8

"accepts@npm:^1.3.8":
  version: 1.3.8
  resolution: "accepts@npm:1.3.8"
  linkType: hard

"my-app@workspace:.":
  version: 0.0.0-use.local
  resolution: "my-app@workspace:."
  linkType: soft
'''

PNPM = """lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      accepts:
        specifier: ^1.3.8
        version: 1.3.8
packages:
  accepts@1.3.8:
    resolution: {integrity: sha512-x}
  '@scope/pkg@1.2.3(peer@2.0.0)':
    resolution: {integrity: sha512-y}
snapshots:
  accepts@1.3.8: {}
  '@scope/pkg@1.2.3(peer@2.0.0)':
    dependencies:
      peer: 2.0.0
"""


class TestLockfiles(unittest.TestCase):
    def test_uv_skips_editable_and_git_keeps_multi_version(self):
        pairs, versions = parse_toml_lock(UV)
        self.assertEqual(pairs, [("pypi", "anyio")])
        self.assertEqual(versions[("pypi", "anyio")], ["3.7.1", "4.0.0"])

    def test_poetry_normalizes_and_skips_directory(self):
        pairs, versions = parse_toml_lock(POETRY)
        self.assertEqual(pairs, [("pypi", "anyio")])
        self.assertEqual(versions[("pypi", "anyio")], ["4.0.0"])

    def test_yarn_v1_multi_key_and_git_skip(self):
        pairs, versions = parse_yarn_lock(YARN_V1)
        self.assertEqual(pairs, [("npm", "@scope/pkg"), ("npm", "accepts")])
        self.assertEqual(versions[("npm", "@scope/pkg")], ["1.2.3"])

    def test_yarn_berry_npm_only(self):
        pairs, versions = parse_yarn_lock(YARN_BERRY)
        self.assertEqual(pairs, [("npm", "accepts")])
        self.assertEqual(versions[("npm", "accepts")], ["1.3.8"])

    def test_pnpm_union_peer_suffix_and_leaf(self):
        pairs, versions = parse_pnpm_lock(PNPM)
        self.assertEqual(pairs, [("npm", "@scope/pkg"), ("npm", "accepts")])
        self.assertEqual(versions[("npm", "@scope/pkg")], ["1.2.3"])

    def test_collect_merges_all_lockfiles(self):
        pairs, versions = collect_inputs_with_versions(
            uv_texts=[UV], yarn_texts=[YARN_V1], pnpm_texts=[PNPM])
        self.assertIn(("pypi", "anyio"), pairs)
        self.assertIn(("npm", "accepts"), pairs)
        self.assertEqual(versions[("pypi", "anyio")], ["3.7.1", "4.0.0"])


if __name__ == "__main__":
    unittest.main()
