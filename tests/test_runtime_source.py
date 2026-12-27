"""Regression guard for the reviewed upstream 1.38.0 runtime upgrade."""
from pathlib import Path
import re
import os
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]


class RuntimeSourceTests(unittest.TestCase):
    def test_patched_server_source_matches_reviewed_upstream_base(self):
        recipe = (ROOT / 'prototype/vaultwarden/Containerfile').read_text()
        revision = 'd9c15a57f626348db121e48341e2a4c6b56b5547'
        source = re.search(r'git fetch --depth=1 origin ([0-9a-f]{40})', recipe)
        self.assertIsNotNone(source)
        assert source is not None
        self.assertEqual(source[1], revision)
        self.assertIn('VW_VERSION=1.38.0-ns8', recipe)
        self.assertIn('org.opencontainers.image.version="1.38.0-ns8"', recipe)
        self.assertIn(f'org.opencontainers.image.revision="{revision}"', recipe)
        self.assertRegex(recipe, r'(?m)^FROM docker\.io/vaultwarden/server:\d+\.\d+\.\d+-alpine@sha256:[0-9a-f]{64}$')
        self.assertRegex(recipe, r'(?m)^FROM docker\.io/library/rust:\d+\.\d+\.\d+-alpine\d+\.\d+(@sha256:[0-9a-f]{64})? AS build$')
        self.assertIn('RUN apk upgrade --no-cache', recipe)
        self.assertIn('git apply --check /tmp/deny-api-key.patch && git apply /tmp/deny-api-key.patch', recipe)
        self.assertIn('COPY ns8_admin.rs /src/src/api/ns8_admin.rs', recipe)

    @unittest.skipUnless(os.environ.get('VW_UPSTREAM_SOURCE'), 'set VW_UPSTREAM_SOURCE to pristine 1.38.0 checkout')
    def test_security_patch_applies_without_rejects_to_pinned_source(self):
        upstream = os.environ['VW_UPSTREAM_SOURCE']
        revision = subprocess.check_output(['git', '-C', upstream, 'rev-parse', 'HEAD'], text=True).strip()
        self.assertEqual(revision, 'd9c15a57f626348db121e48341e2a4c6b56b5547')
        applied = subprocess.run(['git', '-C', upstream, 'apply', '--check',
            str(ROOT / 'prototype/vaultwarden/deny-api-key-sso-only.patch')], capture_output=True, text=True)
        self.assertEqual(applied.returncode, 0, applied.stderr)


COHERENCE = ROOT / '.github/scripts/verify_runtime_coherence.py'


def load_checker():
    import importlib.util
    spec = importlib.util.spec_from_file_location('verify_runtime_coherence', COHERENCE)
    module = importlib.util.module_from_spec(spec)
    import sys
    sys.modules['verify_runtime_coherence'] = module
    spec.loader.exec_module(module)
    return module


class RuntimeCoherenceTests(unittest.TestCase):
    """Source commit, base image, web vault, patch, toolchain and cache provenance must belong together."""

    def setUp(self):
        self.check = load_checker()
        self.recipe = (ROOT / 'prototype/vaultwarden/Containerfile').read_text()

    def test_the_recipe_is_internally_coherent(self):
        errors, found = self.check.check_recipe(self.recipe)
        self.assertEqual(errors, [])
        self.assertEqual({found['base_version'], found['vw_version'], found['label_version']}, {'1.38.0'})

    def test_a_base_image_update_alone_is_rejected_with_both_versions_named(self):
        bumped = re.sub(r'vaultwarden/server:1\.38\.0-alpine@sha256:[0-9a-f]{64}', 'vaultwarden/server:1.39.0-alpine@sha256:' + '0' * 64, self.recipe)
        errors, _ = self.check.check_recipe(bumped)
        self.assertEqual(len(errors), 1)
        self.assertIn('SOURCE/BASE MISMATCH', errors[0])
        self.assertIn('base image 1.39.0', errors[0]); self.assertIn('VW_VERSION 1.38.0-ns8', errors[0])

    def test_a_source_commit_change_without_labels_is_rejected(self):
        moved = self.recipe.replace('git fetch --depth=1 origin d9c15a57f626348db121e48341e2a4c6b56b5547', 'git fetch --depth=1 origin ' + 'a' * 40)
        errors, _ = self.check.check_recipe(moved)
        self.assertTrue(any('revision label' in e for e in errors), errors)

    def test_cache_provenance_names_a_commit_that_exists_and_built_this_recipe(self):
        errors = []
        cache = self.check.check_cache(ROOT, ROOT / 'runtime-cache.json', errors)
        if any('is not a commit of this repository' in e for e in errors) and subprocess.run(['git', '-C', str(ROOT), 'rev-parse', '--is-shallow-repository'], capture_output=True, text=True).stdout.strip() == 'true':
            self.skipTest('shallow clone: the cached source commit is not available')
        self.assertEqual(errors, [])
        self.assertRegex(cache['source_commit'], r'^[0-9a-f]{40}$')

    def test_the_released_wrong_provenance_would_be_caught(self):
        import json, tempfile
        cache = json.loads((ROOT / 'runtime-cache.json').read_text())
        cache['source_commit'] = '5ac4810aacb37e8aeed623d8ac6ce9dc763ceddd'     # the value of the published cache metadata
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'cache.json'; path.write_text(json.dumps(cache))
            errors = []
            self.check.check_cache(ROOT, path, errors)
        self.assertTrue(any('CACHE PROVENANCE' in e for e in errors), errors)

    def test_a_cache_for_another_recipe_is_rejected(self):
        import json, tempfile
        cache = json.loads((ROOT / 'runtime-cache.json').read_text()); cache['recipe'] = 'runtime-0000000000000000'
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'cache.json'; path.write_text(json.dumps(cache))
            errors = []
            self.check.check_cache(ROOT, path, errors)
        self.assertTrue(any('does not match the recipe of this tree' in e for e in errors), errors)

    @unittest.skipUnless(os.environ.get('VW_UPSTREAM_SOURCE') and os.environ.get('VW_BASE_VERSION_OUTPUT'),
                         'set VW_UPSTREAM_SOURCE (pinned checkout with tags) and VW_BASE_VERSION_OUTPUT (`/vaultwarden --version` of the base image)')
    def test_pinned_source_tag_patch_toolchain_and_web_vault_match_the_base_image(self):
        exit_code = self.check.main(['--repo', str(ROOT), '--upstream', os.environ['VW_UPSTREAM_SOURCE'],
                                     '--base-version-output', os.environ['VW_BASE_VERSION_OUTPUT'], '--no-cache'])
        self.assertEqual(exit_code, 0)

    @unittest.skipUnless(os.environ.get('VW_UPSTREAM_SOURCE'), 'set VW_UPSTREAM_SOURCE')
    def test_a_wrong_base_or_web_vault_is_reported_specifically(self):
        upstream = os.environ['VW_UPSTREAM_SOURCE']
        errors, found = self.check.check_recipe(self.recipe); found['commit_version'] = found['base_version']
        errors = []
        vault = self.check.check_upstream(upstream, found, ROOT / 'prototype/vaultwarden/deny-api-key-sso-only.patch', errors)
        self.assertEqual(errors, [])
        self.check.check_base_output('Vaultwarden 1.37.0\nWeb-Vault 2026.11.5', found, vault, errors)
        self.assertTrue(any('base image runs server 1.37.0' in e for e in errors), errors)
        errors = []
        self.check.check_base_output('Vaultwarden 1.38.0\nWeb-Vault 2026.10.0', found, vault, errors)
        self.assertTrue(any('WEB VAULT MISMATCH' in e and '2026.10.0' in e for e in errors), errors)
        wrong = dict(found, rust='1.99.0'); errors = []
        self.check.check_upstream(upstream, wrong, ROOT / 'prototype/vaultwarden/deny-api-key-sso-only.patch', errors)
        self.assertTrue(any('TOOLCHAIN MISMATCH' in e for e in errors), errors)
        wrong = dict(found, base_version='1.39.0'); errors = []
        self.check.check_upstream(upstream, wrong, ROOT / 'prototype/vaultwarden/deny-api-key-sso-only.patch', errors)
        self.assertTrue(any('tagged 1.38.0' in e for e in errors), errors)


if __name__ == '__main__':
    unittest.main()
