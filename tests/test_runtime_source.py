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
        self.assertRegex(recipe, r'(?m)^FROM docker\\.io/vaultwarden/server:\\d+\\.\\d+\\.\\d+-alpine@sha256:[0-9a-f]{64}$')
        self.assertRegex(recipe, r'(?m)^FROM docker\\.io/library/rust:\\d+\\.\\d+\\.\\d+-alpine\\d+\\.\\d+(@sha256:[0-9a-f]{64})? AS build$')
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


if __name__ == '__main__':
    unittest.main()
