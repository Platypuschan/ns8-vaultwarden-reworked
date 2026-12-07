"""Every runtime extension participates in the immutable recipe identity."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class DeviceRecipeTests(unittest.TestCase):
    def test_new_rust_and_patch_inputs_change_runtime_recipe(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / 'prototype/vaultwarden'
            shutil.copytree(ROOT / 'prototype/vaultwarden', target)
            def recipe():
                return subprocess.check_output(['bash', str(ROOT / '.github/scripts/runtime-tag')],
                                               cwd=root, text=True).strip()
            before = recipe()
            (target / 'device_test_input.rs').write_text('// additional source input\n')
            after_source = recipe()
            self.assertNotEqual(before, after_source, 'new Rust extension missing from recipe identity')
            (target / 'device_test_input.patch').write_text('# additional patch input\n')
            self.assertNotEqual(after_source, recipe(), 'new patch missing from recipe identity')
    def test_native_account_and_actual_runtime_are_a_required_joint_gate(self):
        import re
        import yaml
        workflow = yaml.safe_load((ROOT / '.github/workflows/prerelease.yml').read_text())
        self.assertIn('app-devices-account', workflow['jobs'])
        job = workflow['jobs']['app-devices-account']
        self.assertEqual(job['needs'], 'build')
        commands = '\n'.join(step.get('run', '') for step in job['steps'])
        self.assertIn('tests/app-devices/run_combined.py', commands)
        self.assertIn('--optimized', commands)
        self.assertIn('--vaultwarden-source', commands)
        self.assertIn('app-devices-account', workflow['jobs']['publish']['needs'])
        self.assertRegex((ROOT / 'APP_DEVICES_IDP_REF').read_text().strip(), r'^[0-9a-f]{40}$')
        self.assertRegex((ROOT / 'APP_DEVICES_IDP_IMAGE').read_text().strip(),
                         r'^ghcr\.io/platypuschan/idp-reworked-keycloak@sha256:[0-9a-f]{64}$')
        checkouts = [step for step in job['steps'] if step.get('uses', '').startswith('actions/checkout@')]
        paired = next(step for step in checkouts if step.get('with', {}).get('repository') == 'Platypuschan/ns8-idp-reworked')
        self.assertEqual(paired['with']['ref'], '${{ steps.device-idp.outputs.ref }}')
        self.assertFalse(paired['with']['persist-credentials'])

    def test_runtime_cache_candidate_builds_and_checks_before_publication(self):
        import yaml
        path = ROOT / '.github/workflows/runtime-candidate.yml'
        self.assertTrue(path.exists(), 'runtime recipe changes need a tested candidate to refresh the immutable cache')
        workflow = yaml.safe_load(path.read_text())
        job = workflow['jobs']['runtime']
        self.assertEqual(job['permissions']['contents'], 'read')
        self.assertEqual(job['permissions']['packages'], 'write')
        commands = '\n'.join(step.get('run', '') for step in job['steps'])
        self.assertLess(commands.index('podman build'), commands.index('tests/app-devices/runtime_bridge.py'))
        self.assertLess(commands.index('tests/app-devices/notifications.py'), commands.index('podman push'))
        self.assertIn('.github/scripts/runtime-tag', commands)
        self.assertIn('skopeo inspect', commands)
        self.assertNotIn('gh release', commands)

    def test_device_acceptance_is_a_required_prerelease_gate(self):
        import yaml
        workflow = yaml.safe_load((ROOT / '.github/workflows/prerelease.yml').read_text())
        self.assertIn('app-devices', workflow['jobs'], 'device acceptance is not wired into CI')
        job = workflow['jobs']['app-devices']
        self.assertEqual(job['needs'], 'build')
        commands = '\n'.join(step.get('run', '') for step in job['steps'])
        for script in ('runtime_bridge.py', 'notifications.py', 'refresh_race.py'):
            self.assertIn('tests/app-devices/' + script, commands)
        self.assertIn('VW_LEGACY_ENROLLMENT_IMAGE=', commands)
        self.assertIn('--race-hooks', commands)
        self.assertIn('app-devices', workflow['jobs']['publish']['needs'])


if __name__ == '__main__':
    unittest.main()
