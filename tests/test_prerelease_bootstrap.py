"""Offline parsed-workflow bootstrap replay, NOT native Core/QEMU acceptance.

VW CI 47766830974 failed on Debian/Rocky before the application suite:
LatestModuleLookupError metrics, catalog minimum Core 3.26.0 vs Core 3.23.2.
Model only Core 3.23.2 install-finalize's installer-argument overrides and
create-cluster's module lookup. Guest execution/download integrity and actual
module installation remain native CI gates, not claims of this fixture.
Shared input contract inspected at 8dfd9adc28635acdc3439f7f55f65771925c4f8e.
"""
from pathlib import Path
from types import SimpleNamespace
import copy
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
SHA = '8dfd9adc28635acdc3439f7f55f65771925c4f8e'
MODULES = {'traefik': '4.2.6', 'ldapproxy': '1.4.0',
           'loki': '1.5.3', 'metrics': '1.7.1'}
IMAGES = [f'ghcr.io/nethserver/{name}:{version}' for name, version in MODULES.items()]
IMAGE = 'ghcr.io/platypuschan/vaultwarden-reworked:candidate-0123456789ab'
LEADER = '192.168.77.10'


def resolve(value, leg):
    """Evaluate only this repository's trusted workflow input expressions."""
    if not isinstance(value, str) or not value.startswith('${{'):
        return value
    expression = value[3:-2].strip().replace('&&', ' and ').replace('||', ' or ')
    expression = re.sub(r'!(?!=)', 'not ', expression)
    return eval(expression, {'__builtins__': {}}, {
        'matrix': SimpleNamespace(**leg),
        'needs': SimpleNamespace(build=SimpleNamespace(outputs=SimpleNamespace(
            image=IMAGE, candidate='candidate-0123456789ab'))),
        'github': SimpleNamespace(sha='0123456789abcdef'),
        'format': lambda pattern, *args: pattern.format(*args),
    })


# Command boundaries only: no SSH, registry, engine or guest execution.
ADAPTER = r'''import json, os, pathlib, shlex, subprocess, sys
root = pathlib.Path(os.environ['BOOTSTRAP_STATE'])
if pathlib.Path(sys.argv[0]).name == 'ssh':
    command = shlex.split(' '.join(sys.argv[2:]))
    if command[:3] == ['bash', '-s', '--'] or command == ['bash', '-s']:
        body = sys.stdin.read()
        install = next(line for line in body.splitlines() if line.startswith('bash install.sh '))
        result = subprocess.run(['bash', '-euc', install, '--', *command[3:]], cwd=root)
        sys.exit(result.returncode)
    if command[0] == 'create-cluster':
        overrides = json.loads((root / 'overrides.json').read_text())
        # Captured catalog failure: no metrics compatible with Core 3.23.2.
        if 'metrics' not in overrides:
            sys.exit('LatestModuleLookupError: metrics')
        (root / 'cluster-created').touch()
        sys.exit(0)
    sys.exit('unexpected SSH boundary')
# Model install-finalize: empty storage, overrides recorded BEFORE cluster creation.
args = sys.argv[1:]
if not args or args[0] != 'ghcr.io/nethserver/core:3.23.2':
    sys.exit('supported Core 3.23.2 baseline changed')
expected = json.loads(os.environ['BOOTSTRAP_IMAGES'])
overrides = {}
for image in args[1:]:
    if image not in expected:
        sys.exit('unverified bootstrap image: ' + image)
    overrides[image.rsplit('/', 1)[-1].split(':', 1)[0]] = image
(root / 'overrides.json').write_text(json.dumps(overrides))
'''


class PrereleaseBootstrap(unittest.TestCase):
    def replay(self, leg, inputs):
        inputs = {key: resolve(value, leg) for key, value in inputs.items()}
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            for name in ('ssh', 'install-model'):
                path = state / name
                path.write_text('#!' + sys.executable + '\n' + ADAPTER)
                path.chmod(0o755)
            (state / 'install.sh').write_text(
                '#!/bin/bash\nexec "$BOOTSTRAP_STATE/install-model" "$@"\n')
            (state / 'install.sh').chmod(0o755)
            # Run actual Rocky and VW install wrappers; replace only the suite
            # boundary, so its forwarded leader/image/install args are observed.
            wrapper = state / 'tests/ns8/bootstrap-rocky.sh'
            wrapper.parent.mkdir(parents=True)
            wrapper.write_text((ROOT / 'tests/ns8/bootstrap-rocky.sh').read_text())
            (state / 'test-module-install.sh').write_text(
                (ROOT / 'test-module-install.sh').read_text())
            (state / 'test-module.sh').write_text(
                'test -f "$BOOTSTRAP_STATE/cluster-created" || exit 91\n'
                'printf "%s\\n" "$@" > "$BOOTSTRAP_STATE/suite-args"\n')
            env = dict(os.environ, PATH=directory + os.pathsep + os.environ['PATH'],
                       BOOTSTRAP_STATE=directory, BOOTSTRAP_IMAGES=json.dumps(IMAGES),
                       COREMODULES=inputs.get('coremodules', ''))
            if inputs['setup_cluster']:
                # Shared workflow installs via INSTALL_ARGS, not COREMODULES;
                # image_url is passed to the custom script before its args.
                commands = [['bash', '-ec', 'install.sh ' + inputs['install_args']],
                            ['ssh', 'ns8', 'create-cluster ' + LEADER + ':55820'],
                            ['bash', str(state / inputs['script']), LEADER,
                             inputs['image_url'], *shlex.split(inputs['args'])]]
            else:
                commands = [['bash', str(state / inputs['script']), LEADER,
                             *shlex.split(inputs['args'])]]
            result = subprocess.CompletedProcess([], 1, '', 'no bootstrap command')
            for command in commands:
                result = subprocess.run(command, env=env, cwd=state, text=True,
                                        capture_output=True, timeout=10)
                if result.returncode:
                    break
            overrides = state / 'overrides.json'
            suite = state / 'suite-args'
            return (result, json.loads(overrides.read_text()) if overrides.exists() else {},
                    (state / 'cluster-created').exists(),
                    suite.read_text().splitlines() if suite.exists() else [])

    def test_both_release_legs_pin_all_modules_before_cluster_creation(self):
        workflow = yaml.safe_load((ROOT / '.github/workflows/prerelease.yml').read_text())
        qemu = workflow['jobs']['qemu']
        self.assertEqual(qemu['strategy']['matrix']['include'], [
            {'distro': 'debian13', 'bootstrap': False},
            {'distro': 'rocky9', 'bootstrap': True}])
        self.assertFalse(qemu['strategy']['fail-fast'])
        self.assertEqual(qemu['needs'], 'build')
        self.assertEqual(workflow['jobs']['publish']['needs'], [
            'build', 'app-devices', 'app-devices-account', 'protocol', 'admin-browser', 'qemu'])
        self.assertNotIn('continue-on-error', qemu)
        for leg in qemu['strategy']['matrix']['include']:
            with self.subTest(distro=leg['distro']):
                result, overrides, created, suite = self.replay(leg, qemu['with'])
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(overrides, dict(zip(MODULES, IMAGES)))
                self.assertTrue(created)
                self.assertEqual(suite, [LEADER, IMAGE, 'install'])
                # Remove metrics ONLY at this leg's consumed input seam. Neither
                # the unused input nor a cached image may conceal the failure.
                broken = copy.deepcopy(qemu['with'])
                key = 'coremodules' if leg['bootstrap'] else 'install_args'
                broken[key] = resolve(broken.get(key, ''), leg).replace(IMAGES[-1], '')
                result, _, created, suite = self.replay(leg, broken)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('LatestModuleLookupError: metrics', result.stderr)
                self.assertFalse(created)
                self.assertFalse(suite)
        self.assertEqual(qemu['uses'],
            'NethServer/ns8-github-actions/.github/workflows/test-on-qemu.yml@' + SHA)
        self.assertEqual(qemu['with']['ci_actions_ref'], SHA)


if __name__ == '__main__':
    unittest.main()
