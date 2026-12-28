"""The real promotion script against a real OCI registry (opt-in: PROMOTION_E2E=1).

Boundary: a `registry:3` container on 127.0.0.1 stands in for ghcr.io and the real skopeo talks to it;
`gh` is a recording stand-in for the GitHub API. Every case asserts what the registry really holds
afterwards and how many writes (skopeo copy / gh release create) were issued.
"""
import json
import os
import secrets
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / '.github/scripts/promote-release'
E2E = os.environ.get('PROMOTION_E2E') == '1'
REGISTRY_IMAGE = os.environ.get('PROMOTION_REGISTRY_IMAGE', 'docker.io/library/registry:3')
MODULE_SOURCE = os.environ.get('PROMOTION_MODULE_SOURCE', 'docker://docker.io/library/alpine:3.24.2')
RUNTIME_SOURCE = os.environ.get('PROMOTION_RUNTIME_SOURCE', 'docker://docker.io/library/busybox:latest')
FOREIGN_SOURCE = os.environ.get('PROMOTION_FOREIGN_SOURCE', 'docker://docker.io/library/hello-world:latest')


def run(*args, **kw):
    kw.setdefault('capture_output', True); kw.setdefault('text', True)
    return subprocess.run(args, **kw)


@unittest.skipUnless(E2E, 'set PROMOTION_E2E=1 (needs podman, skopeo and network for the three small test images)')
class PromoteRelease(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with socket.socket() as s:
            s.bind(('127.0.0.1', 0)); cls.port = s.getsockname()[1]
        cls.name = 'promote-registry-' + secrets.token_hex(4)
        r = run('podman', 'run', '-d', '--name', cls.name, '-p', f'127.0.0.1:{cls.port}:5000', REGISTRY_IMAGE)
        assert r.returncode == 0, r.stderr
        cls.addClassCleanup(cls.cleanup)
        cls.host = f'127.0.0.1:{cls.port}'
        for _ in range(60):
            if run('skopeo', 'list-tags', '--tls-verify=false', f'docker://{cls.host}/none/none').stderr.find('refused') < 0: break
            time.sleep(0.5)
        for source, target in ((MODULE_SOURCE, 'app/module:candidate-1'), (RUNTIME_SOURCE, 'app/runtime:candidate-1'), (FOREIGN_SOURCE, 'app/foreign:x')):
            r = run('skopeo', 'copy', '--dest-tls-verify=false', source, f'docker://{cls.host}/{target}')
            assert r.returncode == 0, r.stderr
        cls.module_digest = cls.digest('app/module:candidate-1')
        cls.runtime_digest = cls.digest('app/runtime:candidate-1')
        cls.foreign_digest = cls.digest('app/foreign:x')
        assert len({cls.module_digest, cls.runtime_digest, cls.foreign_digest}) == 3

    @classmethod
    def cleanup(cls):
        run('podman', 'rm', '-f', '--volumes', cls.name)
        assert run('podman', 'container', 'exists', cls.name).returncode != 0

    @classmethod
    def digest(cls, ref):
        r = run('skopeo', 'inspect', '--tls-verify=false', f'docker://{cls.host}/{ref}', '--format', '{{.Digest}}')
        return r.stdout.strip() if r.returncode == 0 else None

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='promote-')); self.addCleanup(shutil.rmtree, self.tmp)
        self.log = self.tmp / 'calls.log'; self.releases = self.tmp / 'releases'
        bin_dir = self.tmp / 'bin'; bin_dir.mkdir()
        real_skopeo = shutil.which('skopeo')
        (bin_dir / 'skopeo').write_text(f'#!/bin/bash\n[[ "$1" == copy ]] && echo "copy $*" >> "{self.log}"\nexec {real_skopeo} "$@"\n')
        (bin_dir / 'gh').write_text(f'''#!/bin/bash
case "$1 $2" in
  "release view")
     if [[ -n "${{GH_VIEW_FAIL:-}}" ]]; then echo "${{GH_VIEW_ERROR:-HTTP 502: Bad Gateway}}" >&2; exit 1; fi
     if [[ -f "{self.releases}/$3" ]]; then exit 0; fi
     echo "release not found" >&2; exit 1 ;;
  "release create") echo "release $*" >> "{self.log}"; mkdir -p "{self.releases}"; touch "{self.releases}/$3" ;;
  *) exit 99 ;;
esac
''')
        for f in bin_dir.iterdir(): f.chmod(0o755)
        (self.tmp / 'notes.md').write_text('notes')
        self.version = '9.8.7-rc.' + secrets.token_hex(2).replace('a', '1').replace('b', '2').replace('c', '3').replace('d', '4').replace('e', '5').replace('f', '6')
        self.env = dict(os.environ, PATH=f'{bin_dir}:{os.environ["PATH"]}', REGISTRY_TLS_VERIFY='false',
                        SOURCE_MODULE=f'{self.host}/app/module:candidate-1', SOURCE_RUNTIME=f'{self.host}/app/runtime@{self.runtime_digest}',
                        VERSION=self.version, STABLE='false', QEMU_RESULT='success', SCAN_RESULT='success',
                        NOTES_FILE=str(self.tmp / 'notes.md'), RELEASE_TITLE='fixture', RELEASE_TARGET='0' * 40)
        self.set_destinations()

    def set_destinations(self):
        self.env['DEST_MODULE'] = f'{self.host}/app/module:{self.env["VERSION"]}'
        self.env['DEST_RUNTIME'] = f'{self.host}/app/runtime:{self.env["VERSION"]}'

    def promote(self, **overrides):
        env = dict(self.env, **overrides)
        if 'VERSION' in overrides:
            env['DEST_MODULE'] = f'{self.host}/app/module:{env["VERSION"]}'; env['DEST_RUNTIME'] = f'{self.host}/app/runtime:{env["VERSION"]}'
        return run('bash', str(SCRIPT), env=env)

    def writes(self):
        return self.log.read_text().splitlines() if self.log.exists() else []

    def tags(self, repo, version=None):
        return self.digest(f'app/{repo}:{version or self.version}')

    def test_fresh_promotion_writes_both_tags_and_the_release(self):
        r = self.promote()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.tags('module'), self.tags('runtime')), (self.module_digest, self.runtime_digest))
        self.assertEqual(len(self.writes()), 3)

    def test_wrong_stable_flag_or_version_shape_writes_nothing(self):
        for overrides in (dict(STABLE='true'), dict(VERSION='9.8.7', STABLE='false'), dict(VERSION='v9', STABLE='false'), dict(STABLE='yes')):
            with self.subTest(**overrides):
                r = self.promote(**overrides)
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertIn('promotion denied', r.stderr)
                self.assertEqual(self.writes(), [])
                v = overrides.get('VERSION', self.version)
                self.assertEqual((self.tags('module', v), self.tags('runtime', v)), (None, None))

    def test_a_partly_published_correct_artifact_is_resumed_without_rewriting_it(self):
        self.assertEqual(run('skopeo', 'copy', '--src-tls-verify=false', '--dest-tls-verify=false', '--preserve-digests',
                             f'docker://{self.host}/app/module:candidate-1', f'docker://{self.host}/app/module:{self.version}').returncode, 0)
        r = self.promote()
        self.assertEqual(r.returncode, 0, r.stderr)
        copies = [w for w in self.writes() if w.startswith('copy')]
        self.assertEqual(len(copies), 1, 'only the missing runtime tag is written')
        self.assertIn('/app/runtime:', copies[0])
        self.assertEqual((self.tags('module'), self.tags('runtime')), (self.module_digest, self.runtime_digest))

    def test_a_finished_promotion_can_be_repeated_without_any_write(self):
        self.assertEqual(self.promote().returncode, 0)
        before = len(self.writes())
        r = self.promote()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(self.writes()), before)

    def test_another_artifact_under_the_version_is_denied_and_nothing_else_is_written(self):
        for repo, other in (('module', 'app/foreign:x'), ('runtime', 'app/foreign:x')):
            with self.subTest(taken=repo):
                version = self.version + ('m' if repo == 'module' else 'r')
                self.assertEqual(run('skopeo', 'copy', '--src-tls-verify=false', '--dest-tls-verify=false', '--preserve-digests',
                                     f'docker://{self.host}/{other}', f'docker://{self.host}/app/{repo}:{version}').returncode, 0)
                before = len(self.writes())
                r = self.promote(VERSION=version)
                self.assertEqual(r.returncode, 1)
                self.assertIn('another digest', r.stderr)
                self.assertEqual(len(self.writes()), before)
                self.assertEqual(self.tags('runtime' if repo == 'module' else 'module', version), None, 'the other tag stays unwritten')
                self.assertEqual(self.tags(repo, version), self.foreign_digest)

    def test_failed_or_missing_gates_never_promote(self):
        for overrides in (dict(QEMU_RESULT='failure'), dict(QEMU_RESULT='skipped'), dict(QEMU_RESULT=''), dict(SCAN_RESULT='failure'),
                          dict(SCAN_RESULT='skipped'), dict(SCAN_RESULT='cancelled'), dict(SCAN_RESULT='')):
            with self.subTest(**overrides):
                r = self.promote(**overrides)
                self.assertEqual(r.returncode, 1)
                self.assertEqual(self.writes(), [])
                self.assertEqual((self.tags('module'), self.tags('runtime')), (None, None))

    def test_missing_source_or_unreachable_registry_writes_nothing(self):
        r = self.promote(SOURCE_MODULE=f'{self.host}/app/module:does-not-exist')
        self.assertEqual((r.returncode, self.writes()), (1, []))
        r = self.promote(SOURCE_MODULE='127.0.0.1:1/app/module:candidate-1')
        self.assertEqual((r.returncode, self.writes()), (1, []))

    def test_invalid_release_inputs_write_nothing(self):
        (self.tmp / 'empty.md').write_text('')
        cases = (dict(RELEASE_TARGET=''), dict(RELEASE_TARGET='main'), dict(RELEASE_TARGET='abc'), dict(RELEASE_TITLE=''),
                 dict(NOTES_FILE=str(self.tmp / 'missing.md')), dict(NOTES_FILE=str(self.tmp / 'empty.md')), dict(NOTES_FILE=''))
        for overrides in cases:
            with self.subTest(**overrides):
                env = dict(self.env, **overrides)
                r = run('bash', str(SCRIPT), env=env)
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertIn('promotion denied', r.stderr)
                self.assertEqual(self.writes(), [], 'no registry or release write before the inputs are valid')
                self.assertEqual((self.tags('module'), self.tags('runtime')), (None, None))
        env = dict(self.env); env.pop('RELEASE_TARGET')
        r = run('bash', str(SCRIPT), env=env)
        self.assertEqual((r.returncode, self.writes()), (1, []))

    def test_a_github_read_error_is_not_read_as_absent_release(self):
        r = self.promote(GH_VIEW_FAIL='1')
        self.assertEqual(r.returncode, 1)
        self.assertIn('cannot read the GitHub release', r.stderr)
        self.assertEqual(self.writes(), [])
        self.assertEqual((self.tags('module'), self.tags('runtime')), (None, None))

    def test_generic_not_found_and_access_errors_are_not_an_absent_release(self):
        """R4.1: gh answers a wrong repository / missing rights with HTTP 404 Not Found as well."""
        for message in ('HTTP 404: Not Found (https://api.github.com/repos/o/r/releases/tags/v1)',
                        'HTTP 404: Not Found', 'Not Found', 'repository not found',
                        'HTTP 401: Bad credentials', 'HTTP 403: Resource not accessible by integration',
                        'release not found: rate limited', 'could not find release not found'):
            with self.subTest(message=message):
                r = self.promote(GH_VIEW_FAIL='1', GH_VIEW_ERROR=message)
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertIn('cannot read the GitHub release', r.stderr)
                self.assertEqual(self.writes(), [], 'no registry or release write')
                self.assertEqual((self.tags('module'), self.tags('runtime')), (None, None))

    def test_the_exact_missing_release_message_still_publishes(self):
        r = self.promote(GH_VIEW_FAIL='1', GH_VIEW_ERROR='release not found')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(sorted(w.split()[0] for w in self.writes()), ['copy', 'copy', 'release'])

    def test_a_partly_published_artifact_resumes_when_the_release_is_missing_only(self):
        self.assertEqual(self.promote().returncode, 0)
        (self.releases / self.version).unlink()
        before = len(self.writes())
        r = self.promote()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual([w.split()[0] for w in self.writes()[before:]], ['release'], 'only the missing release is created')

    def shimmed_inspect_error(self, target, message):
        """The real skopeo, except that the FIRST read of `target` answers with `message` (a tool seam: every
        later read and every copy is real). Returns the marker file that shows the injection happened."""
        real = shutil.which('skopeo'); shim = self.tmp / 'bin/skopeo'; once = self.tmp / ('read-failed-' + secrets.token_hex(3))
        shim.write_text(f'''#!/bin/bash
if [[ "$1" == inspect && "$*" == *"docker://{target}"* && ! -f "{once}" ]]; then
 touch "{once}"
 printf '%s\\n' '{message}' >&2
 exit 1
fi
[[ "$1" == copy ]] && echo "copy $*" >> "{self.log}"
exec "{real}" "$@"
'''); shim.chmod(0o755)
        return once

    def test_an_ambiguous_registry_read_error_is_not_absence_and_keeps_an_existing_version(self):
        """R4.2: a generic 404 / 401 / 403 / 5xx / network error is not the registry saying 'manifest unknown'."""
        messages = (
            'reading manifest: received unexpected HTTP status: 404 Not Found',
            'level=fatal msg="Error parsing image name: reading manifest 1 in host/app/module: received unexpected HTTP status: 404 Not Found"',
            'reading manifest 1 in host/app/module: unauthorized: authentication required',
            'reading manifest 1 in host/app/module: denied: requested access to the resource is denied',
            'reading manifest 1 in host/app/module: received unexpected HTTP status: 403 Forbidden',
            'reading manifest 1 in host/app/module: received unexpected HTTP status: 502 Bad Gateway',
            'pinging container registry host: dial tcp 127.0.0.1:1: connect: connection refused',
            'Not Found', 'not found', 'repository not found',
            'proxy says: manifest unknown', 'reading manifest 1 in host/app/module: manifest unknown but the cache is cold',
            'reading manifest 1 in host/app/module: manifest unknown\nreading manifest: 404 Not Found',
        )
        for slot in ('DEST_MODULE', 'DEST_RUNTIME'):
            for index, message in enumerate(messages):
                with self.subTest(slot=slot, message=message[:60]):
                    version = f'{self.version}x{index}{slot[5].lower()}'
                    self.set_version(version)
                    repo = 'module' if slot == 'DEST_MODULE' else 'runtime'
                    # an existing, foreign artifact holds the version tag of the destination that cannot be read reliably
                    self.assertEqual(run('skopeo', 'copy', '--src-tls-verify=false', '--dest-tls-verify=false', '--preserve-digests',
                                         f'docker://{self.host}/app/foreign:x', f'docker://{self.host}/app/{repo}:{version}').returncode, 0)
                    marker = self.shimmed_inspect_error(self.env[slot], message)
                    log_before = len(self.writes())
                    r = self.promote()
                    self.assertTrue(marker.exists(), 'the ambiguous read was really injected')
                    self.assertEqual(r.returncode, 1, r.stderr)
                    self.assertIn('cannot read', r.stderr)
                    self.assertEqual(len(self.writes()), log_before, 'no registry or release write after an ambiguous read')
                    self.assertEqual(self.tags(repo, version), self.foreign_digest, 'the existing version is preserved')
                    other = 'runtime' if repo == 'module' else 'module'
                    self.assertEqual(self.tags(other, version), None)
                    self.assertFalse(self.releases.exists() and (self.releases / version).exists())
        self.restore_shim()

    def test_the_registrys_own_manifest_or_name_unknown_is_absence_and_publishes(self):
        for index, message in enumerate(('level=fatal msg="Error parsing image name \\"docker://h/app/m:1\\": reading manifest 1 in h/app/m: manifest unknown"',
                                         'reading manifest 1 in h/app/m: name unknown')):
            with self.subTest(message=message):
                version = f'{self.version}p{index}'
                self.set_version(version)
                self.shimmed_inspect_error(self.env['DEST_MODULE'], message)
                before = len(self.writes())
                r = self.promote()
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(sorted(w.split()[0] for w in self.writes()[before:]), ['copy', 'copy', 'release'])
                self.assertEqual((self.tags('module', version), self.tags('runtime', version)), (self.module_digest, self.runtime_digest))
        self.restore_shim()

    def set_version(self, version):
        self.env['VERSION'] = version; self.set_destinations()

    def restore_shim(self):
        shim = self.tmp / 'bin/skopeo'; real = shutil.which('skopeo')
        shim.write_text(f'#!/bin/bash\n[[ "$1" == copy ]] && echo "copy $*" >> "{self.log}"\nexec {real} "$@"\n'); shim.chmod(0o755)

    def test_existing_release_is_not_created_twice(self):
        (self.releases).mkdir(); (self.releases / self.version).touch()
        r = self.promote()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse([w for w in self.writes() if w.startswith('release')])


class ScriptContract(unittest.TestCase):
    def test_the_script_validates_before_any_registry_access(self):
        text = SCRIPT.read_text()
        first_registry_call = min(text.index('skopeo inspect'), text.index('gh release view'), text.index('release_state_of)'))
        for check in ('QEMU_RESULT', 'SCAN_RESULT', 'a stable release needs', 'must be released as stable', 'RELEASE_TARGET must be', 'RELEASE_TITLE is not set', 'is not a non-empty file'):
            self.assertLess(text.index(check), first_registry_call, check)
        self.assertLess(text.index('state_of "$DEST_RUNTIME"'), text.index('skopeo copy'))

    def test_shell_syntax(self):
        self.assertEqual(run('bash', '-n', str(SCRIPT)).returncode, 0)

    def test_the_workflow_uses_the_script_and_needs_the_gates(self):
        import yaml  # Vaultwarden: stable <=> no -rc suffix, derived in the step
        wf = yaml.safe_load((ROOT / '.github/workflows/prerelease.yml').read_text())
        publish = wf['jobs']['publish']
        self.assertTrue({'build', 'protocol', 'admin-browser', 'qemu', 'scan-policy'} <= set(publish['needs']))
        step = next(s for s in publish['steps'] if 'promote-release' in s.get('run', ''))
        self.assertEqual(step['env']['QEMU_RESULT'], '${{ needs.qemu.result }}')
        self.assertEqual(step['env']['SCAN_RESULT'], '${{ needs.scan-policy.result }}')
        self.assertNotIn('skopeo copy', step['run'])


if __name__ == '__main__':
    unittest.main()
