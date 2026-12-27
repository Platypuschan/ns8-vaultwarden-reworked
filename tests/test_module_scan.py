"""The binding scan gate against the ACTUALLY built scratch module (opt-in: SCAN_E2E=1).

Real: the repository's own module build, skopeo's docker-archive export, the pinned Trivy 0.77.0 image.
A scratch payload module has no OS or language package, so Trivy legitimately reports no Results. The
policy must accept exactly that report - and only with the proven identity of the scanned archive - while
fabricated, trimmed, mismatching or unbound reports of the same shape stay blocked.
Boundary: local image names only (nothing is published); no CVE database fixture is invented.
"""
import copy
import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / '.github/scripts/scan_policy.py'
POLICY = ROOT / '.github/trivy-policy.json'
E2E = os.environ.get('SCAN_E2E') == '1'
TRIVY = os.environ.get('SCAN_TRIVY_IMAGE', 'ghcr.io/aquasecurity/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36')
OTHER = os.environ.get('SCAN_OTHER_IMAGE', 'docker.io/library/busybox:latest')


def run(*args, **kw):
    kw.setdefault('capture_output', True); kw.setdefault('text', True)
    return subprocess.run(args, **kw)


def image_ids():
    return set(run('podman', 'images', '-aq', '--no-trunc').stdout.split())


def build_module(image):
    # the module stage exactly as build-images.sh's second command (the server image is not needed: it only
    # appears as the org.nethserver.images label)
    return run('buildah', 'bud', '--layers', '-t', image, '-f', 'Containerfile', '.', cwd=ROOT)


@unittest.skipUnless(E2E, 'set SCAN_E2E=1 (needs buildah, podman, skopeo and the pinned Trivy image)')
class ModuleScan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix='module-scan-')); os.chmod(cls.tmp, 0o755)
        cls.image = 'localhost/module-scan-' + secrets.token_hex(4) + '/vaultwarden-reworked'
        cls.before = image_ids(); cls.containers = set(run('buildah', 'containers', '-q').stdout.split())
        cls.addClassCleanup(cls.cleanup)
        r = build_module(cls.image)
        assert r.returncode == 0, r.stderr[-2000:]
        cls.archive = cls.tmp / 'image-1.tar'
        r = run('skopeo', 'copy', 'containers-storage:' + cls.image, f'docker-archive:{cls.archive}:scan:latest')
        assert r.returncode == 0, r.stderr
        cls.other = cls.tmp / 'image-2.tar'
        r = run('skopeo', 'copy', 'docker://' + OTHER, f'docker-archive:{cls.other}:scan:latest')
        assert r.returncode == 0, r.stderr
        cls.report = cls.tmp / 'report-1.json'
        r = run('podman', 'run', '--rm', '--name', 'module-scan-trivy-' + secrets.token_hex(4), '-v', f'{cls.tmp}:/work:ro', TRIVY,
                'image', '--input', '/work/image-1.tar', '--format', 'json', '--scanners', 'vuln', '--quiet')
        assert r.returncode == 0, r.stderr
        cls.report.write_text(r.stdout); cls.data = json.loads(r.stdout)

    @classmethod
    def cleanup(cls):
        for c in set(run('buildah', 'containers', '-q').stdout.split()) - cls.containers:
            run('buildah', 'rm', c)
        run('podman', 'rmi', '-f', cls.image)
        for i in image_ids() - cls.before:
            run('podman', 'rmi', '-f', i)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def policy(self, report, archive='default', extra=()):
        path = self.tmp / 'candidate.json'; path.write_text(json.dumps(report))
        args = ['python3', '-I', str(SCRIPT), '--policy', str(POLICY)]
        archive = self.archive if archive == 'default' else archive
        if archive is not None: args += ['--image-archive', str(archive)]
        return run(*args, *extra, str(path))

    def test_the_real_scratch_module_has_no_results_and_is_a_real_trivy_0_77_0_scan(self):
        self.assertEqual(self.data['Trivy']['Version'], '0.77.0')
        self.assertFalse(self.data.get('Results'), 'a scratch payload has nothing Trivy can match')
        self.assertEqual(self.data['ArtifactType'], 'container_image')
        self.assertTrue(self.data['Metadata']['DiffIDs'])

    def test_the_actual_scan_of_the_actual_module_passes_with_the_archive_identity(self):
        r = self.policy(self.data)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('OK scan policy', r.stdout)

    def test_the_same_report_without_the_archive_binding_is_blocked(self):
        r = self.policy(self.data, archive=None)
        self.assertEqual(r.returncode, 1, r.stdout); self.assertIn('no --image-archive', r.stdout)

    def test_a_report_of_another_image_does_not_pass_for_this_archive(self):
        r = self.policy(self.data, archive=self.other)
        self.assertEqual(r.returncode, 1, r.stdout); self.assertIn('Metadata.ImageID', r.stdout)

    def test_fabricated_or_damaged_reports_of_the_same_shape_are_blocked(self):
        d = self.data
        variants = {
            'empty results entry': {**d, 'Results': [{}]},
            'metadata removed': {k: v for k, v in d.items() if k != 'Metadata'},
            'bare identity only': {k: d[k] for k in ('SchemaVersion', 'ArtifactID', 'ArtifactName', 'ArtifactType')},
            'foreign image id': {**d, 'Metadata': {**d['Metadata'], 'ImageID': 'sha256:' + '1' * 64}},
            'foreign layers': {**d, 'Metadata': {**d['Metadata'], 'DiffIDs': ['sha256:' + '2' * 64]}},
            'layers list dropped': {**d, 'Metadata': {k: v for k, v in d['Metadata'].items() if k != 'Layers'}},
            'zero size': {**d, 'Metadata': {**d['Metadata'], 'Size': 0}},
            'no trivy version': {k: v for k, v in d.items() if k != 'Trivy'},
        }
        for label, report in variants.items():
            with self.subTest(label):
                r = self.policy(report)
                self.assertEqual(r.returncode, 1, r.stdout); self.assertNotIn('OK scan policy', r.stdout)

    def test_a_report_with_a_blocking_finding_for_the_real_image_still_blocks(self):
        d = copy.deepcopy(self.data)
        d['Results'] = [{'Target': 'module (fixture)', 'Class': 'os-pkgs', 'Type': 'alpine', 'Vulnerabilities': [
            {'VulnerabilityID': 'CVE-2099-1', 'Severity': 'CRITICAL', 'PkgName': 'x', 'InstalledVersion': '1', 'FixedVersion': '2'}]}]
        r = self.policy(d)
        self.assertEqual(r.returncode, 1); self.assertIn('CVE-2099-1', r.stdout)

    def test_one_archive_per_report_is_required(self):
        r = self.policy(self.data, extra=('--image-archive', str(self.other)))
        self.assertEqual(r.returncode, 1); self.assertIn('once per report', r.stdout)

    def test_the_workflow_binds_every_report_to_its_archive(self):
        text = (ROOT / '.github/workflows/prerelease.yml').read_text()
        self.assertRegex(text, r'--image-archive')
        self.assertIn('scan_policy.py --policy .github/trivy-policy.json "${archives[@]}"', text)


if __name__ == '__main__':
    unittest.main()
