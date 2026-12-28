"""The binding scan gate against the ACTUALLY built scratch module and a real OS runtime (opt-in: SCAN_E2E=1).

Real: the repository's own module build, skopeo's docker-archive export, the pinned Trivy 0.77.0 image run
through .github/scripts/scan-image (which also writes the scan evidence), the real alpine runtime.
A scratch payload module has no OS or language package, so Trivy legitimately reports no Results. The
policy must accept exactly that report - only with the archive's identity, the archive's own proof of a
package-free payload and the evidence of a vulnerability scan - while fabricated, trimmed, tampered or
unbound reports of the same shape, a trimmed OS runtime and a secret-only scan stay blocked.
Boundary: local image names only (nothing is published); no CVE database fixture is invented.

Cleanup removes ONLY what this test created and registered (its image name, the builders and scanner
containers it recorded, the image's own ancestors that nobody else uses) - never a store-wide
before/after difference, so resources of concurrent jobs survive.
"""
import copy
import gzip
import hashlib
import importlib.util
import io
import json
import os
import secrets
import shutil
import subprocess
import tarfile
import tempfile
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / '.github/scripts/scan_policy.py'
SCAN_IMAGE = ROOT / '.github/scripts/scan-image'
POLICY = ROOT / '.github/trivy-policy.json'
E2E = os.environ.get('SCAN_E2E') == '1'
TRIVY = os.environ.get('SCAN_TRIVY_IMAGE', 'ghcr.io/aquasecurity/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36')
OTHER = os.environ.get('SCAN_OTHER_IMAGE', 'docker.io/library/busybox:latest')
RUNTIME = os.environ.get('SCAN_RUNTIME_IMAGE', 'docker.io/library/alpine:3.24.2')
IMAGE_NAME = 'vaultwarden-reworked'

_spec = importlib.util.spec_from_file_location('scan_policy_under_test', SCRIPT)
scan_policy = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(scan_policy)


def run(*args, **kw):
    kw.setdefault('capture_output', True); kw.setdefault('text', True)
    return subprocess.run(args, **kw)


def build_module(image, env_extra=None):
    # the module stage exactly as build-images.sh's second command (the server image is not needed: it only
    # appears as the org.nethserver.images label)
    return run('buildah', 'bud', '--layers', '-t', image, '-f', 'Containerfile', '.', cwd=ROOT, env=dict(os.environ, **(env_extra or {})))


def ancestors(image):
    """IDs of the parent chain of an image (what its own build created)."""
    chain, current = [], image
    for _ in range(64):
        parent = run('podman', 'image', 'inspect', current, '--format', '{{.Parent}}').stdout.strip()
        if not parent:
            break
        chain.append(parent); current = parent
    return chain


def tamper(archive, out, extra=None, fix_identity=False, every_layer=False):
    """Copy of a docker-archive whose first layer additionally holds `extra` ({name: bytes}).
    fix_identity=False leaves the configuration's DiffID alone (the layer no longer hashes to it)."""
    with tarfile.open(archive) as src:
        members = {m.name: src.extractfile(m).read() for m in src.getmembers() if m.isfile()}
    manifest = json.loads(members['manifest.json'])
    index = 0
    if every_layer:      # the layer that really holds the replaced file
        for i, name in enumerate(manifest[0]['Layers']):
            with tarfile.open(fileobj=io.BytesIO(members[name])) as t:
                if any(n in t.getnames() for n in extra or {}):
                    index = i
    layer_name = manifest[0]['Layers'][index]
    layer = io.BytesIO(members[layer_name])
    with tarfile.open(fileobj=layer, mode='a') as t:
        for name, data in (extra or {}).items():
            info = tarfile.TarInfo(name); info.size = len(data); info.mode = 0o644; t.addfile(info, io.BytesIO(data))
    members[layer_name] = layer.getvalue()
    if fix_identity:
        config = json.loads(members[manifest[0]['Config']])
        config['rootfs']['diff_ids'][index] = 'sha256:' + hashlib.sha256(members[layer_name]).hexdigest()
        members[manifest[0]['Config']] = json.dumps(config).encode()
    with tarfile.open(out, 'w') as t:
        for name, data in members.items():
            info = tarfile.TarInfo(name); info.size = len(data); t.addfile(info, io.BytesIO(data))
    return out


@unittest.skipUnless(E2E, 'set SCAN_E2E=1 (needs buildah, podman, skopeo and the pinned Trivy image)')
class ModuleScan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # everything this test may remove is registered BEFORE it is created
        cls.owned_builders, cls.owned_containers, cls.owned_ancestors = [], [], []
        cls.tmp = Path(tempfile.mkdtemp(prefix='module-scan-')); os.chmod(cls.tmp, 0o755)
        cls.image = 'localhost/module-scan-' + secrets.token_hex(4) + '/' + IMAGE_NAME
        cls.builder_log = cls.tmp / 'builders.log'
        cls.addClassCleanup(cls.cleanup)
        shim = cls.tmp / 'bin'; shim.mkdir()
        real = shutil.which('buildah')
        (shim / 'buildah').write_text(f'#!/bin/bash\nif [[ "$1" == from ]]; then\n result="$("{real}" "$@")" || exit $?\n'
                                      f' printf "%s\\n" "$result" >> "{cls.builder_log}"\n printf "%s\\n" "$result"\nelse exec "{real}" "$@"; fi\n')
        (shim / 'buildah').chmod(0o755)
        r = build_module(cls.image, {'PATH': f'{shim}:{os.environ["PATH"]}'})
        assert r.returncode == 0, r.stderr[-2000:]
        cls.owned_ancestors = ancestors(cls.image)
        cls.archive, cls.report_path, cls.evidence_path = cls.scan_dir('module', 'containers-storage:' + cls.image)
        cls.runtime = cls.scan_dir('runtime', 'docker://' + RUNTIME)
        cls.data = json.loads(cls.report_path.read_text())
        cls.other = cls.tmp / 'other.tar'
        r = run('skopeo', 'copy', 'docker://' + OTHER, f'docker-archive:{cls.other}:scan:latest'); assert r.returncode == 0, r.stderr

    @classmethod
    def scan_dir(cls, label, source):
        work = cls.tmp / label; work.mkdir(); os.chmod(work, 0o777)
        r = run('skopeo', 'copy', source, f'docker-archive:{work}/image-1.tar:scan:latest'); assert r.returncode == 0, r.stderr
        name = f'module-scan-trivy-{label}-' + secrets.token_hex(4)
        cls.owned_containers.append(name)
        r = run('bash', str(SCAN_IMAGE), str(work), '1', env=dict(os.environ, TRIVY_IMAGE=TRIVY, CONTAINER_ENGINE='podman', SCAN_CONTAINER_NAME=name))
        assert r.returncode == 0, r.stderr[-2000:]
        return work / 'image-1.tar', work / 'report-1.json', work / 'evidence-1.json'

    @classmethod
    def cleanup(cls):
        """Only registered resources; shared layers are removed unforced, so a layer someone else uses stays."""
        tmp = getattr(cls, 'tmp', None)
        builder_log = getattr(cls, 'builder_log', None)
        builders = list(getattr(cls, 'owned_builders', []))
        if builder_log is not None and builder_log.exists():
            builders += builder_log.read_text().split()
        for name in getattr(cls, 'owned_containers', []):
            run('podman', 'rm', '-f', '--volumes', name)
        for builder in dict.fromkeys(builders):
            run('buildah', 'rm', builder)
        image = getattr(cls, 'image', None)
        if image:
            run('podman', 'rmi', '-f', image)                 # the name this test chose
        for parent in getattr(cls, 'owned_ancestors', []):
            run('podman', 'rmi', parent)
        if tmp is not None:
            shutil.rmtree(tmp, ignore_errors=True)

    def policy(self, report, archive='default', evidence='default', extra=(), report_name='candidate.json', bind=True):
        """`bind`: the evidence names the bytes of THIS report, i.e. what an honest producer would have written for
        it - so the check under test is the one named by the case. bind=False hands over the evidence as it is."""
        path = self.tmp / report_name; path.write_text(json.dumps(report))
        args = ['python3', '-I', str(SCRIPT), '--policy', str(POLICY)]
        archive = self.archive if archive == 'default' else archive
        evidence = self.evidence_path if evidence == 'default' else evidence
        if bind and evidence is not None:
            bound = json.loads(Path(evidence).read_text()); bound['report_sha256'] = hashlib.sha256(path.read_bytes()).hexdigest()
            evidence = self.tmp / ('bound-' + report_name); evidence.write_text(json.dumps(bound))
        if archive is not None: args += ['--image-archive', str(archive)]
        if evidence is not None: args += ['--scan-evidence', str(evidence)]
        return run(*args, *extra, str(path))

    # ---- the real scratch module ---------------------------------------------------------------
    def payload(self):
        """{path: bytes} of the built module archive."""
        _, layers = scan_policy.archive_layers(self.archive)
        files = {}
        for _, blob in layers:
            raw = gzip.decompress(blob) if blob[:2] == b'\x1f\x8b' else blob
            with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
                files.update({m.name.lstrip('./'): tar.extractfile(m).read() for m in tar.getmembers() if m.isreg()})
        return files

    def test_the_real_module_scan_names_the_bundled_library_as_a_supported_debian_package(self):
        self.assertEqual(self.data['Trivy']['Version'], '0.77.0')
        self.assertEqual(self.data['ArtifactType'], 'container_image')
        self.assertEqual(self.data['Metadata']['OS']['Family'], 'debian')
        self.assertFalse(self.data['Metadata']['OS'].get('EOSL'), 'an unsupported release gets no security updates: no coverage')
        files = self.payload()
        provenance = json.loads(files['imageroot/lib/libargon2.provenance.json'])
        self.assertEqual(provenance['file']['sha256'], hashlib.sha256(files['imageroot/lib/libargon2.so.1']).hexdigest())
        self.assertIn('deb.debian.org', provenance['origin'])
        packages = [p for r in self.data['Results'] if r['Class'] == 'os-pkgs' for p in r.get('Packages') or []]
        self.assertEqual([p['Name'] for p in packages], ['libargon2-1'])
        found = packages[0]
        self.assertEqual(found['SrcName'], 'argon2')
        self.assertEqual(found['Version'] + '-' + found['Release'], provenance['version'])
        self.assertEqual(found['SrcVersion'] + '-' + found['SrcRelease'], provenance['source_version'])

    def test_a_wrong_library_or_inventory_in_the_real_module_blocks(self):
        files = self.payload()
        status = files['var/lib/dpkg/status.d/libargon2-1']
        cases = {
            'library bytes changed': {'imageroot/lib/libargon2.so.1': files['imageroot/lib/libargon2.so.1'] + b'x'},
            'inventory version changed': {'var/lib/dpkg/status.d/libargon2-1': status.replace(b'Version: ', b'Version: 9')},
            'inventory architecture changed': {'var/lib/dpkg/status.d/libargon2-1': status.replace(b'amd64', b'arm64')},
        }
        for label, extra in cases.items():
            with self.subTest(label):
                # the appended layer entry supersedes the file; evidence, identity and report binding are all made honest
                archive = tamper(self.archive, self.tmp / 'component.tar', extra, fix_identity=True, every_layer=True)
                evidence = json.loads(self.evidence_path.read_text()); evidence['archive_sha256'] = hashlib.sha256(archive.read_bytes()).hexdigest()
                (self.tmp / 'component-evidence.json').write_text(json.dumps(evidence))
                image_id, diff_ids = scan_policy.archive_identity(archive)
                report = copy.deepcopy(self.data)
                report['Metadata'].update(ImageID=image_id, DiffIDs=diff_ids, Layers=[{'DiffID': d} for d in diff_ids],
                                          ImageConfig={**report['Metadata']['ImageConfig'], 'rootfs': {'type': 'layers', 'diff_ids': diff_ids}})
                r = self.policy(report, archive=archive, evidence=self.tmp / 'component-evidence.json')
                self.assertEqual(r.returncode, 1, r.stdout); self.assertIn('libargon2', r.stdout)

    def test_an_injected_high_for_the_scanned_library_blocks_the_real_module(self):
        report = copy.deepcopy(self.data)
        result = next(r for r in report['Results'] if r['Class'] == 'os-pkgs')
        result.setdefault('Vulnerabilities', []).append({'VulnerabilityID': 'CVE-2099-INJECTED', 'Severity': 'HIGH',
                                                         'PkgName': 'libargon2-1', 'InstalledVersion': 'x', 'FixedVersion': 'y'})
        r = self.policy(report)
        self.assertEqual(r.returncode, 1, r.stdout); self.assertIn('CVE-2099-INJECTED', r.stdout)

    def test_an_sbom_like_report_without_the_real_inventory_blocks(self):
        report = copy.deepcopy(self.data)
        for result in report['Results']:
            result.pop('Packages', None)
        r = self.policy(report)
        self.assertEqual(r.returncode, 1, r.stdout); self.assertIn('libargon2', r.stdout)

    def test_scan_image_wrote_the_evidence_of_the_scan_that_really_ran(self):
        evidence = json.loads(self.evidence_path.read_text())
        self.assertEqual(evidence['scanners'], ['vuln'])
        self.assertEqual(evidence['trivy_version'], '0.77.0')
        self.assertEqual(evidence['archive_sha256'], hashlib.sha256(self.archive.read_bytes()).hexdigest())
        self.assertTrue(evidence['db']['UpdatedAt'] and evidence['db']['DownloadedAt'] and evidence['db']['Version'])

    # ---- R5.3: the evidence binds the report bytes that were produced -------------------------------
    def test_scan_image_binds_the_unchanged_report_bytes_in_the_evidence(self):
        evidence = json.loads(self.evidence_path.read_text())
        self.assertEqual(evidence['report_sha256'], hashlib.sha256(self.report_path.read_bytes()).hexdigest())
        r = run('python3', '-I', str(SCRIPT), '--policy', str(POLICY), '--image-archive', str(self.archive),
                '--scan-evidence', str(self.evidence_path), str(self.report_path))        # the producer's own files, unchanged
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_a_real_report_of_another_scan_does_not_pair_with_this_evidence(self):
        archive, report_path, evidence_path = self.runtime
        real = json.loads(report_path.read_text())
        # 1. the producer's own runtime files, unchanged: decided by the findings only
        r = run('python3', '-I', str(SCRIPT), '--policy', str(POLICY), '--image-archive', str(archive), '--scan-evidence', str(evidence_path), str(report_path))
        blocking = any(v.get('Severity') in ('HIGH', 'CRITICAL') and v.get('FixedVersion') for x in real['Results'] for v in x.get('Vulnerabilities') or [])
        self.assertEqual(r.returncode, 1 if blocking else 0, r.stdout)
        # 2. the findings removed from the real report, everything else kept, evidence as the producer wrote it
        no_findings = {**real, 'Results': [{k: v for k, v in x.items() if k != 'Vulnerabilities'} for x in real['Results']]}
        r = self.policy(no_findings, archive=archive, evidence=evidence_path, report_name='no-findings.json', bind=False)
        self.assertEqual(r.returncode, 1, r.stdout); self.assertIn('report_sha256', r.stdout)
        # 3. a real secret-only scan of the same runtime next to the real vulnerability evidence
        secret = self.real_secret_report(archive)
        r = self.policy(secret, archive=archive, evidence=evidence_path, report_name='secret-real.json', bind=False)
        self.assertEqual(r.returncode, 1, r.stdout); self.assertIn('report_sha256', r.stdout); self.assertNotIn('OK scan policy', r.stdout)
        # 4. a real report of a foreign image next to this archive's evidence
        r = self.policy(self.data, archive=archive, evidence=evidence_path, report_name='foreign.json', bind=False)
        self.assertEqual(r.returncode, 1, r.stdout); self.assertNotIn('OK scan policy', r.stdout)

    def test_results_do_not_excuse_a_foreign_report_identity(self):
        archive, report_path, evidence_path = self.runtime
        real = json.loads(report_path.read_text())
        foreign_id = {**real, 'Metadata': {**real['Metadata'], 'ImageID': self.data['Metadata']['ImageID']}}
        r = self.policy(foreign_id, archive=archive, evidence=evidence_path, report_name='foreign-id.json')     # evidence bound: only the identity is wrong
        self.assertEqual(r.returncode, 1, r.stdout); self.assertIn('not of the scanned archive', r.stdout)
        foreign_layers = {**real, 'Metadata': {**real['Metadata'], 'DiffIDs': ['sha256:' + '3' * 64]}}
        r = self.policy(foreign_layers, archive=archive, evidence=evidence_path, report_name='foreign-layers.json')
        self.assertEqual(r.returncode, 1, r.stdout); self.assertIn('not of the scanned archive', r.stdout)
        # the real foreign report with the runtime's targets added
        grafted = {**self.data, 'Results': real['Results']}
        r = self.policy(grafted, archive=archive, evidence=evidence_path, report_name='grafted.json')
        self.assertEqual(r.returncode, 1, r.stdout); self.assertIn('not of the scanned archive', r.stdout)

    def real_secret_report(self, archive):
        name = 'module-scan-secret-' + secrets.token_hex(4); self.owned_containers.append(name)
        cache = Path(tempfile.mkdtemp(prefix='secret-cache-', dir=self.tmp)); os.chmod(cache, 0o777)
        r = run('podman', 'run', '--rm', '--name', name, '-v', f'{archive.parent}:/work:ro', '-v', f'{cache}:/cache', '-e', 'TRIVY_CACHE_DIR=/cache',
                TRIVY, 'image', '--input', '/work/image-1.tar', '--format', 'json', '--scanners', 'secret', '--quiet')
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def test_the_actual_scan_of_the_actual_module_passes_with_archive_and_evidence(self):
        r = self.policy(self.data)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('OK scan policy', r.stdout)

    def test_the_same_report_without_archive_or_evidence_is_blocked(self):
        for kw in (dict(archive=None), dict(evidence=None)):
            r = self.policy(self.data, **kw)
            self.assertEqual(r.returncode, 1, r.stdout); self.assertIn('--scan-evidence', r.stdout)

    def test_a_report_of_another_image_does_not_pass_for_this_archive(self):
        evidence = json.loads(self.evidence_path.read_text())
        evidence['archive_sha256'] = hashlib.sha256(self.other.read_bytes()).hexdigest()
        (self.tmp / 'other-evidence.json').write_text(json.dumps(evidence))
        r = self.policy(self.data, archive=self.other, evidence=self.tmp / 'other-evidence.json')
        self.assertEqual(r.returncode, 1, r.stdout); self.assertIn('Metadata.ImageID', r.stdout)
        r = self.policy(self.data, archive=self.other)                     # evidence of the module's archive
        self.assertEqual(r.returncode, 1, r.stdout); self.assertIn('another archive', r.stdout)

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
        d['Results'] += [{'Target': 'module (fixture)', 'Class': 'os-pkgs', 'Type': 'alpine', 'Vulnerabilities': [
            {'VulnerabilityID': 'CVE-2099-1', 'Severity': 'CRITICAL', 'PkgName': 'x', 'InstalledVersion': '1', 'FixedVersion': '2'}]}]
        r = self.policy(d)
        self.assertEqual(r.returncode, 1); self.assertIn('CVE-2099-1', r.stdout)

    def test_one_archive_per_report_is_required(self):
        r = self.policy(self.data, extra=('--image-archive', str(self.other)))
        self.assertEqual(r.returncode, 1); self.assertIn('once per report', r.stdout)

    # ---- R5.2: the exception is tied to the bytes of a package-free payload ----------------------
    def test_a_tampered_module_archive_is_not_a_package_free_payload(self):
        cases = {
            'layer no longer hashes to its DiffID': ({'imageroot/extra': b'x'}, False),
            'consistent archive with an apk database': ({'lib/apk/db/installed': b'P:busybox\n'}, True),
            'consistent archive with an OS release': ({'etc/os-release': b'ID=alpine\n'}, True),
            'consistent archive with a lockfile': ({'ui/package-lock.json': b'{}'}, True),
            'consistent archive with a binary': ({'imageroot/bin/evil': b'\x7fELF\x02\x01\x01\x00'}, True),
        }
        for label, (extra, fix) in cases.items():
            with self.subTest(label):
                archive = tamper(self.archive, self.tmp / 'tampered.tar', extra, fix)
                evidence = json.loads(self.evidence_path.read_text())
                evidence['archive_sha256'] = hashlib.sha256(archive.read_bytes()).hexdigest()   # evidence of the tampered file itself
                (self.tmp / 'tampered-evidence.json').write_text(json.dumps(evidence))
                report = copy.deepcopy(self.data)
                if fix:   # the attacker also brings the report's identity in line with the new archive
                    image_id, diff_ids = scan_policy.archive_identity(archive)
                    report['Metadata'].update(ImageID=image_id, DiffIDs=diff_ids, Layers=[{'DiffID': d} for d in diff_ids],
                                              ImageConfig={**report['Metadata']['ImageConfig'], 'rootfs': {'type': 'layers', 'diff_ids': diff_ids}})
                r = self.policy(report, archive=archive, evidence=self.tmp / 'tampered-evidence.json')
                self.assertEqual(r.returncode, 1, r.stdout); self.assertNotIn('OK scan policy', r.stdout)

    # ---- R5.2: a real OS runtime ---------------------------------------------------------------
    def test_the_real_os_runtime_report_decides_by_its_findings_and_never_loses_its_coverage(self):
        archive, report_path, evidence_path = self.runtime
        real = json.loads(report_path.read_text())
        self.assertTrue(real['Results'], 'an OS runtime has package targets')
        self.assertEqual(json.loads(evidence_path.read_text())['scanners'], ['vuln'])
        blocking = any(v.get('Severity') in ('HIGH', 'CRITICAL') and v.get('FixedVersion')
                       for r in real['Results'] for v in r.get('Vulnerabilities') or [])
        original = self.policy(real, archive=archive, evidence=evidence_path, report_name='runtime.json')
        self.assertEqual(original.returncode, 1 if blocking else 0, original.stdout)
        # the same archive, the same evidence, only the Results removed: this must NEVER be green
        trimmed = {k: v for k, v in real.items() if k != 'Results'}
        r = self.policy(trimmed, archive=archive, evidence=evidence_path, report_name='runtime-trimmed.json')
        self.assertEqual(r.returncode, 1, r.stdout); self.assertIn('outside the payload roots', r.stdout)
        for results in ([], None, [{}]):
            r = self.policy({**real, 'Results': results}, archive=archive, evidence=evidence_path, report_name='runtime-trimmed.json')
            self.assertEqual(r.returncode, 1, r.stdout); self.assertNotIn('OK scan policy', r.stdout)

    def test_a_real_secret_only_scan_of_the_runtime_is_not_vulnerability_coverage(self):
        archive, _, evidence_path = self.runtime
        name = 'module-scan-secret-' + secrets.token_hex(4); self.owned_containers.append(name)
        cache = Path(tempfile.mkdtemp(prefix='secret-cache-', dir=self.tmp)); os.chmod(cache, 0o777)
        r = run('podman', 'run', '--rm', '--name', name, '-v', f'{archive.parent}:/work:ro', '-v', f'{cache}:/cache', '-e', 'TRIVY_CACHE_DIR=/cache',
                TRIVY, 'image', '--input', '/work/image-1.tar', '--format', 'json', '--scanners', 'secret', '--quiet')
        self.assertEqual(r.returncode, 0, r.stderr)
        secret_report = json.loads(r.stdout)
        self.assertFalse(any(v.get('Vulnerabilities') for v in secret_report.get('Results') or []))
        # what the secret-only run really left behind: no vulnerability database
        self.assertFalse((cache / 'db' / 'metadata.json').exists(), 'a secret-only scan downloads no vulnerability database')
        honest = {'scanners': ['secret'], 'archive_sha256': hashlib.sha256(archive.read_bytes()).hexdigest(),
                  'trivy_version': secret_report['Trivy']['Version'], 'db': None}
        (self.tmp / 'secret-evidence.json').write_text(json.dumps(honest))
        res = self.policy(secret_report, archive=archive, evidence=self.tmp / 'secret-evidence.json', report_name='secret.json')
        self.assertEqual(res.returncode, 1, res.stdout)
        self.assertIn('vulnerability scanner', res.stdout)

    def test_the_workflow_scans_with_scan_image_and_binds_every_report_to_archive_and_evidence(self):
        text = (ROOT / '.github/workflows/prerelease.yml').read_text()
        self.assertIn('.github/scripts/scan-image "$work" "$n"', text)
        self.assertRegex(text, r'--image-archive')
        self.assertIn('--scan-evidence', text)
        self.assertIn('scan_policy.py --policy .github/trivy-policy.json "${archives[@]}"', text)


class CleanupOwnership(unittest.TestCase):
    """R6.1: the cleanup of ModuleScan removes exactly what it registered, never a store-wide difference.
    The real cleanup function runs against a recording tool seam (nothing real is touched) in which an
    unrelated job has created a NEW builder, container and image while the scan was running."""

    def run_cleanup(self, ns):
        calls = []

        def recording(*args, **kw):
            calls.append(list(args))
            listing = {('buildah', 'containers', '-q'): 'owned-builder\nforeign-new-builder\n',
                       ('podman', 'images', '-aq', '--no-trunc'): 'owned-image\nforeign-new-image\n',
                       ('podman', 'ps', '-aq'): 'foreign-new-container\n'}
            return types.SimpleNamespace(returncode=0, stdout=listing.get(tuple(args), ''), stderr='')

        original = globals()['run']
        globals()['run'] = recording
        try:
            ModuleScan.cleanup.__func__(ns)
        finally:
            globals()['run'] = original
        return calls

    def test_foreign_new_resources_are_never_selected_for_removal(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / 'owned').mkdir()
            ns = types.SimpleNamespace(tmp=Path(td) / 'owned', image='localhost/owned-module', owned_builders=['owned-builder'],
                                       owned_containers=['owned-scanner'], owned_ancestors=['owned-parent'], builder_log=Path(td) / 'none.log')
            calls = self.run_cleanup(ns)
        flat = ' '.join(' '.join(c) for c in calls)
        self.assertNotIn('foreign-new', flat)
        self.assertIn(['buildah', 'rm', 'owned-builder'], calls)
        self.assertIn(['podman', 'rm', '-f', '--volumes', 'owned-scanner'], calls)
        self.assertIn(['podman', 'rmi', '-f', 'localhost/owned-module'], calls)
        self.assertIn(['podman', 'rmi', 'owned-parent'], calls); self.assertNotIn(['podman', 'rmi', '-f', 'owned-parent'], calls)
        self.assertFalse([c for c in calls if c[:2] in (['buildah', 'containers'], ['podman', 'images'], ['podman', 'ps'])
                          or 'prune' in c], 'no store-wide listing or prune drives a removal')

    def test_cleanup_after_a_failed_setup_removes_nothing_that_was_never_registered(self):
        self.assertEqual(self.run_cleanup(types.SimpleNamespace()), [])


if __name__ == '__main__':
    unittest.main()
