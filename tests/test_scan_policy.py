"""The binding scan policy decides from Trivy reports; negative reports must block."""
import copy
import datetime
import hashlib
import io
import tarfile
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('scan_policy', ROOT / '.github/scripts/scan_policy.py')
scan_policy = importlib.util.module_from_spec(spec); spec.loader.exec_module(scan_policy)
POLICY = ROOT / '.github/trivy-policy.json'


def vuln(id='CVE-2099-0001', severity='HIGH', fixed='1.2.4', pkg='libfoo'):
    return {'VulnerabilityID': id, 'Severity': severity, 'PkgName': pkg, 'InstalledVersion': '1.2.3', **({'FixedVersion': fixed} if fixed else {})}


_ids = iter(range(1, 10**6))


def report(*vulns, artifact=None):
    n = artifact or next(_ids)
    return {'SchemaVersion': 2, 'Trivy': {'Version': '0.77.0'}, 'ArtifactID': 'sha256:%064x' % n, 'ArtifactName': f'fixture-{n}.tar', 'ArtifactType': 'container_image',
            'Results': [{'Target': 'fixture (alpine 3.99)', 'Class': 'os-pkgs', 'Type': 'alpine', 'Vulnerabilities': list(vulns)}]}


def make_archive(path, files=None, architecture='amd64'):
    """A minimal docker-archive with one layer holding `files` ({name: bytes}); returns the archive path."""
    files = files if files is not None else {'imageroot/actions/x/10run': b'#!/bin/sh\n'}
    layer = io.BytesIO()
    with tarfile.open(fileobj=layer, mode='w') as t:
        for name, data in files.items():
            info = tarfile.TarInfo(name); info.size = len(data); info.mode = 0o644; t.addfile(info, io.BytesIO(data))
    layer_bytes = layer.getvalue()
    config = json.dumps({'architecture': architecture, 'os': 'linux', 'rootfs': {'type': 'layers', 'diff_ids': ['sha256:' + hashlib.sha256(layer_bytes).hexdigest()]}}).encode()
    with tarfile.open(path, 'w') as t:
        for name, data in (('config.json', config), ('layer.tar', layer_bytes),
                           ('manifest.json', json.dumps([{'Config': 'config.json', 'Layers': ['layer.tar'], 'RepoTags': ['scan:latest']}]).encode())):
            info = tarfile.TarInfo(name); info.size = len(data); t.addfile(info, io.BytesIO(data))
    return path


def identity_metadata(archive):
    image_id, diff_ids = scan_policy.archive_identity(archive)
    return {'ImageID': image_id, 'DiffIDs': diff_ids, 'Size': 10, 'Layers': [{'DiffID': d} for d in diff_ids], 'ImageConfig': {'rootfs': {'diff_ids': diff_ids}}}


def make_evidence(path, archive, version='0.77.0', report_file=None, **override):
    digest = hashlib.sha256(Path(archive).read_bytes()).hexdigest()
    report_digest = hashlib.sha256(Path(report_file).read_bytes()).hexdigest() if report_file else None
    evidence = {'scanners': ['vuln'], 'archive_sha256': digest, 'report_sha256': report_digest, 'trivy_version': version,
                'db': {'Version': 2, 'UpdatedAt': '2026-12-27T06:00:00Z', 'DownloadedAt': '2026-12-27T10:00:00Z'}, **override}
    Path(path).write_text(json.dumps(evidence))
    return path


LIB = 'imageroot/lib/libargon2.so.1'
PROVENANCE = 'imageroot/lib/libargon2.provenance.json'
STATUS = 'var/lib/dpkg/status.d/libargon2-1'
MD5SUMS = STATUS + '.md5sums'
VERSION = '0~20190702+dfsg-4+b2'
SOURCE_VERSION = '0~20190702+dfsg-4'
SO = b'\x7fELF\x02\x01\x01\x00 synthetic library bytes'


def provenance(so=SO, **override):
    return {'package': 'libargon2-1', 'version': VERSION, 'source': 'argon2', 'source_version': SOURCE_VERSION, 'architecture': 'amd64',
            'distribution': {'id': 'debian', 'version_id': '13', 'codename': 'trixie'}, 'origin': 'http://deb.debian.org/debian trixie/main',
            'file': {'path': LIB, 'sha256': hashlib.sha256(so).hexdigest()}, **override}


def status(version=VERSION, arch='amd64', source=f'argon2 ({SOURCE_VERSION})', state='install ok installed'):
    return f'Package: libargon2-1\nStatus: {state}\nArchitecture: {arch}\nSource: {source}\nVersion: {version}\n'.encode()


def component_files(so=SO, **replace):
    """The module payload with its bundled Debian library and the package inventory of the build stage."""
    files = {'imageroot/actions/x/10run': b'#!/bin/sh\n', LIB: so, PROVENANCE: json.dumps(provenance(so)).encode(),
             'etc/os-release': b'ID=debian\nVERSION_ID="13"\nVERSION_CODENAME=trixie\n', 'etc/debian_version': b'13.8\n', STATUS: status(),
             MD5SUMS: f'{hashlib.md5(so).hexdigest()}  usr/lib/x86_64-linux-gnu/libargon2.so.1\n'.encode()}
    for key, value in replace.items():
        name = {'library': LIB, 'provenance': PROVENANCE, 'status': STATUS, 'md5sums': MD5SUMS, 'os_release': 'etc/os-release'}[key]
        files.pop(name) if value is None else files.__setitem__(name, value)
    return files


def package(**override):
    """The shape of a --list-all-pkgs entry of Trivy 0.77.0 for this package."""
    return {'Name': 'libargon2-1', 'Version': '0~20190702+dfsg', 'Release': '4+b2', 'Arch': 'amd64', 'SrcName': 'argon2',
            'SrcVersion': '0~20190702+dfsg', 'SrcRelease': '4', **override}


class BundledComponent(unittest.TestCase):
    """The committed policy: the library copied into the module must be a genuine, scanned Debian package."""

    def check(self, files=None, packages=None, vulns=(), os_info=None, architecture='amd64', results=None, today='2026-12-27'):
        files = component_files() if files is None else files
        with tempfile.TemporaryDirectory() as tmp:
            archive = make_archive(Path(tmp) / 'module.tar', files, architecture)
            r = report()
            r['Metadata'] = {**identity_metadata(archive), 'OS': os_info or {'Family': 'debian', 'Name': '13.8'}}
            r['Results'] = [{'Target': 'module (debian 13.8)', 'Class': 'os-pkgs', 'Type': 'debian',
                             'Packages': [package()] if packages is None else packages, 'Vulnerabilities': list(vulns)}]
            if results is not None:
                r['Results'] = results
                if not results:
                    del r['Results']
            path = Path(tmp) / 'r.json'; path.write_text(json.dumps(r))
            evidence = make_evidence(Path(tmp) / 'e.json', archive, report_file=path)
            import contextlib
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = scan_policy.main(['--policy', str(POLICY), '--today', today, '--image-archive', str(archive),
                                         '--scan-evidence', str(evidence), str(path)])
            return code, out.getvalue()

    def blocked(self, needle, **kw):
        code, out = self.check(**kw)
        self.assertEqual(code, 1, out); self.assertNotIn('OK scan policy', out); self.assertIn(needle, out)

    def test_the_committed_policy_has_no_payload_exception_and_requires_the_component(self):
        policy = json.loads(POLICY.read_text())
        self.assertNotIn('payload_exceptions', policy)
        self.assertEqual(policy['bundled_components'], [{'path': LIB, 'package': 'libargon2-1', 'source': 'argon2', 'provenance': PROVENANCE}])

    def test_the_inventoried_and_scanned_library_passes(self):
        code, out = self.check()
        self.assertEqual(code, 0, out)

    def test_a_missing_part_of_the_inventory_blocks(self):
        for key in ('library', 'provenance', 'status', 'md5sums', 'os_release'):
            with self.subTest(key):
                self.blocked('libargon2', files=component_files(**{key: None}))

    def test_a_scan_that_did_not_recognize_exactly_this_package_blocks(self):
        for label, kw in {'no results': dict(results=[]), 'no packages': dict(packages=[]),
                          'another package': dict(packages=[package(Name='libfoo')]),
                          'another version': dict(packages=[package(Release='4+b1')]),
                          'another source': dict(packages=[package(SrcName='foo')]),
                          'another source version': dict(packages=[package(SrcRelease='3')]),
                          'another architecture': dict(packages=[package(Arch='arm64')]),
                          'not an os package result': dict(results=[{'Target': 't', 'Class': 'lang-pkgs', 'Type': 'debian', 'Packages': [package()]}])}.items():
            with self.subTest(label):
                self.blocked('libargon2', **kw)

    def test_a_distribution_without_security_coverage_blocks(self):
        self.blocked('end of support', os_info={'Family': 'debian', 'Name': '13.8', 'EOSL': True})
        self.blocked('libargon2', os_info={'Family': 'debian', 'Name': '11.11'})
        self.blocked('libargon2', os_info={'Family': 'alpine', 'Name': '13.8'})

    def test_bytes_that_are_not_the_recorded_package_file_block(self):
        other = SO + b'!'
        self.blocked('sha256', files=component_files(so=SO, provenance=json.dumps(provenance(other)).encode()))
        self.blocked('md5sums', files=component_files(so=other, md5sums=component_files()[MD5SUMS]))

    def test_version_architecture_and_source_must_agree(self):
        for label, files, kw in (
                ('status version', component_files(status=status(version='0~20190702+dfsg-4+b9')), {}),
                ('status architecture', component_files(status=status(arch='arm64')), {}),
                ('status source', component_files(status=status(source='foo')), {}),
                ('not installed', component_files(status=status(state='deinstall ok config-files')), {}),
                ('provenance version', component_files(provenance=json.dumps(provenance(version='1')).encode()), {}),
                ('provenance source', component_files(provenance=json.dumps(provenance(source='foo')).encode()), {}),
                ('provenance not json', component_files(provenance=b'x'), {}),
                ('image architecture', component_files(), dict(architecture='arm64'))):
            with self.subTest(label):
                self.blocked('libargon2', files=files, **kw)

    def test_results_do_not_excuse_other_content_in_the_module(self):
        for label, extra in {'another binary': {'imageroot/bin/tool': b'\x7fELF\x02\x01\x01'},
                             'another package record': {'var/lib/dpkg/status.d/other': b'Package: other\n'},
                             'a file outside the payload': {'usr/lib/x86_64-linux-gnu/libfoo.so': b'x'},
                             'a whiteout of the inventory': {'var/lib/dpkg/status.d/.wh.libargon2-1': b''}}.items():
            with self.subTest(label):
                code, out = self.check(files={**component_files(), **extra})
                self.assertEqual(code, 1, out); self.assertNotIn('OK scan policy', out)

    def test_a_fixable_high_in_the_library_blocks_and_names_it(self):
        high = {'VulnerabilityID': 'CVE-2099-ARGON', 'Severity': 'HIGH', 'PkgName': 'libargon2-1', 'InstalledVersion': VERSION, 'FixedVersion': '9'}
        self.blocked('CVE-2099-ARGON', vulns=[high])


class ScanPolicy(unittest.TestCase):
    def run_policy(self, reports, policy=None, today='2026-12-27', evidence=None, archive_files=None, identity=True):
        """`evidence(i, archive_path) -> path` overrides the default honest evidence of report i. An honest
        producer wrote the report: its evidence binds the report bytes and (``identity``) its Metadata names the archive."""
        with tempfile.TemporaryDirectory() as tmp:
            paths, extra = [], []
            for i, r in enumerate(reports):
                archive = make_archive(Path(tmp) / f'a{i}.tar', archive_files)
                if identity and isinstance(r, dict) and 'Metadata' not in r:
                    r = {**r, 'Metadata': identity_metadata(archive)}
                p = Path(tmp) / f'r{i}.json'; p.write_text(r if isinstance(r, str) else json.dumps(r)); paths.append(str(p))
                version = r.get('Trivy', {}).get('Version', '0.77.0') if isinstance(r, dict) else '0.77.0'
                ev = evidence(i, archive) if evidence else make_evidence(Path(tmp) / f'e{i}.json', archive, version, report_file=p)
                extra += ['--image-archive', str(archive), '--scan-evidence', str(ev)]
            # without an explicit policy: the committed one minus the module's component requirement (these fixtures
            # test the generic mechanics with synthetic payloads; BundledComponent tests the committed requirement)
            generic = {k: v for k, v in json.loads(POLICY.read_text()).items() if k != 'bundled_components'}
            policy_path = Path(tmp) / 'policy.json'; policy_path.write_text(json.dumps(policy or generic))
            import io as _io, contextlib
            out = _io.StringIO()
            with contextlib.redirect_stdout(out):
                code = scan_policy.main(['--policy', str(policy_path), '--today', today, *extra, *paths])
            return code, out.getvalue()

    def test_a_report_needs_evidence_of_the_vulnerability_scan_that_produced_it(self):
        def ev(**override):
            return lambda i, archive: make_evidence(Path(archive).parent / f'ev{i}.json', archive, report_file=Path(archive).parent / f'r{i}.json', **override)
        cases = {
            'secret-only scan': dict(scanners=['secret']),
            'vuln and secret': dict(scanners=['vuln', 'secret']),
            'no scanner list': dict(scanners=None),
            'another archive': dict(archive_sha256='0' * 64),
            'another trivy version': dict(trivy_version='0.1.0'),
            'no report binding': dict(report_sha256=None),
            'report binding of another report': dict(report_sha256='0' * 64),
            'report binding not a digest': dict(report_sha256='abc'),
            'no database': dict(db=None),
            'database without update date': dict(db={'Version': 2, 'DownloadedAt': '2026-12-27T10:00:00Z'}),
            'stale database': dict(db={'Version': 2, 'UpdatedAt': '2026-12-01T06:00:00Z', 'DownloadedAt': '2026-12-27T10:00:00Z'}),
            'database from the future': dict(db={'Version': 2, 'UpdatedAt': '2027-01-20T06:00:00Z', 'DownloadedAt': '2026-12-27T10:00:00Z'}),
            'database without version': dict(db={'UpdatedAt': '2026-12-27T06:00:00Z', 'DownloadedAt': '2026-12-27T10:00:00Z'}),
        }
        self.assertEqual(self.run_policy([report()])[0], 0)
        for label, override in cases.items():
            with self.subTest(label):
                code, out = self.run_policy([report()], evidence=ev(**override))
                self.assertEqual(code, 1, out); self.assertNotIn('OK scan policy', out)
        for label, evidence in {'missing file': lambda i, a: Path(a).parent / 'nothing.json', 'not json': lambda i, a: (Path(a).parent / 'bad.json').write_text('x') or Path(a).parent / 'bad.json'}.items():
            with self.subTest(label):
                code, out = self.run_policy([report()], evidence=evidence)
                self.assertEqual(code, 1, out)

    def test_evidence_binds_the_exact_report_bytes_and_every_report_names_the_scanned_archive(self):
        """R5.3: a report of another scan (secret-only, findings removed, whitespace-changed) does not pair with
        the evidence of this scan, and results never excuse a foreign Metadata identity."""
        honest = report(vuln(severity='LOW'))
        def paired(mutate):
            def ev(i, archive):
                d = Path(archive).parent
                original = d / 'original.json'; original.write_text(json.dumps({**honest, 'Metadata': identity_metadata(archive)}))
                return make_evidence(d / 'ev.json', archive, report_file=original)    # the evidence of the ORIGINAL report
            return ev
        # the findings removed from the very report the evidence belongs to
        stripped = {**honest, 'Results': [{k: v for k, v in honest['Results'][0].items() if k != 'Vulnerabilities'}]}
        secret = {**honest, 'Results': [{'Target': 'secrets', 'Class': 'secret'}]}
        for label, changed in {'findings removed': stripped, 'another scan (secret-only)': secret}.items():
            with self.subTest(label):
                code, out = self.run_policy([changed], evidence=paired(None))
                self.assertEqual(code, 1, out); self.assertIn('report_sha256', out); self.assertNotIn('OK scan policy', out)
        with self.subTest('unchanged report'):
            self.assertEqual(self.run_policy([honest], evidence=paired(None))[0], 0)
        with self.subTest('only whitespace changed'):
            def ev(i, archive):
                d = Path(archive).parent; r = json.loads((d / f'r{i}.json').read_text())
                (d / f'r{i}.json').write_text(json.dumps(r, indent=1))
                return make_evidence(d / 'ev.json', archive, report_file=d / f'r{i}.json')
            self.assertEqual(self.run_policy([honest], evidence=ev)[0], 0)      # bound AFTER writing: passes
            def ev2(i, archive):
                d = Path(archive).parent; make_evidence(d / 'ev.json', archive, report_file=d / f'r{i}.json')
                (d / f'r{i}.json').write_text(json.dumps(json.loads((d / f'r{i}.json').read_text()), indent=1))
                return d / 'ev.json'
            code, out = self.run_policy([honest], evidence=ev2); self.assertEqual(code, 1, out)
        # results do not excuse a foreign identity
        for label, meta in {'foreign image id': lambda a: {**identity_metadata(a), 'ImageID': 'sha256:' + '1' * 64},
                            'foreign layers': lambda a: {**identity_metadata(a), 'DiffIDs': ['sha256:' + '2' * 64]},
                            'no metadata': lambda a: None}.items():
            with self.subTest(label):
                def ev(i, archive, meta=meta):
                    d = Path(archive).parent; r = json.loads((d / f'r{i}.json').read_text())
                    m = meta(archive)
                    r.pop('Metadata', None); r.update({'Metadata': m} if m else {})
                    (d / f'r{i}.json').write_text(json.dumps(r))
                    return make_evidence(d / 'ev.json', archive, report_file=d / f'r{i}.json')   # evidence honestly bound to this very report
                code, out = self.run_policy([honest], evidence=ev, identity=False if label == 'no metadata' else True)
                self.assertEqual(code, 1, out); self.assertIn('not of the scanned archive', out)

    def test_evidence_and_archive_are_mandatory(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'r.json'; p.write_text(json.dumps(report()))
            import io as _io, contextlib
            for args in ([], ['--image-archive', str(make_archive(Path(tmp) / 'a.tar'))]):
                out = _io.StringIO()
                with contextlib.redirect_stdout(out):
                    code = scan_policy.main(['--policy', str(POLICY), '--today', '2026-12-27', *args, str(p)])
                self.assertEqual(code, 1, out.getvalue()); self.assertIn('--scan-evidence', out.getvalue())

    def test_a_report_without_results_needs_a_provably_package_free_payload(self):
        archive_text = {}
        def bare(**meta):
            r = report(); del r['Results']
            return r
        # honest report of a package-free payload: identity metadata of the generated archive
        with tempfile.TemporaryDirectory() as tmp:
            good = make_archive(Path(tmp) / 'good.tar')
            image_id, diff_ids = scan_policy.archive_identity(good)
            def payload_report():
                r = bare(); r['Metadata'] = {'ImageID': image_id, 'DiffIDs': diff_ids, 'Size': 10, 'Layers': [{'DiffID': d} for d in diff_ids], 'ImageConfig': {'rootfs': {'diff_ids': diff_ids}}}
                return r
            self.assertEqual(self.run_policy([payload_report()])[0], 0)
            cases = {
                'apk database': {'imageroot/a': b'x', 'lib/apk/db/installed': b'P:x\n'},
                'dpkg status below payload': {'imageroot/var/lib/dpkg/status': b'x'},
                'os-release': {'imageroot/a': b'x', 'etc/os-release': b'ID=alpine\n'},
                'file outside the payload roots': {'imageroot/a': b'x', 'usr/bin/tool': b'x'},
                'lockfile in the ui': {'ui/package-lock.json': b'{}'},
                'python requirements': {'imageroot/requirements.txt': b'x==1\n'},
                'jar archive': {'imageroot/lib/a.jar': b'PK'},
                'compiled binary': {'imageroot/bin/tool': b'\x7fELF\x02\x01\x01'},
                'shared object': {'imageroot/lib/x.so': b'x'},
                'path traversal': {'imageroot/../etc/x': b'x'},
            }
            for label, files in cases.items():
                with self.subTest(label):
                    # report identity matches the archive the policy gets: the ONLY difference is the payload
                    arch = make_archive(Path(tmp) / 'case.tar', files)
                    iid, dids = scan_policy.archive_identity(arch)
                    r = payload_report(); r['Metadata'].update(ImageID=iid, DiffIDs=dids, Layers=[{'DiffID': d} for d in dids], ImageConfig={'rootfs': {'diff_ids': dids}})
                    code, out = self.run_policy([r], archive_files=files)
                    self.assertEqual(code, 1, out); self.assertNotIn('OK scan policy', out)
            # a layer whose bytes do not hash to the DiffID of the configuration
            code, out = self.run_policy([payload_report()], archive_files={'imageroot/other': b'changed bytes'})
            self.assertEqual(code, 1, out)

    def test_clean_and_unfixed_findings_pass(self):
        self.assertEqual(self.run_policy([report()])[0], 0)
        self.assertEqual(self.run_policy([report(vuln(fixed=None), vuln(id='CVE-2099-2', severity='LOW'), vuln(id='CVE-2099-3', severity='MEDIUM'))])[0], 0)

    def test_fixable_high_or_critical_blocks_and_names_the_finding(self):
        for severity in ('HIGH', 'CRITICAL'):
            code, out = self.run_policy([report(vuln(severity=severity))])
            self.assertEqual(code, 1)
            self.assertIn('CVE-2099-0001', out); self.assertIn('libfoo', out)

    def test_one_failing_report_blocks_the_promotion_of_all(self):
        self.assertEqual(self.run_policy([report(), report(vuln())])[0], 1)

    def test_unreadable_empty_or_target_less_reports_never_pass(self):
        for bad in ('', 'not json', '{}', json.dumps({'SchemaVersion': 2}), json.dumps({'SchemaVersion': 2, 'Results': []})):
            with self.subTest(bad=bad[:20]):
                self.assertEqual(self.run_policy([bad])[0], 1)

    def test_an_empty_or_nameless_result_entry_is_not_scan_evidence(self):
        base = report()
        variants = {
            'empty entry': {**base, 'Results': [{}]},
            'entry without class': {**base, 'Results': [{'Target': 'x'}]},
            'entry without target': {**base, 'Results': [{'Class': 'os-pkgs'}]},
            'blank target': {**base, 'Results': [{'Target': ' ', 'Class': 'os-pkgs'}]},
            'one good one empty': {**base, 'Results': base['Results'] + [{}]},
            'result is not an object': {**base, 'Results': ['x']},
            'results not a list': {**base, 'Results': {'Target': 'x'}},
            'no artifact name': {k: v for k, v in base.items() if k != 'ArtifactName'},
            'no artifact id': {k: v for k, v in base.items() if k != 'ArtifactID'},
            'artifact id not a digest': {**base, 'ArtifactID': 'abc'},
            'not an image': {**base, 'ArtifactType': 'filesystem'},
            'vulnerabilities not a list': {**base, 'Results': [{'Target': 't', 'Class': 'os-pkgs', 'Vulnerabilities': 'none'}]},
            'vulnerability without severity': {**base, 'Results': [{'Target': 't', 'Class': 'os-pkgs', 'Vulnerabilities': [{'VulnerabilityID': 'CVE-1'}]}]},
        }
        for label, bad in variants.items():
            with self.subTest(label):
                code, out = self.run_policy([bad])
                self.assertEqual(code, 1, out)
                self.assertNotIn('OK scan policy', out)
                self.assertTrue('invalid scan evidence' in out or 'no scanned target' in out, out)

    def test_the_same_image_scanned_twice_is_not_two_images(self):
        a = report(artifact=7)
        code, out = self.run_policy([a, report(artifact=7)])
        self.assertEqual(code, 1); self.assertIn('every report must be a different image', out)

    def test_a_trimmed_report_of_the_real_trivy_0_77_0_shape(self):
        # Real report of Trivy 0.77.0 for an upstream image (packages dropped, one finding per result kept):
        # its fixable HIGH is a real finding of that day.
        real = json.loads((ROOT / 'tests/fixtures/trivy-0.77.0-real-trimmed.json').read_text())
        code, out = self.run_policy([real])
        self.assertEqual(code, 1); self.assertIn('CVE-2026-124747', out)       # the committed policy blocks the real fixable HIGH
        critical_only = {'fail_severities': ['CRITICAL'], 'ignore_unfixed': True, 'exceptions': []}
        self.assertEqual(self.run_policy([real], policy=critical_only)[0], 0)  # the real report structure itself is accepted
        covered = self.policy_with(self.exception(id='CVE-2026-124747', package='busybox'))
        self.assertEqual(self.run_policy([real], policy=covered)[0], 0)
        expired = self.run_policy([real], policy=covered, today='2027-03-01')
        self.assertEqual(expired[0], 1)
        injected = copy.deepcopy(real)
        injected['Results'][0].setdefault('Vulnerabilities', []).append(vuln(id='CVE-2099-INJECTED', severity='CRITICAL'))
        code, out = self.run_policy([injected], policy=critical_only)
        self.assertEqual(code, 1); self.assertIn('CVE-2099-INJECTED', out)
        emptied = copy.deepcopy(real); emptied['Results'] = [{}]
        self.assertEqual(self.run_policy([emptied], policy=critical_only)[0], 1)

    def exception(self, **kw):
        return {'id': 'CVE-2099-0001', 'package': 'libfoo', 'reason': 'not reachable: library is only linked, never loaded', 'expires': '2027-02-01', **kw}

    def policy_with(self, *exceptions):
        return {'fail_severities': ['CRITICAL', 'HIGH'], 'ignore_unfixed': True, 'exceptions': list(exceptions)}

    def test_a_valid_exception_passes_only_its_finding_and_only_until_it_expires(self):
        pol = self.policy_with(self.exception())
        self.assertEqual(self.run_policy([report(vuln())], pol)[0], 0)
        self.assertEqual(self.run_policy([report(vuln(), vuln(id='CVE-2099-9'))], pol)[0], 1)
        self.assertEqual(self.run_policy([report(vuln(pkg='other'))], pol)[0], 1)
        code, out = self.run_policy([report(vuln())], pol, today='2027-02-02')
        self.assertEqual(code, 1); self.assertIn('expired', out)

    def test_malformed_exceptions_invalidate_the_policy(self):
        for bad in (self.exception(reason=''), self.exception(expires='soon'), {'package': 'x', 'reason': 'r', 'expires': '2027-01-01'}):
            with self.subTest(bad=bad):
                self.assertEqual(self.run_policy([report()], self.policy_with(bad))[0], 1)

    def test_the_committed_policy_blocks_fixable_high_and_has_no_blanket_exception(self):
        policy = json.loads(POLICY.read_text())
        self.assertEqual(set(policy['fail_severities']), {'CRITICAL', 'HIGH'})
        self.assertTrue(policy['ignore_unfixed'])
        self.assertEqual(policy['exceptions'], [])

    @unittest.skipUnless(os.environ.get('SCAN_REPORT') and os.environ.get('SCAN_ARCHIVE') and os.environ.get('SCAN_EVIDENCE'),
                         'set SCAN_REPORT, SCAN_ARCHIVE and SCAN_EVIDENCE to one unchanged real producer triple (report, scanned archive, evidence)')
    def test_a_real_full_trivy_report_is_accepted_and_the_same_report_with_an_injected_critical_blocks(self):
        """The real triple stays byte-identical (real Metadata, real archive, real evidence): the production identity
        and report-binding checks are NOT bypassed. Only the injected variant is a reconstructed fixture: its report
        bytes differ by one finding, so its evidence is re-bound to those bytes (everything else stays real)."""
        import contextlib
        report_path, archive, evidence_path = (Path(os.environ[k]) for k in ('SCAN_REPORT', 'SCAN_ARCHIVE', 'SCAN_EVIDENCE'))
        real = json.loads(report_path.read_text())
        policy = {'fail_severities': ['CRITICAL'], 'ignore_unfixed': True, 'exceptions': []}
        self.assertTrue(real.get('Metadata', {}).get('ImageID'), 'a real producer report carries its image identity')

        def run(report_file, archive_file, evidence_file):
            with tempfile.TemporaryDirectory() as tmp:
                pol = Path(tmp) / 'policy.json'; pol.write_text(json.dumps(policy))
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    code = scan_policy.main(['--policy', str(pol), '--today', '2026-12-27', '--image-archive', str(archive_file),
                                             '--scan-evidence', str(evidence_file), str(report_file)])
                return code, out.getvalue()

        has_critical = any(v.get('Severity') == 'CRITICAL' and v.get('FixedVersion')
                           for r in real['Results'] for v in r.get('Vulnerabilities') or [])
        code, out = run(report_path, archive, evidence_path)
        self.assertEqual(code, 1 if has_critical else 0, out)
        with tempfile.TemporaryDirectory() as tmp:
            injected = copy.deepcopy(real)
            injected['Results'][0].setdefault('Vulnerabilities', []).append(vuln(id='CVE-2099-INJECTED', severity='CRITICAL'))
            inj = Path(tmp) / 'injected.json'; inj.write_text(json.dumps(injected))
            ev = json.loads(evidence_path.read_text()); ev['report_sha256'] = hashlib.sha256(inj.read_bytes()).hexdigest()
            inj_ev = Path(tmp) / 'injected-evidence.json'; inj_ev.write_text(json.dumps(ev))
            code, out = run(inj, archive, inj_ev)
            self.assertEqual(code, 1); self.assertIn('CVE-2099-INJECTED', out)
            # the same injected bytes against the ORIGINAL evidence stay denied: the report binding is not bypassed
            code, out = run(inj, archive, evidence_path)
            self.assertEqual(code, 1); self.assertNotIn('OK scan policy', out)
            # the real report against a foreign archive stays denied: the identity check is not bypassed
            foreign = make_archive(Path(tmp) / 'foreign.tar')
            ev2 = json.loads(evidence_path.read_text()); ev2['archive_sha256'] = hashlib.sha256(foreign.read_bytes()).hexdigest()
            fe = Path(tmp) / 'foreign-evidence.json'; fe.write_text(json.dumps(ev2))
            code, out = run(report_path, foreign, fe)
            self.assertEqual(code, 1); self.assertNotIn('OK scan policy', out)


if __name__ == '__main__':
    unittest.main()
