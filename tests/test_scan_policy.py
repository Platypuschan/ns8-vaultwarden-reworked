"""The binding scan policy decides from Trivy reports; negative reports must block."""
import copy
import datetime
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
    return {'SchemaVersion': 2, 'ArtifactID': 'sha256:%064x' % n, 'ArtifactName': f'fixture-{n}.tar', 'ArtifactType': 'container_image',
            'Results': [{'Target': 'fixture (alpine 3.99)', 'Class': 'os-pkgs', 'Type': 'alpine', 'Vulnerabilities': list(vulns)}]}


class ScanPolicy(unittest.TestCase):
    def run_policy(self, reports, policy=None, today='2026-12-27'):
        with tempfile.TemporaryDirectory() as tmp:
            paths = []
            for i, r in enumerate(reports):
                p = Path(tmp) / f'r{i}.json'; p.write_text(r if isinstance(r, str) else json.dumps(r)); paths.append(str(p))
            policy_path = Path(tmp) / 'policy.json'; policy_path.write_text(json.dumps(policy)) if policy else policy_path.write_text(POLICY.read_text())
            import io, contextlib
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = scan_policy.main(['--policy', str(policy_path), '--today', today, *paths])
            return code, out.getvalue()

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

    @unittest.skipUnless(os.environ.get('SCAN_REPORT'), 'set SCAN_REPORT to a real Trivy JSON report')
    def test_a_real_full_trivy_report_is_accepted_and_the_same_report_with_an_injected_critical_blocks(self):
        real = json.loads(Path(os.environ['SCAN_REPORT']).read_text())
        # a real report decides by its content: this policy only blocks fixable CRITICAL findings
        policy = {'fail_severities': ['CRITICAL'], 'ignore_unfixed': True, 'exceptions': []}
        has_critical = any(v.get('Severity') == 'CRITICAL' and v.get('FixedVersion')
                           for r in real['Results'] for v in r.get('Vulnerabilities') or [])
        self.assertEqual(self.run_policy([real], policy=policy)[0], 1 if has_critical else 0)
        injected = copy.deepcopy(real)
        injected['Results'][0].setdefault('Vulnerabilities', []).append(vuln(id='CVE-2099-INJECTED', severity='CRITICAL'))
        code, out = self.run_policy([injected], policy=policy)
        self.assertEqual(code, 1); self.assertIn('CVE-2099-INJECTED', out)


if __name__ == '__main__':
    unittest.main()
