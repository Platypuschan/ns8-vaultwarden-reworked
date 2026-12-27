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


def report(*vulns):
    return {'SchemaVersion': 2, 'Results': [{'Target': 'fixture (alpine 3.99)', 'Vulnerabilities': list(vulns)}]}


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
    def test_a_real_trivy_report_passes_and_the_same_report_with_an_injected_fixable_high_blocks(self):
        real = json.loads(Path(os.environ['SCAN_REPORT']).read_text())
        self.assertEqual(self.run_policy([real])[0], 0)
        injected = copy.deepcopy(real)
        injected['Results'][0].setdefault('Vulnerabilities', []).append(vuln(id='CVE-2099-INJECTED'))
        code, out = self.run_policy([injected])
        self.assertEqual(code, 1); self.assertIn('CVE-2099-INJECTED', out)


if __name__ == '__main__':
    unittest.main()
