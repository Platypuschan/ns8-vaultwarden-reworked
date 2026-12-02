"""Vaultwarden uses the IdP's credential detector, never a second password producer."""
import importlib.util
import contextlib
import io
import json
import os
import runpy
import sys
import tempfile
import types
from unittest.mock import patch
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PATH = ROOT / 'imageroot/pypkg/vaultwarden_guardian.py'


class GuardianCoverageTests(unittest.TestCase):
    def load(self):
        self.assertTrue(PATH.is_file(), 'module needs a secret-free authentication protection status')
        spec = importlib.util.spec_from_file_location('vw_guardian_test', PATH)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_sso_only_reports_idp_registration_but_never_claims_verified_coverage(self):
        module = self.load()
        calls = []
        def query(identity):
            calls.append(identity)
            return {'enabled': True, 'token': 'must-never-be-returned'}
        result = module.protection_status({'idp_module': 'idp-reworked1'},
                                          {'SSO_ENABLED': 'true', 'SSO_ONLY': 'true'}, query)
        self.assertEqual(calls, ['idp-reworked1'])
        self.assertEqual(result['authentication_source'], 'idp')
        self.assertEqual(result['idp_adapter_state'], 'enabled')
        self.assertIs(result['local_event_producer'], False)
        self.assertIs(result['coverage_verified'], False)
        self.assertNotIn('must-never-be-returned', str(result))

    def test_unavailable_or_malformed_idp_status_is_unknown_and_secret_free(self):
        module = self.load()
        for reply in [None, [], {}, {'enabled': 'false'}, {'enabled': 1}]:
            with self.subTest(reply=reply):
                result = module.protection_status({'idp_module': 'idp1'},
                            {'SSO_ENABLED': 'true', 'SSO_ONLY': 'true'}, lambda identity: reply)
                self.assertEqual(result['idp_adapter_state'], 'unknown')
                self.assertIs(result['coverage_verified'], False)
        def unavailable(identity):
            raise RuntimeError('token secret-in-an-error')
        result = module.protection_status({'idp_module': 'idp1'},
                     {'SSO_ENABLED': 'true', 'SSO_ONLY': 'true'}, unavailable)
        self.assertEqual(result['idp_adapter_state'], 'unknown')
        self.assertIn('idp_adapter_unavailable', result['warning_codes'])
        self.assertNotIn('secret-in-an-error', str(result))

    def test_missing_invalid_or_non_sso_configuration_never_queries_or_claims_idp_coverage(self):
        module = self.load()
        cases = [(None, {}, False), ({}, {}, False),
                 ({'idp_module': '../token'}, {'SSO_ENABLED': 'true', 'SSO_ONLY': 'true'}, False),
                 ({'idp_module': 'idp1'}, {}, True),
                 ({'idp_module': 'idp1'}, {'SSO_ENABLED': 'true', 'SSO_ONLY': 'false'}, True)]
        for config, environment, configured in cases:
            with self.subTest(config=config, environment=environment):
                calls = []
                def query(identity):
                    calls.append(identity)
                    return {'enabled': True}
                result = module.protection_status(config, environment, query)
                self.assertEqual(calls, [])
                self.assertEqual(result['configured'], configured)
                self.assertEqual(result['authentication_source'], 'unknown')
                self.assertEqual(result['idp_adapter_state'], 'unknown')
                self.assertIs(result['coverage_verified'], False)
                self.assertNotIn('../token', str(result))

    def test_native_action_uses_only_readonly_quiet_idp_status_and_filters_output(self):
        action = ROOT / 'imageroot/actions/get-auth-protection/20read'
        self.assertTrue(action.is_file(), 'ship a native get-auth-protection action')
        calls = []
        agent = types.ModuleType('agent')
        tasks = types.ModuleType('agent.tasks')
        def run(**kwargs):
            calls.append(kwargs)
            return {'exit_code': 0, 'output': json.dumps({'enabled': False, 'token': 'secret-test-token'})}
        tasks.run = run
        agent.tasks = tasks
        agent.read_envfile = lambda path: {'SSO_ENABLED': 'true', 'SSO_ONLY': 'true', 'ADMIN_TOKEN': 'secret-admin'}
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, 'settings.json').write_text(json.dumps({'idp_module': 'idp1', 'secret': 'secret-settings'}))
            old = os.getcwd()
            output = io.StringIO()
            try:
                os.chdir(directory)
                with patch.dict(sys.modules, {'agent': agent, 'agent.tasks': tasks}), \
                        patch.object(sys, 'path', [str(ROOT / 'imageroot/pypkg')] + sys.path), \
                        contextlib.redirect_stdout(output):
                    runpy.run_path(str(action), run_name='__main__')
            finally:
                os.chdir(old)
        status = json.loads(output.getvalue())
        self.assertEqual(status['idp_adapter_state'], 'disabled')
        self.assertNotIn('secret-', output.getvalue())
        self.assertEqual(calls, [{'agent_id': 'module/idp1', 'action': 'get-guardian-status',
                                 'data': None, 'extra': {'isNotificationHidden': True}}])
        self.assertTrue(os.access(action, os.X_OK))
        self.assertTrue((action.parent / 'validate-input.json').is_file())
        self.assertTrue((action.parent / 'validate-output.json').is_file())


if __name__ == '__main__':
    unittest.main()
