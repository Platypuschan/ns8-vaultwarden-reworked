"""Do not emit a domain-change event on each reconfiguration of a bound app."""
import importlib.util
import json
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import Mock, patch

ROOT=Path(__file__).resolve().parents[1]


class BindingTests(unittest.TestCase):
    def run_prepare(self, bound):
        tasks=types.ModuleType('agent.tasks')
        tasks.run=Mock(return_value={'exit_code':0,'output':json.dumps({
            'client_id':'vaultwarden1','client_secret':'test-only',
            'issuer':'https://sso.test/realms/ad.test'})})
        agent=types.ModuleType('agent')
        agent.tasks=tasks
        agent.bind_user_domains=Mock()
        rdb=Mock()
        rdb.scan_iter=Mock(return_value=['node/1/vpn','node/2/vpn'])
        rdb.hget=Mock(side_effect=lambda key,field:{'node/1/vpn':'node1.example.test:55820'}.get(key))
        agent.redis_connect=Mock(return_value=rdb)
        agent.get_bound_domain_list=Mock(return_value=bound)
        agent.assert_exp=lambda condition,message: self.assertTrue(condition,message)
        spec=importlib.util.spec_from_file_location('binding_test_sso',ROOT/'imageroot/pypkg/vaultwarden_sso.py')
        module=importlib.util.module_from_spec(spec)
        sys.path.insert(0,str(ROOT/'imageroot/pypkg'))
        try:
            with patch.dict(sys.modules,{'agent':agent,'agent.tasks':tasks}):
                spec.loader.exec_module(module)
                with patch.object(module.policy,'private_write') as write, \
                        patch.object(module.policy,'admin_token',return_value='t'*64), \
                        patch.object(module.socket,'getfqdn',return_value='node2.example.test'):
                    module.prepare({'host':'vault.test','domain':'ad.test','idp_module':'idp1','required_group':'services_vaultwarden'})
            self.env=dict(line.split('=',1) for line in write.call_args_list[0].args[1].splitlines())
            self.module=module
        finally:
            sys.path.pop(0)
        return agent,tasks

    def test_only_quiet_tasks_hide_the_completion_notification(self):
        _,tasks=self.run_prepare(['ad.test'])
        # User-started registration keeps the normal NS8 notification
        self.assertEqual(tasks.run.call_args.kwargs['extra'],{})
        config={'idp_module':'idp1'}
        self.module.task(config,'get-client-access',{'domain':'ad.test'},quiet=True)
        self.assertEqual(tasks.run.call_args.kwargs['extra'],{'isNotificationHidden':True})

    def test_existing_binding_is_not_republished(self):
        agent,tasks=self.run_prepare(['ad.test'])
        agent.bind_user_domains.assert_not_called()
        self.assertEqual(tasks.run.call_args.kwargs['action'],'register-client')
        self.assertEqual(tasks.run.call_args.kwargs['data']['access_token_lifespan'],600)
        self.assertEqual(tasks.run.call_args.kwargs['data']['expected_access_group'],'services_vaultwarden')
        self.assertEqual(self.env['SSO_AUTH_ONLY_NOT_SESSION'], 'true')
        self.assertEqual(self.env['ALLOWED_IFRAME_ANCESTORS'],'https://node1.example.test https://node2.example.test')

    def test_scoped_device_credential_is_derived_not_an_admin_or_oidc_secret(self):
        import hashlib
        import hmac
        _, tasks = self.run_prepare(['ad.test'])
        expected = hmac.new(b'test-only', b'ns8-app-devices-v1', hashlib.sha256).hexdigest()
        self.assertEqual(self.env.get('NS8_DEVICE_API_SECRET'), expected)
        self.assertNotEqual(self.env['NS8_DEVICE_API_SECRET'], self.env['SSO_CLIENT_SECRET'])
        self.assertNotEqual(self.env['NS8_DEVICE_API_SECRET'], self.env['ADMIN_TOKEN'])

    def test_device_endpoint_is_registered_without_transmitting_scoped_credential(self):
        _, tasks = self.run_prepare(['ad.test'])
        request = tasks.run.call_args.kwargs['data']
        self.assertEqual(request.get('app_devices_url'), 'https://vault.test/identity/ns8/devices')
        self.assertNotIn('secret', request)
        self.assertNotIn('NS8_DEVICE_API_SECRET', json.dumps(request))

    def test_new_binding_is_established_before_registration(self):
        agent,tasks=self.run_prepare([])
        agent.bind_user_domains.assert_called_once_with(['ad.test'],check=True)
        self.assertEqual(tasks.run.call_count,1)

if __name__=='__main__': unittest.main()
