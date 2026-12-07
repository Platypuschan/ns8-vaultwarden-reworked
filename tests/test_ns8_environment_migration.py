"""Run the native rc.7 upgrade's actual shell checks on generated env files."""
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'imageroot/pypkg'))
import vaultwarden_config as policy

# Ordered environment emitted by environment() at released 0.1.0-rc.7,
# commit dcbfae5eff6d9deb9e9f71b4f8d1be6ced46f235. Synthetic credentials only.
RC7_ENV = '''DOMAIN=https://vaultwarden.example.com
NS8_MANAGED_CONFIG=true
SSO_ENABLED=true
SSO_ONLY=true
SSO_AUTHORITY=https://sso.example.com/realms/ad.example.com
SSO_CLIENT_ID=vaultwarden1
SSO_CLIENT_SECRET=fixture-only-oidc-secret
SSO_SCOPES=profile email
SSO_PKCE=true
SSO_AUTH_ONLY_NOT_SESSION=false
SIGNUPS_ALLOWED=false
SSO_SIGNUPS_ALLOWED=true
SSO_SIGNUPS_MATCH_EMAIL=false
SSO_ALLOW_UNKNOWN_EMAIL_VERIFICATION=false
INVITATIONS_ALLOWED=false
EMAIL_CHANGE_ALLOWED=false
PUSH_ENABLED=false
ROCKET_PORT=80
IP_HEADER=X-Forwarded-For
IP_HEADER_TRUSTED_PROXIES=local
ADMIN_TOKEN=tttttttttttttttttttttttttttttttttttttttttttttttttttttttttttttttt
NS8_ADMIN_SESSION_SECONDS=120
ADMIN_RATELIMIT_MAX_BURST=30
ALLOWED_IFRAME_ANCESTORS=
'''


class NativeEnvironmentMigrationTests(unittest.TestCase):
    def setUp(self):
        robot = (ROOT / 'tests/ns8/vaultwarden.robot').read_text()
        self.section = robot.split('Upgrade configured rc.7 to persistent device sessions\n', 1)[1]
        self.section = self.section.split('\nSecond update preserves', 1)[0]
        self.commands = []
        for line in self.section.splitlines():
            cells = re.split(r'\s{2,}', line.strip())
            if 'Execute Command' in cells:
                self.commands.append((cells[0], cells[cells.index('Execute Command') + 1]))
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.env = Path(self.directory.name) / 'vaultwarden.env'
        self.migrated = policy.environment(
            {'host': 'vaultwarden.example.com', 'domain': 'ad.example.com'},
            {'issuer': 'https://sso.example.com/realms/ad.example.com',
             'client_id': 'vaultwarden1', 'client_secret': 'fixture-only-oidc-secret'},
            't' * 64)

    def run_native(self, command, content):
        self.env.write_text(content)
        # Only the NS8 transport is removed; execute the exact checked-in shell
        # filter / Python program, with the same env filename and working dir.
        prefix = 'runagent -m ${APP} '
        self.assertTrue(command.startswith(prefix))
        return subprocess.run(shlex.split(command[len(prefix):]), cwd=self.directory.name,
                              text=True, capture_output=True, timeout=10)

    def env_hash(self, label, content):
        commands = [command for variable, command in self.commands if variable == label]
        self.assertEqual(len(commands), 1)
        result = self.run_native(commands[0], content)
        self.assertEqual(result.returncode, 0, 'native environment hash command failed')
        self.assertEqual(result.stderr, '')
        return result.stdout.strip()

    def test_native_device_key_check_enforces_derivation_without_disclosure(self):
        commands = [command for _, command in self.commands
                    if 'python3 -c' in command and 'NS8_DEVICE_API_SECRET' in command]
        self.assertEqual(len(commands), 1, 'upgrade must verify the derived device credential')
        command = commands[0]
        command_line = next(line for line in self.section.splitlines() if command in line)
        self.assertIn('return_rc=True', command_line)
        self.assertIn('return_stdout=False', command_line)
        variable = next(variable for variable, value in self.commands if value == command)
        self.assertIn('Should Be Equal As Integers    ' + variable.removesuffix(' =') + '    0',
                      self.section)
        values = dict(line.split('=', 1) for line in self.migrated.splitlines())
        key = values['NS8_DEVICE_API_SECRET']
        secret = values['SSO_CLIENT_SECRET']
        cases = {
            'valid': (self.migrated, True),
            'missing': (re.sub(r'^NS8_DEVICE_API_SECRET=.*\n', '', self.migrated, flags=re.M), False),
            'wrong': (self.migrated.replace(key, '0' * 64), False),
            'unscoped': (self.migrated.replace(key, secret), False),
            'rotated_oidc': (self.migrated.replace(secret, 'other-fixture-secret'), False),
            'empty_oidc': (self.migrated.replace(secret, ''), False),
        }
        for name, (content, valid) in cases.items():
            with self.subTest(case=name):
                result = self.run_native(command, content)
                self.assertEqual(result.returncode == 0, valid,
                                 'native derived-key assertion returned the wrong status')
                self.assertEqual(result.stdout, '')
                for credential in (key, secret, 'other-fixture-secret', 't' * 64):
                    self.assertNotIn(credential, result.stdout + result.stderr)

    def test_rc7_migration_preserves_unrelated_environment(self):
        before = self.env_hash('${env_before} =', RC7_ENV)
        after = self.env_hash('${env_after} =', self.migrated)
        self.assertEqual(before, after)
        for key in ('DOMAIN', 'SSO_CLIENT_SECRET', 'SSO_ONLY', 'NS8_DEVICE_API_SECRET_EXTRA'):
            with self.subTest(key=key):
                original = self.migrated
                if key == 'NS8_DEVICE_API_SECRET_EXTRA':
                    original += key + '=original\n'
                changed = re.sub(r'^' + key + '=.*$', key + '=changed', original, flags=re.M)
                self.assertNotEqual(self.env_hash('${env_before} =', original),
                                    self.env_hash('${env_after} =', changed))


if __name__ == '__main__':
    unittest.main()
