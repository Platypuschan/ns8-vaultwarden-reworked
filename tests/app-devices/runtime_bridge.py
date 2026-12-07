#!/usr/bin/env python3
"""Disposable HTTP acceptance tests; SQL is restricted to synthetic SSO fixtures.

Local password enrollment with SSO off, then restart with SSO on. This tests real
runtime guards/device revocation, not a physical client or an OIDC login flow.
"""
import argparse
import datetime
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import tempfile
import time
import uuid
import requests

OLD_IMAGE = 'ghcr.io/platypuschan/vaultwarden-reworked-server@sha256:0020ceec042689499880786e6224ab2b030d33864e2e063c4a73f6a9448ad91e'
ISSUER = 'https://issuer.example.invalid/realms/fixture'


class Lab:
    def __init__(self, image):
        self.image = image
        self.root = Path(tempfile.mkdtemp(prefix='vw-device-bridge-'))
        self.name = 'codex-vw-bridge-' + uuid.uuid4().hex[:12]
        self.secret = secrets.token_urlsafe(48)
        self.admin_secret = secrets.token_urlsafe(48)
        self.results = []

    def check(self, test, condition, **detail):
        result = dict(test=test, passed=bool(condition), **detail)
        self.results.append(result)
        assert condition, result

    def stop(self):
        subprocess.run(['podman', 'rm', '-f', self.name], capture_output=True)
        assert subprocess.run(['podman', 'container', 'exists', self.name]).returncode == 1, 'owned container absence unconfirmed'

    def start(self, **overrides):
        self.stop()
        env = dict(WEB_VAULT_ENABLED='false', SIGNUPS_ALLOWED='true', SSO_ENABLED='true', SSO_ONLY='false', SSO_CLIENT_ID='fixture', SSO_CLIENT_SECRET='fixture-only', SSO_AUTHORITY=ISSUER, NS8_MANAGED_CONFIG='true', NS8_DEVICE_API_SECRET=self.secret, ADMIN_TOKEN=self.admin_secret, LOGIN_RATELIMIT_MAX_BURST='100')
        env.update(overrides)
        command = ['podman', 'run', '-d', '--name', self.name, '--label', 'codex.audit=vw-device-bridge', '-p', '127.0.0.1::80', '-v', str(self.root)+':/data']
        for key, value in env.items():
            command += ['-e', key+'='+value]
        command.append(self.image)
        process = subprocess.run(command, capture_output=True)
        assert process.returncode == 0, 'disposable runtime did not start'
        port = subprocess.check_output(['podman', 'port', self.name, '80/tcp'], text=True).strip().split(':')[-1]
        self.url = 'http://127.0.0.1:'+port
        for _ in range(120):
            try:
                if requests.get(self.url+'/alive', timeout=1).ok:
                    return
            except requests.RequestException:
                pass
            time.sleep(.25)
        raise AssertionError('disposable runtime health timeout')

    def bridge(self, subject='not-linked', operation='list', headers=None, **extra):
        payload = dict(issuer=ISSUER, subject=subject, operation=operation)
        payload.update(extra)
        return requests.post(self.url+'/identity/ns8/devices', headers={'X-NS8-Devices': self.secret} if headers is None else headers, json=payload, timeout=15)

    def enroll(self):
        runtime_image = self.image
        self.image = os.environ.get('VW_LEGACY_ENROLLMENT_IMAGE', self.image)
        self.start(SSO_ENABLED='false')
        self.devices = []
        self.users = []
        self.accounts = []
        # Two users; two devices each, including an identical device UUID across
        # users to prove the database's composite ownership boundary.
        shared_id = 's' * 129
        for i in range(2):
            email = f'fixture{i}@example.invalid'
            password = secrets.token_urlsafe(32)
            self.accounts.append((email, password))
            response = requests.post(self.url+'/identity/accounts/register/send-verification-email', json={'email': email, 'name': 'Isolated audit'}, headers={'Accept': 'application/json'}, timeout=15)
            assert response.ok, 'registration ticket failed'
            response = requests.post(self.url+'/identity/accounts/register/finish', json={'email': email, 'emailVerificationToken': response.json(), 'masterPasswordHash': password, 'key': 'isolated-test-key', 'kdf': 0, 'kdfIterations': 600000}, timeout=15)
            self.check('register synthetic user '+str(i), response.ok, status=response.status_code)
            user_devices = []
            for j in range(2):
                did = shared_id if j == 0 else ('u' * 257 if i == 0 else ' exact\n\x00😀 ')
                label = [['x' * 513, 'before\n\x7f\x85after'], ['😀' * 513, 'Other device']][i][j]
                response = requests.post(self.url+'/identity/connect/token', data={'grant_type': 'password', 'client_id': 'mobile', 'username': email, 'password': password, 'scope': 'api offline_access', 'deviceIdentifier': did, 'deviceName': label, 'deviceType': j}, timeout=15)
                self.check(f'login synthetic device {i}/{j}', response.ok, status=response.status_code)
                user_devices.append(dict(id=did, name=label, type=j, access=response.json()['access_token'], refresh=response.json()['refresh_token']))
            self.devices.append(user_devices)
        self.stop()
        with sqlite3.connect(self.root/'db.sqlite3') as conn:
            for i in range(2):
                uid = conn.execute('select uuid from users where email=?', (f'fixture{i}@example.invalid',)).fetchone()[0]
                conn.execute('insert into sso_users(user_uuid,identifier) values (?,?)', (uid, ISSUER+'/subject-'+str(i)))
                self.users.append(uid)
        self.image = runtime_image
        self.start()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--image', default=OLD_IMAGE)
    parser.add_argument('--stage', choices=['empty', 'list', 'revoke', 'security'], default='security')
    args = parser.parse_args()
    lab = Lab(args.image)
    try:
        lab.start()
        response = lab.bridge()
        lab.check('unlinked subject returns empty devices', response.status_code == 200 and response.json() == {'devices': []}, status=response.status_code)
        if args.stage == 'empty':
            return
        lab.enroll()
        response = lab.bridge('subject-0')
        entries = response.json().get('devices', [])
        lab.check('linked list contains only both owned devices', response.ok and {e['id'] for e in entries} == {d['id'] for d in lab.devices[0]}, status=response.status_code, count=len(entries))
        for entry in entries:
            expected = next(d for d in lab.devices[0] if d['id'] == entry['id'])
            lab.check('metadata has exact public schema', set(entry) == {'id', 'name', 'type', 'createdAt', 'lastActiveAt', 'status'} and entry['name'] == ''.join(' ' if ord(c) < 32 or 127 <= ord(c) <= 159 else c for c in expected['name'])[:512] and entry['type'] == expected['type'] and entry['status'] == 'registered')
            for field in ['createdAt', 'lastActiveAt']:
                lab.check(field+' is UTC ISO timestamp', entry[field].endswith('Z') and datetime.datetime.fromisoformat(entry[field]).utcoffset() == datetime.timedelta(0))
        for user_index in range(2):
            response = lab.bridge('subject-' + str(user_index))
            entries = response.json().get('devices', [])
            lab.check('hostile names do not hide owned inventory', response.ok and {e['id'] for e in entries} == {d['id'] for d in lab.devices[user_index]})
            for entry in entries:
                expected = next(d for d in lab.devices[user_index] if d['id'] == entry['id'])
                safe_name = ''.join(' ' if ord(c) < 32 or 127 <= ord(c) <= 159 else c for c in expected['name'])[:512]
                lab.check('display name is control-free and codepoint bounded', entry['name'] == safe_name)
        if args.stage == 'list':
            return
        target = lab.devices[0][0]
        response = lab.bridge('subject-0', 'revoke', device_id=target['id'])
        lab.check('revoke returns exact acknowledgment', response.status_code == 200 and response.json() == {'revoked': True, 'device_id': target['id']}, status=response.status_code)
        response = requests.get(lab.url+'/api/sync', headers={'Authorization': 'Bearer '+target['access']}, timeout=15)
        lab.check('revoked issued access token is rejected', response.status_code == 401, status=response.status_code)
        response = requests.post(lab.url+'/identity/connect/token', data={'grant_type': 'refresh_token', 'refresh_token': target['refresh'], 'client_id': 'mobile'}, timeout=15)
        lab.check('revoked issued refresh token is rejected', response.status_code == 400 and response.json().get('error') == 'invalid_grant', status=response.status_code)
        for i, j in [(0, 1), (1, 0), (1, 1)]:
            device = lab.devices[i][j]
            response = requests.get(lab.url+'/api/sync', headers={'Authorization': 'Bearer '+device['access']}, timeout=15)
            lab.check(f'unaffected access {i}/{j}', response.status_code == 200, status=response.status_code)
            response = requests.post(lab.url+'/identity/connect/token', data={'grant_type': 'refresh_token', 'refresh_token': device['refresh'], 'client_id': 'mobile'}, timeout=15)
            lab.check(f'unaffected refresh {i}/{j}', response.status_code == 200, status=response.status_code)
        lab.check('readback omits only revoked device', {d['id'] for d in lab.bridge('subject-0').json()['devices']} == {lab.devices[0][1]['id']})
        if args.stage == 'revoke':
            return
        for label, headers in [
            ('missing credential', {}),
            ('wrong credential', {'X-NS8-Devices': 'wrong'}),
            ('admin credential is not device credential', {'X-NS8-Devices': lab.admin_secret}),
            ('worker credential is not device credential', {'X-NS8-Worker': lab.admin_secret}),
            ('bearer does not authorize bridge', {'Authorization': 'Bearer '+lab.devices[0][1]['access']}),
            ('cookies do not authorize bridge', {'Cookie': 'NS8_ADMIN='+lab.admin_secret}),
        ]:
            response = lab.bridge('subject-0', headers=headers)
            lab.check(label, response.status_code == 401, status=response.status_code)
        for extra in [dict(issuer='https://foreign.example.invalid/realms/fixture'), dict(issuer=ISSUER+'/'), dict(subject=''), dict(subject='x'*513), dict(subject='bad\nsubject'), dict(issuer='x'*2049), dict(operation='unknown'), dict(operation='revoke'), dict(operation='revoke', device_id='x'*262145), dict(device_id='not-for-list')]:
            response = lab.bridge(**extra)
            lab.check('malformed or mismatched request rejected', response.status_code == 400, status=response.status_code)
        for subject, did in [('subject-0', ''), ('subject-0', 'x\n'), ('subject-0', lab.devices[1][1]['id']), ('subject-0', target['id']), ('no-link', lab.devices[0][1]['id'])]:
            response = lab.bridge(subject, 'revoke', device_id=did)
            lab.check('foreign absent or unlinked revoke is not found', response.status_code == 404, status=response.status_code)
        lab.check('email is never an identity fallback', lab.bridge('fixture0@example.invalid').json() == {'devices': []})
        with sqlite3.connect(lab.root/'db.sqlite3') as conn:
            conn.execute('update users set enabled=0 where uuid=?', (lab.users[0],))
        for operation, extra in [('list', {}), ('revoke', {'device_id': lab.devices[0][1]['id']})]:
            response = lab.bridge('subject-0', operation, **extra)
            lab.check('disabled account rejects '+operation, response.status_code == 403, status=response.status_code)
        with sqlite3.connect(lab.root/'db.sqlite3') as conn:
            conn.execute('update users set enabled=1 where uuid=?', (lab.users[0],))
            # Synthetic unfinished login: same marker as get_device before MFA.
            conn.execute('insert into devices(uuid,created_at,updated_at,user_uuid,name,atype,refresh_token) select ?,created_at,created_at,user_uuid,?,atype,? from devices where uuid=? and user_uuid=?', (str(uuid.uuid4()), 'Unfinished MFA fixture', secrets.token_urlsafe(32), lab.devices[0][1]['id'], lab.users[0]))
        lab.check('unfinished login is not registered', len(lab.bridge('subject-0').json()['devices']) == 1)
        email, password = lab.accounts[0]
        response = requests.post(lab.url+'/identity/connect/token', data={'grant_type': 'password', 'client_id': 'mobile', 'username': email, 'password': password, 'scope': 'api offline_access', 'deviceIdentifier': target['id'], 'deviceName': 'Fresh interactive login', 'deviceType': 0}, timeout=15)
        lab.check('fresh interactive login may reuse revoked device id', response.ok, status=response.status_code)
        new_access = response.json()['access_token']
        response = requests.get(lab.url+'/api/sync', headers={'Authorization': 'Bearer '+target['access']}, timeout=15)
        lab.check('same-id relogin must not revive old access', response.status_code == 401, status=response.status_code)
        response = requests.get(lab.url+'/api/sync', headers={'Authorization': 'Bearer '+new_access}, timeout=15)
        lab.check('same-id new access remains usable', response.status_code == 200, status=response.status_code)
        lab.start(PUSH_ENABLED='true', PUSH_INSTALLATION_ID=str(uuid.uuid4()), PUSH_INSTALLATION_KEY=secrets.token_urlsafe(32))
        response = lab.bridge('subject-0', 'revoke', device_id=lab.devices[0][1]['id'])
        lab.check('unsupported push configuration refuses revocation without data loss', response.status_code == 503, status=response.status_code)
        with sqlite3.connect(lab.root/'db.sqlite3') as conn:
            remaining = conn.execute('select count(*) from devices where uuid=? and user_uuid=?', (lab.devices[0][1]['id'], lab.users[0])).fetchone()[0]
        lab.check('push refusal preserves target device', remaining == 1)
        lab.start()
        for label, token, status in [
            ('old generation remains revoked after restart', target['access'], 401),
            ('same-id new generation survives restart', new_access, 200),
            ('untouched session survives restart', lab.devices[0][1]['access'], 200),
        ]:
            response = requests.get(lab.url+'/api/sync', headers={'Authorization': 'Bearer '+token}, timeout=15)
            lab.check(label, response.status_code == status, status=response.status_code)
        for i, j in [(0, 1), (1, 0), (1, 1)]:
            device = lab.devices[i][j]
            response = lab.bridge('subject-' + str(i), 'revoke', device_id=device['id'])
            lab.check('long/control identifier revoke preserves exact identity', response.status_code == 200 and response.json() == {'revoked': True, 'device_id': device['id']}, status=response.status_code)
            lab.check('revocation readback removes exact target', device['id'] not in {d['id'] for d in lab.bridge('subject-' + str(i)).json()['devices']})
            response = requests.get(lab.url+'/api/sync', headers={'Authorization': 'Bearer '+device['access']}, timeout=15)
            lab.check('long/control ID revoked access rejected', response.status_code == 401, status=response.status_code)
            response = requests.post(lab.url+'/identity/connect/token', data={'grant_type': 'refresh_token', 'refresh_token': device['refresh'], 'client_id': 'mobile'}, timeout=15)
            lab.check('long/control ID revoked refresh rejected', response.status_code == 400 and response.json().get('error') == 'invalid_grant', status=response.status_code)
        for overrides in [dict(SSO_ENABLED='false'), dict(NS8_MANAGED_CONFIG='false'), dict(NS8_DEVICE_API_SECRET=''), dict(NS8_DEVICE_API_SECRET='short')]:
            lab.start(**overrides)
            response = lab.bridge('subject-0')
            lab.check('disabled bridge returns not found', response.status_code == 404, status=response.status_code)
    finally:
        lab.stop()
        (lab.root/'results.json').write_text(json.dumps(lab.results, indent=2))
        print(json.dumps({'artifact': str(lab.root/'results.json'), 'image': lab.image, 'results': lab.results, 'cleanup': True}, indent=2))


if __name__ == '__main__':
    main()
