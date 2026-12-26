#!/usr/bin/env python3
"""Disposable Samba AD + ns8-idp Keycloak + Vaultwarden OIDC protocol tests.
Requires Podman. Only loopback ports are published; no production resources.
"""
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import socket
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from html.parser import HTMLParser
from urllib.parse import parse_qs, urlencode, urljoin, urlsplit

import requests

# Vaultwarden 1.38 refuses token requests without the client version header
CLIENT_HEADERS = {'Bitwarden-Client-Version': '2026.11.0'}
import types

ROOT = Path(__file__).resolve().parents[2]
# The NS8 agent libraries are not needed by the Keycloak functions used
# here: stub them to load the module code unchanged.
for name in ('agent', 'agent.ldapproxy', 'agent.tasks', 'cluster', 'cluster.userdomains', 'kcadmin'):
    sys.modules.setdefault(name, types.ModuleType(name))
IDP_SOURCE_ROOT = Path(os.environ['IDP_SOURCE_ROOT']).resolve()
sys.path.insert(0, str(IDP_SOURCE_ROOT / 'imageroot/pypkg'))
import idpaccess
import idprealm
sys.path.insert(0, str(ROOT / 'imageroot/pypkg'))
import vaultwarden_revoke
import vaultwarden_config


class Form(HTMLParser):
    """Forms, with their hidden and prefilled inputs, and links of a page."""
    def __init__(self, html):
        super().__init__()
        self.action = None
        self.forms = {}
        self.links = []
        self._form = None
        self.feed(html)
    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'form':
            self._form = {'action': attrs.get('action'), 'inputs': {}}
            self.forms[attrs.get('id') or ''] = self._form
            if attrs.get('id') == 'kc-form-login':
                self.action = attrs['action']
        elif tag == 'input' and self._form is not None and attrs.get('name'):
            self._form['inputs'][attrs['name']] = attrs.get('value') or ''
        elif tag == 'a' and attrs.get('href'):
            self.links.append(attrs['href'])
    def handle_endtag(self, tag):
        if tag == 'form':
            self._form = None


def cmd(*args, check=True, **kwargs):
    return subprocess.run(args, check=check, capture_output=True, text=True, **kwargs)


def port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


class Admin:
    def __init__(self, url, password):
        self.url = url
        self.password = password
        self.token = None
    def request(self, method, path, data=None, params=None):
        if self.token is None:
            response = requests.post(self.url + '/realms/master/protocol/openid-connect/token', data={
                'grant_type': 'password', 'client_id': 'admin-cli', 'username': 'admin', 'password': self.password}, timeout=20)
            response.raise_for_status()
            self.token = response.json()['access_token']
        response = requests.request(method, self.url + '/admin/realms' + path, json=data,
            params=params, headers={'Authorization': 'Bearer ' + self.token}, timeout=25)
        if response.status_code == 401:
            self.token = None
            return self.request(method, path, data, params)
        if response.status_code >= 400:
            raise RuntimeError(f'{method} {path}: {response.status_code} {response.text[:400]}')
        return response.json() if response.content else response.headers.get('Location')
    def get(self, p, params=None): return self.request('GET', p, params=params)
    def post(self, p, data=None): return self.request('POST', p, data)
    def put(self, p, data=None): return self.request('PUT', p, data)
    def delete(self, p, data=None): return self.request('DELETE', p, data)
    def find_client(self, realm, cid):
        return next((c for c in self.get('/' + realm + '/clients', params={'clientId': cid}) if c['clientId'] == cid), None)


def wait_http(url, containers, seconds=180):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            if requests.get(url, timeout=2).status_code == 200:
                return
        except requests.RequestException:
            pass
        for name in containers:
            state = cmd('podman', 'inspect', '-f', '{{.State.Running}}', name)
            if state.stdout.strip() != 'true':
                logs = cmd('podman', 'logs', name).stdout + cmd('podman', 'logs', name).stderr
                raise RuntimeError(f'{name} exited: {logs[-5000:]}')
        time.sleep(2)
    raise TimeoutError(url)


class LoginTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.suffix = secrets.token_hex(4)
        cls.network = 'vw-sso-' + cls.suffix
        cls.samba = 'vw-ad-' + cls.suffix
        cls.keycloak = 'vw-kc-' + cls.suffix
        cls.vaultwarden = 'vw-app-' + cls.suffix
        cls.names = []
        cls.password = secrets.token_urlsafe(24) + 'Aa1!'
        cls.kc_port, cls.vw_port, cls.ldap_port = port(), port(), port()
        cls.admin_token = secrets.token_urlsafe(48)
        cls.url = f'http://127.0.0.1:{cls.kc_port}'
        cls.vw_url = f'http://127.0.0.1:{cls.vw_port}'
        cls.addClassCleanup(cls.cleanup)
        cmd('podman', 'network', 'create', cls.network)
        env = dict(os.environ, AD_PASSWORD=cls.password)
        cmd('podman', 'run', '-d', '--name', cls.samba, '--hostname', 'dc.ad.test',
            '--network', cls.network, '--network-alias', 'samba', '--env', 'AD_PASSWORD',
            # LDAP on loopback, standing in for the NS8 ldapproxy of the
            # revocation timer
            '-p', f'127.0.0.1:{cls.ldap_port}:389',
            'localhost/ns8-vaultwarden-test-samba', env=env)
        cls.names.append(cls.samba)
        env = dict(os.environ, KC_BOOTSTRAP_ADMIN_USERNAME='admin', KC_BOOTSTRAP_ADMIN_PASSWORD=cls.password)
        cmd('podman', 'run', '-d', '--name', cls.keycloak, '--network', cls.network,
            '-p', f'127.0.0.1:{cls.kc_port}:8080', '--env', 'KC_BOOTSTRAP_ADMIN_USERNAME',
            '--env', 'KC_BOOTSTRAP_ADMIN_PASSWORD', os.environ['IDP_RUNTIME_IMAGE'],
            'start-dev', '--db=dev-file', '--features=scripts', '--hostname=' + cls.url,
            env=env)
        cls.names.append(cls.keycloak)
        wait_http(cls.url + '/realms/master/.well-known/openid-configuration', cls.names)
        cls.kc = Admin(cls.url, cls.password)
        cls.realm = 'ad.test'
        cls.kc.post('', {'realm': cls.realm, 'enabled': True, 'sslRequired': 'none',
            'registrationAllowed': False})
        rid = cls.kc.get('/ad.test')['id']
        # Same read-only AD LDAP schema and group mapper as ns8-idp, using the
        # private test network in place of the NS8 ldapproxy.
        conf = {k: [v] for k,v in {
            'enabled':'true', 'editMode':'READ_ONLY', 'connectionUrl':'ldap://samba:389',
            'authType':'simple', 'bindDn':'CN=Administrator,CN=Users,DC=ad,DC=test',
            'bindCredential':cls.password, 'importEnabled':'true', 'syncRegistrations':'false',
            'trustEmail':'true', 'vendor':'ad', 'usersDn':'DC=ad,DC=test',
            'searchScope':'2', 'usernameLDAPAttribute':'sAMAccountName', 'rdnLDAPAttribute':'cn',
            'uuidLDAPAttribute':'objectGUID', 'userObjectClasses':'person, organizationalPerson, user',
            'customUserSearchFilter':'(&(objectCategory=person)(!(sAMAccountName=Administrator)))',
            'pagination':'true', 'cachePolicy':'DEFAULT', 'connectionTimeout':'3000', 'readTimeout':'3000'
        }.items()}
        cls.kc.post('/ad.test/components', {'name':'ns8-ldap','providerId':'ldap',
            'providerType':'org.keycloak.storage.UserStorageProvider','parentId':rid,'config':conf})
        cls.component = cls.kc.get('/ad.test/components',params={'type':'org.keycloak.storage.UserStorageProvider'})[0]
        cls.kc.post('/ad.test/components', {'name':'groups','providerId':'group-ldap-mapper',
            'providerType':'org.keycloak.storage.ldap.mappers.LDAPStorageMapper',
            'parentId':cls.component['id'], 'config':{k:[v] for k,v in {
                'group.name.ldap.attribute':'cn', 'groups.dn':'DC=ad,DC=test',
                'group.object.classes':'group', 'preserve.group.inheritance':'false',
                'membership.ldap.attribute':'member', 'membership.attribute.type':'DN',
                'membership.user.ldap.attribute':'cn', 'mode':'LDAP_ONLY',
                'user.roles.retrieve.strategy':'LOAD_GROUPS_BY_MEMBER_ATTRIBUTE',
                'drop.non.existing.groups.during.sync':'false'
            }.items()}})
        mapper = next(c for c in cls.kc.get('/ad.test/components',params={'parent':cls.component['id']}) if c['name']=='groups')
        # Wait for domain provisioning, then import group objects once. Membership
        # itself is looked up on authentication, never maintained in this runner.
        end = time.monotonic()+90
        while True:
            try:
                cls.kc.post('/ad.test/user-storage/' + cls.component['id'] + '/mappers/' + mapper['id'] + '/sync?direction=fedToKeycloak')
                break
            except RuntimeError:
                if time.monotonic()>end: raise
                time.sleep(2)
        # Registration as by the register-client action, with the access token
        # lifespan requested by the Vaultwarden module
        redirect=[cls.vw_url+'/identity/connect/oidc-signin']
        cls.secret = idprealm.ensure_client(cls.kc, 'ad.test', 'vaultwarden1', redirect_uris=redirect,
            access_token_lifespan=600)
        idprealm.ensure_client(cls.kc, 'ad.test', 'other1', redirect_uris=redirect)
        cls.policy = idpaccess.set_policy(cls.kc, 'ad.test', cls.kc.find_client('ad.test','vaultwarden1'),
            'services_vaultwarden')
        # Read the managed session policy rather than relying on the runtime default.
        managed = dict(line.split('=', 1) for line in vaultwarden_config.environment(
            {'host':'vault.example.test', 'domain':'ad.test'},
            {'issuer':'https://sso.example.test/realms/ad.test', 'client_id':'vaultwarden1',
             'client_secret':cls.secret}, cls.admin_token).splitlines())
        env = dict(os.environ, DOMAIN=cls.vw_url, SSO_ENABLED='true', SSO_ONLY='true', NS8_MANAGED_CONFIG='true',
            SSO_AUTHORITY=cls.url+'/realms/ad.test', SSO_CLIENT_ID='vaultwarden1',
            SSO_CLIENT_SECRET=cls.secret, SSO_SCOPES='profile email', SSO_PKCE='true',
            SIGNUPS_ALLOWED='false', SSO_SIGNUPS_ALLOWED='true', SSO_SIGNUPS_MATCH_EMAIL='false',
            SSO_AUTH_ONLY_NOT_SESSION=managed['SSO_AUTH_ONLY_NOT_SESSION'],
            SSO_ALLOW_UNKNOWN_EMAIL_VERIFICATION='false', ROCKET_PORT='80', ADMIN_TOKEN=cls.admin_token)
        # OIDC discovery/token calls from the container must reach the exact
        # loopback issuer. Sharing the host network is confined to this test.
        args = ['podman','run','-d','--name',cls.vaultwarden,'--network','host']
        env['ROCKET_PORT']=str(cls.vw_port)
        env['ROCKET_ADDRESS']='127.0.0.1'
        for key in ('NS8_MANAGED_CONFIG','DOMAIN','SSO_ENABLED','SSO_ONLY','SSO_AUTHORITY','SSO_CLIENT_ID','SSO_CLIENT_SECRET',
                'SSO_SCOPES','SSO_PKCE','SSO_AUTH_ONLY_NOT_SESSION','SIGNUPS_ALLOWED','SSO_SIGNUPS_ALLOWED','SSO_SIGNUPS_MATCH_EMAIL',
                'SSO_ALLOW_UNKNOWN_EMAIL_VERIFICATION','ROCKET_PORT','ROCKET_ADDRESS','ADMIN_TOKEN'):
            args += ['--env',key]
        args += ['--volume',f'vw-data-{cls.suffix}:/data',os.environ.get('VW_RUNTIME_IMAGE','localhost/vaultwarden-sso-only')]
        cmd(*args,env=env)
        cls.names.append(cls.vaultwarden)
        wait_http(cls.vw_url+'/alive',cls.names)

    @classmethod
    def cleanup(cls):
        out=ROOT/'tests/outputs/integration'
        out.mkdir(parents=True,exist_ok=True)
        for name in reversed(cls.names):
            logs=cmd('podman','logs',name,check=False)
            # Never retain passwords, authorization URLs/codes or tokens.
            lines=[l for l in (logs.stdout+logs.stderr).splitlines()
                if not any(v in l.lower() for v in ('password','token','code=','state=','bindcredential','secret'))]
            (out/(name.split('-')[1]+'.log')).write_text('\n'.join(lines))
            cmd('podman','rm','-f',name,check=False)
        cmd('podman','volume','rm',f'vw-data-{cls.suffix}',check=False)
        cmd('podman','network','rm',cls.network,check=False)

    def auth(self, username, session=None, client='vaultwarden1', mobile=False, require_cookie=False):
        s=session or requests.Session()
        verifier=secrets.token_urlsafe(48)
        challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
        if mobile:
            url=self.vw_url+'/identity/connect/authorize?'+urlencode({
                'client_id':'mobile','redirect_uri':'bitwarden://sso-callback','response_type':'code',
                'scope':'api offline_access','state':secrets.token_urlsafe(24),
                'code_challenge':challenge,'code_challenge_method':'S256'})
        else:
            url=self.url+'/realms/ad.test/protocol/openid-connect/auth?'+urlencode({
                'client_id':client,'redirect_uri':self.vw_url+'/identity/connect/oidc-signin',
                'response_type':'code','scope':'openid profile email','state':secrets.token_urlsafe(24),
                'code_challenge':challenge,'code_challenge_method':'S256'})
        r=s.get(url,allow_redirects=False,timeout=20)
        for _ in range(20):
            # Keycloak treats loopback as a secure browser context and sets
            # Secure cookies even on HTTP. requests lacks that browser exception.
            # Only our ephemeral loopback fixture is allowed to relax this flag.
            for cookie in s.cookies:
                if cookie.domain == '127.0.0.1': cookie.secure = False
            if r.is_redirect:
                target=urljoin(r.url,r.headers['Location'])
                if target.startswith('bitwarden:') or (not mobile and target.startswith(self.vw_url)):
                    return s,r,target,verifier
                r=s.get(target,allow_redirects=False,timeout=20)
                continue
            form=Form(r.text)
            if form.action:
                if require_cookie:
                    self.fail('Expected reuse of the existing SSO cookie; password fallback would invalidate this test')
                r=s.post(form.action,data={'username':username,'password':self.password},allow_redirects=False,timeout=20)
                continue
            return s,r,None,verifier
        self.fail('Redirect loop')

    def test_01_allowed_and_denied(self):
        self.assertTrue(self.policy['enforced'], self.policy)
        # No private flow, no realm flow change, no cache change
        client=self.kc.find_client('ad.test','vaultwarden1')
        self.assertFalse(any((client.get('authenticationFlowBindingOverrides') or {}).values()))
        self.assertEqual(self.kc.get('/ad.test')['browserFlow'],'browser')
        comp=self.kc.get('/ad.test/components/'+self.component['id'])
        self.assertEqual(comp['config']['cachePolicy'],['DEFAULT'])
        for username,expected in [('allowed',True),('denied',False)]:
            with self.subTest(username=username):
                _,r,target,_=self.auth(username)
                self.assertEqual(bool(target and 'code=' in target),expected,
                    f'{username}: HTTP {r.status_code}, page {r.text[-1000:]}')

    def test_02_other_client_unrestricted(self):
        _,_,target,_=self.auth('denied',client='other1')
        self.assertIn('code=',target or '')

    def test_03_mobile_protocol_and_password_bypass(self):
        s,r,target,verifier=self.auth('allowed',mobile=True)
        self.assertTrue(target and target.startswith('bitwarden://sso-callback'),f'HTTP {r.status_code}: {r.text[:200]}')
        code=parse_qs(urlsplit(target).query)['code'][0]
        response=requests.post(self.vw_url+'/identity/connect/token',headers=CLIENT_HEADERS,data={
            'grant_type':'authorization_code','client_id':'mobile','scope':'api offline_access','code':code,'code_verifier':verifier,
            'redirect_uri':'bitwarden://sso-callback','deviceIdentifier':secrets.token_hex(16),
            'deviceName':'Protocol test Android','deviceType':'0'},timeout=20)
        self.assertEqual(response.status_code,200,response.text[:300])
        self.assertIn('access_token',response.json())
        # This is a new-device OIDC authentication, not biometric UI testing.
        response=requests.post(self.vw_url+'/identity/connect/token',headers=CLIENT_HEADERS,data={
            'grant_type':'password','client_id':'mobile','scope':'api offline_access','username':'allowed@example.test',
            'password':'irrelevant','deviceIdentifier':secrets.token_hex(16),
            'deviceName':'Bypass test','deviceType':'0'},timeout=20)
        self.assertNotEqual(response.status_code,200)
        self.assertNotIn('access_token',response.json())

    def test_04_revocation_with_cookie_and_new_device(self):
        session,_,target,_=self.auth('allowed',client='other1')
        self.assertIn('code=',target or '')
        cmd('podman','exec',self.samba,'samba-tool','group','removemembers','services_vaultwarden','allowed')
        try:
            for label,s,mobile in [('existing cookie',session,False),('new device',None,True)]:
                with self.subTest(label=label):
                    _,r,target,_=self.auth('allowed',session=s,mobile=mobile,require_cookie=s is not None)
                    self.assertIsNone(target,f'{label}: got a callback after revocation')
                    self.assertEqual(r.status_code,403)
            # Login to other applications still succeeds after removal.
            _,_,target,_=self.auth('allowed',session=session,client='other1',require_cookie=True)
            self.assertIn('code=',target or '')
        finally:
            cmd('podman','exec',self.samba,'samba-tool','group','addmembers','services_vaultwarden','allowed')
        _,_,target,_=self.auth('allowed')
        self.assertIn('code=',target or '')

    def test_05_missing_policy_denies(self):
        client=self.kc.find_client('ad.test','vaultwarden1')
        attrs=dict(client['attributes'])
        client['attributes'][idpaccess.GROUP_ID] = 'missing-group'
        self.kc.put('/ad.test/clients/'+client['id'],client)
        try:
            _,r,target,_=self.auth('allowed')
            self.assertIsNone(target)
            self.assertEqual(r.status_code,403)
        finally:
            client['attributes']=attrs
            self.kc.put('/ad.test/clients/'+client['id'],client)

    def test_06_policy_idempotent_and_restart_persistent(self):
        state=idpaccess.set_policy(self.kc,'ad.test',self.kc.find_client('ad.test','vaultwarden1'),'services_vaultwarden')
        self.assertTrue(state['enforced'])
        cmd('podman','restart',self.keycloak)
        wait_http(self.url+'/realms/ad.test/.well-known/openid-configuration',self.names)
        self.kc.token=None
        _,_,target,_=self.auth('allowed')
        self.assertIn('code=',target or '')
        _,r,target,_=self.auth('denied')
        self.assertIsNone(target)
        self.assertEqual(r.status_code,403)
        cmd('podman','restart',self.vaultwarden)
        wait_http(self.vw_url+'/alive',self.names)
        # The first mobile login's existing account must still authenticate.
        _,r,target,verifier=self.auth('allowed',mobile=True)
        self.assertTrue(target and target.startswith('bitwarden://sso-callback'))

    def test_07_directory_unavailable_denies(self):
        session,_,target,_=self.auth('allowed',client='other1')
        self.assertIn('code=',target or '')
        # With LDAP unavailable, Keycloak may invalidate cookie authentication
        # and show a fresh login form. That is safe; completing it must still
        # produce neither an authorization code nor a token.
        cmd('podman','pause',self.samba)
        try:
            _,r,target,_=self.auth('allowed',session=session)
            self.assertIsNone(target)
            self.assertGreaterEqual(r.status_code,400)
        finally:
            cmd('podman','unpause',self.samba)

    def test_08_code_and_refresh_cannot_bypass_revocation(self):
        _,_,target,verifier=self.auth('allowed')
        self.assertIn('code=',target or '')
        # Issue one live refresh token before removing group membership.
        _,_,second,second_verifier=self.auth('allowed')
        token_url=self.url+'/realms/ad.test/protocol/openid-connect/token'
        def redeem(callback, pkce):
            return requests.post(token_url,data={
                'grant_type':'authorization_code','client_id':'vaultwarden1',
                'client_secret':self.secret,'code':parse_qs(urlsplit(callback).query)['code'][0],
                'redirect_uri':self.vw_url+'/identity/connect/oidc-signin','code_verifier':pkce},timeout=20)
        live=redeem(second,second_verifier)
        self.assertEqual(live.status_code,200)
        refresh=live.json()['refresh_token']
        cmd('podman','exec',self.samba,'samba-tool','group','removemembers','services_vaultwarden','allowed')
        try:
            stale=redeem(target,verifier)
            self.assertEqual(stale.status_code,403)
            self.assertNotIn('access_token',stale.json())
            refreshed=requests.post(token_url,data={
                'grant_type':'refresh_token','client_id':'vaultwarden1',
                'client_secret':self.secret,'refresh_token':refresh},timeout=20)
            self.assertEqual(refreshed.status_code,403)
            self.assertNotIn('access_token',refreshed.json())
        finally:
            cmd('podman','exec',self.samba,'samba-tool','group','addmembers','services_vaultwarden','allowed')

    def test_09_cached_user_revocation_and_regrant(self):
        # The LDAP cache stays enabled: warm it with a login to another client,
        # then check that membership changes apply to the next login at once.
        comp=self.kc.get('/ad.test/components/'+self.component['id'])
        self.assertEqual(comp['config']['cachePolicy'],['DEFAULT'])
        session,_,target,_=self.auth('allowed',client='other1')
        self.assertIn('code=',target or '')
        cmd('podman','exec',self.samba,'samba-tool','group','removemembers','services_vaultwarden','allowed')
        try:
            _,r,target,_=self.auth('allowed',session=session,require_cookie=True)
            self.assertIsNone(target)
            self.assertEqual(r.status_code,403)
        finally:
            cmd('podman','exec',self.samba,'samba-tool','group','addmembers','services_vaultwarden','allowed')
        _,_,target,_=self.auth('allowed',session=session,require_cookie=True)
        self.assertIn('code=',target or '')
        cmd('podman','exec',self.samba,'samba-tool','group','addmembers','services_vaultwarden','denied')
        try:
            _,_,target,_=self.auth('denied')
            self.assertIn('code=',target or '')
        finally:
            cmd('podman','exec',self.samba,'samba-tool','group','removemembers','services_vaultwarden','denied')
        _,r,target,_=self.auth('denied')
        self.assertIsNone(target)

    def test_10_valid_api_key_cannot_register_new_device(self):
        # Ensure a real account exists, then model a previously generated user
        # API key. Do not confuse rejection of an invalid key with a closed bypass.
        _,r,target,verifier=self.auth('allowed',mobile=True)
        self.assertTrue(target and target.startswith('bitwarden://sso-callback'))
        code=parse_qs(urlsplit(target).query)['code'][0]
        response=requests.post(self.vw_url+'/identity/connect/token',headers=CLIENT_HEADERS,data={
            'grant_type':'authorization_code','client_id':'mobile','scope':'api offline_access',
            'code':code,'code_verifier':verifier,'redirect_uri':'bitwarden://sso-callback',
            'deviceIdentifier':secrets.token_hex(16),'deviceName':'Prepare API key test','deviceType':'0'},timeout=20)
        self.assertEqual(response.status_code,200)
        mount=cmd('podman','volume','inspect','-f','{{.Mountpoint}}',f'vw-data-{self.suffix}').stdout.strip()
        key=secrets.token_urlsafe(30)
        with sqlite3.connect(str(Path(mount)/'db.sqlite3')) as db:
            uid=db.execute('SELECT uuid FROM users WHERE email=?',('allowed@example.test',)).fetchone()[0]
            db.execute('UPDATE users SET api_key=? WHERE uuid=?',(key,uid))
        cmd('podman','exec',self.samba,'samba-tool','group','removemembers','services_vaultwarden','allowed')
        try:
            response=requests.post(self.vw_url+'/identity/connect/token',headers=CLIENT_HEADERS,data={
                'grant_type':'client_credentials','scope':'api','client_id':'user.'+uid,
                'client_secret':key,'deviceIdentifier':secrets.token_hex(16),
                'deviceName':'New CLI device after revocation','deviceType':'8'},timeout=20)
            if os.environ.get('VW_EXPECT_API_KEY_BLOCK','1') == '1':
                self.assertNotEqual(response.status_code,200)
                self.assertNotIn('access_token',response.json())
                self.assertIn('SSO sign-in is required',response.text)
            else:
                # Positive control demonstrating the original upstream bypass.
                self.assertEqual(response.status_code,200)
                self.assertIn('access_token',response.json())
        finally:
            cmd('podman','exec',self.samba,'samba-tool','group','addmembers','services_vaultwarden','allowed')

    def test_12_access_token_lifespan_is_optional(self):
        kc=self.kc
        lifespan=lambda cid: (kc.find_client('ad.test',cid).get('attributes') or {}).get('access.token.lifespan') or None
        self.assertEqual(lifespan('vaultwarden1'),'600')
        self.assertIsNone(lifespan('other1'))
        redirect=[self.vw_url+'/identity/connect/oidc-signin']
        # A registration without the setting keeps it
        idprealm.ensure_client(kc,'ad.test','vaultwarden1',redirect_uris=redirect)
        self.assertEqual(lifespan('vaultwarden1'),'600')
        _,_,target,verifier=self.auth('allowed')
        token=requests.post(self.url+'/realms/ad.test/protocol/openid-connect/token',data={
            'grant_type':'authorization_code','client_id':'vaultwarden1','client_secret':self.secret,
            'code':parse_qs(urlsplit(target).query)['code'][0],
            'redirect_uri':self.vw_url+'/identity/connect/oidc-signin','code_verifier':verifier},timeout=20).json()
        self.assertGreaterEqual(token['expires_in'],595)
        self.assertLessEqual(token['expires_in'],600)
        # None restores the realm default
        idprealm.ensure_client(kc,'ad.test','vaultwarden1',redirect_uris=redirect,access_token_lifespan=None)
        self.assertIsNone(lifespan('vaultwarden1'))
        idprealm.ensure_client(kc,'ad.test','vaultwarden1',redirect_uris=redirect,access_token_lifespan=600)
        self.assertEqual(lifespan('vaultwarden1'),'600')
        # Registrations keep the policy
        self.assertTrue(idpaccess.access_state(kc,'ad.test',kc.find_client('ad.test','vaultwarden1'))['enforced'])

    def test_13_policy_removal_and_new_policy(self):
        kc=self.kc
        idpaccess.clear_policy(kc,'ad.test',kc.find_client('ad.test','vaultwarden1'))
        try:
            client=kc.find_client('ad.test','vaultwarden1')
            self.assertFalse(idpaccess.restricted(client))
            self.assertFalse(any(m.get('protocolMapper')==idpaccess.TOKEN_GATE
                for m in kc.get('/ad.test/clients/'+client['id']+'/protocol-mappers/models')))
            self.assertFalse(any(k.startswith('ns8.access') for k in client.get('attributes',{})))
            _,_,target,_=self.auth('denied')
            self.assertIn('code=',target or '')
        finally:
            state=idpaccess.set_policy(kc,'ad.test',kc.find_client('ad.test','vaultwarden1'),'services_vaultwarden')
        self.assertTrue(state['enforced'])
        _,r,target,_=self.auth('denied')
        self.assertIsNone(target)
        with self.assertRaises(idpaccess.PolicyError) as ctx:
            idpaccess.set_policy(kc,'ad.test',kc.find_client('ad.test','other1'),'no_such_group')
        self.assertEqual(ctx.exception.code,'group_not_found')
        self.assertFalse(idpaccess.restricted(kc.find_client('ad.test','other1')))
        self.assertTrue(kc.find_client('ad.test','other1')['enabled'])


    def test_15_reconcile_restores_missing_parts(self):
        kc=self.kc
        client=kc.find_client('ad.test','vaultwarden1')
        for mapper in idpaccess._token_gates(kc,'ad.test',client):
            kc.delete('/ad.test/clients/'+client['id']+'/protocol-mappers/models/'+mapper['id'])
        action=next(a for a in kc.get('/ad.test/authentication/required-actions') if a['providerId']==idpaccess.ACTION)
        action['enabled']=False
        kc.put('/ad.test/authentication/required-actions/'+action['alias'],action)
        state=idpaccess.access_state(kc,'ad.test',kc.find_client('ad.test','vaultwarden1'))
        self.assertFalse(state['enforced'])
        self.assertEqual(set(state['issues']),{'token_gate_missing','required_action_disabled'})
        idpaccess.reconcile(kc,'ad.test',idprealm.module_clients(kc,'ad.test'))
        self.assertTrue(idpaccess.access_state(kc,'ad.test',kc.find_client('ad.test','vaultwarden1'))['enforced'])
        _,r,target,_=self.auth('denied')
        self.assertIsNone(target)

    def test_16_client_removed_and_registered_again(self):
        """Module removal deletes its client; a new module instance with the
        same ID registers a new client, without policy until set again."""
        kc=self.kc
        kc.delete('/ad.test/clients/'+kc.find_client('ad.test','vaultwarden1')['id'])
        redirect=[self.vw_url+'/identity/connect/oidc-signin']
        idprealm.ensure_client(kc,'ad.test','vaultwarden1',redirect_uris=redirect,access_token_lifespan=600)
        client=kc.find_client('ad.test','vaultwarden1')
        client['secret']=self.secret
        kc.put('/ad.test/clients/'+client['id'],client)
        self.assertFalse(idpaccess.access_state(kc,'ad.test',kc.find_client('ad.test','vaultwarden1'))['enforced'])
        state=idpaccess.set_policy(kc,'ad.test',kc.find_client('ad.test','vaultwarden1'),'services_vaultwarden')
        self.assertTrue(state['enforced'])
        _,r,target,_=self.auth('denied')
        self.assertIsNone(target)
        s,r,target,verifier=self.auth('allowed',mobile=True)
        self.assertTrue(target and target.startswith('bitwarden://sso-callback'))


    def mobile_login(self, username):
        """Sign in to Vaultwarden as a new mobile device. Return the token
        response of Vaultwarden."""
        _,r,target,verifier=self.auth(username,mobile=True)
        self.assertTrue(target and target.startswith('bitwarden://sso-callback'),f'HTTP {r.status_code}')
        return requests.post(self.vw_url+'/identity/connect/token',headers=CLIENT_HEADERS,data={
            'grant_type':'authorization_code','client_id':'mobile','scope':'api offline_access',
            'code':parse_qs(urlsplit(target).query)['code'][0],'code_verifier':verifier,
            'redirect_uri':'bitwarden://sso-callback','deviceIdentifier':secrets.token_hex(16),
            'deviceName':'Revocation test','deviceType':'0'},timeout=20)

    def refresh(self, refresh_token):
        return requests.post(self.vw_url+'/identity/connect/token',headers=CLIENT_HEADERS,data={
            'grant_type':'refresh_token','client_id':'mobile','refresh_token':refresh_token},timeout=20)

    def test_18_device_session_survives_idp_logout(self):
        """An enrolled mobile device refreshes without a browser after the
        IdP session is gone. A genuinely new device still needs SSO."""
        session = self.mobile_login('allowed')
        self.assertEqual(session.status_code, 200, session.text[:300])
        user = next(u for u in self.kc.get('/ad.test/users', params={'username':'allowed'})
                    if u['username'] == 'allowed')
        self.assertTrue(self.kc.get('/ad.test/users/' + user['id'] + '/sessions'))
        self.kc.post('/ad.test/users/' + user['id'] + '/logout')
        self.assertFalse(self.kc.get('/ad.test/users/' + user['id'] + '/sessions'))
        refreshed = self.refresh(session.json()['refresh_token'])
        self.assertEqual(refreshed.status_code, 200, refreshed.text[:300])
        # Repeated use and a server restart must retain the enrolled device.
        cmd('podman', 'restart', self.vaultwarden)
        wait_http(self.vw_url + '/alive', self.names)
        refreshed = self.refresh(refreshed.json()['refresh_token'])
        self.assertEqual(refreshed.status_code, 200, refreshed.text[:300])
        self.assertFalse(self.kc.get('/ad.test/users/' + user['id'] + '/sessions'))

    def test_19_admin_settings_persist_without_overriding_ns8_policy(self):
        state_dir=tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree,state_dir)
        api=vaultwarden_revoke.AdminAPI(self.vw_url,self.admin_token,state_dir)
        api.users()
        response=requests.post(self.vw_url+'/admin/config', cookies={'VW_ADMIN':api.cookie}, headers={'X-NS8-Worker': self.admin_token},
            json={'password_hints_allowed':False, 'sso_enabled':False, 'sso_only':False,
                'admin_token':'changed-by-admin', 'signups_allowed':True}, timeout=20)
        self.assertEqual(response.status_code,200,response.text[:200])
        saved=json.loads(cmd('podman','exec',self.vaultwarden,'cat','/data/config.json').stdout)
        self.assertFalse(saved['password_hints_allowed'])
        for key in ('sso_enabled','sso_only','admin_token','signups_allowed'):
            self.assertIsNone(saved.get(key))
        cmd('podman','restart',self.vaultwarden)
        wait_http(self.vw_url+'/alive',self.names)
        api.cookie=None
        api.users()
        saved=json.loads(cmd('podman','exec',self.vaultwarden,'cat','/data/config.json').stdout)
        self.assertFalse(saved['password_hints_allowed'])
        _,r,target,_=self.auth('denied')
        self.assertIsNone(target)

    def test_20_revocation_timer_logs_out_existing_sessions(self):
        """The revoke-access timer, with the real Vaultwarden admin API and
        the real AD group: an existing device session of a user removed
        from the group ends at the next run, not when the IdP token
        expires."""
        state_dir=tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree,state_dir)
        settings={'host':'127.0.0.1','port':self.ldap_port,'base_dn':'DC=ad,DC=test',
            'bind_dn':'CN=Administrator,CN=Users,DC=ad,DC=test','bind_password':self.password,
            'hidden_users_clause':''}
        members=lambda:vaultwarden_revoke.group_member_mails(settings,'services_vaultwarden')
        api=vaultwarden_revoke.AdminAPI(self.vw_url,self.admin_token,state_dir)
        session=self.mobile_login('allowed')
        self.assertEqual(session.status_code,200,session.text[:300])
        self.assertEqual(members(),{'allowed@example.test'})
        # Nothing to do while the user is a member
        self.assertEqual(vaultwarden_revoke.reconcile(api,members(),state_dir),{'deauthenticated':0,'skipped':0,'failed':0,'legacy_disabled':0})
        self.assertEqual(self.refresh(session.json()['refresh_token']).status_code,200)
        cmd('podman','exec',self.samba,'samba-tool','group','removemembers','services_vaultwarden','allowed')
        try:
            self.assertEqual(members(),set())
            report=vaultwarden_revoke.reconcile(api,members(),state_dir)
            self.assertEqual(report,{'deauthenticated':1,'skipped':0,'failed':0,'legacy_disabled':0})
            account=next(u for u in api.users() if u['email']=='allowed@example.test')
            self.assertTrue(account['userEnabled'])
            # R9 against the real runtime: no device is left, the next run skips the account
            self.assertFalse(account['lastActive'])
            self.assertEqual(vaultwarden_revoke.reconcile(api,members(),state_dir),{'deauthenticated':0,'skipped':1,'failed':0,'legacy_disabled':0})
            # The existing device session cannot be refreshed any more
            refreshed=self.refresh(session.json()['refresh_token'])
            self.assertNotEqual(refreshed.status_code,200,refreshed.text[:300])
            self.assertNotIn('access_token',refreshed.json())
        finally:
            cmd('podman','exec',self.samba,'samba-tool','group','addmembers','services_vaultwarden','allowed')
        # Member again: the account was never disabled; a new login works
        report=vaultwarden_revoke.reconcile(api,members(),state_dir)
        self.assertEqual(report,{'deauthenticated':0,'skipped':0,'failed':0,'legacy_disabled':0})
        session=self.mobile_login('allowed')
        self.assertEqual(session.status_code,200,session.text[:300])
        # An account disabled by an administrator stays disabled
        account=next(u for u in api.users() if u['email']=='allowed@example.test')
        api.request('POST', '/admin/users/' + account['id'] + '/disable')
        self.assertEqual(vaultwarden_revoke.reconcile(api,members(),state_dir),{'deauthenticated':0,'skipped':0,'failed':0,'legacy_disabled':0})
        self.assertFalse(next(u for u in api.users() if u['id']==account['id'])['userEnabled'])
        api.request('POST', '/admin/users/' + account['id'] + '/enable')
        # The admin session cookie is kept for the next runs
        self.assertTrue(Path(state_dir,vaultwarden_revoke.SESSION_FILE).read_text())
        # A missing group changes nothing
        with self.assertRaises(vaultwarden_revoke.RevokeError):
            vaultwarden_revoke.group_member_mails(settings,'no_such_group')


if __name__=='__main__':
    unittest.main(verbosity=2)
