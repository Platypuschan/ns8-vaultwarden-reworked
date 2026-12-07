#!/usr/bin/env python3
"""Deterministic HTTP refresh/revoke interleavings on a TEST-ONLY hooked image."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import time
import requests
from runtime_bridge import Lab


def run(image, seam, relogin):
    lab = Lab(image)
    hold = lab.root/('hold-'+seam)
    try:
        lab.enroll()
        target = lab.devices[0][0]
        hold.touch()
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(requests.post, lab.url+'/identity/connect/token', data={'grant_type': 'refresh_token', 'refresh_token': target['refresh'], 'client_id': 'mobile'}, timeout=45)
            try:
                for _ in range(500):
                    if (lab.root/('reached-'+seam)).exists():
                        break
                    time.sleep(.01)
                lab.check('real HTTP refresh paused at '+seam, (lab.root/('reached-'+seam)).exists())
                response = lab.bridge('subject-0', 'revoke', device_id=target['id'])
                lab.check('revoke while refresh paused', response.status_code == 200, status=response.status_code)
                if relogin:
                    email, password = lab.accounts[0]
                    response = requests.post(lab.url+'/identity/connect/token', data={'grant_type': 'password', 'client_id': 'mobile', 'username': email, 'password': password, 'scope': 'api offline_access', 'deviceIdentifier': target['id'], 'deviceName': 'New generation', 'deviceType': 0}, timeout=15)
                    lab.check('new interactive login before stale write', response.ok, status=response.status_code)
                    new_tokens = response.json()
            finally:
                hold.unlink(missing_ok=True)
            response = future.result()
            lab.check('stale '+seam+' refresh must fail', response.status_code == 400 and response.json().get('error') == 'invalid_grant', status=response.status_code)
        response = requests.get(lab.url+'/api/sync', headers={'Authorization': 'Bearer '+target['access']}, timeout=15)
        lab.check('old access remains rejected after race', response.status_code == 401, status=response.status_code)
        response = requests.post(lab.url+'/identity/connect/token', data={'grant_type': 'refresh_token', 'refresh_token': target['refresh'], 'client_id': 'mobile'}, timeout=15)
        lab.check('old refresh remains rejected after race', response.status_code == 400, status=response.status_code)
        if relogin:
            response = requests.get(lab.url+'/api/sync', headers={'Authorization': 'Bearer '+new_tokens['access_token']}, timeout=15)
            lab.check('stale write did not overwrite new access generation', response.ok, status=response.status_code)
            response = requests.post(lab.url+'/identity/connect/token', data={'grant_type': 'refresh_token', 'refresh_token': new_tokens['refresh_token'], 'client_id': 'mobile'}, timeout=15)
            lab.check('stale write did not overwrite new refresh generation', response.ok, status=response.status_code)
        for device in [lab.devices[0][1], lab.devices[1][0], lab.devices[1][1]]:
            response = requests.get(lab.url+'/api/sync', headers={'Authorization': 'Bearer '+device['access']}, timeout=15)
            lab.check('unaffected device after race', response.ok, status=response.status_code)
        return True
    except AssertionError:
        return False
    finally:
        hold.unlink(missing_ok=True)
        lab.stop()
        result = dict(seam=seam, relogin=relogin, results=lab.results, cleanup=True)
        (lab.root/'results.json').write_text(json.dumps(result, indent=2))
        print(json.dumps(dict(artifact=str(lab.root/'results.json'), **result), indent=2))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--image', required=True)
    args = parser.parse_args()
    passed = [run(args.image, seam, relogin) for seam in ['auth', 'identity'] for relogin in [False, True]]
    assert all(passed), 'deterministic revocation race failed'


if __name__ == '__main__':
    main()
