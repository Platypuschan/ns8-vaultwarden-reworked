#!/usr/bin/env python3
"""Targeted notification disconnection against real disposable Vaultwarden."""
import argparse
from contextlib import ExitStack
import json
from urllib.parse import quote
from websockets.sync.client import connect
from websockets.exceptions import ConnectionClosed, InvalidStatus
from runtime_bridge import Lab


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--image', required=True)
    args = parser.parse_args()
    lab = Lab(args.image)
    sockets = []
    stack = ExitStack()
    try:
        lab.enroll()
        for device in lab.devices[0]:
            uri = lab.url.replace('http:', 'ws:') + '/notifications/hub?access_token=' + quote(device['access'])
            ws = stack.enter_context(connect(uri, open_timeout=10))
            sockets.append(ws)
            ws.send('{"protocol":"messagepack","version":1}\x1e')
            lab.check('real notification connection authenticated', ws.recv(timeout=5) == b'{}\x1e')
        target = lab.devices[0][0]
        response = lab.bridge('subject-0', 'revoke', device_id=target['id'])
        lab.check('targeted revoke acknowledged', response.ok)
        closed = False
        try:
            sockets[0].recv(timeout=3)
        except ConnectionClosed:
            closed = True
        except TimeoutError:
            pass
        lab.check('only target notification connection is closed', closed)
        sockets[1].ping().wait(timeout=3)
        sockets[1].send('{"protocol":"messagepack","version":1}\x1e')
        lab.check('other notification connection stays usable', sockets[1].recv(timeout=3) == b'{}\x1e')
        denied = False
        try:
            with connect(lab.url.replace('http:', 'ws:') + '/notifications/hub?access_token=' + quote(target['access']), open_timeout=5):
                pass
        except InvalidStatus as error:
            denied = error.response.status_code == 401
        lab.check('revoked token cannot open a new notification connection', denied)
    finally:
        stack.close()
        lab.stop()
        (lab.root/'notification-results.json').write_text(json.dumps(lab.results, indent=2))
        print(json.dumps({'artifact': str(lab.root/'notification-results.json'), 'results': lab.results, 'cleanup': True}, indent=2))


if __name__ == '__main__':
    main()
