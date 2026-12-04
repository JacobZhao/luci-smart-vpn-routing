#!/usr/bin/python3 -B
"""LuCI list, editor and scoped lifecycle actions for saved L2TP clients."""
import json
import os
from pathlib import Path
import sys
import time

from l2tp import Client
import l2tpprofiles as profiles
import routing
from router import Problem


def checked(records, key, revision):
    if not profiles.valid_id(key) or key not in records:
        raise Problem('This L2TP client no longer exists.')
    p = records[key]
    if p['revision'] != revision:
        raise Problem('This client changed. Reload it before saving.')
    return p


def summary(key, p):
    client = Client(key)
    active = client.runtime.is_dir()
    phase = 'Disconnected'
    state = 'stopped'
    if active:
        try:
            phase = (client.runtime / 'phase').read_text()
        except FileNotFoundError:
            phase = 'Starting IPsec'
        if (client.runtime / 'stopping').exists():
            state = 'stopping'
        elif phase.startswith(('Starting', 'Negotiating')):
            state = 'starting'
        elif (
            phase.startswith(('PPP connected', 'PPP address and split routes installed'))
            and Path('/sys/class/net', client.device).exists()
        ):
            state = 'active'
        else:
            state = 'error'
    return dict(
        id=key,
        name=p['name'],
        enabled=p['enabled'],
        server=p['server'],
        port=1701,
        proto='L2TP/IPsec',
        active=active,
        state=state,
        error=phase if state == 'error' else '',
        editable=True,
        revision=p['revision'],
    )


def stop(client):
    client.disconnect()
    deadline = time.monotonic() + 38
    while client.runtime.exists():
        phase = client.runtime / 'phase'
        try:
            if phase.read_text().startswith('Cleanup incomplete'):
                raise Problem('Cleanup incomplete. Use Stop to retry this client.')
        except FileNotFoundError:
            pass
        if time.monotonic() >= deadline:
            raise Problem('This client is still stopping. Wait for it to disconnect.')
        time.sleep(0.15)


def save(records, req):
    key = req.get('id', '')
    previous = checked(records, key, req.get('revision', '')) if key else None
    if not key:
        key = 'l2p' + os.urandom(4).hex()
        while key in records:
            key = 'l2p' + os.urandom(4).hex()
    p = profiles.normalize(req.get('profile'), previous)
    client = Client(key)
    active = client.runtime.is_dir()
    records[key] = p
    profiles.write(records)
    if req.get('apply') is True and active:
        try:
            stop(client)
            if p['enabled']:
                client.connect(p)
        except Problem as err:
            raise Problem('Settings saved. Applying this client failed. ' + str(err)) from None
    return {'id': key, 'revision': p['revision']}


def enable(records, req):
    changes = req.get('changes')
    if not isinstance(changes, list) or len(changes) > 512:
        raise Problem('Invalid client changes.')
    if not changes:
        return {}
    stopping = []
    for c in changes:
        if not isinstance(c, dict) or type(c.get('enabled')) is not bool:
            raise Problem('Invalid enable setting.')
        key = c.get('id')
        p = checked(records, key, c.get('revision'))
        records[key] = dict(p, enabled=c['enabled'], revision=os.urandom(16).hex())
        if not c['enabled'] and Client(key).runtime.is_dir():
            stopping.append(key)
    profiles.write(records)
    if req.get('apply') is True:
        for key in stopping:
            stop(Client(key))
    return {}


def action(records, req):
    key = req.get('id')
    if not profiles.valid_id(key):
        raise Problem('Unknown L2TP client.')
    client = Client(key)
    if req.get('action') == 'stop':
        stop(client)
        return {}
    p = checked(records, key, req.get('revision'))
    if req.get('action') == 'start':
        return client.connect(p)
    if req.get('action') != 'remove':
        raise Problem('Unknown L2TP client action.')
    if client.runtime.exists() or Path('/sys/class/net', client.device).exists():
        raise Problem('Stop this client before deleting it.')
    policy = routing.read_policy()
    target = profiles.DEFAULT_TARGET if key == profiles.DEFAULT else key
    if target in policy.source_services + policy.destination_services + (policy.geo_service,):
        raise Problem('Reassign this client’s rules on the Routing tab before deleting it.')
    del records[key]
    profiles.write(records)
    client.events.unlink(missing_ok=True)
    return {}


def dispatch(op, req):
    records = profiles.load()
    if op == 'l2tp_clients':
        return {'clients': [summary(k, p) for k, p in records.items()]}
    if op == 'l2tp_get':
        key = req.get('id')
        if not profiles.valid_id(key) or key not in records:
            raise Problem('Unknown L2TP client.')
        p = records[key]
        return {
            'profile': dict(profiles.public(p), has_credentials=True),
            'revision': p['revision'],
            'status': Client(key).status(p),
        }
    if op == 'l2tp_profile_save':
        return save(records, req)
    if op == 'l2tp_enable':
        return enable(records, req)
    if op == 'l2tp_action':
        return action(records, req)
    raise Problem('Unknown L2TP profile operation.')


def main():
    os.umask(0o077)
    try:
        raw = sys.stdin.buffer.read(65537)
        if len(raw) > 65536:
            raise Problem('The L2TP profile request is too large.')
        req = json.loads(raw or '{}')
        if not isinstance(req, dict):
            raise Problem('Invalid L2TP profile request.')
        print(json.dumps(dict(dispatch(sys.argv[1], req), ok=True)))
    except Exception as err:
        print(
            json.dumps(
                {
                    'ok': False,
                    'error': (
                        str(err) if isinstance(err, Problem) else 'Could not read or apply the L2TP client.'
                    ),
                }
            )
        )


if __name__ == '__main__':
    main()
