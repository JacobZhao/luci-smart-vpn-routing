#!/usr/bin/python3 -B
"""LuCI list, URI/JSON import, editor, and lifecycle actions for PassWall2 proxy/tunnel clients."""
import json
import os
from pathlib import Path
import re
import sys
import time

from proxy import Client
import policyroute
import proxyconfig
import proxyimport
import proxyprofiles as profiles
import routing
from router import Problem, atomic

IMPORT_DIR = policyroute.RUN / 'imports'


def checked(records, key, revision):
    if not profiles.valid_id(key) or key not in records:
        raise Problem('This proxy client no longer exists.')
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
            phase = 'Starting'
        if (client.runtime / 'stopping').exists():
            state = 'stopping'
        elif phase.startswith(('Starting', 'Resolving')):
            state = 'starting'
        elif phase.startswith('Tunnel active') and Path('/sys/class/net', client.device).exists():
            state = 'active'
        else:
            state = 'error'
    proto = p.get('protocol', '')
    label = profiles.PROTOCOL_LABELS.get(proto, proto)
    core = p.get('core', 'auto')
    proto_label = label if core in ('auto', proto) else '%s · %s' % (label, core)
    return {
        'id': key,
        'name': p['name'],
        'enabled': p['enabled'],
        'server': p.get('server', '') or '—',
        'port': p.get('port', 0),
        'proto': proto,
        'proto_label': proto_label,
        'core': core,
        'active': active,
        'state': state,
        'error': phase if state == 'error' else '',
        'editable': True,
        'revision': p['revision'],
    }


def stop(client):
    client.disconnect()
    deadline = time.monotonic() + 25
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
        key = 'pxy' + os.urandom(4).hex()
        while key in records:
            key = 'pxy' + os.urandom(4).hex()

    imported_secrets = {}
    uri = req.get('uri', '')
    if isinstance(uri, str) and uri.strip():
        parsed, _ = proxyimport.parse(uri)
        imported_secrets = {k: parsed.get(k, '') for k in profiles.SECRETS if parsed.get(k)}

    p = profiles.normalize(req.get('profile'), previous, imported_secrets=imported_secrets)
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
        raise Problem('Unknown proxy client.')
    client = Client(key)
    if req.get('action') == 'stop':
        stop(client)
        return {}
    p = checked(records, key, req.get('revision'))
    if req.get('action') == 'start':
        return client.connect(p)
    if req.get('action') != 'remove':
        raise Problem('Unknown proxy client action.')
    if client.runtime.exists() or Path('/sys/class/net', client.device).exists():
        raise Problem('Stop this client before deleting it.')
    policy = routing.read_policy()
    if key in policy.source_services + policy.destination_services + (policy.geo_service,):
        raise Problem('Reassign this client’s rules on the Routing tab before deleting it.')
    del records[key]
    profiles.write(records)
    client.events.unlink(missing_ok=True)
    return {}


def _prune_imports():
    if not IMPORT_DIR.is_dir():
        return
    now = time.time()
    files = []
    for path in IMPORT_DIR.glob('*.json'):
        try:
            mtime = path.stat().st_mtime
        except FileNotFoundError:
            continue
        if now - mtime > 1800:
            path.unlink(missing_ok=True)
        else:
            files.append((mtime, path))
    files.sort(reverse=True)
    for _, old in files[8:]:
        old.unlink(missing_ok=True)


def resolve(req):
    url = req.get('url', '')
    uri = req.get('uri', '')
    if not isinstance(url, str) or not isinstance(uri, str):
        raise Problem('Invalid import request.')
    if url.strip():
        raw_text = proxyimport.fetch_url(url)
    elif uri.strip():
        raw_text = uri
    else:
        raise Problem('Provide a subscription URL, share link(s), or outbound JSON.')

    items, skipped = proxyimport.parse_many(raw_text)
    IMPORT_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    _prune_imports()
    token = os.urandom(12).hex()
    staged_file = IMPORT_DIR / (token + '.json')
    atomic(staged_file, json.dumps([item['profile'] for item in items], ensure_ascii=False, separators=(',', ':')))

    return {
        'token': token,
        'total': len(items),
        'skipped': skipped[:50],
        'skipped_count': len(skipped),
        'items': [
            {
                'index': idx,
                'name': item['profile']['name'],
                'protocol': item['profile']['protocol'],
                'protocol_label': profiles.PROTOCOL_LABELS.get(
                    item['profile']['protocol'], item['profile']['protocol']
                ),
                'server': item['profile'].get('server', '') or '—',
                'port': item['profile'].get('port', 0),
                'core': item['profile'].get('core', 'auto'),
                'notes': item['notes'],
            }
            for idx, item in enumerate(items)
        ],
    }


def import_batch(records, req):
    token = req.get('token', '')
    if not isinstance(token, str) or not re.fullmatch(r'[0-9a-f]{24}', token):
        raise Problem('Invalid import session token. Resolve the list again.')
    indices = req.get('indices')
    if not isinstance(indices, list) or not indices or len(indices) > 256:
        raise Problem('Select at least one resolved client to import.')
    enabled = req.get('enabled', True)
    if type(enabled) is not bool:
        raise Problem('Invalid enable setting.')

    staged_file = IMPORT_DIR / (token + '.json')
    if staged_file.is_symlink() or not staged_file.is_file():
        raise Problem('The resolved client list has expired. Resolve it again.')
    try:
        staged = json.loads(staged_file.read_text())
    except (OSError, ValueError) as exc:
        raise Problem('Could not read the resolved client list.') from exc
    if not isinstance(staged, list):
        raise Problem('Invalid staged client list.')

    seen = set()
    created = []
    for idx in indices:
        if type(idx) is not int or not 0 <= idx < len(staged):
            raise Problem('Invalid client selection.')
        if idx in seen:
            continue
        seen.add(idx)
        draft = dict(staged[idx], enabled=enabled)
        norm = profiles.normalize(draft)
        key = 'pxy' + os.urandom(4).hex()
        while key in records:
            key = 'pxy' + os.urandom(4).hex()
        records[key] = norm
        created.append(key)

    profiles.write(records)
    staged_file.unlink(missing_ok=True)
    return {'imported': len(created), 'ids': created}


def dispatch(op, req):
    records = profiles.load()
    if op == 'proxy_clients':
        return {
            'clients': [summary(k, p) for k, p in records.items()],
            'cores': proxyconfig.core_summary(),
        }
    if op == 'proxy_get':
        key = req.get('id')
        if not profiles.valid_id(key) or key not in records:
            raise Problem('Unknown proxy client.')
        p = records[key]
        return {
            'profile': profiles.public(p),
            'revision': p['revision'],
            'status': Client(key).status(p),
            'cores': proxyconfig.core_summary(),
        }
    if op == 'proxy_import':
        draft, notes = proxyimport.parse(req.get('uri', ''))
        return {
            'profile': profiles.public(draft),
            'notes': notes,
            'cores': proxyconfig.core_summary(),
        }
    if op == 'proxy_resolve':
        return resolve(req)
    if op == 'proxy_import_batch':
        return import_batch(records, req)
    if op == 'proxy_save':
        return save(records, req)
    if op == 'proxy_enable':
        return enable(records, req)
    if op == 'proxy_action':
        return action(records, req)
    raise Problem('Unknown proxy operation.')


def main():
    os.umask(0o077)
    try:
        raw = sys.stdin.buffer.read(524289)
        if len(raw) > 524288:
            raise Problem('The proxy profile request is too large.')
        req = json.loads(raw or '{}')
        if not isinstance(req, dict):
            raise Problem('Invalid proxy profile request.')
        print(json.dumps(dict(dispatch(sys.argv[1], req), ok=True)))
    except Exception as err:
        print(
            json.dumps(
                {
                    'ok': False,
                    'error': str(err) if isinstance(err, Problem) else 'Could not read or apply the proxy client.',
                }
            )
        )


if __name__ == '__main__':
    main()
