#!/usr/bin/python3 -B
"""LuCI's narrow OpenVPN profile operations. All secrets stay in the protected store."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import sys

import clientids as ids
import nativearchive
import ovpnconfig as cfg
import ovpnsession as session
import policyroute
import routing
from nativeid import BASE
from router import Problem, atomic, command

PUBLIC_FIELDS = set(cfg.defaults()) - {'material'}


def revision(p):
    # An opaque random revision never exposes a hash of a user-entered credential.
    return p.get('_revision', '')


def legacy(include_material=True):
    f = BASE / 'client.conf'
    if BASE.is_symlink() or f.is_symlink() or not f.is_file():
        return None
    if command(
        'uci', '-q', 'get', 'openvpn.' + session.LEGACY + '.config', check=False
    ).stdout.strip() != str(f):
        return None
    with f.open('rb') as stream:
        raw = stream.read(cfg.LIMIT + 1)
    try:
        if len(raw) > cfg.LIMIT:
            raise Problem('This existing profile exceeds the editor limit.')
        text = raw.decode()
        if re.search(r'^\s*tls-verify\s', text, re.M):
            hook = BASE / 'tls-verify.sh'
            if (
                hook.is_symlink()
                or not hook.is_file()
                or any(l.strip() and not l.lstrip().startswith('#') for l in hook.read_text().splitlines())
            ):
                raise Problem('The native profile uses a custom certificate verification hook.')
        p, refs, _ = cfg.parse(text, 'Migrated OpenVPN', native=True)
    except (Problem, UnicodeError):
        # Keep lifecycle controls for an existing installation with administrator-specific directives.
        p, refs = cfg.defaults('Migrated OpenVPN'), {}
        p['_native_only'] = True
    stamp = [str(f.stat().st_mtime_ns)]
    for k, file in refs.items():
        if k in p['material'] or not re.fullmatch(r'[\w-][\w.-]{0,100}', file):
            continue
        path = BASE / file
        if path.is_file() and not path.is_symlink() and path.stat().st_size <= 65536:
            if include_material:
                p['material'][k] = path.read_text()
            stamp.append(k + str(path.stat().st_mtime_ns))
    p['_revision'] = 'native-' + hashlib.sha256('|'.join(stamp).encode()).hexdigest()[:24]
    return p


def record(db, key, include_material=True):
    if key == ids.NATIVE:
        removing = nativearchive.manifest(BASE)
        if removing:
            p = cfg.defaults(removing['name'])
            p.update(_revision=removing['revision'], _native_only=True, enabled=False)
            return p
        saved = db.get(key)
        if saved and not saved.get('_legacy'):
            return saved
        native = legacy(include_material)
        if native and saved:
            native['enabled'] = saved['enabled']
            native['_revision'] += '-' + saved['_revision']
            native['_legacy'] = True
        return native
    if ids.named(key):
        return db.get(key)
    raise Problem('Unknown OpenVPN client.')


def write_db(db):
    ids.DATABASE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    atomic(ids.DATABASE, json.dumps(db, separators=(',', ':')))


def checked(db, key, rev):
    p = record(db, key)
    if not p:
        raise Problem('This OpenVPN client no longer exists.')
    if revision(p) != rev:
        raise Problem('The client changed. Reload it before saving.')
    return p


def public_record(p):
    r = cfg.public(p)
    r.pop('_revision', None)
    r.pop('_native_only', None)
    r.pop('_legacy', None)
    return r


def runtime_status(key, task):
    path = session.directory(key)
    active = (
        task is not None or path.is_dir() or Path('/sys/class/net', policyroute.device_for(key)).exists()
    )
    addr = ''
    if active:
        addr = command(
            'ip', '-4', '-o', 'addr', 'show', 'dev', policyroute.device_for(key), check=False
        ).stdout.strip()
    err = (path / 'error').read_text() if (path / 'error').is_file() else ''
    if key == ids.NATIVE and not path.is_dir() and (policyroute.RUN / 'openvpn.error').is_file():
        err = (policyroute.RUN / 'openvpn.error').read_text()
    phase = (
        'error'
        if err
        else (('active' if task and task.get('running') and addr else 'starting') if active else 'stopped')
    )
    return {'active': active, 'state': phase, 'error': err, 'addresses': addr}


def status(db):
    processes = session.instances()
    records = dict(db)
    if (
        ids.NATIVE not in records
        or records[ids.NATIVE].get('_legacy')
        or nativearchive.pending(BASE).exists()
    ):
        try:
            p = record(db, ids.NATIVE, include_material=False)
        except (Problem, ValueError, UnicodeError):
            p = cfg.defaults('Migrated OpenVPN')
            p['_native_only'] = True
        records.pop(ids.NATIVE, None)
        if p:
            records = {ids.NATIVE: p, **records}
    rows = []
    for key, p in records.items():
        task = processes.get(session.instance(key))
        state = runtime_status(key, task)
        rows.append(
            dict(
                id=key,
                name=p['name'],
                enabled=p['enabled'],
                server=p['server'],
                port=p['port'],
                proto=p['proto'],
                active=state['active'],
                state=state['state'],
                error=state['error'],
                revision=revision(p),
                editable=not p.get('_native_only', False),
            )
        )
    return {'clients': rows}


def check_routes(values):
    if not isinstance(values, list) or len(values) > 128:
        raise Problem('Enter up to 128 suggested routes.')
    try:
        nets = [ipaddress.IPv4Network(v, strict=True) for v in values if isinstance(v, str)]
        if len(nets) != len(values) or any(not n.prefixlen for n in nets):
            raise ValueError
        return list(dict.fromkeys(str(n) for n in nets))
    except ValueError:
        raise Problem('Use an IPv4 address or CIDR for each suggested route.') from None


def imported(raw, name):
    p, refs, notes = cfg.parse(raw, name)
    needed = sorted(k for k in refs if k not in p['material'])
    return p, needed, notes


def save(db, req):
    key = req.get('id', '')
    old = checked(db, key, req.get('revision', '')) if key else None
    if old and old.get('_native_only'):
        raise Problem(
            'This native profile uses custom options. Add a separate client to import your settings.'
        )
    if not key:
        key = 'svp' + os.urandom(4).hex()
        while key in db:
            key = 'svp' + os.urandom(4).hex()
    form = req.get('profile')
    if not isinstance(form, dict) or set(form) - PUBLIC_FIELDS - {'material'}:
        raise Problem('Invalid profile fields.')
    uploaded = req.get('content', '')
    if uploaded:
        p, needed, _ = imported(uploaded, '')
    else:
        p = dict(old or cfg.defaults())
        needed = []
    materials = dict(p.get('material', {}))
    changes = form.get('material', {})
    if not isinstance(changes, dict) or set(changes) - cfg.MATERIAL:
        raise Problem('Invalid credential fields.')
    for k, v in changes.items():
        if not isinstance(v, str):
            raise Problem('Invalid credential field.')
        if v:
            materials[k] = v
        else:
            materials.pop(k, None)
    for k in PUBLIC_FIELDS:
        if k in form:
            p[k] = form[k]
    if (
        old
        and not uploaded
        and p['auth'] == 'password'
        and 'auth-user-pass' not in changes
        and any(p[k] != old[k] for k in ('server', 'remotes', 'proxy', 'proxy_host', 'proxy_port'))
    ):
        raise Problem('Enter the VPN account again for the changed server or proxy.')
    for k in needed:
        if (
            k not in materials
            and (k not in cfg.TLS or k == p['tls'])
            and not (k == 'auth-user-pass' and p['auth'] == 'none')
        ):
            raise Problem('The file refers to external ' + k + ' material. Supply it in the editor.')
    p['routes'] = check_routes(p['routes'])
    p['material'] = materials
    cfg.validate(p)
    is_active = key in [r['id'] for r in status(db)['clients'] if r['active']]
    p.pop('_native_only', None)
    p.pop('_legacy', None)
    p['_revision'] = os.urandom(16).hex()
    db[key] = p
    if old and old.get('material', {}).get('ca') != materials.get('ca') and key in ids.database():
        # The session uses its own immutable credentials. Keep one protected previous CA on replacement.
        previous = old.get('material', {}).get('ca')
        if previous:
            atomic(ids.DATABASE.parent / (key + '.previous-ca.pem'), previous)
    write_db(db)
    if req.get('apply') is True and is_active:
        try:
            session.stop(key)
            if p['enabled']:
                session.start(key, p, revision(p))
        except Problem as err:
            raise Problem('Settings saved. Applying this client failed. ' + str(err)) from None
    return {'id': key, 'revision': revision(p)}


def enable(db, req):
    changes = req.get('changes')
    if not isinstance(changes, list) or len(changes) > 512:
        raise Problem('Invalid client changes.')
    active = {r['id'] for r in status(db)['clients'] if r['active']}
    affected = []
    for c in changes:
        if not isinstance(c, dict) or type(c.get('enabled')) is not bool:
            raise Problem('Invalid enable setting.')
        key = c.get('id')
        p = checked(db, key, c.get('revision'))
        if key == ids.NATIVE and (key not in db or db[key].get('_legacy')):
            p = {'name': p['name'], '_legacy': True}
        p['enabled'] = c['enabled']
        p['_revision'] = os.urandom(16).hex()
        db[key] = p
        if not p['enabled'] and key in active:
            affected.append(key)
    write_db(db)
    if req.get('apply') is True:
        for key in affected:
            session.stop(key)
    return {}


def action(db, req):
    key = req.get('id')
    op = req.get('action')
    if key != ids.NATIVE and not ids.named(key):
        raise Problem('Unknown OpenVPN client.')
    if op == 'stop':
        # A failed or externally interrupted session can always be stopped.
        if key == ids.NATIVE or key in db or session.directory(key).exists():
            session.stop(key)
        return {}
    p = checked(db, key, req.get('revision', ''))
    if op == 'start':
        if not p['enabled']:
            raise Problem('Enable and save this client before starting it.')
        if key == ids.NATIVE and (key not in db or p.get('_legacy')):
            command('sh', session.CONTROLLER, 'on', timeout=35)
        else:
            session.start(key, p, revision(p))
    elif op == 'remove':
        if any(r['active'] and r['id'] == key for r in status(db)['clients']):
            raise Problem('Stop this client before removing it.')
        policy = routing.read_policy()
        target = ids.NATIVE_TARGET if key == ids.NATIVE else key
        if target in policy.source_services + policy.destination_services + (policy.geo_service,):
            raise Problem('Reassign this client’s rules on the Routing tab before removing it.')
        if key == ids.NATIVE:
            if command('uci', '-q', 'changes', 'openvpn').stdout.strip():
                raise Problem('Save or revert pending OpenVPN changes before deleting this client.')
            info = nativearchive.prepare(BASE, p, db.get(key))
            archive = nativearchive.detach(BASE, info)
            if key in db:
                del db[key]
                write_db(db)
            previous = ids.DATABASE.parent / (key + '.previous-ca.pem')
            if previous.exists():
                previous.rename(nativearchive.pending(BASE) / 'previous-ca.pem')
            nativearchive.pending(BASE).rename(archive)
            return {'archive': str(archive)}
        del db[key]
        write_db(db)
        (ids.DATABASE.parent / (key + '.previous-ca.pem')).unlink(missing_ok=True)
    else:
        raise Problem('Unknown OpenVPN client action.')
    return {}


def main():
    os.umask(0o077)
    op = sys.argv[1] if len(sys.argv) > 1 else ''
    try:
        if op in ('has-native', 'has-native-edit'):
            saved = ids.database().get(ids.NATIVE)
            active = policyroute.client_session(ids.NATIVE).is_file()
            return 0 if active or (saved and (op == 'has-native' or not saved.get('_legacy'))) else 1
        if op == 'hook':
            key = sys.argv[2]
            if key == ids.NATIVE or ids.named(key):
                session.hook(key, sys.argv[3], sys.argv[4] if len(sys.argv) > 4 else '')
            return 0
        raw = sys.stdin.buffer.read(384 * 1024 + 1)
        if len(raw) > 384 * 1024:
            raise Problem('The profile request is too large.')
        req = json.loads(raw or '{}')
        if not isinstance(req, dict):
            raise Problem('Invalid profile request.')
        db = ids.database()
        if op in ('native-start', 'native-stop'):
            rec = record(db, ids.NATIVE)
            out = action(
                db, {'id': ids.NATIVE, 'revision': revision(rec or {}), 'action': op.split('-')[1]}
            )
        elif op == 'ovpn_clients':
            out = status(db)
        elif op == 'ovpn_get':
            key = req.get('id')
            p = record(db, key)
            if not p:
                raise Problem('Unknown OpenVPN client.')
            if p.get('_native_only'):
                raise Problem(
                    'This native profile uses custom options. Use the migrated client diagnostics.'
                )
            out = {'profile': public_record(p), 'revision': revision(p)}
        elif op == 'ovpn_import':
            name = cfg.plain(req.get('name', 'Imported client'), 'client name', 64)
            p, needed, notes = imported(req.get('content'), name)
            out = {'profile': public_record(p), 'needed': needed, 'notes': notes}
        elif op == 'ovpn_save':
            out = save(db, req)
        elif op == 'ovpn_enable':
            out = enable(db, req)
        elif op == 'ovpn_action':
            out = action(db, req)
        else:
            raise Problem('Unknown profile operation.')
        print(json.dumps(dict(out, ok=True)))
    except (Problem, OSError, ValueError, TypeError, KeyError, IndexError, RecursionError) as exc:
        if op == 'hook':
            return 1
        print(
            json.dumps(
                {
                    'ok': False,
                    'error': (
                        str(exc)
                        if isinstance(exc, Problem)
                        else 'Could not read or apply the OpenVPN profile.'
                    ),
                }
            )
        )
    return 0


if __name__ == '__main__':
    sys.exit(main())
