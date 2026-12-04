"""Protected L2TP profiles, including the original single-client file."""

import ipaddress
import json
import os
from pathlib import Path
import re

import clientids
from nativeid import DEVICE as LEGACY_ZONE
from router import Problem, atomic

DATABASE = Path('/etc/softether-control/l2tp.json')
DEFAULT = 'l2tp'
DEFAULT_TARGET = 'l2tp-default'
FORMAT = 'l2tp-clients-v1'
SECRETS = ('username', 'password', 'psk')
LIMITS = {'server': 253, 'remote_id': 254, 'zone': 31, 'username': 127, 'password': 255, 'psk': 255}


def valid_id(key):
    return key == DEFAULT or clientids.named_l2tp(key)


def load(path=None):
    path = DATABASE if path is None else path
    if path.is_symlink():
        raise Problem('The L2TP profile store must be a regular file.')
    try:
        with path.open() as stream:
            data = json.load(stream)
            stamp = os.fstat(stream.fileno()).st_mtime_ns
    except FileNotFoundError:
        return {}
    if not isinstance(data, dict):
        raise Problem('Could not read the L2TP profile store.')
    if data.get('format') == FORMAT:
        records = data.get('clients')
        if not isinstance(records, dict) or any(
            not valid_id(k) or not isinstance(v, dict) for k, v in records.items()
        ):
            raise Problem('Invalid L2TP client list.')
        return records
    if not isinstance(data.get('server'), str):
        raise Problem('Could not read the existing L2TP profile.')
    return {DEFAULT: dict(data, name='L2TP/IPsec', enabled=True, revision='legacy-' + str(stamp))}


def write(records, path=None):
    path = DATABASE if path is None else path
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    atomic(
        path, json.dumps({'format': FORMAT, 'clients': records}, ensure_ascii=False, separators=(',', ':'))
    )


def host(value):
    if not value or len(value) > 253:
        return False
    if re.fullmatch(r'[\d.]+', value):
        try:
            ipaddress.IPv4Address(value)
        except ValueError:
            return False
        return True
    return all(
        re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?', label)
        for label in value.rstrip('.').split('.')
    )


def settings(request, previous=None, default_zone='auto'):
    if not isinstance(request, dict):
        raise Problem('Supply an L2TP profile.')
    previous = previous or {}
    result = {}
    for key, limit in LIMITS.items():
        v = request.get(key, '')
        if (
            not isinstance(v, str)
            or len(v.encode()) > limit
            or any(ord(c) < 32 or ord(c) == 127 for c in v)
        ):
            raise Problem('Invalid or oversized field: ' + key)
        if key not in SECRETS:
            v = v.strip()
        result[key] = v
    if (
        previous
        and any(result[k] != previous.get(k, '') for k in ('server', 'remote_id'))
        and not all(result[k] for k in SECRETS)
    ):
        raise Problem('Re-enter the account, password and pre-shared key for the new server identity.')
    for k in SECRETS:
        result[k] = result[k] or previous.get(k, '')
        if not result[k]:
            raise Problem('A value is required for ' + k + '.')
    result['zone'] = result['zone'] or default_zone
    if not host(result['server']):
        raise Problem('Enter an IPv4 server address or a DNS hostname.')
    if result['remote_id'] and not host(result['remote_id'].removeprefix('@')):
        raise Problem('Enter the server’s IKE identity as an IPv4 address or hostname.')
    if not re.fullmatch(r'[a-zA-Z0-9_]{1,31}', result['zone']):
        raise Problem('Enter a firewall zone name or choose Automatic.')
    return result


def normalize(request, previous=None):
    value = settings(request, previous)
    name = request.get('name', '')
    if (
        not isinstance(name, str)
        or not name.strip()
        or len(name) > 64
        or any(ord(c) < 32 or ord(c) == 127 for c in name)
    ):
        raise Problem('Enter a client name of up to 64 characters.')
    if type(request.get('enabled')) is not bool:
        raise Problem('Invalid enable setting.')
    return dict(value, name=name.strip(), enabled=request['enabled'], revision=os.urandom(16).hex())


def public(p):
    return {key: p[key] for key in ('name', 'enabled', 'server', 'remote_id', 'zone')}


def catalog():
    return sorted(
        [{'id': DEFAULT_TARGET if key == DEFAULT else key, 'name': p['name']} for key, p in load().items()],
        key=lambda v: (v['name'].casefold(), v['id']),
    )
