"""Names shared between saved OpenVPN clients and their routing targets."""

import json
from pathlib import Path
import re

from nativeid import BASE
from router import Problem

DATABASE = Path('/etc/softether-control/openvpn-profiles.json')
NATIVE = 'openvpn'
NATIVE_TARGET = 'openvpn-native'


def named(value):
    return isinstance(value, str) and bool(re.fullmatch(r'svp[0-9a-f]{8}', value))


def named_l2tp(value):
    return isinstance(value, str) and bool(re.fullmatch(r'l2p[0-9a-f]{8}', value))


def named_proxy(value):
    return isinstance(value, str) and bool(re.fullmatch(r'pxy[0-9a-f]{8}', value))


def managed(value):
    return named(value) or named_l2tp(value) or named_proxy(value)


def database():
    if DATABASE.is_symlink():
        raise Problem('The OpenVPN profile store must be a regular file.')
    try:
        return json.loads(DATABASE.read_text())
    except FileNotFoundError:
        return {}


def routing_catalog():
    records = database()
    choices = [
        {'id': key if named(key) else NATIVE_TARGET, 'name': item['name'], 'routes': item.get('routes', [])}
        for key, item in records.items()
        if named(key) or key == NATIVE
    ]
    if NATIVE not in records and (BASE / 'client.conf').is_file():
        choices.append({'id': NATIVE_TARGET, 'name': 'Migrated OpenVPN', 'routes': []})
    return sorted(choices, key=lambda c: (c['name'].casefold(), c['id']))
