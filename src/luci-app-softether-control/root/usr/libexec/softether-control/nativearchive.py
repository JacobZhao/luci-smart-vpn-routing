"""Recoverable removal of the one migrated native client owned by this plugin."""

import json
import os
from pathlib import Path
import shutil
import tempfile

from nativeid import INSTANCE
from router import Problem, atomic, command



def pending(base):
    return base.parent / '.smart-vpn-removing-native'


def manifest(base):
    folder = pending(base)
    if not folder.exists():
        return None
    if folder.is_symlink() or not (folder / 'manifest.json').is_file():
        raise Problem('Inspect the unfinished native OpenVPN profile archive.')
    return json.loads((folder / 'manifest.json').read_text())


def prepare(base, profile, saved):
    existing = manifest(base)
    if existing:
        return existing
    config = command('uci', '-q', 'get', 'openvpn.' + INSTANCE + '.config', check=False).stdout.strip()
    if config != str(base / 'client.conf') or base.is_symlink() or not base.is_dir():
        raise Problem('The native OpenVPN configuration has changed. Refresh the client list.')
    section = command('ubus', 'call', 'uci', 'get', json.dumps({'config': 'openvpn', 'section': INSTANCE}))
    values = json.loads(section.stdout)['values']
    if values.get('.type') != 'openvpn' or values.get('config') != config:
        raise Problem('Could not verify the native OpenVPN section.')
    temp = Path(tempfile.mkdtemp(prefix='.smart-vpn-archive-', dir=base.parent))
    info = {
        'name': profile['name'],
        'revision': profile['_revision'],
        'archive': '.smart-vpn-deleted-' + os.urandom(8).hex(),
    }
    try:
        atomic(temp / 'section.json', json.dumps(values))
        if saved:
            atomic(temp / 'editor-settings.json', json.dumps(saved))
        atomic(temp / 'manifest.json', json.dumps(info))
        temp.rename(pending(base))
    finally:
        if temp.exists():
            shutil.rmtree(temp)
    return info


def detach(base, info):
    folder = pending(base)
    archived = folder / 'profile'
    if base.exists() and archived.exists():
        raise Problem('A new native profile appeared during deletion. Inspect the protected archive.')
    section = 'openvpn.' + INSTANCE
    configured = command('uci', '-q', 'get', section, check=False)
    if not configured.returncode:
        actual = command('uci', '-q', 'get', section + '.config', check=False).stdout.strip()
        if configured.stdout.strip() != 'openvpn' or actual != str(base / 'client.conf'):
            raise Problem('The native OpenVPN section now belongs to another profile.')
    if command('uci', '-q', 'changes', 'openvpn').stdout.strip():
        raise Problem('Save or revert pending OpenVPN changes before deleting this client.')
    if base.exists():
        if base.is_symlink():
            raise Problem('The native profile path changed during deletion.')
        base.rename(archived)
    if not configured.returncode:
        with tempfile.TemporaryDirectory() as delta:
            command('uci', '-q', '-t', delta, 'delete', section)
            command('uci', '-q', '-t', delta, 'commit', 'openvpn')
    # Leave the manifest visible until the editor store is also committed.
    return base.parent / info['archive']
