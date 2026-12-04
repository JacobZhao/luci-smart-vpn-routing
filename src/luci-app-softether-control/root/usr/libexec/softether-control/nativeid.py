"""Resolve the legacy client's names from this router's own migration records."""

import json
from pathlib import Path
import re
import sys

OPENVPN = Path('/etc/openvpn')
GENERATED = Path('/var/etc/openvpn-client')
SECTION = re.compile(r'cfg[0-9a-f]{6}')


def migrated(root):
    # Deletion can be retried after the profile directory has moved to its backup.
    pending = root / '.smart-vpn-removing-native'
    section = pending / 'section.json'
    if not pending.is_symlink() and not section.is_symlink() and section.is_file():
        try:
            record = json.loads(section.read_text())
        except (OSError, ValueError):
            record = None
        if isinstance(record, dict) and isinstance(record.get('config'), str):
            suffix = Path(record['config']).parent.name.removeprefix('softether_')
            if (SECTION.fullmatch(suffix)
                    and record.get('.type') == 'openvpn'
                    and record['config'] == str(root / ('softether_' + suffix) / 'client.conf')):
                return suffix

    candidates = []
    for profile in root.glob('softether_cfg*'):
        suffix = profile.name.removeprefix('softether_')
        if not SECTION.fullmatch(suffix) or profile.is_symlink() or not profile.is_dir():
            continue
        markers = (profile / '.repair-backup', profile / '.split-manual-v2')
        if any(marker.is_file() and not marker.is_symlink() for marker in markers):
            candidates.append(suffix)
    # Never guess between two migrated clients. Named clients work independently.
    return candidates[0] if len(candidates) == 1 else 'native'


def migration_source(root, selection=None):
    if selection is not None:
        if not SECTION.fullmatch(selection):
            raise ValueError('Invalid legacy OpenVPN section identifier.')
        return selection
    candidates = [path.name for path in root.glob('cfg*') if SECTION.fullmatch(path.name)
                  and not path.is_symlink() and (path / 'client.conf').is_file()]
    if len(candidates) != 1:
        raise ValueError('Select the legacy section with SMARTVPN_SOURCE_ID before migration.')
    return candidates[0]


SUFFIX = migrated(OPENVPN)
INSTANCE = 'softether_' + SUFFIX
DEVICE = 'ovpn_' + SUFFIX
BASE = OPENVPN / INSTANCE


if __name__ == '__main__':
    try:
        if sys.argv[1:2] == ['source']:
            print(migration_source(GENERATED, *sys.argv[2:]))
        else:
            print(SUFFIX)
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))
