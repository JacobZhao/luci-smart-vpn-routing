#!/usr/bin/env python3
"""Refresh the cache keys which LuCI passes to its JavaScript view loader."""
import argparse
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MENU = ROOT / 'root/usr/share/luci/menu.d/luci-app-softether-control.json'
RESOURCES = ROOT / 'htdocs/luci-static/resources'
VIEWS = RESOURCES / 'view'
DEPENDENCY = re.compile(r"('(?P<module>smartvpn\.\w+)'\s*:\s*')[a-f0-9]{16}(')")


def refresh_dependency(match):
    path = RESOURCES / (match['module'].replace('.', '/') + '.js')
    version = hashlib.sha256(path.read_bytes()).hexdigest()[:16]
    return match[1] + version + match[3]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='report outdated cache keys')
    args = parser.parse_args()
    menu = json.loads(MENU.read_text())
    stale = []
    for node in menu.values():
        action = node['action']
        if action['type'] != 'view':
            continue
        path = action['path']
        file = VIEWS / (path + '.js')
        source = file.read_text()
        updated = DEPENDENCY.sub(refresh_dependency, source)
        if updated != source:
            stale.append(path)
            if not args.check:
                file.write_text(updated)
        version = hashlib.sha256(updated.encode()).hexdigest()[:16]
        if action.get('version') != version:
            stale.append(path)
            action['version'] = version
    if stale and args.check:
        parser.exit(1, 'Refresh LuCI view cache keys with python3 tools/update_view_versions.py\n')
    if stale:
        MENU.write_text(json.dumps(menu, indent=4, ensure_ascii=False) + '\n')


if __name__ == '__main__':
    main()
