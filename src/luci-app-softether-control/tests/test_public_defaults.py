"""Check clean installations and locally stored settings in an isolated directory."""

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1] / 'root'
sys.path.insert(0, str(ROOT / 'usr/libexec/softether-control'))

import clientids
import l2tpprofiles
import nativeid
import proxyprofiles
import routing
from router import Problem


class PublicDefaults(unittest.TestCase):
    def test_clean_install_and_first_save(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            table = root / 'settings' / 'routes.conf'
            with patch.object(routing, 'ROUTE_FILE', table), \
                 patch.object(clientids, 'DATABASE', root / 'openvpn.json'), \
                 patch.object(clientids, 'BASE', root / 'native'), \
                 patch.object(l2tpprofiles, 'DATABASE', root / 'l2tp.json'), \
                 patch.object(proxyprofiles, 'DATABASE', root / 'proxy.json'), \
                 patch.object(routing, 'command') as command:
                command.return_value.stdout = ''
                initial = routing.describe(routing.read_policy(), catalog=True)
                for field in ('sources', 'destinations', 'countries', 'openvpn_clients', 'l2tp_clients', 'proxy_clients'):
                    self.assertEqual(initial[field], [])
                self.assertFalse(initial['all_destinations'])
                self.assertFalse(table.exists())
                with self.assertRaises(Problem):
                    routing.read_policy(root / 'missing-session')

                saved = routing.save(dict(initial, destinations=['192.0.2.1'], via={}))
                self.assertEqual(routing.read_policy().revision(), saved['revision'])
                self.assertEqual(table.stat().st_mode & 0o777, 0o600)
                self.assertEqual(routing.read_policy().destinations, ('192.0.2.1/32',))
                with self.assertRaises(Problem):
                    routing.save(dict(initial, destinations=[]))
                table.unlink()
                table.symlink_to(root / 'missing')
                with self.assertRaises(Problem):
                    routing.read_policy()

    def test_legacy_selection(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            self.assertEqual(nativeid.migrated(root), 'native')
            first, second = ('cfg' + digit * 6 for digit in 'ab')
            for suffix in (first, second):
                (root / ('softether_' + suffix)).mkdir()
            self.assertEqual(nativeid.migrated(root), 'native')
            for suffix in (first, second):
                (root / ('softether_' + suffix) / '.repair-backup').touch()
                self.assertEqual(nativeid.migrated(root), first if suffix == first else 'native')
            pending = root / '.smart-vpn-removing-native'
            pending.mkdir()
            record = {'.type': 'openvpn', 'config': str(root / ('softether_' + second) / 'client.conf')}
            (pending / 'section.json').write_text(json.dumps(record))
            self.assertEqual(nativeid.migrated(root), second)


if __name__ == '__main__':
    unittest.main()
