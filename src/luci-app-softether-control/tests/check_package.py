"""Validate packaged permissions and the intentionally narrow LuCI RPC surface."""
import json
from pathlib import Path
import stat

ROOT = Path(__file__).resolve().parents[1]
OBJECT = 'luci.softether-control'
ACL_FILE = ROOT / 'root/usr/share/rpcd/acl.d/luci-app-softether-control.json'
MENU_FILE = ROOT / 'root/usr/share/luci/menu.d/luci-app-softether-control.json'

acl = json.loads(ACL_FILE.read_text())
assert set(acl) == {'luci-app-softether-control'}
permission = acl['luci-app-softether-control']
for direction, methods in (
    ('read', {'client_diagnostics', 'status', 'l2tp_status', 'l2tp_clients', 'l2tp_get', 'proxy_clients', 'proxy_get', 'routing_get', 'ovpn_clients', 'ovpn_get'}),
    ('write', {'setup', 'connect', 'disconnect', 'replace_ca', 'l2tp_save', 'l2tp_connect', 'l2tp_disconnect', 'l2tp_profile_save', 'l2tp_enable', 'l2tp_action', 'proxy_import', 'proxy_resolve', 'proxy_import_batch', 'proxy_save', 'proxy_enable', 'proxy_action', 'routing_save', 'ovpn_import', 'ovpn_save', 'ovpn_enable', 'ovpn_action'}),
):
    assert set(permission[direction]) == {'ubus'}, 'No filesystem/exec/UCI ACL grants'
    assert set(permission[direction]['ubus']) == {OBJECT}, 'No wildcard RPC objects'
    assert set(permission[direction]['ubus'][OBJECT]) == methods

menu = json.loads(MENU_FILE.read_text())
assert menu['admin/services/softether-control']['title'] == 'Smart VPN Routing'
views = [entry for entry in menu.values() if entry.get('action', {}).get('type') == 'view']
assert {v['action']['path'] for v in views} == {'smart-vpn-routing/openvpn-clients', 'smart-vpn-routing/openvpn', 'smart-vpn-routing/l2tp-client', 'smart-vpn-routing/proxy-clients', 'smart-vpn-routing/route-editor'}
for entry in views:
    assert entry['depends']['acl'] == ['luci-app-softether-control']
    assert (ROOT / 'htdocs/luci-static/resources/view' / (entry['action']['path'] + '.js')).is_file()

for relative in (
    'root/etc/init.d/softether-l2tp',
    'root/etc/init.d/softether-proxy',
    'root/usr/libexec/softether-control/l2tp.py',
    'root/usr/libexec/softether-control/l2tpclients.py',
    'root/usr/libexec/softether-control/proxy.py',
    'root/usr/libexec/softether-control/proxyclients.py',
    'root/usr/libexec/softether-control/diagnostics.py',
    'root/usr/libexec/softether-control/routing.py',
    'root/usr/libexec/softether-control/policyroute.py',
    'root/usr/libexec/rpcd/luci.softether-control',
    'root/usr/libexec/softether-control/repair_softether_fw4.sh',
):
    path = ROOT / relative
    assert path.is_file() and not path.is_symlink()
    mode = stat.S_IMODE(path.stat().st_mode)
    assert mode & 0o111, f'Executable bit missing: {relative}'
    assert not mode & 0o022, f'Group/world writable executable: {relative}'

assert not (ROOT / 'root/etc/openvpn').exists(), 'Live VPN assets must not be shipped'
assert not (ROOT / 'root/etc/config/openvpn').exists(), 'Do not replace router OpenVPN config'
print('Package JSON, view mapping, scoped ACLs, executable modes and asset boundaries: passed')
