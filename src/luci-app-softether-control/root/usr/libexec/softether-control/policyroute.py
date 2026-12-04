#!/usr/bin/python3 -B
"""Session-scoped nftables classification and IPv4 policy routing."""
from contextlib import contextmanager
from dataclasses import dataclass, replace
import fcntl
import fnmatch
import ipaddress
import itertools
import json
import os
from pathlib import Path
import re
import sys
import tempfile

import clientids
import l2tpprofiles
import proxyprofiles
import geoip
import routing
import servicepaths
from nativeid import INSTANCE as NATIVE_INSTANCE
from router import Problem, atomic, command

RUN = Path('/var/run/smart-vpn-routing')
TABLE = 20440
PRIORITY = 11480
MARK = 0x40000000
TRANSPORT_MARK = 0x10000000
METRIC = 20440
SET_LIMIT = 512
DEVICES = {'openvpn': routing.OPENVPN_DEVICE, 'l2tp': routing.PPP_DEVICE}
OVPN_ZONE = routing.OPENVPN_DEVICE
L2TP_RUN = Path('/var/run/softether-l2tp')


@dataclass(frozen=True)
class Slot:
    table: int
    priority: int
    mark: int
    record: str
    hook: int

    mask_override: int = 0

    @property
    def mask(self):
        return self.mask_override or self.mark

    @property
    def match(self):
        return '0x%08x/0x%08x' % (self.mark, self.mask)


PRIMARY = Slot(TABLE, PRIORITY, MARK, 'owner.json', 1)
PROFILE_MASK = 0x00FF0000
EXTRA_SLOTS = tuple(
    Slot(20442 + i, 11482 + i, (i + 1) << 16, 'owner-client-%d.json' % i, 2 + i, PROFILE_MASK)
    for i in range(32)
)
SECONDARY = Slot(20441, 11481, 0x20000000, 'owner-l2tp.json', 2 + len(EXTRA_SLOTS))
# Keep L2TP after OpenVPN and before destination NAT (mangle + 50).
L2TP_SLOTS = tuple(
    Slot(
        20500 + i, 11540 + i, (len(EXTRA_SLOTS) + i + 1) << 16, 'owner-l2tp-%d.json' % i, hook, PROFILE_MASK
    )
    for i, hook in enumerate(range(SECONDARY.hook + 1, 50))
)
PROXY_SLOTS = tuple(
    Slot(
        20560 + i,
        11600 + i,
        (len(EXTRA_SLOTS) + len(L2TP_SLOTS) + i + 1) << 16,
        'owner-proxy-%d.json' % i,
        51 + i,
        PROFILE_MASK,
    )
    for i in range(16)
)
SLOTS = (PRIMARY, SECONDARY, *EXTRA_SLOTS, *L2TP_SLOTS, *PROXY_SLOTS)


def _slots_for(protocol):
    if clientids.named_l2tp(protocol):
        return L2TP_SLOTS
    if clientids.named_proxy(protocol):
        return PROXY_SLOTS
    return EXTRA_SLOTS


def _slot_family(name):
    if clientids.named_l2tp(name):
        return 'l2tp'
    if clientids.named_proxy(name):
        return 'proxy'
    return 'openvpn'


def device_for(protocol):
    return protocol if clientids.managed(protocol) else DEVICES[protocol]


def client_session(protocol):
    return RUN / 'clients' / protocol / 'session.json'


def client_sessions():
    return (
        file
        for file in (RUN / 'clients').glob('*/session.json')
        if file.parent.name == 'openvpn' or clientids.managed(file.parent.name)
    )


def free_slot(protocol='openvpn'):
    family = _slot_family(protocol)
    slots = _slots_for(protocol)
    used = {
        json.loads(file.read_text()).get('slot')
        for file in client_sessions()
        if _slot_family(file.parent.name) == family
    }
    for i, slot in enumerate(slots):
        if i not in used and not owner(slot):
            return i
    labels = {'l2tp': 'L2TP/IPsec', 'proxy': 'Proxy / Tunnel', 'openvpn': 'OpenVPN'}
    raise Problem('All concurrent %s client slots are in use.' % labels[family])


def slot_for(protocol, policy):
    if clientids.managed(protocol):
        slots = _slots_for(protocol)
        index = json.loads(client_session(protocol).read_text())['slot']
        if type(index) is not int or not 0 <= index < len(slots):
            raise Problem('Invalid VPN session routing slot.')
        return slots[index]
    return SECONDARY if protocol == 'l2tp' and policy.parallel else PRIMARY


@contextmanager
def locked():
    RUN.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (RUN / 'lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def owner(slot=PRIMARY):
    try:
        state = json.loads((RUN / slot.record).read_text())
    except FileNotFoundError:
        return None
    if (
        state.get('protocol') not in DEVICES and not clientids.managed(state.get('protocol'))
    ) or not re.fullmatch(r'smartvpn_[a-f0-9]{12}', state.get('nft', '')):
        raise Problem('Invalid policy ownership record. Inspect the routing state on the router.')
    return state


def number(value):
    try:
        return int(str(value), 0)
    except ValueError:
        return -1


def rules():
    return json.loads(command('ip', '-N', '-j', '-4', 'rule', 'show').stdout)


def owned_routes(slot=PRIMARY):
    all_routes = json.loads(command('ip', '-N', '-j', '-4', 'route', 'show', 'table', 'all').stdout)
    return [r for r in all_routes if number(r.get('table')) == slot.table]


def matches_rule(rule, slot=PRIMARY):
    return (
        number(rule.get('priority')) == slot.priority
        and number(rule.get('table')) == slot.table
        and number(rule.get('fwmark')) == slot.mark
        and number(rule.get('fwmask')) == slot.mask
    )


def check_slots(slot=PRIMARY, assigned=False):
    reserved = slot.mask | (TRANSPORT_MARK if assigned else 0)
    for item in rules():
        if slot.mask == PROFILE_MASK and any(
            other != slot and matches_rule(item, other) and owner(other)
            for other in (*EXTRA_SLOTS, *L2TP_SLOTS, *PROXY_SLOTS)
        ):
            continue
        mask = number(item.get('fwmask', 0))
        mark = number(item.get('fwmark', 0))
        if (
            number(item.get('priority')) == slot.priority
            or number(item.get('table')) == slot.table
            or mark & reserved
            or (mask not in (0, 0xFFFFFFFF) and mask & reserved)
        ):
            raise Problem('Another IPv4 routing rule uses the reserved priority, table or mark.')
    if owned_routes(slot):
        raise Problem('Another service uses IPv4 routing table %d.' % slot.table)


def cleanup_locked(protocol, slot=PRIMARY):
    state = owner(slot)
    if not state or state['protocol'] != protocol:
        return
    table = state['nft']
    # Stop marking first. A missing tunnel automatically removes its private route.
    if 'table ip ' + table in command('nft', 'list', 'tables').stdout.splitlines():
        command('nft', 'delete', 'table', 'ip', table)
    if any(matches_rule(r, slot) for r in rules()):
        command(
            'ip',
            '-4',
            'rule',
            'del',
            'pref',
            str(slot.priority),
            'fwmark',
            slot.match,
            'lookup',
            str(slot.table),
        )
    device = device_for(protocol)
    for route in owned_routes(slot):
        if (
            route.get('dst') == 'default'
            and route.get('dev') == device
            and number(route.get('metric')) == METRIC
        ):
            command(
                'ip',
                '-4',
                'route',
                'del',
                'table',
                str(slot.table),
                'default',
                'dev',
                device,
                'metric',
                str(METRIC),
            )
    if 'reverse_path' in state:
        path = Path('/proc/sys/net/ipv4/conf', device, 'rp_filter')
        try:
            same_link = Path('/sys/class/net', device, 'ifindex').read_text().strip() == state['ifindex']
            if same_link and path.read_text().strip() == '2':
                path.write_text(state['reverse_path'] + '\n')
        except FileNotFoundError:
            pass  # Removing the managed link also removes its per-link sysctl.
    (RUN / slot.record).unlink()


def deactivate(protocol):
    if RUN.exists():
        with locked():
            for slot in SLOTS:
                cleanup_locked(protocol, slot)
            refresh_bypasses()


def lan_interfaces(zone):
    # fw4 remains responsible for authorizing forwarding. Only LAN-side ingress
    # is classified, including additional zones explicitly forwarded to this VPN.
    result = command('ubus', 'call', 'uci', 'get', '{"config":"firewall","type":"forwarding"}')
    forwardings = json.loads(result.stdout).get('values', {})
    zones = {
        entry['src']
        for entry in forwardings.values()
        if entry.get('dest') == zone
        and entry.get('src')
        and str(entry.get('enabled', '1')).lower() not in ('0', 'false', 'off', 'no')
    }
    available = {p.name for p in Path('/sys/class/net').iterdir()}
    # A one-armed router can have its ordinary gateway on br-lan. Firewall
    # zone membership, not the presence of that gateway, identifies LAN ingress.
    excluded = {'lo', *DEVICES.values()}
    devices = set()
    for src in sorted(zones - {zone, 'wan', '*'}):
        if not re.fullmatch(r'[\w-]{1,32}', src):
            continue
        for pattern in command('fw4', '-q', 'zone', src).stdout.split():
            devices.update(
                n
                for n in available - excluded
                if not clientids.managed(n)
                if fnmatch.fnmatchcase(n, pattern.rstrip('+') + '*' if pattern.endswith('+') else pattern)
            )
    return sorted(devices)


def format_interval(pair):
    lo, hi = pair
    a = str(ipaddress.IPv4Address(lo))
    return a if lo == hi else a + '-' + str(ipaddress.IPv4Address(hi))


def nft_file(script, timeout=30):
    # Regular files avoid pipe/backpressure problems in memory-constrained netns.
    with tempfile.NamedTemporaryFile(mode='w', dir=RUN, prefix='.nft-') as batch:
        batch.write(script)
        batch.flush()
        command('nft', '-f', batch.name, timeout=timeout)


def add_set(table, name, intervals):
    elements = ', '.join(format_interval(pair) for pair in intervals)
    values = ('elements = { ' + elements + ' };') if elements else ''
    nft_file('add set ip %s %s { type ipv4_addr; flags interval; %s }\n' % (table, name, values))


def add_targets(table, targets, checkpoint, name='targets'):
    if len(targets) <= SET_LIMIT:
        add_set(table, name, targets)
        return []
    # Never append to a large existing interval set. Each sorted block is built
    # once, then a verdict map selects one block per packet (including gaps).
    blocks = []
    for start in range(0, len(targets), SET_LIMIT):
        if checkpoint:
            checkpoint()
        chunk = targets[start : start + SET_LIMIT]
        index = len(blocks)
        add_set(table, name + str(index), chunk)
        blocks.append((chunk[0][0], chunk[-1][1]))
    return blocks


def target_rules(prefix, chain, name, blocks, mark):
    lines = []
    if blocks:
        dispatch = []
        stem = '' if name == 'targets' else name + '_'
        index_map = (stem or 'target_') + 'index'
        for index, span in enumerate(blocks):
            shard = stem + 'match%d' % index
            lines.append('add chain %s %s' % (prefix, shard))
            lines.append('add rule %s %s ip daddr @%s%d %s' % (prefix, shard, name, index, mark))
            dispatch.append('%s : goto %s' % (format_interval(span), shard))
        lines.append('add map %s %s { type ipv4_addr : verdict; flags interval; }' % (prefix, index_map))
        lines.append('add element %s %s { %s }' % (prefix, index_map, ', '.join(dispatch)))
        lines.append('add rule %s %s ip daddr vmap @%s' % (prefix, chain, index_map))
    else:
        lines.append('add rule %s %s ip daddr @%s %s' % (prefix, chain, name, mark))
    return lines


def classifier(table, policy, devices, blocks=(), slot=PRIMARY, groups=None):
    prefix = 'ip ' + table
    mark = 'counter meta mark set meta mark | 0x%08x' % slot.mark
    lines = [
        'add chain %s choose' % prefix,
        'add rule %s choose ct direction reply return' % prefix,
        'add rule %s choose ip daddr @bypass return' % prefix,
    ]
    if groups is not None:
        # The lower-priority-number OpenVPN hook claims automatic matches first.
        reserved = PRIMARY.mark | SECONDARY.mark | TRANSPORT_MARK | PROFILE_MASK
        lines.append('add rule %s choose meta mark & 0x%08x != 0 return' % (prefix, reserved))
        for name, shards in groups.items():
            chain = 'check_' + name
            lines.append('add chain %s %s' % (prefix, chain))
            lines.extend(target_rules(prefix, chain, name, shards, mark))
            source = 'ip saddr @defaults ' if name == 'inherited' and policy.sources else ''
            lines.append('add rule %s choose %sjump %s' % (prefix, source, chain))
    elif policy.all_destinations:
        lines.append('add rule %s choose %s' % (prefix, mark))
    else:
        lines.extend(target_rules(prefix, 'choose', 'targets', blocks, mark))
    if devices:
        names = ', '.join(json.dumps(name) for name in devices)
        source = 'ip saddr @clients ' if policy.sources else ''
        lines.extend(
            [
                'add chain %s lan { type filter hook prerouting priority mangle + %d; policy accept; }'
                % (prefix, slot.hook),
                'add rule %s lan iifname { %s } %sjump choose' % (prefix, names, source),
            ]
        )
    if not policy.sources:
        lines.extend(
            [
                'add chain %s router { type route hook output priority mangle + %d; policy accept; }'
                % (prefix, slot.hook),
                'add rule %s router jump choose' % prefix,
            ]
        )
    return '\n'.join(lines) + '\n'


def bypass_ranges(main_routes, *peers):
    blocks = ['0.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '224.0.0.0/4', '240.0.0.0/4']
    blocks.extend(str(addr) + '/32' for addr in peers if addr is not None and addr.version == 4)
    # A destination behind a remote VPN may also be RFC1918. Only local on-link
    # networks are bypassed, leaving those remote private networks selectable.
    blocks.extend(
        r['dst']
        for r in main_routes
        if r.get('scope') == 'link'
        and r.get('dev') not in DEVICES.values()
        and not clientids.managed(r.get('dev'))
        and r.get('dst') not in (None, 'default')
    )
    return routing.merged_ranges(routing.bounds(block) for block in blocks)


def transport_peers():
    peers = []
    paths = [
        RUN / 'l2tp.peer',
        *(
            f.parent / 'peer'
            for f in client_sessions()
            if clientids.named_l2tp(f.parent.name) or clientids.named_proxy(f.parent.name)
        ),
    ]
    for path in paths:
        if path.is_file():
            peers.append(ipaddress.ip_address(path.read_text()))
    for slot in SLOTS:
        state = owner(slot)
        if state and state.get('peer'):
            peers.append(ipaddress.ip_address(state['peer']))
    return peers


def refresh_bypasses():
    states = [
        state
        for slot in SLOTS
        if (state := owner(slot))
        and state['active']
        and (state.get('peer') or clientids.named_proxy(state.get('protocol')))
    ]
    if not states:
        return
    main = json.loads(command('ip', '-j', '-4', 'route', 'show', 'table', 'main').stdout)
    members = ', '.join(format_interval(p) for p in bypass_ranges(main, *transport_peers()))
    lines = []
    for state in states:
        target = 'ip ' + state['nft'] + ' bypass'
        lines.extend(['flush set ' + target, 'add element ' + target + ' { ' + members + ' }'])
    nft_file('\n'.join(lines) + '\n')


def session_peer(peer=None, protocol='l2tp'):
    if clientids.named_l2tp(protocol) or clientids.named_proxy(protocol):
        path = client_session(protocol).parent / 'peer'
    else:
        path = RUN / 'l2tp.peer'
    if not peer and not path.exists():
        return
    with locked():
        if not peer:
            path.unlink(missing_ok=True)
        else:
            atomic(path, str(ipaddress.ip_address(peer)))
        refresh_bypasses()


def l2tp_peer(peer=None, protocol='l2tp'):
    session_peer(peer, protocol)


def proxy_peer(peer=None, protocol=''):
    session_peer(peer, protocol)


def activate(protocol, policy, peer, gateway, zone, checkpoint=None):
    if not policy.advanced:
        deactivate(protocol)
        return
    try:
        if peer:
            peer = ipaddress.ip_address(peer)
        elif clientids.named_proxy(protocol):
            peer = None
        else:
            raise ValueError('Missing peer address')
        gateway = str(ipaddress.IPv4Address(gateway)) if gateway else None
    except ValueError as exc:
        raise Problem('The negotiated VPN endpoint or gateway is unavailable.') from exc
    if protocol != 'l2tp' and not clientids.named_l2tp(protocol) and not clientids.named_proxy(protocol) and not gateway:
        # With topology subnet, OpenVPN can negotiate only an address/netmask.
        # A layer-3 TUN sends the IP packet directly to its peer; TAP needs a next hop.
        flags = Path('/sys/class/net', device_for(protocol), 'flags')
        if not flags.is_file() or not (int(flags.read_text().strip(), 0) & 0x10):
            raise Problem(
                'The TAP route gateway is unavailable. Specify the tunnel route-gateway in the client settings.'
            )
    main_routes = json.loads(command('ip', '-j', '-4', 'route', 'show', 'table', 'main').stdout)
    devices = lan_interfaces(zone)
    if policy.sources and not devices:
        raise Problem(
            'Allow forwarding from a local firewall zone to the VPN zone before using device rules.'
        )
    plan = servicepaths.project(policy, protocol) if policy.parallel else None
    targets = []
    if not plan and not policy.all_destinations:
        targets = routing.merged_ranges(
            itertools.chain(map(routing.bounds, policy.destinations), geoip.intervals(policy.countries))
        )
    slot = slot_for(protocol, policy)
    with locked():
        preflight_locked(policy, protocol, replace=True)
        table = 'smartvpn_' + os.urandom(6).hex()
        state = {
            'protocol': protocol,
            'nft': table,
            'active': False,
            'ranges': len(plan.forced) + len(plan.inherited) if plan else len(targets),
            'revision': policy.revision(),
            'assigned': policy.parallel,
            'peer': str(peer) if peer is not None else '',
        }
        # Strict reverse-path filtering can reject a legitimate public reply on
        # the VPN when the ordinary default is WAN. Adjust only the managed link.
        device = device_for(protocol)
        rp = Path('/proc/sys/net/ipv4/conf', device, 'rp_filter')
        original = rp.read_text().strip()
        if max(int(original), int(Path('/proc/sys/net/ipv4/conf/all/rp_filter').read_text())) == 1:
            state.update(
                reverse_path=original, ifindex=Path('/sys/class/net', device, 'ifindex').read_text().strip()
            )
        atomic(RUN / slot.record, json.dumps(state))
        try:
            if 'reverse_path' in state:
                rp.write_text('2\n')
            # No live traffic is marked until all sets, the route and the rule exist.
            command('nft', '-f', '-', data='create table ip ' + table + '\n')
            peers = [p for p in (peer, *transport_peers()) if p is not None]
            add_set(table, 'bypass', bypass_ranges(main_routes, *peers))
            blocks, groups = [], None
            if plan:
                groups = {}
                if plan.forced:
                    groups['forced'] = add_targets(table, plan.forced, checkpoint, 'forced')
                if plan.inherited and (plan.defaults or not policy.sources):
                    if policy.sources:
                        add_set(table, 'defaults', plan.defaults)
                    groups['inherited'] = add_targets(table, plan.inherited, checkpoint, 'inherited')
                refresh_bypasses()
            elif not policy.all_destinations:
                blocks = add_targets(table, targets, checkpoint)
            if policy.sources:
                add_set(table, 'clients', routing.merged_ranges(map(routing.bounds, policy.sources)))
            route = ['ip', '-4', 'route', 'add', 'table', str(slot.table), 'default']
            if gateway:
                route += ['via', gateway]
            route += ['dev', device_for(protocol), 'metric', str(METRIC)]
            if gateway:
                route.append('onlink')
            command(*route)
            command(
                'ip',
                '-4',
                'rule',
                'add',
                'pref',
                str(slot.priority),
                'fwmark',
                slot.match,
                'lookup',
                str(slot.table),
            )
            if checkpoint:
                checkpoint()
            nft_file(classifier(table, policy, devices, blocks, slot, groups))
            state['active'] = True
            atomic(RUN / slot.record, json.dumps(state))
        except BaseException:
            cleanup_locked(protocol, slot)
            refresh_bypasses()
            raise


def preflight_locked(policy, protocol, replace=False):
    desired = slot_for(protocol, policy)
    for slot in SLOTS:
        state = owner(slot)
        if not state:
            continue
        previous = state['protocol']
        if (previous == protocol and replace) or not Path('/sys/class/net', device_for(previous)).exists():
            cleanup_locked(previous, slot)
        elif previous == protocol or slot == desired or not (state.get('assigned') and policy.parallel):
            raise Problem('A live VPN still owns the shared routing policy. Disconnect it first.')
        elif state.get('revision') != policy.revision():
            raise Problem('Disconnect both VPNs to apply the saved rule assignments.')
    if policy.advanced:
        check_slots(desired, policy.parallel)


def preflight(policy, protocol):
    if policy.advanced or RUN.exists():
        with locked():
            preflight_locked(policy, protocol)


def update_openvpn_peer(value, protocol='openvpn'):
    if not RUN.exists():
        return
    with locked():
        slot = slot_for(protocol, None) if clientids.managed(protocol) else PRIMARY
        state = owner(slot)
        if not state or state['protocol'] != protocol or not state['active']:
            return
        state['peer'] = str(ipaddress.ip_address(value))
        atomic(RUN / slot.record, json.dumps(state))
        refresh_bypasses()


def companion_policy(protocol):
    for file in client_sessions():
        if file.parent.name != protocol:
            return routing.parse_session(json.loads(file.read_text())['policy'])
    if clientids.managed(protocol):
        # Both pre-existing transports can already have a session.
        return companion_policy('openvpn') or companion_policy('l2tp')
    if protocol == 'openvpn':
        path = L2TP_RUN / 'session'
        if not L2TP_RUN.exists():
            return None
    else:
        path = RUN / 'openvpn.json'
        active = os.environ.get('SOFTETHER_OPENVPN_STATE')
        if active is None:
            services = json.loads(command('ubus', 'call', 'service', 'list', '{"name":"openvpn"}').stdout)
            instances = services.get('openvpn', {}).get('instances', {})
            active = (
                'busy'
                if NATIVE_INSTANCE in instances or Path('/sys/class/net', DEVICES['openvpn']).exists()
                else 'stopped'
            )
        if active == 'stopped':
            return None
        if active != 'busy':
            raise Problem('OpenVPN service state is unavailable.')
    if path.is_file():
        data = json.loads(path.read_text())
        if protocol == 'openvpn':
            data = data.get('policy', {})
        if 'destinations' in data:
            policy = routing.parse_session(data)
            if policy.parallel:
                return policy
    raise Problem('Disconnect the active VPN and reconnect with a VPN service selected on the Routing tab.')


def connection_policy(protocol):
    companion = companion_policy(protocol)
    if companion:
        return companion
    policy = routing.read_policy()
    if (
        clientids.managed(protocol)
        or clientids.database()
        or any(clientids.named_l2tp(k) for k in l2tpprofiles.load())
        or bool(proxyprofiles.load())
    ):
        return replace(policy, isolated=True)
    return policy


def openvpn_include(policy):
    lines = ['# Smart VPN Routing session', *routing.native_lines(policy.native())]
    if policy.parallel:
        lines.append('mark %d' % TRANSPORT_MARK)
    return '\n'.join(lines) + '\n'


def prepare_openvpn():
    policy = connection_policy('openvpn')
    with locked():
        preflight_locked(policy, 'openvpn')
        atomic(RUN / 'openvpn.json', json.dumps(policy.session_fields()))
        atomic(RUN / 'openvpn-routes.conf', openvpn_include(policy))
        (RUN / 'openvpn.error').unlink(missing_ok=True)
        (RUN / 'openvpn.stopping').unlink(missing_ok=True)


def stop_openvpn():
    if RUN.exists():
        with locked():
            cleanup_locked('openvpn')
            refresh_bypasses()
            for name in ('openvpn.json', 'openvpn-routes.conf', 'openvpn.error', 'openvpn.stopping'):
                (RUN / name).unlink(missing_ok=True)


class InstallationCancelled(Exception):
    pass


def openvpn_checkpoint():
    if (RUN / 'openvpn.stopping').exists():
        raise InstallationCancelled()


def openvpn_up():
    if not (RUN / 'openvpn.json').is_file():
        return
    policy = routing.parse_session(json.loads((RUN / 'openvpn.json').read_text()))
    peer = os.environ.get('trusted_ip') or os.environ.get('trusted_ip6') or ''
    try:
        openvpn_checkpoint()
        activate(
            'openvpn',
            policy,
            peer,
            os.environ.get('route_vpn_gateway') or os.environ.get('ifconfig_remote'),
            OVPN_ZONE,
            openvpn_checkpoint,
        )
    except InstallationCancelled:
        return
    (RUN / 'openvpn.error').unlink(missing_ok=True)


def status_fields(state, protocol):
    try:
        saved = routing.read_policy()
        state.update(saved.fields())
        if saved.assigned:
            state['openvpn_clients'] = clientids.routing_catalog()
            state['l2tp_clients'] = l2tpprofiles.catalog()
            state['proxy_clients'] = proxyprofiles.catalog()
        busy = state.get('l2tp_active') if protocol == 'openvpn' else state.get('openvpn_state') == 'busy'
        if busy:
            try:
                state['parallel_allowed'] = companion_policy(protocol) is not None
            except Problem:
                state['parallel_allowed'] = False
        for slot in SLOTS:
            runtime = owner(slot)
            if runtime and runtime['protocol'] == protocol:
                state['policy_status'] = (
                    'Active policy table %d' % slot.table
                    if runtime['active']
                    else 'Installing policy rules'
                )
                if runtime['active'] and runtime.get('revision') != saved.revision():
                    state['policy_status'] += ' · Reconnect active VPNs to apply saved changes'
        if protocol == 'openvpn' and (RUN / 'openvpn.error').exists():
            state['policy_status'] = (RUN / 'openvpn.error').read_text()
    except (Problem, ValueError, OSError) as exc:
        state['routing_error'] = (
            str(exc) if isinstance(exc, Problem) else 'Could not read the routing policy.'
        )
    return state


def main():
    os.umask(0o077)
    action = sys.argv[1] if len(sys.argv) >= 2 else ''
    try:
        if action == 'prepare':
            prepare_openvpn()
        elif action == 'check-openvpn':
            routing.check_openvpn(connection_policy('openvpn'), sys.argv[2] if len(sys.argv) == 3 else None)
        elif action == 'can-join' and len(sys.argv) == 3 and sys.argv[2] in DEVICES:
            if companion_policy(sys.argv[2]) is None:
                raise Problem('The active VPN has no routing session.')
        elif action == 'up':
            openvpn_up()
        elif action == 'peer' and len(sys.argv) == 3:
            update_openvpn_peer(sys.argv[2])
        elif action == 'down':
            deactivate('openvpn')
        elif action == 'cancel':
            if (RUN / 'openvpn.json').is_file():
                (RUN / 'openvpn.stopping').touch()
        elif action == 'stop':
            stop_openvpn()
        elif action == 'validate':
            routing.read_policy()
            legacy = Path('/etc/softether-routes.conf')
            if sys.argv[2:] == [str(legacy)]:
                routing.read_policy(legacy)
            snapshot = RUN / 'openvpn-routes.conf'
            if snapshot.exists() or snapshot.is_symlink():
                session = RUN / 'openvpn.json'
                if snapshot.is_symlink() or not snapshot.is_file() or session.is_symlink():
                    raise Problem('Invalid OpenVPN session include.')
                if session.is_file():
                    expected = openvpn_include(routing.parse_session(json.loads(session.read_text())))
                    if snapshot.read_bytes() != expected.encode():
                        raise Problem('The OpenVPN routing include has changed.')
                else:
                    routing.read_policy(snapshot)
        elif action == 'status':
            print(json.dumps(status_fields(json.load(sys.stdin), 'openvpn')))
        else:
            raise Problem('Unknown policy operation.')
    except (Problem, OSError, ValueError) as exc:
        msg = str(exc) if isinstance(exc, Problem) else 'Could not apply the IPv4 routing policy.'
        if action in ('up', 'peer') and RUN.exists():
            atomic(RUN / 'openvpn.error', 'Policy setup failed. ' + msg)
        print(msg, file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
