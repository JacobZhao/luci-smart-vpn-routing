#!/usr/bin/python3 -B
"""Manual iStoreOS L2TP/IPsec client. The rpcd shell serializes public mutations."""
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from contextlib import contextmanager

import clientids
import l2tpprofiles as profiles
import ipsec
import routing
import policyroute
from nativeid import DEVICE as ZONE
from router import Problem, atomic, command

PROFILE = profiles.DATABASE
RUNTIME = Path('/var/run/softether-l2tp')
WORKER_LOCK = Path('/var/run/softether-l2tp.worker.lock')
EVENTS = Path('/var/run/softether-l2tp.events')
SERVICE = '/etc/init.d/softether-l2tp'
IFACE = 'se_l2tp'
DEVICE = 'se-l2tp'


class Stopped(Exception):
    pass


def read_json(path):
    return json.loads(path.read_text())


def check_destination(peer, networks):
    addr = ipaddress.IPv4Address(peer)
    if addr.is_unspecified or addr.is_multicast or addr.is_loopback or any(addr in net for net in networks):
        raise Problem('The VPN server must be reachable outside the configured VPN destinations.')
    routing.local_overlap(networks, command('ip', '-4', '-o', 'addr', 'show').stdout)
    for net in networks:
        if command('ip', '-4', 'route', 'show', 'exact', str(net)).stdout.strip():
            raise Problem('An existing route already owns ' + str(net) + '.')
    command('ip', '-4', 'route', 'get', peer)


def vpn_zone(name):
    lines = set(command('uci', '-q', 'show', 'firewall').stdout.splitlines())
    zones = (line[:-5] for line in lines if line.endswith('=zone'))
    return any("%s.name='%s'" % (zone, name) in lines for zone in zones)


def guard_rules(run, peer):
    table, reqid, port = run['name'], run['reqid'], run.get('port', ipsec.PORT)
    # A separate, per-session table survives normal fw4 reloads. Only this
    # private LAC's packets with the negotiated transport policy may pass.
    return f'''create table inet {table}
add chain inet {table} out {{ type filter hook output priority filter - 5; policy accept; }}
add rule inet {table} out ip daddr {peer} udp sport {port} ipsec out reqid {reqid} accept
add rule inet {table} out udp sport {port} drop
add chain inet {table} in {{ type filter hook input priority filter - 5; policy accept; }}
add rule inet {table} in ip saddr {peer} udp dport {port} ipsec in reqid {reqid} accept
add rule inet {table} in udp dport {port} drop
'''


def ppp_quote(value):
    return '"' + value.replace('\\', '\\\\').replace('"', '\\"') + '"'


def save_profile(request):
    # Compatibility RPC for the original single client. Preserve any named siblings.
    if RUNTIME.exists():
        raise Problem('Disconnect the L2TP session before changing its settings.')
    records = profiles.load(PROFILE)
    old = records.get('l2tp', {})
    settings = profiles.settings(request, old, ZONE)
    if not PROFILE.exists() or read_json(PROFILE).get('format') != profiles.FORMAT:
        PROFILE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        atomic(PROFILE, json.dumps(settings, ensure_ascii=False))
    else:
        records['l2tp'] = dict(
            settings,
            name=old.get('name', 'L2TP/IPsec'),
            enabled=old.get('enabled', True),
            revision=os.urandom(16).hex(),
        )
        profiles.write(records, PROFILE)
    return {'output': 'L2TP/IPsec settings saved.'}


class Client:
    def __init__(self, key='l2tp'):
        if not profiles.valid_id(key):
            raise Problem('Unknown L2TP client.')
        self.key = key
        if key == 'l2tp':
            self.runtime, self.session_file = RUNTIME, RUNTIME / 'session'
            self.lock_path, self.events = WORKER_LOCK, EVENTS
            self.interface, self.device, self.instance = IFACE, DEVICE, 'client'
        else:
            self.session_file = policyroute.client_session(key)
            self.runtime = self.session_file.parent
            self.lock_path = policyroute.RUN / (key + '.worker.lock')
            self.events = policyroute.RUN / (key + '.events')
            self.interface = self.device = self.instance = key

    def iface_status(self):
        # This object survives PPP teardown. An individual dynamic interface can
        # disappear between a lookup and a call to that interface's status method.
        reply = command('ubus', '-t', '2', 'call', 'network.interface', 'dump', timeout=3)
        interfaces = json.loads(reply.stdout).get('interface')
        if not isinstance(interfaces, list):
            raise Problem('Could not inspect the managed network interface.')
        return next((iface for iface in interfaces if iface.get('interface') == self.interface), None)

    def connect(self, profile=None):
        profile = profile or profiles.load(PROFILE).get(self.key)
        if not profile:
            raise Problem('Save the L2TP/IPsec settings first.')
        if not profile.get('enabled', True):
            raise Problem('Enable and save this client before starting it.')
        if self.runtime.exists():
            raise Problem('This L2TP client already has a session. Stop it before starting again.')
        if self.iface_status() is not None or Path('/sys/class/net', self.device).exists():
            raise Problem('The reserved L2TP interface is already in use.')
        profile = dict(profile)
        if profile['zone'] == 'auto':
            from ovpnsession import zone_for_clients

            with policyroute.locked():
                profile['zone'] = zone_for_clients()
        elif not vpn_zone(profile['zone']):
            raise Problem('The selected VPN firewall zone does not exist.')
        policy = policyroute.connection_policy(self.key)
        with policyroute.locked():
            slot = policyroute.free_slot(self.key) if clientids.named_l2tp(self.key) else None
            run = {
                'name': 'se_l2tp_' + os.urandom(6).hex(),
                'reqid': 1 + int.from_bytes(os.urandom(3), 'big'),
                'slot': slot,
                'port': ipsec.PORT if slot is None else ipsec.PORT + 1 + slot,
                'policy': policy.session_fields(),
            }
            self.runtime.mkdir(mode=0o700, parents=True)
            try:
                atomic(self.runtime / 'profile.json', json.dumps(profile))
                atomic(self.session_file, json.dumps(run))
                policyroute.preflight_locked(policy, self.key)
            except Exception:
                for file in self.runtime.iterdir():
                    file.unlink()
                self.runtime.rmdir()
                raise
        try:
            self.phase('Starting IPsec')
            command(SERVICE, 'start', self.instance)
        except Exception:
            (self.runtime / 'stopping').touch()
            # A timed-out procd request may already have started the worker.
            raise Problem('Could not confirm the service start. Use Disconnect to clear this session.')
        return {'output': 'Connection requested.'}

    def event(self, message):
        history = self.events.read_text().splitlines()[-19:] if self.events.is_file() else []
        history.append(time.strftime('%Y-%m-%d %H:%M:%S') + '  ' + message)
        atomic(self.events, '\n'.join(history) + '\n')

    def phase(self, message):
        atomic(self.runtime / 'phase', message)
        self.event(message)

    def status(self, profile=None, include_routing=True):
        profile = profiles.load(PROFILE).get(self.key, {}) if profile is None else profile
        active = self.runtime.exists()
        state = {
            'configured': bool(profile),
            'server': profile.get('server', ''),
            'remote_id': profile.get('remote_id', ''),
            'zone': profile.get('zone', ZONE),
            'active': active,
            'openvpn_state': os.environ.get('SOFTETHER_OPENVPN_STATE', 'unknown'),
            'phase': 'Disconnected',
            'ipsec': False,
            'addresses': '',
            'routes': '',
            'tunnel_present': False,
            'events': self.events.read_text() if self.events.is_file() else '',
        }
        if include_routing:
            policyroute.status_fields(state, self.key)
        if not active:
            return state
        try:
            state['phase'] = (self.runtime / 'phase').read_text()
            if (self.runtime / 'stopping').exists() and not state['phase'].startswith('Cleanup'):
                state['phase'] = 'Disconnecting · select Disconnect again if cleanup was interrupted'
            state['tunnel_present'] = Path('/sys/class/net', self.device).exists()
            if state['tunnel_present']:
                state['addresses'] = command(
                    'ip', '-4', '-o', 'addr', 'show', 'dev', self.device, check=False
                ).stdout.strip()
                state['routes'] = command(
                    'ip', '-4', 'route', 'show', 'dev', self.device, check=False
                ).stdout.strip()
            if (self.runtime / 'ike').exists():
                try:
                    state['ipsec'] = ipsec.installed(read_json(self.session_file)['name'])
                except Exception:
                    state['ipsec'] = None
        except FileNotFoundError:
            pass  # Status may race a completed disconnect.
        return state

    def client_files(self, profile, peer, port=ipsec.PORT):
        options = [
            'noauth',
            'noipdefault',
            'nodefaultroute',
            'noipv6',
            'hide-password',
            'ip-up-script /bin/true',
            'ip-down-script /bin/true',
            'mtu 1400',
            'mru 1400',
            'lcp-echo-interval 10',
            'lcp-echo-failure 3',
            'lcp-max-terminate 0',
            'ifname ' + self.device,
            'user ' + ppp_quote(profile['username']),
            'password ' + ppp_quote(profile['password']),
        ]
        atomic(self.runtime / 'ppp.options', '\n'.join(options) + '\n')
        options = [
            '[global]',
            'port = %d' % port,
            '[lac softether]',
            'lns = ' + peer,
            'pppoptfile = ' + str(self.runtime / 'ppp.options'),
            'autodial = yes',
            'length bit = yes',
        ]
        atomic(self.runtime / 'xl2tpd.conf', '\n'.join(options) + '\n')

    def checkpoint(self):
        if (self.runtime / 'stopping').exists():
            raise Stopped()

    def wait_charon(self):
        if not Path(ipsec.VICI_SOCKET).exists():
            if command('pidof', 'charon', check=False).returncode:
                command('/etc/init.d/swanctl', 'start')
        for _ in range(25):
            self.checkpoint()
            try:
                with ipsec.session() as client:
                    client.version()
                return
            except OSError:
                time.sleep(0.2)
        raise Problem('The strongSwan VICI service is unavailable. Check the swanctl service.')

    def register_network(self, zone):
        if self.iface_status() is not None:
            raise Problem('The reserved netifd interface name is already in use.')
        params = {
            'name': self.interface,
            'proto': 'none',
            'device': self.device,
            'zone': zone,
            'defaultroute': False,
            'peerdns': False,
            'delegate': False,
        }
        (self.runtime / 'network').touch()
        command('ubus', 'call', 'network', 'add_dynamic', json.dumps(params))

    def install_routes(self, address, networks):
        # PPP may assign a public address as its synthetic peer.
        # Device routes need no next hop. Release only PPP's own kernel /32 so
        # traffic to that public IP continues to follow the ordinary gateway.
        fields = address.split()
        if 'peer' in fields:
            peer = ipaddress.IPv4Interface(fields[fields.index('peer') + 1]).ip
            if not any(peer in net for net in networks):
                prefix = str(peer) + '/32'
                existing = command(
                    'ip', '-4', 'route', 'show', 'exact', prefix, 'dev', self.device, 'proto', 'kernel'
                )
                if existing.stdout.strip():
                    command('ip', '-4', 'route', 'del', prefix, 'dev', self.device, 'proto', 'kernel')
        for net in networks:
            command('ip', '-4', 'route', 'add', str(net), 'dev', self.device)

    def claim_transport(self, run, peer, profile):
        # charon selects IKEv1 PSKs by identity. Distinct profiles may share the
        # identity and key, but simultaneous conflicting keys are ambiguous.
        identity = (profile.get('remote_id') or peer).removeprefix('@').rstrip('.').casefold()
        port = run.get('port', ipsec.PORT)
        with policyroute.locked():
            peers = [
                RUNTIME,
                *(f.parent for f in policyroute.client_sessions() if clientids.named_l2tp(f.parent.name)),
            ]
            for directory in peers:
                if directory == self.runtime:
                    continue
                marker = directory / 'ike-identity'
                try:
                    if (
                        marker.read_text() == identity
                        and read_json(directory / 'profile.json')['psk'] != profile['psk']
                    ):
                        raise Problem(
                            'An active client uses a different pre-shared key for this IKE identity.'
                        )
                except FileNotFoundError:
                    continue
            for file in (Path('/proc/net/udp'), Path('/proc/net/udp6')):
                if file.is_file() and any(
                    int(line.split()[1].split(':')[-1], 16) == port
                    for line in file.read_text().splitlines()[1:]
                    if line.strip()
                ):
                    raise Problem('The L2TP client’s local UDP port %d is already in use.' % port)
            atomic(self.runtime / 'ike-identity', identity)
            atomic(self.runtime / 'ipsec-peer', peer)

    @contextmanager
    def peer_control(self):
        endpoint = self.runtime / 'ipsec-peer'
        if not endpoint.exists():
            yield None  # Recovery of a session created by an earlier release.
            return
        directory = policyroute.RUN / 'ipsec-peers' / str(ipaddress.IPv4Address(endpoint.read_text()))
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        with (directory / 'lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield directory

    def run_client(self, run, profile):
        answers = command('resolveip', '-4', '-t', '5', profile['server'], check=False).stdout.split()
        if not answers:
            raise Problem('Could not resolve the server to an IPv4 address.')
        peer = str(ipaddress.IPv4Address(answers[0]))
        if 'policy' in run:
            policy = routing.parse_session(run['policy'])
        elif 'destinations' in run:
            policy = routing.parse_policy({'destinations': run['destinations']})
        else:
            policy = routing.read_policy()
        networks = policy.native()
        if policy.advanced and not policy.all_destinations:
            routing.local_overlap(
                policy.destinations,
                command('ip', '-4', '-o', 'addr', 'show').stdout,
                tuple(policyroute.DEVICES.values()) if policy.parallel else (),
            )
        check_destination(peer, networks)
        self.claim_transport(run, peer, profile)
        if policy.parallel:
            policyroute.l2tp_peer(peer, self.key)
        self.client_files(profile, peer, run.get('port', ipsec.PORT))
        self.wait_charon()
        (self.runtime / 'guard').touch()
        command('nft', '-f', '-', data=guard_rules(run, peer))
        (self.runtime / 'ike').touch()
        self.phase('Negotiating IPsec')
        try:
            with self.peer_control() as ownership:
                self.checkpoint()
                (ownership / run['name']).touch()
                ipsec.establish(run, peer, profile)
        except Stopped:
            raise
        except Exception:
            raise Problem(
                'IPsec negotiation failed. Check the server, IKE identity, pre-shared key and router IPsec log.'
            ) from None
        self.checkpoint()
        if not ipsec.installed(run['name']):
            raise Problem('The IPsec transport association was not installed.')
        self.register_network(profile['zone'])
        argv = [
            'xl2tpd',
            '-D',
            '-c',
            str(self.runtime / 'xl2tpd.conf'),
            '-p',
            str(self.runtime / 'xl2tpd.pid'),
            '-C',
            str(self.runtime / 'control'),
        ]
        self.phase('Negotiating L2TP and PPP')
        with subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as lac:
            try:
                started = time.monotonic()
                routed = False
                next_ike_check = started + 5
                while True:
                    self.checkpoint()
                    if lac.poll() is not None:
                        raise Problem(
                            'The L2TP client exited. Check the server and local UDP port %d.'
                            % run.get('port', ipsec.PORT)
                        )
                    addr = command(
                        'ip', '-4', '-o', 'addr', 'show', 'dev', self.device, check=False
                    ).stdout.strip()
                    if addr and not routed:
                        self.install_routes(addr, networks)
                        if policy.advanced:
                            policyroute.activate(
                                self.key, policy, peer, None, profile['zone'], self.checkpoint
                            )
                        routed = True
                        self.phase(
                            'PPP connected with policy routing'
                            if policy.advanced
                            else (
                                'PPP address and split routes installed'
                                if networks
                                else 'PPP connected with no VPN destinations'
                            )
                        )
                    if time.monotonic() >= next_ike_check:
                        if not ipsec.installed(run['name']):
                            raise Problem(
                                'The IPsec transport association was lost. Disconnect and reconnect.'
                            )
                        next_ike_check = time.monotonic() + 5
                    if not addr and (routed or time.monotonic() - started > 40):
                        raise Problem(
                            'PPP disconnected or timed out. Check the VPN account, password and server settings.'
                        )
                    time.sleep(1)
            finally:
                if lac.poll() is None:
                    lac.terminate()
                    try:
                        lac.wait(timeout=4)
                    except subprocess.TimeoutExpired:
                        lac.kill()

    def remove_network(self):
        deadline = time.monotonic() + 10
        while True:
            try:
                iface = self.iface_status()
            except Problem:
                pass  # netifd may be handling the simultaneous link-down event.
            else:
                if iface is None:
                    return
                if (
                    not iface.get('dynamic')
                    or iface.get('proto') != 'none'
                    or (iface.get('device') or self.device) != self.device
                ):
                    raise Problem('The netifd interface changed ownership. Review it before cleanup.')
                try:
                    command(
                        'ubus',
                        '-t',
                        '2',
                        'call',
                        'network.interface.' + self.interface,
                        'remove',
                        check=False,
                        timeout=3,
                    )
                except Problem:
                    pass  # A missing or timed-out acknowledgement still needs a fresh lookup.
            if time.monotonic() >= deadline:
                raise Problem('Could not confirm removal of the managed netifd interface.')
            time.sleep(0.25)

    def cleanup(self, run):
        policyroute.deactivate(self.key)
        # Disconnect recovery after a killed worker must stop its private LAC before
        # releasing the guard. Verify the config argument before touching a PID.
        pidfile = self.runtime / 'xl2tpd.pid'
        if pidfile.exists():
            pid = int(pidfile.read_text().strip())
            if pid > 1:
                proc = Path('/proc', str(pid), 'cmdline')
                if proc.exists():
                    cmd = proc.read_bytes().split(b'\0')
                    if (
                        str(self.runtime / 'xl2tpd.conf').encode() in cmd
                        and Path(os.fsdecode(cmd[0])).name == 'xl2tpd'
                    ):
                        os.kill(pid, signal.SIGTERM)
                        for _ in range(25):
                            if not proc.exists() or not proc.read_bytes():
                                break
                            time.sleep(0.2)
                        else:
                            raise Problem('The private L2TP process is still stopping.')
        for _ in range(70):
            if not Path('/sys/class/net', self.device).exists():
                break
            time.sleep(0.2)
        else:
            raise Problem('The PPP device is still present. Its IPsec guard is still active.')
        if (self.runtime / 'network').exists():
            self.remove_network()
            (self.runtime / 'network').unlink()
        if (self.runtime / 'ike').exists():
            if Path(ipsec.VICI_SOCKET).exists():
                with self.peer_control() as ownership:
                    ipsec.release(run['name'], ownership)
            elif not command('pidof', 'charon', check=False).returncode:
                raise Problem('Wait for strongSwan to become available, then disconnect again.')
            (self.runtime / 'ike').unlink()
        if (self.runtime / 'guard').exists():
            tables = command('nft', 'list', 'tables').stdout.splitlines()
            if 'table inet ' + run['name'] in tables:
                command('nft', 'delete', 'table', 'inet', run['name'])
            (self.runtime / 'guard').unlink()
        with policyroute.locked():
            (self.runtime / 'ike-identity').unlink(missing_ok=True)
        policyroute.l2tp_peer(protocol=self.key)
        (self.runtime / 'ppp.options').unlink(missing_ok=True)

    @contextmanager
    def worker_lock(self):
        with self.lock_path.open('a') as fd:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                yield False
            else:
                yield True

    def clear_runtime(self):
        for item in self.runtime.iterdir():
            item.unlink()
        self.runtime.rmdir()
        self.event('Disconnected')

    def worker(self):
        # procd sends SIGTERM on manual stop. File-based cancellation also works
        # while Python is in a bounded IKE/PPP operation.
        def stop(signum, frame):
            (self.runtime / 'stopping').touch()

        signal.signal(signal.SIGTERM, stop)
        with self.worker_lock() as owned:
            if not owned or not (self.session_file).exists():
                return
            run = read_json(self.session_file)
            try:
                self.checkpoint()
                snapshot = self.runtime / 'profile.json'
                self.run_client(
                    run, read_json(snapshot) if snapshot.is_file() else profiles.load(PROFILE)[self.key]
                )
            except Stopped:
                pass
            except Exception as exc:
                self.phase(
                    str(exc)
                    if isinstance(exc, Problem)
                    else 'The L2TP service failed. Check the installed dependencies and router log.'
                )
            try:
                self.cleanup(run)
                if (self.runtime / 'stopping').exists():
                    self.clear_runtime()
            except Exception as exc:
                detail = str(exc) + ' ' if isinstance(exc, Problem) else ''
                self.phase('Cleanup incomplete. ' + detail + 'Select Disconnect to retry.')

    def disconnect(self):
        if not self.runtime.exists():
            return {'output': 'Disconnected.'}
        (self.runtime / 'stopping').touch()
        command(SERVICE, 'stop', self.instance, timeout=40)
        with self.worker_lock() as owned:
            if owned and self.runtime.exists():
                if (self.session_file).exists():
                    self.cleanup(read_json(self.session_file))
                self.clear_runtime()
        return {'output': 'Disconnect requested.'}


def main():
    os.umask(0o077)
    action = sys.argv[1] if len(sys.argv) >= 2 else ''
    if action == 'run':
        Client(sys.argv[2] if len(sys.argv) == 3 else 'l2tp').worker()
        return
    try:
        if action == 'l2tp_save':
            raw = sys.stdin.buffer.read(8193)
            if len(raw) > 8192:
                raise Problem('L2TP request exceeds 8 KiB.')
            result = save_profile(json.loads(raw))
        else:
            client = Client()
            result = {
                'l2tp_status': client.status,
                'l2tp_connect': client.connect,
                'l2tp_disconnect': client.disconnect,
            }[action]()
        print(json.dumps(dict(result, ok=True)))
    except Exception as exc:
        print(
            json.dumps(
                {
                    'ok': False,
                    'error': (
                        str(exc)
                        if isinstance(exc, Problem)
                        else 'Could not complete the L2TP request. Check the configuration and router services.'
                    ),
                }
            )
        )


if __name__ == '__main__':
    main()
