#!/usr/bin/python3 -B
"""TUN-backed proxy/tunnel client worker for PassWall2-compatible protocols."""
from contextlib import contextmanager
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import time

import clientids
import policyroute
import proxyconfig
import proxyprofiles as profiles
import routing
from nativeid import DEVICE as ZONE
from router import Problem, atomic, command

SERVICE = '/etc/init.d/softether-proxy'


class Stopped(Exception):
    pass


def read_json(path):
    return json.loads(path.read_text())


def _free_local_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def _vpn_zone(name):
    lines = set(command('uci', '-q', 'show', 'firewall').stdout.splitlines())
    zones = (line[:-5] for line in lines if line.endswith('=zone'))
    return any("%s.name='%s'" % (zone, name) in lines for zone in zones)


def _safe_error_tail(log_path):
    if not log_path.is_file():
        return ''
    lines = log_path.read_text(errors='replace').splitlines()[-12:]
    filtered = [
        line.strip()
        for line in lines
        if line.strip() and not re.search(r'password|passwd|secret|private_key|auth|uuid|psk', line, re.I)
    ]
    return filtered[-1][:240] if filtered else ''


class Client:
    def __init__(self, key):
        if not profiles.valid_id(key):
            raise Problem('Unknown proxy client.')
        self.key = key
        self.session_file = policyroute.client_session(key)
        self.runtime = self.session_file.parent
        self.lock_path = policyroute.RUN / (key + '.worker.lock')
        self.events = policyroute.RUN / (key + '.events')
        self.interface = self.device = self.instance = key

    def iface_status(self):
        reply = command('ubus', '-t', '2', 'call', 'network.interface', 'dump', timeout=3)
        interfaces = json.loads(reply.stdout).get('interface')
        if not isinstance(interfaces, list):
            raise Problem('Could not inspect the managed network interface.')
        return next((iface for iface in interfaces if iface.get('interface') == self.interface), None)

    def event(self, message):
        history = self.events.read_text().splitlines()[-19:] if self.events.is_file() else []
        history.append(time.strftime('%Y-%m-%d %H:%M:%S') + '  ' + message)
        atomic(self.events, '\n'.join(history) + '\n')

    def phase(self, message):
        atomic(self.runtime / 'phase', message)
        self.event(message)

    def checkpoint(self):
        if (self.runtime / 'stopping').exists():
            raise Stopped()

    def connect(self, profile=None):
        profile = profile or profiles.load().get(self.key)
        if not profile:
            raise Problem('Save this proxy client before starting it.')
        if not profile.get('enabled', True):
            raise Problem('Enable and save this client before starting it.')
        if self.runtime.exists():
            raise Problem('This proxy client already has a session. Stop it before starting again.')
        if self.iface_status() is not None or Path('/sys/class/net', self.device).exists():
            raise Problem('The reserved tunnel interface is already in use.')

        cores = proxyconfig.available_cores()
        tun_core, backend_core = proxyconfig.resolve_core(profile, cores)

        profile = dict(profile)
        if profile.get('zone', 'auto') == 'auto':
            from ovpnsession import zone_for_clients

            with policyroute.locked():
                profile['zone'] = zone_for_clients()
        elif not _vpn_zone(profile['zone']):
            raise Problem('The selected VPN firewall zone does not exist.')

        policy = policyroute.connection_policy(self.key)
        with policyroute.locked():
            slot = policyroute.free_slot(self.key)
            run = {
                'slot': slot,
                'tun_core': tun_core,
                'backend_core': backend_core,
                'zone': profile['zone'],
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
            self.phase('Starting ' + tun_core)
            command(SERVICE, 'start', self.instance)
        except Exception:
            (self.runtime / 'stopping').touch()
            raise Problem('Could not confirm the service start. Use Stop to clear this session.')
        return {'output': 'Connection requested.'}

    def status(self, profile=None, include_routing=True):
        profile = profiles.load().get(self.key, {}) if profile is None else profile
        active = self.runtime.exists()
        state = {
            'configured': bool(profile),
            'protocol': profile.get('protocol', ''),
            'core': profile.get('core', 'auto'),
            'server': profile.get('server', ''),
            'port': profile.get('port', 0),
            'zone': profile.get('zone', ZONE),
            'active': active,
            'phase': 'Disconnected',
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
                state['phase'] = 'Disconnecting · select Stop again if cleanup was interrupted'
            state['tunnel_present'] = Path('/sys/class/net', self.device).exists()
            if state['tunnel_present']:
                state['addresses'] = command(
                    'ip', '-4', '-o', 'addr', 'show', 'dev', self.device, check=False
                ).stdout.strip()
                state['routes'] = command(
                    'ip', '-4', 'route', 'show', 'dev', self.device, check=False
                ).stdout.strip()
        except FileNotFoundError:
            pass
        return state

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

    def remove_network(self):
        deadline = time.monotonic() + 10
        while True:
            try:
                iface = self.iface_status()
            except Problem:
                pass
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
                    pass
            if time.monotonic() >= deadline:
                raise Problem('Could not confirm removal of the managed netifd interface.')
            time.sleep(0.25)

    def _resolve_peer(self, server):
        if not server:
            return ''
        try:
            return str(ipaddress.ip_address(server.strip('[]')))
        except ValueError:
            pass
        ans4 = command('resolveip', '-4', '-t', '5', server, check=False).stdout.split()
        if ans4:
            return str(ipaddress.IPv4Address(ans4[0]))
        ans6 = command('resolveip', '-6', '-t', '3', server, check=False).stdout.split()
        if ans6:
            return str(ipaddress.IPv6Address(ans6[0]))
        raise Problem('Could not resolve the proxy server hostname.')

    def run_client(self, run, profile):
        cores = proxyconfig.available_cores()
        tun_core = run.get('tun_core')
        backend_core = run.get('backend_core')
        if not cores.get(tun_core):
            raise Problem('The required TUN core (%s) is not installed.' % tun_core)
        if backend_core and not cores.get(backend_core):
            raise Problem('The required protocol core (%s) is not installed.' % backend_core)

        policy = routing.parse_session(run['policy'])
        networks = policy.native()
        if policy.advanced and not policy.all_destinations:
            routing.local_overlap(
                policy.destinations,
                command('ip', '-4', '-o', 'addr', 'show').stdout,
                tuple(policyroute.DEVICES.values()) if policy.parallel else (),
            )
        else:
            routing.local_overlap(networks, command('ip', '-4', '-o', 'addr', 'show').stdout)
            for net in networks:
                if command('ip', '-4', 'route', 'show', 'exact', str(net)).stdout.strip():
                    raise Problem('An existing route already owns ' + str(net) + '.')

        self.phase('Resolving server')
        peer = self._resolve_peer(profile.get('server', ''))
        if peer:
            addr = ipaddress.ip_address(peer)
            if addr.version == 4 and (
                addr.is_unspecified or addr.is_multicast or addr.is_loopback or any(addr in n for n in networks)
            ):
                raise Problem('The proxy server must be reachable outside the configured VPN destinations.')
            if policy.parallel:
                policyroute.proxy_peer(peer, self.key)

        cidr = proxyconfig.tun_cidr(int(run['slot']))
        mark = policyroute.TRANSPORT_MARK
        log_path = self.runtime / 'core.log'
        procs = []
        bridge_port = None

        try:
            with log_path.open('a') as log_fd:
                if backend_core:
                    bridge_port = _free_local_port()
                    if backend_core == 'ssr':
                        if not peer:
                            raise Problem('Could not resolve the ShadowsocksR server address.')
                        b_cfg = proxyconfig.generate_ssr(profile, peer, bridge_port)
                        b_path = self.runtime / 'backend.json'
                        atomic(b_path, json.dumps(b_cfg))
                        b_argv = [cores['ssr']['bin'], '-c', str(b_path), '-u']
                    elif backend_core == 'ss-rust':
                        if not peer:
                            raise Problem('Could not resolve the Shadowsocks server address.')
                        b_cfg = proxyconfig.generate_ssrust(profile, peer, bridge_port, mark)
                        b_path = self.runtime / 'backend.json'
                        atomic(b_path, json.dumps(b_cfg))
                        b_argv = [cores['ss-rust']['bin'], '-c', str(b_path)]
                    elif backend_core == 'xray':
                        b_cfg = proxyconfig.generate_xray(
                            profile, self.device, mark, mode='socks', socks_port=bridge_port, server_override=peer or None
                        )
                        b_path = self.runtime / 'backend.json'
                        atomic(b_path, json.dumps(b_cfg))
                        b_argv = [cores['xray']['bin'], 'run', '-c', str(b_path)]
                    else:
                        raise Problem('Unsupported backend core: ' + backend_core)

                    self.phase('Starting ' + backend_core)
                    b_proc = subprocess.Popen(b_argv, stdout=log_fd, stderr=subprocess.STDOUT)
                    procs.append(('backend', b_proc))
                    atomic(self.runtime / 'backend.pid', str(b_proc.pid))

                    deadline = time.monotonic() + 8
                    while time.monotonic() < deadline:
                        self.checkpoint()
                        if b_proc.poll() is not None:
                            detail = _safe_error_tail(log_path)
                            raise Problem('The %s process exited early. %s' % (backend_core, detail))
                        try:
                            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                                sock.settimeout(0.5)
                                sock.connect(('127.0.0.1', bridge_port))
                            break
                        except OSError:
                            time.sleep(0.15)
                    else:
                        raise Problem('Timed out waiting for %s local SOCKS bridge.' % backend_core)

                self.register_network(profile['zone'])
                if tun_core == 'sing-box':
                    sb_info = cores['sing-box']
                    t_cfg = proxyconfig.generate_singbox(
                        profile,
                        self.device,
                        cidr,
                        mark,
                        sb_version=sb_info['version'],
                        has_gvisor=sb_info['has_gvisor'],
                        socks_bridge_port=bridge_port,
                        server_override=peer or None,
                    )
                    t_path = self.runtime / 'tun.json'
                    atomic(t_path, json.dumps(t_cfg))
                    t_argv = [sb_info['bin'], 'run', '-c', str(t_path)]
                else:
                    t_cfg = proxyconfig.generate_xray(
                        profile,
                        self.device,
                        mark,
                        mode='tun',
                        socks_bridge_port=bridge_port,
                        server_override=peer or None,
                    )
                    t_path = self.runtime / 'tun.json'
                    atomic(t_path, json.dumps(t_cfg))
                    t_argv = [cores['xray']['bin'], 'run', '-c', str(t_path)]

                self.phase('Starting TUN (' + tun_core + ')')
                t_proc = subprocess.Popen(t_argv, stdout=log_fd, stderr=subprocess.STDOUT)
                procs.append(('tun', t_proc))
                atomic(self.runtime / 'tun.pid', str(t_proc.pid))

            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                self.checkpoint()
                for role, proc in procs:
                    if proc.poll() is not None:
                        detail = _safe_error_tail(log_path)
                        raise Problem('The %s service exited (%d). %s' % (role, proc.returncode, detail))
                if Path('/sys/class/net', self.device).exists():
                    break
                time.sleep(0.2)
            else:
                raise Problem('Timed out waiting for TUN interface %s.' % self.device)

            addr_out = command('ip', '-4', '-o', 'addr', 'show', 'dev', self.device, check=False).stdout.strip()
            if not addr_out:
                command('ip', '-4', 'addr', 'replace', cidr, 'dev', self.device)
            command('ip', 'link', 'set', 'dev', self.device, 'up')

            if policy.advanced:
                policyroute.activate(self.key, policy, peer or None, None, profile['zone'], self.checkpoint)
                self.phase('Tunnel active with policy routing')
            else:
                for net in networks:
                    command('ip', '-4', 'route', 'add', str(net), 'dev', self.device)
                self.phase(
                    'Tunnel active with split routes installed'
                    if networks
                    else 'Tunnel active with no VPN destinations'
                )

            while True:
                self.checkpoint()
                for role, proc in procs:
                    if proc.poll() is not None:
                        detail = _safe_error_tail(log_path)
                        raise Problem('The %s service stopped unexpectedly (%d). %s' % (role, proc.returncode, detail))
                if not Path('/sys/class/net', self.device).exists():
                    raise Problem('The TUN interface disappeared unexpectedly.')
                time.sleep(1)
        finally:
            for _, proc in reversed(procs):
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=4)
                    except subprocess.TimeoutExpired:
                        proc.kill()

    def _stop_pidfile(self, pidfile):
        if not pidfile.is_file():
            return
        try:
            pid = int(pidfile.read_text().strip())
        except ValueError:
            pidfile.unlink(missing_ok=True)
            return
        if pid > 1:
            proc = Path('/proc', str(pid), 'cmdline')
            if proc.exists():
                cmd = os.fsdecode(proc.read_bytes())
                if str(self.runtime) in cmd:
                    try:
                        os.kill(pid, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
                    for _ in range(20):
                        if not proc.exists():
                            break
                        time.sleep(0.15)
                    else:
                        try:
                            os.kill(pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
        pidfile.unlink(missing_ok=True)

    def cleanup(self, run):
        policyroute.deactivate(self.key)
        self._stop_pidfile(self.runtime / 'tun.pid')
        self._stop_pidfile(self.runtime / 'backend.pid')
        for _ in range(40):
            if not Path('/sys/class/net', self.device).exists():
                break
            time.sleep(0.15)
        if (self.runtime / 'network').exists():
            self.remove_network()
            (self.runtime / 'network').unlink()
        policyroute.proxy_peer(None, self.key)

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
        def stop_sig(signum, frame):
            (self.runtime / 'stopping').touch()

        signal.signal(signal.SIGTERM, stop_sig)
        with self.worker_lock() as owned:
            if not owned or not self.session_file.exists():
                return
            run = read_json(self.session_file)
            try:
                self.checkpoint()
                snapshot = self.runtime / 'profile.json'
                self.run_client(
                    run, read_json(snapshot) if snapshot.is_file() else profiles.load()[self.key]
                )
            except Stopped:
                pass
            except Exception as exc:
                self.phase(
                    str(exc)
                    if isinstance(exc, Problem)
                    else 'The proxy service failed. Check the installed core and router log.'
                )
            try:
                self.cleanup(run)
                if (self.runtime / 'stopping').exists():
                    self.clear_runtime()
            except Exception as exc:
                detail = str(exc) + ' ' if isinstance(exc, Problem) else ''
                self.phase('Cleanup incomplete. ' + detail + 'Select Stop to retry.')

    def disconnect(self):
        if not self.runtime.exists():
            return {'output': 'Disconnected.'}
        (self.runtime / 'stopping').touch()
        command(SERVICE, 'stop', self.instance, timeout=25)
        with self.worker_lock() as owned:
            if owned and self.runtime.exists():
                if self.session_file.exists():
                    self.cleanup(read_json(self.session_file))
                self.clear_runtime()
        return {'output': 'Disconnect requested.'}


def main():
    os.umask(0o077)
    action = sys.argv[1] if len(sys.argv) >= 2 else ''
    if action == 'run' and len(sys.argv) == 3:
        Client(sys.argv[2]).worker()


if __name__ == '__main__':
    main()
