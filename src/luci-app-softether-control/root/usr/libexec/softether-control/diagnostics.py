#!/usr/bin/python3 -B
"""Read-only, instance-scoped VPN connection observations for LuCI."""
from collections import deque
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import sys
import time

import clientids
import l2tp
import l2tpprofiles
import ovpnclients
import ovpnsession
import policyroute
import proxy
import proxyprofiles
from router import Problem, command

MAX_EVENTS = 50
DNS = 'Check the server hostname and the router’s DNS resolution.'
TRANSPORT = 'Check the server address, port, transport protocol and reachability from the router.'
TLS = 'Check reachability and verify that the TLS control-channel key and key direction match the server.'
CERT = 'Check the router clock, trusted CA, certificate validity and expected server identity.'
AUTH = 'Check the account and its access on the VPN server.'
CIPHER = 'Compare the server cipher with the data-ciphers setting in the OpenVPN profile.'
OPTIONS = 'Review the client’s transport, certificates and additional OpenVPN options.'
ROUTES = 'Check the VPN firewall zone, assigned routes and routing table conflicts.'

# Use only known message signatures. Push replies, challenges, certificate DNs,
# management payloads and option dumps can contain secrets even at normal verbosity.
# Each entry defines a log signature, safe event text, optional stage, and error hint.
DEFINITIONS = [
    (
        r'^(?:OPTIONS ERROR:.*(?:negotiate cipher|no shared cipher)|AUTH:.*AUTH_FAILED,.*(?:no shared cipher|cipher negotiation)|Data channel cipher negotiation failed)',
        'No shared data cipher',
        '',
        CIPHER,
    ),
    (
        r'^(?:AUTH: Received control message:\s*AUTH_FAILED\b|AUTH_FAILED\b)',
        'AUTH_FAILED — the server rejected authentication',
        '',
        AUTH,
    ),
    (
        r'^RESOLVE: Cannot resolve host address|^Could not determine IPv[46] protocol',
        'Could not resolve the server address',
        'Resolving server',
        DNS,
    ),
    (r'^VERIFY ERROR:.*certificate has expired', 'Server certificate or CA has expired', '', CERT),
    (r'^VERIFY ERROR:.*certificate is not yet valid', 'Certificate is not yet valid', '', CERT),
    (
        r'^VERIFY ERROR:.*(?:unable to get local issuer|self.signed|unable to verify)',
        'Certificate issuer could not be verified',
        '',
        CERT,
    ),
    (
        r'^(?:VERIFY (?:ERROR|KU ERROR|EKU ERROR|X509NAME ERROR)|TLS ERROR:.*certificate verif|OpenSSL:.*certificate verify failed)',
        'Certificate verification failed',
        '',
        CERT,
    ),
    (r'^TLS Error: TLS key negotiation failed', 'TLS key negotiation timed out', 'TLS negotiation', TLS),
    (
        r'^(?:Authenticate/Decrypt packet error|TLS Error:.*(?:HMAC|packet authentication)|tls-crypt unwrap error)',
        'TLS control-channel authentication failed',
        '',
        TLS,
    ),
    (
        r'^TLS Error: TLS handshake failed|^OpenSSL:.*(?:handshake failure|unsupported protocol)',
        'TLS handshake failed',
        'TLS negotiation',
        TLS,
    ),
    (
        r'^(?:TCP|UDP|read |write |connect|socket|Connection refused|NETWORK|EVENT:|Transport).*?(?:refused|ECONNREFUSED)\b',
        'Connection refused',
        'Contacting server',
        TRANSPORT,
    ),
    (
        r'^(?:TCP|UDP|read |write |connect|socket|NETWORK|EVENT:|Transport|ERROR:).*?(?:Network is unreachable|No route to host|ENETUNREACH|EHOSTUNREACH)\b',
        'No network path to the server',
        'Contacting server',
        TRANSPORT,
    ),
    (
        r'^(?:(?:TCP|UDP|Connection|read |write ).*(?:timed out|reset by peer|ECONNRESET)|Inactivity timeout)',
        'Connection timed out or was reset',
        'Contacting server',
        TRANSPORT,
    ),
    (
        r'^(?:Cannot (?:load|pre-load|read|open).*(?:key|certificate|CA)|Error opening private key|OpenSSL:.*(?:PEM|bad decrypt))',
        'Could not load a certificate or key',
        '',
        OPTIONS,
    ),
    (
        r'^(?:ERROR: Cannot (?:ioctl|open TUN/TAP)|Cannot open TUN/TAP)',
        'Could not open the tunnel device',
        'Setting up tunnel',
        OPTIONS,
    ),
    (
        r'^(?:Linux route add command failed|ERROR: Linux route|ERROR:.*external program exited|net_route_v4_add:.*failed)',
        'Could not configure tunnel routes or hooks',
        'Installing routes',
        ROUTES,
    ),
    (r'^Options error:.*\[PUSH-OPTIONS\]', 'A server-pushed option was rejected', '', ''),
    (
        r'^(?:Options error:|Unrecognized option or missing or extra parameter)',
        'Invalid OpenVPN configuration option',
        '',
        OPTIONS,
    ),
    (r'^ERROR: Failed to apply push options', 'Could not apply server-pushed options', '', OPTIONS),
    (r'^(?:Exiting due to fatal error|Fatal error)', 'OpenVPN exited with a fatal error', '', OPTIONS),
    (r'^OpenVPN [0-9]+\.[0-9]+', 'OpenVPN process started', 'Starting OpenVPN', ''),
    (
        r'^(?:TCP/UDP: Preserving recently used remote address|(?:UDP[v46]*|TCP[v46]*_CLIENT) link remote|Attempting to establish TCP connection)',
        'Contacting the remote endpoint',
        'Contacting server',
        '',
    ),
    (r'^TCP connection established', 'TCP connection established', 'TLS negotiation', ''),
    (r'^TLS: Initial packet from', 'Initial TLS packet received', 'TLS negotiation', ''),
    (r'^VERIFY OK: depth=0', 'Peer certificate verified', 'TLS negotiation', ''),
    (r'^Control Channel: TLS', 'TLS control channel established', 'Authenticating with server', ''),
    (
        r'^(?:\[[^\]\r\n]{0,256}\] )?Peer Connection Initiated',
        'Peer connection initiated',
        'Negotiating tunnel settings',
        '',
    ),
    (
        r'^PUSH: Received control message:\s*[\'"]?PUSH_REPLY',
        'Server configuration received',
        'Negotiating tunnel settings',
        '',
    ),
    (r'^(?:TUN/TAP device .* opened|net_iface_up:)', 'Tunnel interface opened', 'Setting up tunnel', ''),
    (r'^Initialization Sequence Completed', 'Initialization sequence completed', 'Tunnel initialized', ''),
    (
        r'^(?:SIGUSR1|SIGHUP).*process restarting|^Restart pause,',
        'Restarting the connection',
        'Reconnecting',
        '',
    ),
    (
        r'^SIGTERM.*process exiting|^Closing TUN/TAP interface',
        'Closing the connection',
        'Disconnecting',
        '',
    ),
]
EVENT_RULES = [(re.compile(pattern, re.I), msg, stage, hint) for pattern, msg, stage, hint in DEFINITIONS]
GENERIC_ERRORS = {
    'OpenVPN exited with a fatal error',
    'OpenVPN reported an error',
    'Could not apply server-pushed options',
    'TLS handshake failed',
}
STAMP = r'(?P<stamp>[A-Za-z]{3}\s+[A-Za-z]{3}\s+\d{1,2}\s+\d\d:\d\d:\d\d\s+\d{4})'
CIPHERS = re.compile(
    r"server(?:'s)? cipher\s*\(\s*['\"](AES-(?:128|192|256)-(?:CBC|GCM)|CHACHA20-POLY1305|BF-CBC)['\"]\s*\)",
    re.I,
)


def router_time(value, fmt):
    try:
        return int(time.mktime(time.strptime(value, fmt)))
    except (ValueError, OverflowError):
        return None


def endpoint_detail(message):
    address = re.search(r'\[AF_INET6?\](\[?[0-9a-fA-F:.]+\]?):(\d{1,5})\b', message)
    if address:
        try:
            ip = ipaddress.ip_address(address[1].strip('[]'))
        except ValueError:
            return ''
        port = int(address[2])
        if 0 < port < 65536:
            return '[%s]:%d' % (ip, port) if ip.version == 6 else '%s:%d' % (ip, port)
    return ''


def openvpn_history(instance, lines, since=None):
    prefix = STAMP + r'\s+[\w-]+\.(?P<level>\w+)\s+'
    tag = re.escape(instance)
    daemon = re.compile(prefix + r'openvpn\(' + tag + r'\)(?:\[\d+\])?:\s*(?P<body>.*)$')
    supervisor = re.compile(
        prefix + r'procd(?:\[\d+\])?:\s*Instance openvpn::' + tag + r'\s+.*\bcrash loop\b', re.I
    )
    events = deque(maxlen=MAX_EVENTS)
    issue = None
    attempt_issue = None
    stage = ''
    for line in lines:
        match = daemon.fullmatch(line)
        if match:
            body = match['body']
            event = next(
                ((msg, phase, hint) for pattern, msg, phase, hint in EVENT_RULES if pattern.search(body)),
                None,
            )
            if not event:
                if match['level'] not in ('emerg', 'alert', 'crit', 'err', 'error') and not body.startswith(
                    ('ERROR:', 'TLS Error:', 'FATAL:')
                ):
                    continue
                event = (
                    'OpenVPN reported an error',
                    '',
                    'See the instance log command for the original message.',
                )
        else:
            match = supervisor.match(line)
            if not match:
                continue
            body = ''
            event = ('The OpenVPN process is in a restart loop', 'Reconnecting', OPTIONS)
        at = router_time(match['stamp'], '%a %b %d %H:%M:%S %Y')
        if since is not None and (at is None or at < since):
            continue
        message, phase, hint = event
        detail = ''
        if message == 'No shared data cipher':
            cipher = CIPHERS.search(body)
            if cipher:
                detail = cipher[1].upper()
        elif message in (
            'Contacting the remote endpoint',
            'Initial TLS packet received',
            'TCP connection established',
            'Peer connection initiated',
        ):
            detail = endpoint_detail(body)
        level = (
            'error' if hint else 'warning' if message == 'A server-pushed option was rejected' else 'info'
        )
        item = {'time': at, 'message': message, 'detail': detail, 'level': level}
        events.append(item)
        if phase:
            stage = phase
        if message in ('OpenVPN process started', 'Restarting the connection'):
            attempt_issue = None
        if message == 'Initialization sequence completed':
            issue = attempt_issue = None
        if hint and (not attempt_issue or message not in GENERIC_ERRORS):
            issue = attempt_issue = dict(item, hint=hint)
    return list(events), stage, issue


def instance_log(instance):
    try:
        result = subprocess.run(
            ['logread', '-l', '2048', '-e', instance],
            capture_output=True,
            encoding='utf-8',
            errors='replace',
            timeout=4,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout.splitlines() if result.returncode == 0 else None


def route_details(key, dev, present, main=None):
    routes = main
    if routes is None:
        routes = (
            command('ip', '-4', 'route', 'show', 'dev', dev, check=False).stdout.strip() if present else ''
        )
    try:
        slots = (
            (policyroute.slot_for(key, None),)
            if clientids.managed(key)
            else (policyroute.PRIMARY, policyroute.SECONDARY)
        )
        for slot in slots:
            owner = policyroute.owner(slot)
            if owner and owner['protocol'] == key:
                extra = (
                    command(
                        'ip', '-4', 'route', 'show', 'table', str(slot.table), 'dev', dev, check=False
                    ).stdout.strip()
                    if present
                    else ''
                )
                return {
                    'routes': routes[:4096],
                    'table': slot.table,
                    'table_routes': extra[:4096],
                    'installed': owner['active'],
                }
    except FileNotFoundError:
        pass  # A saved, stopped client has no session slot.
    return {'routes': routes[:4096], 'table': None, 'table_routes': '', 'installed': False}


def openvpn(key):
    profile = ovpnclients.record(clientids.database(), key, include_material=False)
    if not profile:
        raise Problem('Unknown OpenVPN client.')
    instance = ovpnsession.instance(key)
    try:
        task = ovpnsession.instances().get(instance)
        process = (
            'Running'
            if task and task.get('running')
            else 'Registered, waiting for process' if task is not None else 'Stopped'
        )
    except (Problem, ValueError):
        task = None
        process = 'Unavailable'
    obs = ovpnclients.runtime_status(key, task)
    dev = policyroute.device_for(key)
    snapshot = policyroute.client_session(key)
    if key == clientids.NATIVE and not snapshot.exists():
        snapshot = policyroute.RUN / 'openvpn.json'
    try:
        since = int(snapshot.stat().st_mtime) if obs['active'] else None
    except FileNotFoundError:
        since = None
    lines = instance_log(instance)
    events, stage, issue = openvpn_history(instance, lines or [], since)
    if obs['error']:
        stage = 'Installing routes'
        issue = {'time': None, 'message': obs['error'][:512], 'detail': '', 'hint': ROUTES}
    elif process == 'Unavailable':
        stage = 'Service status unavailable'
    elif not obs['active']:
        stage = 'Disconnected'
    elif obs['state'] == 'active' and stage not in ('Reconnecting', 'Disconnecting') and not issue:
        stage = 'Tunnel active'
    elif not stage:
        stage = (
            'Waiting for a tunnel address'
            if task and task.get('running')
            else 'Waiting for the OpenVPN process'
        )
    pid = task.get('pid') if task and task.get('running') else None
    return dict(
        name=profile['name'],
        protocol='OpenVPN',
        server=profile['server'],
        port=profile['port'],
        transport=profile['proto'],
        stage=stage,
        issue=issue,
        process=process,
        pid=pid if type(pid) is int else None,
        device=dev,
        addresses=obs['addresses'][:2048],
        events=events,
        log_available=lines is not None,
        instance=instance,
        **route_details(key, dev, bool(obs['addresses']))
    )


def l2tp_hint(message):
    if message.startswith('Could not resolve'):
        return DNS
    if 'IPsec negotiation failed' in message:
        return 'Check the server, remote IKE identity, pre-shared key and UDP ports 500 and 4500.'
    if 'PPP disconnected or timed out' in message:
        return 'Check the PPP username, password and L2TP service on the server.'
    if 'association was lost' in message or 'association was not installed' in message:
        return 'Check the IPsec peer and transport association.'
    if message.lower().startswith('cleanup incomplete'):
        return 'Inspect the phase and recent events before retrying Stop.'
    if re.search(r'fail|conflict|could not|unavailable|already in use|exited|overlap', message, re.I):
        return 'Check the reported phase, the server settings and the VPN firewall zone.'
    return ''


def l2tp_details(key):
    profile = l2tpprofiles.load().get(key)
    if not profile:
        raise Problem('Unknown L2TP client.')
    client = l2tp.Client(key)
    status = client.status(profile, include_routing=False)
    events = []
    issue = None
    for line in status['events'].splitlines()[-MAX_EVENTS:]:
        stamp, sep, message = line.partition('  ')
        if not sep:
            continue
        at = router_time(stamp, '%Y-%m-%d %H:%M:%S')
        hint = l2tp_hint(message)
        item = {'time': at, 'message': message[:512], 'detail': '', 'level': 'error' if hint else 'info'}
        events.append(item)
        if hint:
            issue = dict(item, hint=hint)
        elif message.startswith(
            ('Starting IPsec', 'PPP connected', 'PPP address and split routes installed')
        ):
            issue = None
    phase = status['phase']
    hint = l2tp_hint(phase)
    if hint and (not issue or issue['message'] != phase):
        issue = {'time': None, 'message': phase, 'detail': '', 'hint': hint}
    return dict(
        name=profile['name'],
        protocol='L2TP/IPsec',
        server=profile['server'],
        port=1701,
        transport='udp',
        stage=phase,
        issue=issue,
        ipsec=status['ipsec'],
        device=client.device,
        addresses=status['addresses'][:2048],
        events=events,
        log_available=True,
        **route_details(key, client.device, status['tunnel_present'], status['routes'])
    )


def proxy_hint(message):
    if message.startswith('Could not resolve'):
        return DNS
    if message.startswith('Install '):
        return 'Install the required proxy core package via opkg and retry.'
    if re.search(r'tls|cert|x509|handshake', message, re.I):
        return CERT
    if re.search(r'exited|stopped unexpectedly|timed out|config|json', message, re.I):
        return 'Review the server, port, protocol settings, and router system log.'
    if re.search(r'fail|conflict|could not|unavailable|already in use|overlap', message, re.I):
        return 'Check the reported phase, server settings, and VPN firewall zone.'
    return ''


def proxy_details(key):
    profile = proxyprofiles.load().get(key)
    if not profile:
        raise Problem('Unknown proxy client.')
    client = proxy.Client(key)
    status = client.status(profile, include_routing=False)
    events = []
    issue = None
    for line in status['events'].splitlines()[-MAX_EVENTS:]:
        stamp, sep, message = line.partition('  ')
        if not sep:
            continue
        at = router_time(stamp, '%Y-%m-%d %H:%M:%S')
        hint = proxy_hint(message)
        item = {'time': at, 'message': message[:512], 'detail': '', 'level': 'error' if hint else 'info'}
        events.append(item)
        if hint:
            issue = dict(item, hint=hint)
        elif message.startswith(('Starting ', 'Resolving ', 'Tunnel active')):
            issue = None
    phase = status['phase']
    hint = proxy_hint(phase)
    if hint and (not issue or issue['message'] != phase):
        issue = {'time': None, 'message': phase, 'detail': '', 'hint': hint}
    proto = profile.get('protocol', '')
    return dict(
        name=profile['name'],
        protocol=proxyprofiles.PROTOCOL_LABELS.get(proto, proto),
        server=profile.get('server', ''),
        port=profile.get('port', 0),
        transport=profile.get('transport', proto),
        stage=phase,
        issue=issue,
        device=client.device,
        addresses=status['addresses'][:2048],
        events=events,
        log_available=True,
        **route_details(key, client.device, status['tunnel_present'], status['routes'])
    )


def collect(key):
    if key == clientids.NATIVE or clientids.named(key):
        return openvpn(key)
    if l2tpprofiles.valid_id(key):
        return l2tp_details(key)
    if clientids.named_proxy(key):
        return proxy_details(key)
    raise Problem('Unknown VPN client.')


def main():
    try:
        data = sys.stdin.buffer.read(1025)
        if len(data) > 1024:
            raise Problem('Invalid diagnostic request.')
        req = json.loads(data)
        # rpcd may attach authentication context. Only the profile ID selects data.
        if not isinstance(req, dict) or 'id' not in req:
            raise Problem('Supply a VPN client ID.')
        result = dict(collect(req['id']), ok=True)
    except (Problem, OSError, ValueError, TypeError, KeyError) as exc:
        result = {
            'ok': False,
            'error': str(exc) if isinstance(exc, Problem) else 'Could not read connection details.',
        }
    print(json.dumps(result))


if __name__ == '__main__':
    main()
