"""Parse portable client configuration and generate a managed native OpenVPN profile."""

import base64
import ipaddress
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

from router import Problem

LIMIT = 128 * 1024
MATERIAL = {
    'ca',
    'cert',
    'key',
    'extra-certs',
    'tls-auth',
    'tls-crypt',
    'tls-crypt-v2',
    'auth-user-pass',
    'askpass',
}
TLS = ('tls-auth', 'tls-crypt', 'tls-crypt-v2')
PROTOS = {
    'udp': 'udp',
    'udp4': 'udp4',
    'udp6': 'udp6',
    'tcp': 'tcp-client',
    'tcp-client': 'tcp-client',
    'tcp4': 'tcp4-client',
    'tcp4-client': 'tcp4-client',
    'tcp6': 'tcp6-client',
    'tcp6-client': 'tcp6-client',
}
FLAGS = set(
    'nobind persist-key persist-tun auth-nocache remote-random remote-random-hostname '
    'float mute-replay-warnings passtos fast-io disable-dco tls-exit push-peer-info'.split()
)
OPTIONS = {
    'cipher': (1, 1),
    'data-ciphers': (1, 1),
    'data-ciphers-fallback': (1, 1),
    'auth': (1, 1),
    'remote-cert-tls': (1, 1),
    'verify-x509-name': (1, 2),
    'peer-fingerprint': (1, 1),
    'tls-version-min': (1, 2),
    'tls-version-max': (1, 1),
    'tls-cipher': (1, 1),
    'tls-ciphersuites': (1, 1),
    'tls-cert-profile': (1, 1),
    'tls-groups': (1, 1),
    'remote-cert-eku': (1, 1),
    'remote-cert-ku': (1, 16),
    'ns-cert-type': (1, 1),
    'route-gateway': (1, 1),
    'resolv-retry': (1, 1),
    'connect-retry': (1, 2),
    'connect-retry-max': (1, 1),
    'connect-timeout': (1, 1),
    'server-poll-timeout': (1, 1),
    'explicit-exit-notify': (0, 1),
    'tun-mtu': (1, 1),
    'mssfix': (0, 3),
    'fragment': (1, 2),
    'keepalive': (2, 2),
    'ping': (1, 1),
    'ping-restart': (1, 1),
    'ping-exit': (1, 1),
    'reneg-sec': (1, 2),
    'hand-window': (1, 1),
    'tran-window': (1, 1),
    'verb': (1, 1),
    'mute': (1, 1),
    'sndbuf': (1, 1),
    'rcvbuf': (1, 1),
    'topology': (1, 1),
    'allow-compression': (1, 1),
    'compress': (0, 1),
    'replay-window': (1, 2),
    'auth-retry': (1, 1),
}
ALL_OPTIONS = {**{k: (0, 0) for k in FLAGS}, **OPTIONS}
DEFAULT_EXTRA = 'nobind\npersist-key\npersist-tun\nauth-nocache\nremote-cert-tls server\nverb 3'


def plain(value, label, limit, empty=False):
    if (
        not isinstance(value, str)
        or len(value) > limit
        or (not empty and not value.strip())
        or any(ord(c) < 32 or ord(c) == 127 for c in value)
    ):
        raise Problem('Enter a valid ' + label + '.')
    return value


def host(value):
    value = plain(value, 'server address or hostname', 253)
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        if not all(
            re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', l)
            for l in value.rstrip('.').split('.')
        ):
            raise Problem('Enter a valid server address or hostname.') from None
        return value


def port(value):
    if not re.fullmatch(r'[0-9]{1,5}', str(value)) or not 1 <= int(value) <= 65535:
        raise Problem('Enter a port from 1 to 65535.')
    return int(value)


def proto(value):
    if value not in PROTOS:
        raise Problem('Choose a UDP or TCP client protocol.')
    return PROTOS[value]


def tokens(line):
    lex = shlex.shlex(line, posix=True)
    lex.whitespace_split = True
    lex.commenters = '#;'
    try:
        args = list(lex)
    except ValueError:
        raise Problem('A configuration line has incomplete quoting.') from None
    if args:
        args[0] = args[0].removeprefix('--')
    return args


def quote(value):
    value = plain(str(value), 'option', 1024)
    return (
        value
        if re.fullmatch(r'[a-zA-Z0-9._:/@+?=-]+', value)
        else '"' + value.replace('\\', '\\\\').replace('"', '\\"') + '"'
    )


def extra_line(args):
    key, *values = args
    bounds = ALL_OPTIONS.get(key)
    if bounds is None or not bounds[0] <= len(values) <= bounds[1]:
        name = key if re.fullmatch(r'[a-zA-Z][\w-]{0,40}', key) else 'unknown'
        raise Problem('Unsupported OpenVPN option or arguments: ' + name)
    if key == 'route-gateway' and values[0] != 'dhcp':
        try:
            ipaddress.IPv4Address(values[0])
        except ValueError:
            raise Problem('Enter an IPv4 tunnel gateway or dhcp.') from None
    # Some levels print authentication material or detailed packet data.
    if key == 'verb' and (not values[0].isdigit() or not 0 <= int(values[0]) <= 4):
        raise Problem('Use OpenVPN log verbosity 0 through 4.')
    return ' '.join(quote(v) for v in args)


def extra(value):
    if not isinstance(value, str) or len(value) > 16384:
        raise Problem('Additional configuration is too large.')
    return '\n'.join(extra_line(args) for line in value.splitlines() if (args := tokens(line)))


def defaults(name=''):
    return dict(
        name=name,
        enabled=True,
        server='',
        port=1194,
        proto='udp',
        device='tun',
        lzo='off',
        allow_server=False,
        auth='none',
        proxy='none',
        proxy_host='',
        proxy_port=8080,
        tls='none',
        direction='',
        extra=DEFAULT_EXTRA,
        remotes=[],
        routes=[],
        material={},
    )


def endpoint(args, default_port, default_proto):
    if not 1 <= len(args) <= 3:
        raise Problem('A remote line needs a host and optional port and protocol.')
    return [
        host(args[0]),
        port(args[1] if len(args) > 1 else default_port),
        proto(args[2] if len(args) > 2 else default_proto),
    ]


def parse(content, name='', native=False):
    if not isinstance(content, str) or len(content.encode()) > LIMIT or '\0' in content:
        raise Problem('Choose a text OpenVPN profile of 128 KiB or less.')
    p = defaults(name)
    p['extra'] = ''
    opts = []
    remotes = []
    refs = {}
    notes = []
    block = None
    body = []
    seen = set()
    for n, line in enumerate(content.lstrip('\ufeff').splitlines(), 1):
        stripped = line.strip()
        if block:
            if stripped == '</' + block + '>':
                p['material'][block] = '\n'.join(body).strip() + '\n'
                body = []
                block = None
            else:
                body.append(line)
            continue
        if stripped.startswith('<'):
            match = re.fullmatch(r'<([a-z-]+)>', stripped)
            if not match or match[1] not in MATERIAL or match[1] in seen:
                raise Problem('Unsupported or duplicate inline block on line %d.' % n)
            block = match[1]
            seen.add(block)
            continue
        args = tokens(line)
        if not args:
            continue
        key, *v = args
        try:
            if key in MATERIAL:
                if len(v) > 1 + (key == 'tls-auth') or (not v and key not in ('auth-user-pass', 'askpass')):
                    raise Problem('Invalid credential directive.')
                refs[key] = v[0] if v else ''
                if key == 'tls-auth' and len(v) == 2:
                    p['direction'] = v[1]
            elif key == 'remote':
                remotes.append(v)
            elif key in ('proto', 'port', 'rport', 'dev', 'dev-type', 'key-direction') and len(v) == 1:
                if key == 'proto':
                    p['proto'] = proto(v[0])
                elif key in ('port', 'rport'):
                    p['port'] = port(v[0])
                elif key == 'key-direction':
                    p['direction'] = v[0]
                elif key == 'dev-type' or v[0].startswith(('tun', 'tap')):
                    p['device'] = 'tap' if v[0].startswith('tap') else 'tun'
                elif not native and not re.fullmatch(r'[A-Za-z0-9_-]{1,15}', v[0]):
                    raise Problem('Invalid tunnel device.')
            elif key == 'comp-lzo' and len(v) <= 1:
                p['lzo'] = v[0] if v else 'adaptive'
            elif key in ('http-proxy', 'socks-proxy') and 1 <= len(v) <= 2:
                p.update(
                    proxy=key.split('-')[0],
                    proxy_host=host(v[0]),
                    proxy_port=port(v[1]) if len(v) > 1 else (1080 if key == 'socks-proxy' else 8080),
                )
            elif key == 'route' and v:
                if len(v) > 4:
                    raise Problem('Invalid static route.')
                try:
                    net = ipaddress.IPv4Network(v[0] if len(v) == 1 else v[0] + '/' + v[1], strict=False)
                except ValueError:
                    net = None
                if net and net.prefixlen and (len(v) < 3 or v[2] == 'vpn_gateway'):
                    p['routes'].append(str(net))
                else:
                    notes.append('A default, symbolic or non-VPN route was left out.')
            elif key in ('route-nopull', 'client', 'tls-client', 'pull') and not v:
                pass
            elif key in (
                'redirect-gateway',
                'redirect-private',
                'route-ipv6',
                'dhcp-option',
                'block-outside-dns',
                'register-dns',
                'route-method',
                'route-delay',
                'route-metric',
                'route-ipv6-gateway',
            ):
                notes.append('Routing and DNS are controlled by the router.')
            elif (
                key == 'pull-filter'
                and v
                and v[0] in ('ignore', 'reject')
                and len(v) == 2
                and v[1].startswith(('route', 'redirect', 'dhcp-option', 'block-outside-dns'))
            ):
                notes.append('Routing and DNS are controlled by the router.')
            elif key == 'setenv' and v in (
                ['opt', 'block-outside-dns'],
                ['CLIENT_CERT', '0'],
                ['CLIENT_CERT', '1'],
            ):
                pass
            elif native and (
                (
                    key == 'config'
                    and v
                    in (['/var/run/smart-vpn-routing/openvpn-routes.conf'],
                        ['/etc/softether-routes.conf'], ['/etc/softether-control/routes.conf'])
                )
                or (key == 'tls-verify' and v == ['tls-verify.sh'])
                or (key == 'script-security' and v == ['2'])
            ):
                pass
            elif key == 'ignore-unknown-option' and all(
                x in ('block-outside-dns', 'register-dns') for x in v
            ):
                pass
            else:
                opts.append(extra_line(args))
        except Problem as exc:
            raise Problem('Line %d. %s' % (n, exc)) from None
    if block:
        raise Problem('An inline credential block is incomplete.')
    if not remotes:
        raise Problem('The file must contain a remote server.')
    endpoints = [endpoint(v, p['port'], p['proto']) for v in remotes]
    p['server'], p['port'], p['proto'] = endpoints[0]
    p['remotes'] = endpoints[1:]
    p['routes'] = list(dict.fromkeys(p['routes']))
    p['extra'] = '\n'.join(opts)
    keys = set(p['material']) | set(refs)
    p['auth'] = 'password' if 'auth-user-pass' in keys else 'none'
    tls = [k for k in TLS if k in keys]
    if len(tls) > 1:
        raise Problem('Choose one TLS control-channel key mode.')
    p['tls'] = tls[0] if tls else 'none'
    return p, refs, list(dict.fromkeys(notes))


def openssl(args, data):
    try:
        res = subprocess.run(
            ['openssl', *args], input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Problem('Could not validate the OpenVPN credentials.') from e
    if res.returncode:
        raise Problem('The certificate, private key or key passphrase is invalid.')
    return res.stdout


def certificates(value):
    marker = re.compile(r'-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END CERTIFICATE-----')
    parts = marker.findall(value)
    if not parts or marker.sub('', value).strip():
        raise Problem('Enter a complete PEM certificate or certificate chain.')
    for body in parts:
        try:
            der = base64.b64decode(''.join(body.split()), validate=True)
        except ValueError:
            raise Problem('Invalid certificate encoding.') from None
        if openssl(['x509', '-inform', 'DER', '-outform', 'DER'], der) != der:
            raise Problem('Invalid certificate data.')


def validate(p):
    plain(p['name'], 'client name', 64)
    p['server'] = host(p['server'])
    p['port'] = port(p['port'])
    p['proto'] = proto(p['proto'])
    for k, allowed in [
        ('device', ('tun', 'tap')),
        ('lzo', ('off', 'yes', 'no', 'adaptive')),
        ('auth', ('none', 'password')),
        ('proxy', ('none', 'http', 'socks')),
        ('tls', ('none', *TLS)),
        ('direction', ('', '0', '1')),
    ]:
        if p.get(k) not in allowed:
            raise Problem('Invalid ' + k + ' setting.')
    if any(type(p[k]) is not bool for k in ('enabled', 'allow_server')):
        raise Problem('Invalid client switch.')
    if p['proxy'] != 'none':
        p['proxy_host'] = host(p['proxy_host'])
        p['proxy_port'] = port(p['proxy_port'])
        if p['proxy'] == 'http' and any(
            e.startswith('udp')
            for e in [p['proto'], *[r[2] for r in p['remotes'] if isinstance(r, list) and len(r) == 3]]
        ):
            raise Problem('An HTTP proxy requires a TCP OpenVPN connection.')
    if (
        not isinstance(p['remotes'], list)
        or len(p['remotes']) > 64
        or any(not isinstance(r, list) for r in p['remotes'])
    ):
        raise Problem('Invalid additional servers.')
    p['remotes'] = [endpoint(r, p['port'], p['proto']) for r in p['remotes']]
    p['extra'] = extra(p['extra'])
    m = p['material']
    for k, v in m.items():
        if k not in MATERIAL or not isinstance(v, str) or len(v.encode()) > 65536 or '\0' in v:
            raise Problem('Invalid credential material.')
    if not m.get('ca') and not any(
        line.startswith('peer-fingerprint ') for line in p['extra'].splitlines()
    ):
        raise Problem('Supply a trusted CA certificate or peer fingerprint.')
    for k in ('ca', 'cert', 'extra-certs'):
        if m.get(k):
            certificates(m[k])
    if bool(m.get('cert')) != bool(m.get('key')):
        raise Problem('Supply both the client certificate and its private key.')
    if m.get('key'):
        with tempfile.NamedTemporaryFile(mode='w') as f:
            f.write(m['key'])
            f.flush()
            pub = openssl(
                ['pkey', '-in', f.name, '-passin', 'stdin', '-pubout'],
                (m.get('askpass', '').strip('\n') + '\n').encode(),
            )
        if pub.strip() != openssl(['x509', '-pubkey', '-noout'], m['cert'].encode()).strip():
            raise Problem('The client certificate and private key do not match.')
    if p['auth'] == 'password':
        account = m.get('auth-user-pass', '').splitlines()
        if len(account) != 2 or any(not plain(i, 'account credential', 512) for i in account):
            raise Problem('Enter the VPN username and password.')
    else:
        m.pop('auth-user-pass', None)
    for k in TLS:
        if k != p['tls']:
            m.pop(k, None)
            continue
        label = 'OpenVPN tls-crypt-v2 client key' if k == 'tls-crypt-v2' else 'OpenVPN Static key V1'
        value = '\n'.join(
            l.strip() for l in m.get(k, '').splitlines() if not l.strip().startswith('#')
        ).strip()
        match = re.fullmatch(
            '-----BEGIN ' + label + r'-----\s*([A-Za-z0-9+/=\s]+)\s*-----END ' + label + '-----', value
        )
        if not match:
            raise Problem('Supply the ' + k + ' key.')
        body = ''.join(match[1].split())
        if (k != 'tls-crypt-v2' and not re.fullmatch(r'[A-Fa-f0-9]{512}', body)) or (
            k == 'tls-crypt-v2' and len(body) < 64
        ):
            raise Problem('Invalid ' + k + ' key material.')
    return p


def public(p):
    result = {k: v for k, v in p.items() if k != 'material'}
    result['present'] = sorted(k for k, v in p['material'].items() if v)
    for k in ('ca', 'cert', 'extra-certs'):
        result[k] = p['material'].get(k, '')
    return result


def generate(p, device, mark):
    lines = ['client', 'dev ' + device, 'dev-type ' + p['device'], 'proto ' + p['proto']]
    for server, n, transport in [[p['server'], p['port'], p['proto']], *p['remotes']]:
        lines.append('remote ' + ' '.join([server, str(n), transport]))
    if p['device'] == 'tap':
        # Accept the L2 gateway, while all route installation stays with the classifier.
        lines.extend(
            [
                'route-noexec',
                'pull-filter accept route-gateway',
                'pull-filter ignore route',
                'pull-filter ignore redirect',
                'pull-filter ignore dhcp-option',
                'pull-filter ignore block-outside-dns',
            ]
        )
    else:
        lines.append('route-nopull')
    lines.append('mark ' + str(mark))
    if p['lzo'] != 'off':
        lines.append('comp-lzo ' + p['lzo'])
    if p['proxy'] != 'none':
        lines.append('%s-proxy %s %s' % (p['proxy'], p['proxy_host'], p['proxy_port']))
    for k in sorted(p['material']):
        lines.append(k + ' ' + k + (' ' + p['direction'] if k == 'tls-auth' and p['direction'] else ''))
    if p['extra']:
        lines.append(p['extra'])
    return '\n'.join(lines) + '\n'
