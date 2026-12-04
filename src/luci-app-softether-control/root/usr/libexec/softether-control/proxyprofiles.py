"""Protected storage and validation for PassWall2-compatible proxy/tunnel client profiles."""

import ipaddress
import json
import os
from pathlib import Path
import re

import clientids
from router import Problem, atomic

DATABASE = Path('/etc/softether-control/proxy-profiles.json')
FORMAT = 'proxy-clients-v1'
DEFAULT_TARGET = 'proxy'

PROTOCOLS = (
    'vless',
    'vmess',
    'trojan',
    'shadowsocks',
    'shadowsocksr',
    'hysteria',
    'hysteria2',
    'tuic',
    'wireguard',
    'socks5',
    'http',
    'sing-box',
    'xray',
)

PROTOCOL_LABELS = {
    'vless': 'VLESS',
    'vmess': 'VMess',
    'trojan': 'Trojan',
    'shadowsocks': 'Shadowsocks',
    'shadowsocksr': 'ShadowsocksR',
    'hysteria': 'Hysteria',
    'hysteria2': 'Hysteria2',
    'tuic': 'TUIC',
    'wireguard': 'WireGuard',
    'socks5': 'Socks5',
    'http': 'HTTP',
    'sing-box': 'sing-box',
    'xray': 'Xray',
}

PROTOCOL_CORES = {
    'vless': ('auto', 'sing-box', 'xray'),
    'vmess': ('auto', 'sing-box', 'xray'),
    'trojan': ('auto', 'sing-box', 'xray'),
    'shadowsocks': ('auto', 'sing-box', 'xray', 'ss-rust'),
    'shadowsocksr': ('auto', 'ssr'),
    'hysteria': ('auto', 'sing-box'),
    'hysteria2': ('auto', 'sing-box', 'xray'),
    'tuic': ('auto', 'sing-box'),
    'wireguard': ('auto', 'sing-box', 'xray'),
    'socks5': ('auto', 'sing-box', 'xray'),
    'http': ('auto', 'sing-box', 'xray'),
    'sing-box': ('sing-box',),
    'xray': ('xray',),
}

SECRETS = (
    'password',
    'uuid',
    'private_key',
    'pre_shared_key',
    'auth_password',
    'obfs_password',
    'shadowtls_password',
    'custom_outbound',
)

SS_METHODS = (
    'none',
    'plain',
    'aes-128-gcm',
    'aes-256-gcm',
    'chacha20-ietf-poly1305',
    'xchacha20-ietf-poly1305',
    '2022-blake3-aes-128-gcm',
    '2022-blake3-aes-256-gcm',
    '2022-blake3-chacha8-poly1305',
    '2022-blake3-chacha20-poly1305',
    'aes-128-cfb',
    'aes-192-cfb',
    'aes-256-cfb',
    'aes-128-ctr',
    'aes-192-ctr',
    'aes-256-ctr',
    'rc4-md5',
)

SSR_METHODS = (
    'none',
    'table',
    'rc2-cfb',
    'rc4',
    'rc4-md5',
    'rc4-md5-6',
    'aes-128-cfb',
    'aes-192-cfb',
    'aes-256-cfb',
    'aes-128-ctr',
    'aes-192-ctr',
    'aes-256-ctr',
    'bf-cfb',
    'camellia-128-cfb',
    'camellia-192-cfb',
    'camellia-256-cfb',
    'cast5-cfb',
    'des-cfb',
    'idea-cfb',
    'seed-cfb',
    'salsa20',
    'chacha20',
    'chacha20-ietf',
)

SSR_PROTOCOLS = (
    'origin',
    'verify_simple',
    'verify_deflate',
    'verify_sha1',
    'auth_simple',
    'auth_sha1',
    'auth_sha1_v2',
    'auth_sha1_v4',
    'auth_aes128_md5',
    'auth_aes128_sha1',
    'auth_chain_a',
    'auth_chain_b',
    'auth_chain_c',
    'auth_chain_d',
    'auth_chain_e',
    'auth_chain_f',
)

SSR_OBFS = (
    'plain',
    'http_simple',
    'http_post',
    'random_head',
    'tls_simple',
    'tls1.0_session_auth',
    'tls1.2_ticket_auth',
)

VMESS_SECURITIES = ('auto', 'aes-128-gcm', 'chacha20-poly1305', 'none', 'zero')
TRANSPORTS = ('tcp', 'ws', 'http', 'grpc', 'httpupgrade', 'xhttp', 'mkcp', 'quic')
TUIC_CONGESTION = ('cubic', 'bbr', 'new_reno')
TUIC_UDP_MODE = ('native', 'quic')
HY2_OBFS = ('', 'salamander', 'gecko')
HY_AUTH_TYPES = ('string', 'base64')
SHADOWTLS_VERSIONS = ('1', '2', '3')
UUID_RE = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')
DEFAULT_PORTS = {
    'vless': 443,
    'vmess': 443,
    'trojan': 443,
    'shadowsocks': 8388,
    'shadowsocksr': 8388,
    'hysteria': 443,
    'hysteria2': 443,
    'tuic': 443,
    'wireguard': 51820,
    'socks5': 1080,
    'http': 8080,
    'sing-box': 443,
    'xray': 443,
}


def defaults(protocol='vless'):
    if protocol not in PROTOCOLS:
        protocol = 'vless'
    return {
        'name': '',
        'enabled': True,
        'protocol': protocol,
        'core': 'auto' if 'auto' in PROTOCOL_CORES[protocol] else PROTOCOL_CORES[protocol][0],
        'server': '',
        'port': DEFAULT_PORTS.get(protocol, 443),
        'zone': 'auto',
        'mtu': 1420,
        'username': '',
        'password': '',
        'uuid': '',
        'ss_method': 'aes-256-gcm',
        'uot': False,
        'plugin': '',
        'plugin_opts': '',
        'shadowtls': False,
        'shadowtls_version': '3',
        'shadowtls_sni': '',
        'shadowtls_password': '',
        'shadowtls_fp': '',
        'ssr_method': 'aes-256-cfb',
        'ssr_protocol': 'origin',
        'ssr_protocol_param': '',
        'ssr_obfs': 'plain',
        'ssr_obfs_param': '',
        'security': 'auto',
        'alter_id': 0,
        'flow': '',
        'encryption': 'none',
        'transport': 'tcp',
        'ws_host': '',
        'ws_path': '/',
        'http_host': '',
        'http_path': '/',
        'grpc_service': '',
        'grpc_multi': False,
        'xhttp_mode': 'auto',
        'mkcp_header': 'none',
        'mkcp_seed': '',
        'tcp_guise': 'none',
        'tcp_http_host': '',
        'tcp_http_path': '/',
        'user_agent': '',
        'tls': protocol in ('hysteria', 'hysteria2', 'tuic', 'trojan'),
        'sni': '',
        'alpn': '',
        'insecure': False,
        'disable_sni': False,
        'pin_sha256': '',
        'utls_fp': '',
        'reality': False,
        'reality_pbk': '',
        'reality_sid': '',
        'reality_spx': '',
        'ech_config': '',
        'auth_type': 'string',
        'auth_password': '',
        'up_mbps': 0,
        'down_mbps': 0,
        'obfs_type': '',
        'obfs_password': '',
        'hop_ports': '',
        'hop_interval': '30',
        'congestion': 'cubic',
        'udp_relay_mode': 'native',
        'zero_rtt': False,
        'heartbeat': 3,
        'private_key': '',
        'public_key': '',
        'pre_shared_key': '',
        'local_address': '',
        'reserved': '',
        'keepalive': 25,
        'custom_outbound': '',
    }


def valid_id(key):
    return clientids.named_proxy(key)


def load(path=None):
    path = DATABASE if path is None else path
    if path.is_symlink():
        raise Problem('The proxy profile store must be a regular file.')
    try:
        data = json.loads(path.read_text())
    except FileNotFoundError:
        return {}
    if not isinstance(data, dict) or data.get('format') != FORMAT:
        raise Problem('Could not read the proxy profile store.')
    records = data.get('clients')
    if not isinstance(records, dict) or any(
        not valid_id(k) or not isinstance(v, dict) for k, v in records.items()
    ):
        raise Problem('Invalid proxy client list.')
    return records


def write(records, path=None):
    path = DATABASE if path is None else path
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    atomic(
        path,
        json.dumps({'format': FORMAT, 'clients': records}, ensure_ascii=False, separators=(',', ':')),
    )


def plain(value, label, limit, empty=True, multiline=False):
    if value is None:
        value = ''
    if not isinstance(value, str) or len(value.encode()) > limit:
        raise Problem('Invalid or oversized field: ' + label + '.')
    if not multiline and any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise Problem('Invalid control characters in ' + label + '.')
    if multiline and any((ord(c) < 32 and c not in '\n\r\t') or ord(c) == 127 for c in value):
        raise Problem('Invalid control characters in ' + label + '.')
    if not empty and not value.strip():
        raise Problem('A value is required for ' + label + '.')
    return value


def host(value):
    value = value.strip()
    if not value or len(value) > 253:
        return False
    stripped = value.strip('[]')
    try:
        ipaddress.ip_address(stripped)
        return True
    except ValueError:
        pass
    return all(
        re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?', label)
        for label in value.rstrip('.').split('.')
    )


def _int(value, label, lo, hi, default=None):
    if value in (None, '') and default is not None:
        return default
    try:
        num = int(str(value).strip())
    except ValueError:
        raise Problem('Enter a valid integer for ' + label + '.') from None
    if not lo <= num <= hi:
        raise Problem('%s must be between %d and %d.' % (label, lo, hi))
    return num


def _bool(value, default=False):
    if value is None:
        return default
    if type(value) is bool:
        return value
    raise Problem('Invalid boolean setting.')


def _choice(value, allowed, label, default):
    if value in (None, ''):
        return default
    if value not in allowed:
        raise Problem('Unsupported %s: %s.' % (label, value))
    return value


def extract_custom_endpoint(protocol, raw):
    """Best-effort server and port extraction from custom sing-box or xray JSON."""
    try:
        obj = json.loads(raw)
    except ValueError:
        return '', 0
    if not isinstance(obj, dict):
        return '', 0
    if protocol == 'sing-box':
        if obj.get('server'):
            return str(obj['server']), int(obj.get('server_port') or 0)
        peers = obj.get('peers')
        if isinstance(peers, list) and peers and isinstance(peers[0], dict):
            return str(peers[0].get('address', '')), int(peers[0].get('port') or 0)
        return '', 0
    settings = obj.get('settings')
    if not isinstance(settings, dict):
        return '', 0
    for list_key in ('vnext', 'servers'):
        items = settings.get(list_key)
        if isinstance(items, list) and items and isinstance(items[0], dict):
            return str(items[0].get('address', '')), int(items[0].get('port') or 0)
    peers = settings.get('peers')
    if isinstance(peers, list) and peers and isinstance(peers[0], dict):
        ep = str(peers[0].get('endpoint', ''))
        if ep.startswith('[') and ']:' in ep:
            h, p = ep[1:].rsplit(']:', 1)
            return h, int(p) if p.isdigit() else 0
        if ':' in ep:
            h, p = ep.rsplit(':', 1)
            return h, int(p) if p.isdigit() else 0
    if settings.get('address') and settings.get('port'):
        return str(settings['address']), int(settings['port'])
    return '', 0


def _validate_custom_json(protocol, raw):
    try:
        obj = json.loads(raw)
    except ValueError as exc:
        raise Problem('Invalid JSON in custom outbound configuration: ' + str(exc)) from None
    if not isinstance(obj, dict):
        raise Problem('Custom outbound configuration must be a JSON object.')
    if protocol == 'sing-box':
        if not isinstance(obj.get('type'), str) or not obj['type'].strip():
            raise Problem('A sing-box outbound/endpoint JSON must include a "type" field.')
    elif protocol == 'xray':
        if not isinstance(obj.get('protocol'), str) or not obj['protocol'].strip():
            raise Problem('An Xray outbound JSON must include a "protocol" field.')
    return json.dumps(obj, ensure_ascii=False, indent=2)


def _validate_local_addresses(value):
    parts = [p.strip() for p in value.split(',') if p.strip()]
    if not parts:
        raise Problem('Enter at least one WireGuard local CIDR address.')
    normalized = []
    for part in parts:
        try:
            net = ipaddress.ip_interface(part)
        except ValueError:
            raise Problem('Invalid WireGuard local address: ' + part) from None
        normalized.append(str(net))
    return ', '.join(normalized)


def _validate_hop_ports(value):
    if not value:
        return ''
    parts = [p.strip() for p in value.split(',') if p.strip()]
    for part in parts:
        if not re.fullmatch(r'\d+(?:[:-]\d+)?', part):
            raise Problem('Port hopping ranges must look like 20000-30000 or 20000,30000.')
    return ','.join(parts)


def _validate_hop_interval(value):
    value = value.strip().lower().removesuffix('s')
    if not value:
        return '30'
    if not re.fullmatch(r'\d+(?:-\d+)?', value):
        raise Problem('Hop interval must be seconds (e.g. 30 or 15-60).')
    return value


def normalize(request, previous=None, imported_secrets=None):
    if not isinstance(request, dict):
        raise Problem('Supply a proxy client profile.')
    previous = previous or {}
    imported_secrets = imported_secrets or {}
    protocol = _choice(request.get('protocol'), PROTOCOLS, 'protocol', previous.get('protocol', 'vless'))
    base = defaults(protocol)

    name = plain(request.get('name', ''), 'client name', 64, empty=False).strip()
    enabled = _bool(request.get('enabled'), True)
    core = _choice(request.get('core'), PROTOCOL_CORES[protocol], 'core', base['core'])
    zone = plain(request.get('zone', 'auto'), 'firewall zone', 31, empty=True).strip() or 'auto'
    if not re.fullmatch(r'[a-zA-Z0-9_]{1,31}', zone):
        raise Problem('Enter a firewall zone name or choose Automatic.')
    mtu = _int(request.get('mtu'), 'MTU', 576, 9000, 1420)

    server = plain(request.get('server', ''), 'server address', 253, empty=True).strip()
    if server.startswith('[') and server.endswith(']'):
        server = server[1:-1]

    result = dict(
        base,
        name=name,
        enabled=enabled,
        protocol=protocol,
        core=core,
        server=server,
        zone=zone,
        mtu=mtu,
    )

    string_limits = {
        'username': 255,
        'ss_method': 64,
        'plugin': 64,
        'plugin_opts': 1024,
        'shadowtls_version': 4,
        'shadowtls_sni': 253,
        'shadowtls_fp': 64,
        'ssr_method': 64,
        'ssr_protocol': 64,
        'ssr_protocol_param': 512,
        'ssr_obfs': 64,
        'ssr_obfs_param': 512,
        'security': 32,
        'flow': 64,
        'encryption': 64,
        'transport': 32,
        'ws_host': 253,
        'ws_path': 1024,
        'http_host': 253,
        'http_path': 1024,
        'grpc_service': 256,
        'xhttp_mode': 32,
        'mkcp_header': 32,
        'mkcp_seed': 256,
        'tcp_guise': 32,
        'tcp_http_host': 253,
        'tcp_http_path': 1024,
        'user_agent': 512,
        'sni': 253,
        'alpn': 256,
        'pin_sha256': 512,
        'utls_fp': 64,
        'reality_pbk': 256,
        'reality_sid': 64,
        'reality_spx': 512,
        'ech_config': 4096,
        'auth_type': 16,
        'obfs_type': 32,
        'hop_ports': 256,
        'hop_interval': 32,
        'congestion': 32,
        'udp_relay_mode': 32,
        'public_key': 128,
        'local_address': 256,
        'reserved': 64,
    }
    for key, limit in string_limits.items():
        if key in request:
            val = plain(request.get(key), key, limit, empty=True)
            result[key] = val if key == 'username' else val.strip()

    for key in ('uot', 'shadowtls', 'grpc_multi', 'tls', 'insecure', 'disable_sni', 'reality', 'zero_rtt'):
        if key in request:
            result[key] = _bool(request.get(key), result[key])

    result['alter_id'] = _int(request.get('alter_id'), 'alterId', 0, 65535, result['alter_id'])
    result['up_mbps'] = _int(request.get('up_mbps'), 'upload Mbps', 0, 100000, result['up_mbps'])
    result['down_mbps'] = _int(request.get('down_mbps'), 'download Mbps', 0, 100000, result['down_mbps'])
    result['heartbeat'] = _int(request.get('heartbeat'), 'heartbeat', 1, 300, result['heartbeat'])
    result['keepalive'] = _int(request.get('keepalive'), 'keepalive', 0, 3600, result['keepalive'])

    server_changed = bool(
        previous
        and (
            result['server'] != previous.get('server', '')
            or result['protocol'] != previous.get('protocol', '')
        )
    )
    for key in SECRETS:
        limit = 32768 if key == 'custom_outbound' else 1024
        entered = plain(request.get(key, ''), key, limit, empty=True, multiline=(key == 'custom_outbound'))
        if key != 'custom_outbound':
            entered = entered.strip()
        if entered:
            result[key] = entered
        elif key in imported_secrets and imported_secrets[key]:
            result[key] = imported_secrets[key]
        elif not server_changed:
            result[key] = previous.get(key, '')
        else:
            result[key] = ''

    # Protocol-specific validation
    if protocol in ('sing-box', 'xray'):
        if not result['custom_outbound'].strip():
            raise Problem('Provide the %s outbound JSON configuration.' % PROTOCOL_LABELS[protocol])
        result['custom_outbound'] = _validate_custom_json(protocol, result['custom_outbound'])
        ext_server, ext_port = extract_custom_endpoint(protocol, result['custom_outbound'])
        if not result['server'] and ext_server:
            result['server'] = ext_server
        if request.get('port') in (None, '', 0, '0') and ext_port:
            result['port'] = ext_port
        else:
            result['port'] = _int(request.get('port'), 'port', 0, 65535, ext_port or 0)
        if result['server'] and not host(result['server']):
            raise Problem('Enter a valid IPv4/IPv6 server address or DNS hostname.')
    else:
        if not host(result['server']):
            raise Problem('Enter a valid IPv4/IPv6 server address or DNS hostname.')
        result['port'] = _int(request.get('port'), 'port', 1, 65535)

    if protocol == 'vless':
        if not result['uuid']:
            raise Problem('A UUID is required for VLESS.')
        if not UUID_RE.fullmatch(result['uuid']):
            raise Problem('Enter a valid UUID for VLESS.')
        result['transport'] = _choice(result['transport'], TRANSPORTS, 'transport', 'tcp')
        if result['reality']:
            result['tls'] = True
            if not result['reality_pbk']:
                raise Problem('A Reality public key is required when Reality is enabled.')

    elif protocol == 'vmess':
        if not result['uuid']:
            raise Problem('A UUID is required for VMess.')
        if not UUID_RE.fullmatch(result['uuid']):
            raise Problem('Enter a valid UUID for VMess.')
        result['security'] = _choice(result['security'], VMESS_SECURITIES, 'VMess security', 'auto')
        result['transport'] = _choice(result['transport'], TRANSPORTS, 'transport', 'tcp')

    elif protocol == 'trojan':
        if not result['password']:
            raise Problem('A password is required for Trojan.')
        result['transport'] = _choice(result['transport'], TRANSPORTS, 'transport', 'tcp')

    elif protocol == 'shadowsocks':
        result['ss_method'] = _choice(result['ss_method'], SS_METHODS, 'Shadowsocks cipher', 'aes-256-gcm')
        if result['ss_method'] not in ('none', 'plain') and not result['password']:
            raise Problem('A password is required for Shadowsocks.')
        if result['shadowtls']:
            result['shadowtls_version'] = _choice(
                result['shadowtls_version'], SHADOWTLS_VERSIONS, 'ShadowTLS version', '3'
            )
            if result['shadowtls_version'] in ('2', '3') and not result['shadowtls_password']:
                raise Problem('A ShadowTLS password is required for ShadowTLS v2/v3.')
        result['transport'] = _choice(result['transport'], TRANSPORTS, 'transport', 'tcp')

    elif protocol == 'shadowsocksr':
        result['ssr_method'] = _choice(result['ssr_method'], SSR_METHODS, 'SSR cipher', 'aes-256-cfb')
        result['ssr_protocol'] = _choice(result['ssr_protocol'], SSR_PROTOCOLS, 'SSR protocol', 'origin')
        result['ssr_obfs'] = _choice(result['ssr_obfs'], SSR_OBFS, 'SSR obfs', 'plain')
        if not result['password']:
            raise Problem('A password is required for ShadowsocksR.')

    elif protocol == 'hysteria':
        result['tls'] = True
        result['auth_type'] = _choice(result['auth_type'], HY_AUTH_TYPES, 'Hysteria auth type', 'string')
        result['hop_ports'] = _validate_hop_ports(result['hop_ports'])
        result['hop_interval'] = _validate_hop_interval(result['hop_interval'])
        if result['up_mbps'] <= 0 or result['down_mbps'] <= 0:
            raise Problem('Enter positive upload and download Mbps bandwidth limits for Hysteria v1.')

    elif protocol == 'hysteria2':
        result['tls'] = True
        if not result['auth_password']:
            raise Problem('An authentication password is required for Hysteria2.')
        result['obfs_type'] = _choice(result['obfs_type'], HY2_OBFS, 'Hysteria2 obfuscation', '')
        if result['obfs_type'] and not result['obfs_password']:
            raise Problem('Enter an obfuscation password for Hysteria2.')
        result['hop_ports'] = _validate_hop_ports(result['hop_ports'])
        result['hop_interval'] = _validate_hop_interval(result['hop_interval'])

    elif protocol == 'tuic':
        result['tls'] = True
        if not result['uuid']:
            raise Problem('A UUID is required for TUIC.')
        if not UUID_RE.fullmatch(result['uuid']):
            raise Problem('Enter a valid UUID for TUIC.')
        if not result['password']:
            raise Problem('A password is required for TUIC.')
        result['congestion'] = _choice(result['congestion'], TUIC_CONGESTION, 'TUIC congestion control', 'cubic')
        result['udp_relay_mode'] = _choice(result['udp_relay_mode'], TUIC_UDP_MODE, 'TUIC UDP relay mode', 'native')

    elif protocol == 'wireguard':
        if not result['private_key']:
            raise Problem('A WireGuard private key is required.')
        if not result['public_key']:
            raise Problem('A WireGuard peer public key is required.')
        result['local_address'] = _validate_local_addresses(result['local_address'])
        if result['reserved']:
            if not re.fullmatch(r'(?:\d{1,3},\s*){0,3}\d{1,3}|[A-Za-z0-9+/=]{4,16}', result['reserved']):
                raise Problem('WireGuard reserved bytes must be comma-separated integers or base64.')

    elif protocol in ('socks5', 'http'):
        if result['username'] == '' and 'username' in request and previous.get('username') and 'password' not in request:
            result['password'] = ''

    result['revision'] = os.urandom(16).hex()
    return result


def public(p):
    data = {k: v for k, v in p.items() if k not in SECRETS and k != 'revision'}
    data['present'] = sorted(k for k in SECRETS if p.get(k))
    return data


def catalog():
    return sorted(
        [
            {
                'id': key,
                'name': p['name'],
                'protocol': p.get('protocol', ''),
                'protocol_label': PROTOCOL_LABELS.get(p.get('protocol', ''), p.get('protocol', '')),
            }
            for key, p in load().items()
        ],
        key=lambda v: (v['name'].casefold(), v['id']),
    )
