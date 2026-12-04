"""Generate sing-box, Xray, Shadowsocks-Rust, and ShadowsocksR runtime configurations."""

import base64
import json
import re
import shutil
import subprocess

import proxyprofiles as profiles
from router import Problem


def _which(binary):
    found = shutil.which(binary)
    if found:
        return found
    for prefix in ('/usr/bin', '/usr/sbin', '/bin', '/sbin'):
        candidate = prefix + '/' + binary
        if shutil.which(candidate):
            return candidate
    return None


def parse_singbox_version(output):
    match = re.search(r'sing-box version (\d+)\.(\d+)', output or '')
    ver = (int(match[1]), int(match[2])) if match else (1, 10)
    has_gvisor = 'with_gvisor' in (output or '')
    return ver, has_gvisor


def parse_xray_version(output):
    match = re.search(r'Xray (\d+)\.(\d+)', output or '')
    return (int(match[1]), int(match[2])) if match else (1, 8)


def _xray_supports_tun(xray_bin):
    try:
        probe = json.dumps(
            {
                'log': {'loglevel': 'none'},
                'inbounds': [{'tag': 'tun-in', 'protocol': 'tun', 'settings': {'name': 'pxyprobe0', 'MTU': 1420}}],
                'outbounds': [{'tag': 'direct', 'protocol': 'freedom'}],
            }
        )
        res = subprocess.run(
            [xray_bin, 'run', '-test', '-c', 'stdin:'],
            input=probe,
            text=True,
            capture_output=True,
            timeout=5,
        )
        return res.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def available_cores():
    sb_bin = _which('sing-box')
    sb_info = None
    if sb_bin:
        try:
            out = subprocess.run([sb_bin, 'version'], text=True, capture_output=True, timeout=4).stdout
        except (OSError, subprocess.TimeoutExpired):
            out = ''
        ver, has_gvisor = parse_singbox_version(out)
        sb_info = {'bin': sb_bin, 'version': ver, 'has_gvisor': has_gvisor}

    xray_bin = _which('xray')
    xray_info = None
    if xray_bin:
        try:
            out = subprocess.run([xray_bin, 'version'], text=True, capture_output=True, timeout=4).stdout
        except (OSError, subprocess.TimeoutExpired):
            out = ''
        xray_info = {
            'bin': xray_bin,
            'version': parse_xray_version(out),
            'tun': _xray_supports_tun(xray_bin),
        }

    return {
        'sing-box': sb_info,
        'xray': xray_info,
        'ss-rust': {'bin': _which('sslocal')} if _which('sslocal') else None,
        'ssr': {'bin': _which('ssr-local')} if _which('ssr-local') else None,
    }


def core_summary(cores=None):
    cores = available_cores() if cores is None else cores
    return {
        name: (
            {
                'installed': True,
                'version': '%d.%d' % info['version'] if 'version' in info else '',
            }
            if info
            else {'installed': False, 'version': ''}
        )
        for name, info in cores.items()
    }


def resolve_core(profile, cores=None):
    """Return (tun_core, backend_core) execution plan or raise Problem if required binaries are absent."""
    cores = available_cores() if cores is None else cores
    proto = profile['protocol']
    choice = profile.get('core', 'auto')
    if choice not in profiles.PROTOCOL_CORES[proto]:
        choice = profiles.PROTOCOL_CORES[proto][0]

    has_sb = bool(cores.get('sing-box'))
    has_xray = bool(cores.get('xray'))
    xray_tun = bool(has_xray and cores['xray'].get('tun'))
    has_ssrust = bool(cores.get('ss-rust'))
    has_ssr = bool(cores.get('ssr'))

    def pick_tun(preferred=None):
        if preferred == 'xray' and xray_tun:
            return 'xray'
        if has_sb:
            return 'sing-box'
        if xray_tun:
            return 'xray'
        raise Problem('Install sing-box (or xray-core with TUN support) to create the tunnel device.')

    if proto == 'sing-box':
        if not has_sb:
            raise Problem('Install sing-box to run custom sing-box profiles.')
        return 'sing-box', None

    if proto == 'xray':
        if not has_xray:
            raise Problem('Install xray-core to run custom Xray profiles.')
        return ('xray', None) if xray_tun else (pick_tun(), 'xray')

    if proto == 'shadowsocksr':
        if not has_ssr:
            raise Problem('Install shadowsocksr-libev-ssr-local to run ShadowsocksR clients.')
        return pick_tun(), 'ssr'

    if proto in ('hysteria', 'tuic'):
        if not has_sb:
            raise Problem('Install sing-box to run %s clients.' % profiles.PROTOCOL_LABELS[proto])
        return 'sing-box', None

    if choice == 'ss-rust' or (choice == 'auto' and proto == 'shadowsocks' and not has_sb and not has_xray and has_ssrust):
        if not has_ssrust:
            raise Problem('Install shadowsocks-rust-sslocal to run Shadowsocks with SS-Rust.')
        return pick_tun(), 'ss-rust'

    if choice == 'xray' or (
        choice == 'auto'
        and (
            (proto in ('vless', 'vmess', 'trojan', 'shadowsocks') and profile.get('transport') in ('xhttp', 'mkcp'))
            or (proto == 'shadowsocks' and (profile.get('transport', 'tcp') != 'tcp' or profile.get('tls')))
        )
    ):
        if not has_xray:
            raise Problem('Install xray-core to run this %s configuration.' % profiles.PROTOCOL_LABELS[proto])
        return ('xray', None) if xray_tun else (pick_tun(), 'xray')

    if choice == 'sing-box':
        if not has_sb:
            raise Problem('Install sing-box to run this %s client.' % profiles.PROTOCOL_LABELS[proto])
        return 'sing-box', None

    # Auto preference for remaining protocols: sing-box first, then xray.
    if has_sb:
        return 'sing-box', None
    if has_xray:
        return ('xray', None) if xray_tun else (pick_tun(), 'xray')
    pkg = 'sing-box or xray-core'
    if proto == 'shadowsocks':
        pkg += ' (or shadowsocks-rust-sslocal with a TUN core)'
    raise Problem('Install %s to start this %s client.' % (pkg, profiles.PROTOCOL_LABELS[proto]))


def tun_cidr(slot):
    return '198.18.%d.1/30' % (200 + slot)


def _split_csv(value):
    return [item.strip() for item in (value or '').split(',') if item.strip()]


def _parse_wg_reserved(value):
    if not value:
        return None
    if re.fullmatch(r'[\d,\s]+', value):
        items = [int(x.strip()) for x in value.split(',') if x.strip()]
        return items or None
    try:
        raw = base64.b64decode(value + '==')
        return list(raw) if raw else None
    except Exception:
        return None


def _singbox_tls(p):
    if not p.get('tls'):
        return None
    tls = {
        'enabled': True,
        'disable_sni': bool(p.get('disable_sni')),
        'insecure': bool(p.get('insecure')),
    }
    if p.get('sni'):
        tls['server_name'] = p['sni']
    if p.get('alpn'):
        tls['alpn'] = _split_csv(p['alpn'])
    if p.get('pin_sha256'):
        # Fallback to insecure on sing-box < 1.15; keep certificate_sha256 when needed.
        tls['insecure'] = True
    if p.get('utls_fp') or p.get('reality'):
        tls['utls'] = {'enabled': True, 'fingerprint': p.get('utls_fp') or 'chrome'}
    if p.get('reality'):
        tls['reality'] = {
            'enabled': True,
            'public_key': p['reality_pbk'],
            'short_id': p.get('reality_sid') or '',
        }
    if p.get('ech_config'):
        cfg = p['ech_config'].strip()
        if 'BEGIN ECH CONFIGS' in cfg:
            tls['ech'] = {'enabled': True, 'config': cfg.splitlines()}
        elif '+' in cfg:
            tls['ech'] = {'enabled': True, 'query_server_name': cfg.split('+', 1)[0]}
        else:
            tls['ech'] = {
                'enabled': True,
                'config': ['-----BEGIN ECH CONFIGS-----', cfg, '-----END ECH CONFIGS-----'],
            }
    return tls


def _singbox_transport(p):
    tp = p.get('transport', 'tcp')
    if tp == 'tcp':
        if p.get('tcp_guise') == 'http':
            headers = {'User-Agent': p['user_agent']} if p.get('user_agent') else None
            res = {
                'type': 'http',
                'path': p.get('tcp_http_path') or '/',
            }
            if p.get('tcp_http_host'):
                res['host'] = [p['tcp_http_host']]
            if headers:
                res['headers'] = headers
            return res
        return None
    if tp == 'ws':
        path = p.get('ws_path') or '/'
        ed = None
        eh = None
        if '?' in path:
            base_path, query = path.split('?', 1)
            kept = []
            for part in query.split('&'):
                k, _, v = part.partition('=')
                if k == 'ed' and v.isdigit():
                    ed = int(v)
                elif k == 'eh' and v:
                    eh = v
                elif part:
                    kept.append(part)
            path = base_path + (('?' + '&'.join(kept)) if kept else '')
        headers = {}
        if p.get('ws_host'):
            headers['Host'] = p['ws_host']
        if p.get('user_agent'):
            headers['User-Agent'] = p['user_agent']
        res = {'type': 'ws', 'path': path}
        if headers:
            res['headers'] = headers
        if ed is not None:
            res['max_early_data'] = ed
            res['early_data_header_name'] = eh or 'Sec-WebSocket-Protocol'
        return res
    if tp == 'http':
        res = {'type': 'http', 'path': p.get('http_path') or '/'}
        if p.get('http_host'):
            res['host'] = _split_csv(p['http_host'])
        if p.get('user_agent'):
            res['headers'] = {'User-Agent': p['user_agent']}
        return res
    if tp == 'httpupgrade':
        res = {'type': 'httpupgrade', 'path': p.get('http_path') or '/'}
        if p.get('http_host'):
            res['host'] = p['http_host']
        if p.get('user_agent'):
            res['headers'] = {'User-Agent': p['user_agent']}
        return res
    if tp == 'grpc':
        return {'type': 'grpc', 'service_name': p.get('grpc_service') or ''}
    if tp == 'quic':
        return {'type': 'quic'}
    return None


def _hop_ports_singbox(value):
    ports = []
    for item in _split_csv(value):
        norm = item.replace('-', ':')
        if ':' not in norm and norm.isdigit():
            norm = norm + ':' + norm
        ports.append(norm)
    return ports


def _hop_interval_singbox(value):
    raw = (value or '30').strip().removesuffix('s')
    if '-' in raw:
        lo, hi = raw.split('-', 1)
        lo_n = max(5, int(lo)) if lo.isdigit() else 30
        hi_n = max(lo_n, int(hi)) if hi.isdigit() else lo_n
        return '%ds' % lo_n, '%ds' % hi_n
    n = max(5, int(raw)) if raw.isdigit() else 30
    return '%ds' % n, None


def generate_singbox(
    profile,
    device,
    cidr,
    mark,
    sb_version=(1, 12),
    has_gvisor=True,
    socks_bridge_port=None,
    server_override=None,
):
    """Build a sing-box configuration JSON with TUN inbound and optional loopback SOCKS bridge."""
    proto = profile['protocol']
    server = server_override or profile.get('server', '')
    port = int(profile.get('port') or 0)
    tls = _singbox_tls(profile)
    tp = _singbox_transport(profile)

    tun_inbound = {
        'type': 'tun',
        'tag': 'tun-in',
        'interface_name': device,
        'mtu': int(profile.get('mtu') or 1420),
        'auto_route': False,
        'strict_route': False,
        'stack': 'mixed' if has_gvisor else 'system',
    }
    if sb_version >= (1, 10):
        tun_inbound['address'] = [cidr]
    else:
        tun_inbound['inet4_address'] = cidr

    outbounds = []
    endpoints = []

    def add_mark(obj):
        if mark and sb_version < (1, 11):
            obj['routing_mark'] = mark

    if socks_bridge_port is not None:
        ob = {
            'type': 'socks',
            'tag': 'proxy',
            'server': '127.0.0.1',
            'server_port': int(socks_bridge_port),
            'version': '5',
        }
        add_mark(ob)
        outbounds.append(ob)
    elif proto == 'sing-box':
        custom = json.loads(profile['custom_outbound'])
        custom['tag'] = 'proxy'
        if 'peers' in custom and custom.get('type') == 'wireguard' and sb_version >= (1, 11):
            endpoints.append(custom)
        else:
            add_mark(custom)
            outbounds.append(custom)
    elif proto == 'wireguard':
        reserved = _parse_wg_reserved(profile.get('reserved'))
        if sb_version >= (1, 11):
            peer = {
                'address': server,
                'port': port,
                'public_key': profile['public_key'],
                'allowed_ips': ['0.0.0.0/0', '::/0'],
            }
            if profile.get('pre_shared_key'):
                peer['pre_shared_key'] = profile['pre_shared_key']
            if reserved:
                peer['reserved'] = reserved
            if int(profile.get('keepalive') or 0) > 0:
                peer['persistent_keepalive_interval'] = int(profile['keepalive'])
            endpoints.append(
                {
                    'type': 'wireguard',
                    'tag': 'proxy',
                    'system': False,
                    'mtu': int(profile.get('mtu') or 1420),
                    'address': _split_csv(profile['local_address']),
                    'private_key': profile['private_key'],
                    'peers': [peer],
                }
            )
        else:
            ob = {
                'type': 'wireguard',
                'tag': 'proxy',
                'server': server,
                'server_port': port,
                'system_interface': False,
                'local_address': _split_csv(profile['local_address']),
                'private_key': profile['private_key'],
                'peer_public_key': profile['public_key'],
                'mtu': int(profile.get('mtu') or 1420),
            }
            if profile.get('pre_shared_key'):
                ob['pre_shared_key'] = profile['pre_shared_key']
            if reserved:
                ob['reserved'] = reserved
            if int(profile.get('keepalive') or 0) > 0:
                ob['persistent_keepalive_interval'] = int(profile['keepalive'])
            add_mark(ob)
            outbounds.append(ob)
    else:
        ob = {'type': 'socks' if proto == 'socks5' else proto, 'tag': 'proxy', 'server': server, 'server_port': port}
        if proto == 'socks5':
            ob['version'] = '5'
            if profile.get('username') or profile.get('password'):
                ob['username'] = profile.get('username') or ''
                ob['password'] = profile.get('password') or ''
            if profile.get('uot'):
                ob['udp_over_tcp'] = {'enabled': True, 'version': 2}
        elif proto == 'http':
            if profile.get('username') or profile.get('password'):
                ob['username'] = profile.get('username') or ''
                ob['password'] = profile.get('password') or ''
            if tls:
                ob['tls'] = tls
        elif proto == 'shadowsocks':
            ob['method'] = profile['ss_method']
            ob['password'] = profile.get('password') or ''
            if profile.get('plugin'):
                ob['plugin'] = profile['plugin']
                if profile.get('plugin_opts'):
                    ob['plugin_opts'] = profile['plugin_opts']
            if profile.get('uot'):
                ob['udp_over_tcp'] = {'enabled': True, 'version': 2}
            if profile.get('shadowtls'):
                st_tag = 'shadowtls-out'
                st_tls = {'enabled': True, 'server_name': profile.get('shadowtls_sni') or server}
                if profile.get('shadowtls_fp'):
                    st_tls['utls'] = {'enabled': True, 'fingerprint': profile['shadowtls_fp']}
                st_ob = {
                    'type': 'shadowtls',
                    'tag': st_tag,
                    'server': server,
                    'server_port': port,
                    'version': int(profile.get('shadowtls_version') or 3),
                    'tls': st_tls,
                }
                if st_ob['version'] in (2, 3):
                    st_ob['password'] = profile.get('shadowtls_password') or ''
                add_mark(st_ob)
                ob.pop('server', None)
                ob.pop('server_port', None)
                ob['detour'] = st_tag
                outbounds.append(st_ob)
        elif proto == 'trojan':
            ob['password'] = profile['password']
            if tls:
                ob['tls'] = tls
            if tp:
                ob['transport'] = tp
        elif proto == 'vmess':
            ob['uuid'] = profile['uuid']
            ob['security'] = profile.get('security') or 'auto'
            ob['alter_id'] = int(profile.get('alter_id') or 0)
            if tls:
                ob['tls'] = tls
            if tp:
                ob['transport'] = tp
        elif proto == 'vless':
            ob['uuid'] = profile['uuid']
            ob['packet_encoding'] = 'xudp'
            if tls and profile.get('flow'):
                ob['flow'] = profile['flow']
            if tls:
                ob['tls'] = tls
            if tp:
                ob['transport'] = tp
        elif proto == 'hysteria':
            ob['up_mbps'] = int(profile['up_mbps'])
            ob['down_mbps'] = int(profile['down_mbps'])
            if profile.get('obfs_password'):
                ob['obfs'] = profile['obfs_password']
            if profile.get('auth_password'):
                if profile.get('auth_type') == 'base64':
                    ob['auth'] = profile['auth_password']
                else:
                    ob['auth_str'] = profile['auth_password']
            hop = _hop_ports_singbox(profile.get('hop_ports'))
            if hop:
                ob.pop('server_port', None)
                ob['server_ports'] = hop
                ob['hop_interval'], _ = _hop_interval_singbox(profile.get('hop_interval'))
            ob['tls'] = tls or {'enabled': True}
        elif proto == 'hysteria2':
            ob['password'] = profile['auth_password']
            if int(profile.get('up_mbps') or 0) > 0:
                ob['up_mbps'] = int(profile['up_mbps'])
            if int(profile.get('down_mbps') or 0) > 0:
                ob['down_mbps'] = int(profile['down_mbps'])
            if profile.get('obfs_type') and profile.get('obfs_password'):
                ob['obfs'] = {'type': profile['obfs_type'], 'password': profile['obfs_password']}
            hop = _hop_ports_singbox(profile.get('hop_ports'))
            if hop:
                ob.pop('server_port', None)
                ob['server_ports'] = hop
                hi, hi_max = _hop_interval_singbox(profile.get('hop_interval'))
                ob['hop_interval'] = hi
                if hi_max and sb_version >= (1, 14):
                    ob['hop_interval_max'] = hi_max
            ob['tls'] = tls or {'enabled': True}
        elif proto == 'tuic':
            ob['uuid'] = profile['uuid']
            ob['password'] = profile['password']
            ob['congestion_control'] = profile.get('congestion') or 'cubic'
            ob['udp_relay_mode'] = profile.get('udp_relay_mode') or 'native'
            ob['zero_rtt_handshake'] = bool(profile.get('zero_rtt'))
            ob['heartbeat'] = '%ds' % int(profile.get('heartbeat') or 3)
            tuic_tls = dict(tls or {'enabled': True})
            tuic_tls['alpn'] = _split_csv(profile.get('alpn')) or ['h3']
            ob['tls'] = tuic_tls

        add_mark(ob)
        outbounds.insert(0, ob)

    route = {'final': 'proxy'}
    if mark:
        route['default_mark'] = mark

    cfg = {
        'log': {'level': 'warn'},
        'inbounds': [tun_inbound],
        'outbounds': outbounds,
        'route': route,
    }
    if endpoints:
        cfg['endpoints'] = endpoints
    if sb_version >= (1, 12):
        cfg['dns'] = {'servers': [{'type': 'local', 'tag': 'local'}]}
        cfg['route']['default_domain_resolver'] = 'local'
    else:
        cfg['dns'] = {'servers': [{'tag': 'local', 'address': 'local'}]}
    return cfg


def _xray_stream(p, mark):
    proto = p['protocol']
    tp = p.get('transport', 'tcp')
    if proto == 'hysteria2':
        tp = 'hysteria'
    elif proto == 'http' and p.get('tls'):
        tp = 'raw'
    elif tp == 'tcp':
        tp = 'raw'

    stream = {'network': tp}
    if mark:
        stream['sockopt'] = {'mark': mark}

    if proto == 'hysteria2' or p.get('tls'):
        if p.get('reality'):
            stream['security'] = 'reality'
            stream['realitySettings'] = {
                'serverName': p.get('sni') or '',
                'fingerprint': p.get('utls_fp') or 'chrome',
                'publicKey': p['reality_pbk'],
                'shortId': p.get('reality_sid') or '',
                'spiderX': p.get('reality_spx') or '',
            }
        else:
            stream['security'] = 'tls'
            tls_settings = {'allowInsecure': bool(p.get('insecure'))}
            if p.get('sni'):
                tls_settings['serverName'] = p['sni']
            if p.get('alpn'):
                tls_settings['alpn'] = _split_csv(p['alpn'])
            if p.get('utls_fp'):
                tls_settings['fingerprint'] = p['utls_fp']
            if p.get('pin_sha256'):
                tls_settings['pinnedPeerCertSha256'] = p['pin_sha256']
            stream['tlsSettings'] = tls_settings

    if tp == 'raw' and p.get('tcp_guise') == 'http':
        req = {
            'path': _split_csv(p.get('tcp_http_path') or '/'),
            'headers': {'Host': _split_csv(p['tcp_http_host'])} if p.get('tcp_http_host') else {},
        }
        stream['rawSettings'] = {'header': {'type': 'http', 'request': req}}
    elif tp == 'ws':
        ws = {'path': p.get('ws_path') or '/'}
        if p.get('ws_host'):
            ws['host'] = p['ws_host']
        if p.get('user_agent'):
            ws['headers'] = {'User-Agent': p['user_agent']}
        stream['wsSettings'] = ws
    elif tp == 'grpc':
        stream['grpcSettings'] = {
            'serviceName': p.get('grpc_service') or '',
            'multiMode': bool(p.get('grpc_multi')),
        }
    elif tp == 'httpupgrade':
        hu = {'path': p.get('http_path') or '/'}
        if p.get('http_host'):
            hu['host'] = p['http_host']
        stream['httpupgradeSettings'] = hu
    elif tp == 'xhttp':
        xh = {'mode': p.get('xhttp_mode') or 'auto', 'path': p.get('http_path') or '/'}
        if p.get('http_host'):
            xh['host'] = p['http_host']
        stream['xhttpSettings'] = xh
    elif tp == 'mkcp':
        kcp = {'header': {'type': p.get('mkcp_header') or 'none'}}
        if p.get('mkcp_seed'):
            kcp['seed'] = p['mkcp_seed']
        stream['kcpSettings'] = kcp
    elif tp == 'hysteria':
        stream['hysteriaSettings'] = {'version': 2, 'auth': p['auth_password']}
        fm = {}
        udp = []
        if p.get('obfs_type') and p.get('obfs_password'):
            udp.append({'type': 'salamander', 'settings': {'password': p['obfs_password']}})
        if p.get('hop_ports'):
            hi = (p.get('hop_interval') or '30').strip().removesuffix('s')
            udp.append(
                {
                    'type': 'udphop',
                    'settings': {
                        'mode': 'intervallocal,intervalremote',
                        'remotePorts': p['hop_ports'].replace(':', '-'),
                        'interval': int(hi) if hi.isdigit() else hi,
                    },
                }
            )
        if udp:
            fm['udp'] = udp
        up = int(p.get('up_mbps') or 0)
        down = int(p.get('down_mbps') or 0)
        fm['quicParams'] = {
            'congestion': 'bbr' if (up <= 0 and down <= 0) else 'brutal',
            **({'brutalUp': '%dmbps' % up} if up > 0 else {}),
            **({'brutalDown': '%dmbps' % down} if down > 0 else {}),
        }
        stream['finalmask'] = fm
    return stream


def generate_xray(
    profile,
    device,
    mark,
    mode='tun',
    socks_port=None,
    socks_bridge_port=None,
    server_override=None,
):
    """Build an Xray configuration JSON in either native TUN mode or loopback SOCKS mode."""
    if mode == 'tun':
        inbound = {
            'tag': 'tun-in',
            'protocol': 'tun',
            'settings': {'name': device, 'MTU': int(profile.get('mtu') or 1420)},
        }
    else:
        inbound = {
            'tag': 'socks-in',
            'listen': '127.0.0.1',
            'port': int(socks_port),
            'protocol': 'socks',
            'settings': {'auth': 'noauth', 'udp': True},
        }

    proto = profile['protocol']
    server = server_override or profile.get('server', '')
    port = int(profile.get('port') or 0)

    if socks_bridge_port is not None:
        outbound = {
            'tag': 'proxy',
            'protocol': 'socks',
            'settings': {'servers': [{'address': '127.0.0.1', 'port': int(socks_bridge_port)}]},
            **({'streamSettings': {'sockopt': {'mark': mark}}} if mark else {}),
        }
    elif proto == 'xray':
        outbound = json.loads(profile['custom_outbound'])
        outbound['tag'] = 'proxy'
        if mark:
            ss = outbound.setdefault('streamSettings', {})
            so = ss.setdefault('sockopt', {})
            so['mark'] = mark
    elif proto == 'wireguard':
        ep_host = '[%s]' % server if ':' in server else server
        peer = {'publicKey': profile['public_key'], 'endpoint': '%s:%d' % (ep_host, port)}
        if profile.get('pre_shared_key'):
            peer['preSharedKey'] = profile['pre_shared_key']
        if int(profile.get('keepalive') or 0) > 0:
            peer['keepAlive'] = int(profile['keepalive'])
        settings = {
            'secretKey': profile['private_key'],
            'address': _split_csv(profile['local_address']),
            'peers': [peer],
            'mtu': int(profile.get('mtu') or 1420),
            'noKernelTun': True,
        }
        reserved = _parse_wg_reserved(profile.get('reserved'))
        if reserved:
            settings['reserved'] = reserved
        outbound = {
            'tag': 'proxy',
            'protocol': 'wireguard',
            'settings': settings,
            **({'streamSettings': {'sockopt': {'mark': mark}}} if mark else {}),
        }
    elif proto == 'hysteria2':
        outbound = {
            'tag': 'proxy',
            'protocol': 'hysteria',
            'settings': {'version': 2, 'address': server, 'port': port},
            'streamSettings': _xray_stream(profile, mark),
        }
    else:
        if proto == 'vless':
            user = {'id': profile['uuid'], 'encryption': profile.get('encryption') or 'none'}
            if profile.get('flow') and (profile.get('tls') or profile.get('encryption') not in ('', 'none')):
                user['flow'] = profile['flow']
            settings = {'vnext': [{'address': server, 'port': port, 'users': [user]}]}
        elif proto == 'vmess':
            settings = {
                'vnext': [
                    {
                        'address': server,
                        'port': port,
                        'users': [
                            {
                                'id': profile['uuid'],
                                'security': profile.get('security') or 'auto',
                                'alterId': int(profile.get('alter_id') or 0),
                            }
                        ],
                    }
                ]
            }
        elif proto == 'trojan':
            settings = {'servers': [{'address': server, 'port': port, 'password': profile['password']}]}
        elif proto == 'shadowsocks':
            method = profile['ss_method']
            if method in ('chacha20-ietf-poly1305', 'xchacha20-ietf-poly1305'):
                method = 'chacha20-poly1305'
            settings = {
                'servers': [
                    {'address': server, 'port': port, 'method': method, 'password': profile.get('password') or ''}
                ]
            }
        elif proto in ('socks5', 'http'):
            srv = {'address': server, 'port': port}
            if profile.get('username') or profile.get('password'):
                srv['users'] = [{'user': profile.get('username') or '', 'pass': profile.get('password') or ''}]
            settings = {'servers': [srv]}
        else:
            raise Problem('Unsupported protocol for Xray: ' + proto)

        outbound = {
            'tag': 'proxy',
            'protocol': 'socks' if proto == 'socks5' else proto,
            'settings': settings,
            'streamSettings': _xray_stream(profile, mark),
        }

    return {'log': {'loglevel': 'warning'}, 'inbounds': [inbound], 'outbounds': [outbound]}


def generate_ssr(profile, server_ip, local_port):
    cfg = {
        'server': server_ip,
        'server_port': int(profile['port']),
        'local_address': '127.0.0.1',
        'local_port': int(local_port),
        'password': profile['password'],
        'method': profile['ssr_method'],
        'protocol': profile['ssr_protocol'],
        'protocol_param': profile.get('ssr_protocol_param') or '',
        'obfs': profile['ssr_obfs'],
        'obfs_param': profile.get('ssr_obfs_param') or '',
        'timeout': 300,
    }
    return cfg


def generate_ssrust(profile, server_ip, local_port, mark):
    cfg = {
        'server': server_ip,
        'server_port': int(profile['port']),
        'local_address': '127.0.0.1',
        'local_port': int(local_port),
        'password': profile.get('password') or '',
        'method': profile['ss_method'],
        'mode': 'tcp_and_udp',
        'timeout': 300,
    }
    if mark:
        cfg['outbound_fwmark'] = mark
    if profile.get('plugin'):
        cfg['plugin'] = profile['plugin']
        if profile.get('plugin_opts'):
            cfg['plugin_opts'] = profile['plugin_opts']
    return cfg
