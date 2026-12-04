"""Parse PassWall2 share URIs and raw sing-box / Xray JSON into Smart VPN proxy profiles."""

import base64
import json
import shutil
import subprocess
from urllib.parse import unquote, urlparse

import proxyprofiles as profiles
from router import Problem

SKIP_JSON_OUTBOUNDS = frozenset({'direct', 'block', 'dns', 'selector', 'urltest', 'freedom', 'blackhole'})


def _fit_utf8(value, max_bytes=64):
    cleaned = ''.join(c for c in str(value or '') if ord(c) >= 32 and ord(c) != 127).strip()
    while len(cleaned.encode('utf-8')) > max_bytes:
        cleaned = cleaned[:-1].rstrip()
    return cleaned


def _find_fetcher():
    for binary in ('curl', 'uclient-fetch', 'wget'):
        found = shutil.which(binary)
        if found:
            return binary, found
        for prefix in ('/usr/sbin', '/usr/bin', '/bin', '/sbin'):
            candidate = prefix + '/' + binary
            if shutil.which(candidate):
                return binary, candidate
    return None, None


def fetch_url(url, timeout=15, max_bytes=2 * 1024 * 1024):
    if not isinstance(url, str) or not url.strip():
        raise Problem('Enter a subscription URL.')
    url = url.strip()
    if len(url) > 2048 or any(ord(c) <= 32 or ord(c) == 127 for c in url):
        raise Problem('Enter a valid http:// or https:// URL without spaces.')
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ('http', 'https') or not parsed.hostname or not profiles.host(parsed.hostname):
        raise Problem('Enter a valid http:// or https:// subscription URL.')
    if parsed.port is not None and not 1 <= parsed.port <= 65535:
        raise Problem('Subscription URL port must be between 1 and 65535.')

    tool, path = _find_fetcher()
    if not path:
        raise Problem('Install curl or wget on the router to fetch subscription URLs.')

    if tool == 'curl':
        argv = [
            path,
            '-fsSL',
            '--max-time',
            str(timeout),
            '--max-filesize',
            str(max_bytes),
            '--proto',
            '=http,https',
            '--',
            url,
        ]
    else:
        argv = [path, '-qO-', '-T', str(timeout), '--', url]

    try:
        res = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout + 3)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Problem('Timed out or failed while fetching the subscription URL.') from exc

    if res.returncode != 0:
        err = res.stderr.decode('utf-8', errors='replace').strip().splitlines()
        detail = (' ' + err[-1][:160]) if err else ''
        raise Problem('Could not fetch subscription URL.' + detail)
    if len(res.stdout) > max_bytes:
        raise Problem('Subscription response exceeds the 2 MiB limit.')
    text = res.stdout.decode('utf-8', errors='replace')
    if not text.strip():
        raise Problem('The subscription URL returned an empty response.')
    return text


def b64decode_text(value):
    if not value:
        return ''
    s = value.strip().replace('-', '+').replace('_', '/')
    pad = (-len(s)) % 4
    if pad:
        s += '=' * pad
    try:
        return base64.b64decode(s).decode('utf-8', errors='replace')
    except Exception:
        return ''


def split_host_port(value, default_port):
    value = value.strip()
    if not value:
        return '', default_port
    if value.startswith('['):
        end = value.find(']')
        if end != -1:
            host = value[1:end]
            rest = value[end + 1 :]
            if rest.startswith(':') and rest[1:].isdigit():
                return host, int(rest[1:])
            return host, default_port
    if value.count(':') == 1:
        host, port_str = value.rsplit(':', 1)
        if port_str.isdigit():
            return host, int(port_str)
    return value, default_port


def _split_fragment_query(body):
    remark = ''
    if '#' in body:
        body, frag = body.split('#', 1)
        remark = unquote(frag).strip()
    body = body.replace('/?', '?')
    query_str = ''
    if '?' in body:
        body, query_str = body.split('?', 1)
    params = {}
    for pair in query_str.split('&'):
        if '=' in pair:
            k, v = pair.split('=', 1)
            params[unquote(k)] = unquote(v)
    return body, params, remark


def _apply_common_tls_and_transport(p, params, default_transport='tcp'):
    p_lower = {k.lower(): v for k, v in params.items()}
    security = (p_lower.get('security') or '').lower()
    if not security and p.get('flow'):
        security = 'tls'
    if security in ('tls', 'reality') or p['protocol'] == 'trojan' and security != 'none':
        p['tls'] = True
        p['sni'] = params.get('sni') or params.get('peer') or params.get('host') or ''
        p['alpn'] = params.get('alpn') or ''
        fp = params.get('fp') or ''
        if fp:
            p['utls_fp'] = fp
        p['pin_sha256'] = params.get('pcs') or p_lower.get('pinsha256') or ''
        p['ech_config'] = params.get('ech') or ''
        insecure = p_lower.get('allowinsecure') or p_lower.get('insecure') or p_lower.get('allow_insecure')
        if insecure in ('1', 'true', 'yes'):
            p['insecure'] = True
        elif insecure in ('0', 'false', 'no'):
            p['insecure'] = False
        if security == 'reality':
            p['reality'] = True
            p['reality_pbk'] = params.get('pbk') or ''
            p['reality_sid'] = params.get('sid') or ''
            p['reality_spx'] = params.get('spx') or ''

    transport = (params.get('type') or default_transport).lower()
    if transport in ('raw', 'tcp'):
        transport = 'tcp'
    elif transport in ('h2', 'http'):
        transport = 'http'
    elif transport in ('kcp', 'mkcp'):
        transport = 'mkcp'
    elif transport == 'splithttp':
        transport = 'xhttp'
    if transport in profiles.TRANSPORTS:
        p['transport'] = transport

    if transport == 'ws':
        p['ws_host'] = params.get('host') or ''
        p['ws_path'] = params.get('path') or '/'
    elif transport == 'http':
        p['http_host'] = params.get('host') or ''
        p['http_path'] = params.get('path') or '/'
    elif transport == 'httpupgrade':
        p['http_host'] = params.get('host') or ''
        p['http_path'] = params.get('path') or '/'
    elif transport == 'grpc':
        p['grpc_service'] = params.get('serviceName') or params.get('path') or ''
        p['grpc_multi'] = (params.get('mode') or '').lower() == 'multi'
    elif transport == 'xhttp':
        p['http_host'] = params.get('host') or ''
        p['http_path'] = params.get('path') or '/'
        p['xhttp_mode'] = params.get('mode') or 'auto'
    elif transport == 'mkcp':
        p['mkcp_header'] = params.get('headerType') or 'none'
        p['mkcp_seed'] = params.get('seed') or ''
    elif transport == 'tcp':
        guise = params.get('headerType') or 'none'
        if guise == 'http':
            p['tcp_guise'] = 'http'
            p['tcp_http_host'] = params.get('host') or ''
            p['tcp_http_path'] = params.get('path') or '/'


def _parse_vmess(body):
    p = profiles.defaults('vmess')
    notes = []
    decoded = b64decode_text(body)
    info = None
    if decoded.lstrip().startswith('{'):
        try:
            info = json.loads(decoded)
        except ValueError:
            info = None
    if isinstance(info, dict):
        p['server'] = str(info.get('add') or '')
        p['port'] = int(info.get('port') or 443)
        p['uuid'] = str(info.get('id') or '')
        p['alter_id'] = int(info.get('aid') or 0)
        p['security'] = str(info.get('scy') or info.get('security') or 'auto')
        if p['security'] not in profiles.VMESS_SECURITIES:
            p['security'] = 'auto'
        p['name'] = str(info.get('ps') or '').strip()
        net = str(info.get('net') or 'tcp').lower()
        params = {
            'type': net,
            'host': str(info.get('host') or ''),
            'path': unquote(str(info.get('path') or '')),
            'headerType': str(info.get('type') or 'none'),
            'seed': str(info.get('seed') or ''),
            'security': 'tls' if str(info.get('tls') or '').lower() in ('tls', '1', 'true') else '',
            'sni': str(info.get('sni') or info.get('host') or ''),
            'alpn': str(info.get('alpn') or ''),
            'fp': str(info.get('fp') or ''),
            'pcs': str(info.get('pcs') or ''),
            'ech': str(info.get('ech') or ''),
        }
        ins = info.get('allowInsecure') or info.get('allowinsecure') or info.get('insecure')
        if ins is not None:
            params['allowInsecure'] = '1' if str(ins).lower() in ('1', 'true') else '0'
        _apply_common_tls_and_transport(p, params)
        return p, notes

    # Shadowrocket / vmess://base64(auto:uuid@host:port)?...
    main, params, remark = _split_fragment_query(body)
    p['name'] = remark
    auth_host = b64decode_text(main) if '@' not in main else main
    if '@' not in auth_host:
        raise Problem('Unrecognized VMess link format.')
    userinfo, host_port = auth_host.rsplit('@', 1)
    if ':' in userinfo:
        sec, uid = userinfo.split(':', 1)
        p['security'] = sec if sec in profiles.VMESS_SECURITIES else 'auto'
        p['uuid'] = uid
    else:
        p['uuid'] = userinfo
    p['server'], p['port'] = split_host_port(host_port, 443)
    if 'obfs' in params and 'type' not in params:
        params['type'] = 'ws' if params['obfs'] == 'websocket' else params['obfs']
    if 'obfsParam' in params and 'host' not in params:
        try:
            ob = json.loads(params['obfsParam'])
            if isinstance(ob, dict):
                params['host'] = ob.get('Host', '')
        except ValueError:
            params['host'] = params['obfsParam']
    if params.get('tls') in ('1', 'tls', 'true'):
        params['security'] = 'tls'
    if 'peer' in params and 'sni' not in params:
        params['sni'] = params['peer']
    _apply_common_tls_and_transport(p, params)
    return p, notes


def _parse_vless(body):
    p = profiles.defaults('vless')
    notes = []
    main, params, remark = _split_fragment_query(body)
    if '@' not in main:
        raise Problem('VLESS link must contain UUID@server:port.')
    uid, host_port = main.split('@', 1)
    p['uuid'] = unquote(uid).strip()
    p['server'], p['port'] = split_host_port(host_port, 443)
    p['name'] = remark
    p['encryption'] = params.get('encryption') or 'none'
    p['flow'] = params.get('flow') or ''
    _apply_common_tls_and_transport(p, params)
    if p['transport'] in ('xhttp', 'mkcp'):
        p['core'] = 'xray'
        notes.append('Selected Xray core for %s transport.' % p['transport'])
    return p, notes


def _parse_trojan(body):
    p = profiles.defaults('trojan')
    main, params, remark = _split_fragment_query(body)
    if '@' not in main:
        raise Problem('Trojan link must contain password@server:port.')
    pwd, host_port = main.split('@', 1)
    p['password'] = unquote(pwd)
    p['server'], p['port'] = split_host_port(host_port, 443)
    p['name'] = remark
    _apply_common_tls_and_transport(p, params)
    return p, []


def _parse_ss(body):
    p = profiles.defaults('shadowsocks')
    notes = []
    main, params, remark = _split_fragment_query(body)
    p['name'] = remark

    if '@' in main:
        userinfo_part, host_port = main.rsplit('@', 1)
        p['server'], p['port'] = split_host_port(host_port, 8388)
        decoded_user = unquote(userinfo_part)
        if ':' not in decoded_user:
            decoded_user = b64decode_text(decoded_user)
        if ':' not in decoded_user:
            raise Problem('Could not parse Shadowsocks method and password.')
        method, pwd = decoded_user.split(':', 1)
    else:
        decoded = b64decode_text(main)
        if '@' not in decoded:
            raise Problem('Could not parse Shadowsocks link.')
        userinfo_part, host_port = decoded.rsplit('@', 1)
        p['server'], p['port'] = split_host_port(host_port, 8388)
        if ':' not in userinfo_part:
            raise Problem('Could not parse Shadowsocks method and password.')
        method, pwd = userinfo_part.split(':', 1)

    method = method.strip().lower()
    if method in ('chacha20-poly1305', 'xchacha20-poly1305'):
        method = 'chacha20-ietf-poly1305'
    if method not in profiles.SS_METHODS:
        notes.append('Unsupported SS method "%s"; defaulted to aes-256-gcm.' % method)
        method = 'aes-256-gcm'
    p['ss_method'] = method
    p['password'] = pwd
    p['uot'] = params.get('udp') in ('1', 'true') or params.get('uot') in ('1', 'true')

    if params.get('plugin'):
        plugin_raw = params['plugin']
        if ';' in plugin_raw:
            plug_name, plug_opts = plugin_raw.split(';', 1)
        else:
            plug_name, plug_opts = plugin_raw, ''
        if plug_name == 'simple-obfs':
            plug_name = 'obfs-local'
        if plug_name == 'shadow-tls':
            p['shadowtls'] = True
            for item in plug_opts.split(';'):
                if '=' not in item:
                    continue
                k, v = item.split('=', 1)
                if k == 'host':
                    p['shadowtls_sni'] = v
                elif k in ('passwd', 'password'):
                    p['shadowtls_password'] = v
                elif k in ('v1', 'v2', 'v3') and v == '1':
                    p['shadowtls_version'] = k[1:]
                elif k == 'version' and v in ('1', '2', '3'):
                    p['shadowtls_version'] = v
        else:
            p['plugin'] = plug_name
            p['plugin_opts'] = plug_opts

    if params.get('shadow-tls'):
        raw_st = b64decode_text(params['shadow-tls'])
        try:
            st = json.loads(raw_st)
        except ValueError:
            st = {}
        if isinstance(st, dict) and st:
            p['shadowtls'] = True
            if str(st.get('version', '')) in ('1', '2', '3'):
                p['shadowtls_version'] = str(st['version'])
            p['shadowtls_password'] = str(st.get('password') or '')
            p['shadowtls_sni'] = str(st.get('host') or '')
            p['shadowtls_fp'] = str(st.get('fingerprint') or '')

    if params.get('type'):
        _apply_common_tls_and_transport(p, params)
    return p, notes


def _parse_ssr(body):
    p = profiles.defaults('shadowsocksr')
    decoded = b64decode_text(body)
    if not decoded:
        raise Problem('Invalid base64 payload in ShadowsocksR link.')
    decoded = decoded.replace('/?', '?')
    head, _, query = decoded.partition('?')
    parts = head.split(':')
    if len(parts) < 6:
        raise Problem('ShadowsocksR link is missing required fields.')
    p['password'] = b64decode_text(parts[-1])
    p['ssr_obfs'] = parts[-2] if parts[-2] in profiles.SSR_OBFS else 'plain'
    p['ssr_method'] = parts[-3] if parts[-3] in profiles.SSR_METHODS else 'aes-256-cfb'
    p['ssr_protocol'] = parts[-4] if parts[-4] in profiles.SSR_PROTOCOLS else 'origin'
    p['port'] = int(parts[-5]) if parts[-5].isdigit() else 8388
    host_raw = ':'.join(parts[:-5]).strip('[]')
    p['server'] = host_raw

    for pair in query.split('&'):
        if '=' not in pair:
            continue
        k, v = pair.split('=', 1)
        if k == 'obfsparam':
            p['ssr_obfs_param'] = b64decode_text(v)
        elif k == 'protoparam':
            p['ssr_protocol_param'] = b64decode_text(v)
        elif k == 'remarks':
            p['name'] = b64decode_text(v).strip()
    return p, []


def _parse_hysteria(body):
    p = profiles.defaults('hysteria')
    main, params, remark = _split_fragment_query(body)
    p['server'], p['port'] = split_host_port(main, 443)
    p['name'] = remark
    p['auth_type'] = 'string'
    p['auth_password'] = params.get('auth') or ''
    p['obfs_password'] = params.get('obfsParam') or ''
    p['sni'] = params.get('peer') or params.get('sni') or ''
    p['alpn'] = params.get('alpn') or ''
    p['pin_sha256'] = params.get('pcs') or params.get('pinSHA256') or ''
    p['up_mbps'] = int(params.get('upmbps') or 10)
    p['down_mbps'] = int(params.get('downmbps') or 50)
    p['hop_ports'] = params.get('mport') or ''
    ins = params.get('allowinsecure') or params.get('allowInsecure') or params.get('insecure')
    p['insecure'] = ins in ('1', 'true')
    return p, []


def _parse_hysteria2(body):
    p = profiles.defaults('hysteria2')
    main, params, remark = _split_fragment_query(body)
    p['name'] = remark
    if '@' in main:
        auth, host_port = main.split('@', 1)
        p['auth_password'] = unquote(auth)
    else:
        host_port = main
    p['server'], p['port'] = split_host_port(host_port, 443)
    pl = {k.lower(): v for k, v in params.items()}
    p['sni'] = pl.get('sni') or ''
    p['pin_sha256'] = pl.get('pcs') or pl.get('pinsha256') or ''
    p['insecure'] = (pl.get('allowinsecure') or pl.get('insecure')) in ('1', 'true')
    p['up_mbps'] = int(pl.get('upmbps') or 0)
    p['down_mbps'] = int(pl.get('downmbps') or 0)
    p['hop_ports'] = pl.get('mport') or ''
    if pl.get('obfs-password') or pl.get('obfs_password'):
        obfs = pl.get('obfs') or 'salamander'
        p['obfs_type'] = obfs if obfs in profiles.HY2_OBFS else 'salamander'
        p['obfs_password'] = pl.get('obfs-password') or pl.get('obfs_password') or ''
    return p, []


def _parse_tuic(body):
    p = profiles.defaults('tuic')
    main, params, remark = _split_fragment_query(body)
    p['name'] = remark
    if '@' in main:
        auth, host_port = main.split('@', 1)
        auth_dec = unquote(auth) if ':' not in auth else auth
        if ':' in auth_dec:
            uid, pwd = auth_dec.split(':', 1)
            p['uuid'] = unquote(uid)
            p['password'] = unquote(pwd)
    else:
        host_port = main
    p['server'], p['port'] = split_host_port(host_port, 443)
    pl = {k.lower(): v for k, v in params.items()}
    p['sni'] = pl.get('sni') or ''
    p['disable_sni'] = pl.get('disable_sni') in ('1', 'true')
    p['pin_sha256'] = pl.get('pcs') or pl.get('pinsha256') or ''
    p['alpn'] = pl.get('alpn') or 'h3'
    cc = pl.get('congestion_control') or 'cubic'
    p['congestion'] = cc if cc in profiles.TUIC_CONGESTION else 'cubic'
    urm = pl.get('udp_relay_mode') or 'native'
    p['udp_relay_mode'] = urm if urm in profiles.TUIC_UDP_MODE else 'native'
    p['insecure'] = (pl.get('allowinsecure') or pl.get('insecure') or pl.get('allow_insecure')) in ('1', 'true')
    return p, []


def _parse_wireguard(body):
    p = profiles.defaults('wireguard')
    main, params, remark = _split_fragment_query(body)
    p['name'] = remark
    if '@' not in main:
        raise Problem('WireGuard link must contain privateKey@server:port.')
    priv, host_port = main.split('@', 1)
    p['private_key'] = unquote(priv)
    p['server'], p['port'] = split_host_port(host_port, 51820)
    pl = {k.lower(): v for k, v in params.items()}
    p['public_key'] = pl.get('publickey') or ''
    p['pre_shared_key'] = pl.get('presharedkey') or ''
    addrs = [a.strip() for a in (pl.get('address') or pl.get('ip') or '').split(',') if a.strip()]
    if pl.get('ipv6'):
        addrs.extend(a.strip() for a in pl['ipv6'].split(',') if a.strip())
    p['local_address'] = ', '.join(addrs)
    p['reserved'] = pl.get('reserved') or ''
    if (pl.get('mtu') or '').isdigit():
        p['mtu'] = int(pl['mtu'])
    ka = pl.get('persistent-keepalive') or pl.get('keepalive') or '25'
    if str(ka).isdigit():
        p['keepalive'] = int(ka)
    return p, []


def _parse_socks_http(scheme, body):
    is_http = scheme in ('http', 'https')
    p = profiles.defaults('http' if is_http else 'socks5')
    main, params, remark = _split_fragment_query(body)
    p['name'] = remark
    if not is_http and '@' not in main and ':' not in main:
        main = b64decode_text(main)
    if '@' in main:
        auth, host_port = main.rsplit('@', 1)
        if not is_http and ':' not in auth:
            auth = b64decode_text(auth)
        if ':' in auth:
            p['username'], p['password'] = (unquote(x) for x in auth.split(':', 1))
        else:
            p['username'] = unquote(auth)
    else:
        host_port = main
    default_port = 1080 if not is_http else (443 if scheme == 'https' else 8080)
    p['server'], p['port'] = split_host_port(host_port, default_port)
    pl = {k.lower(): v for k, v in params.items()}
    p['uot'] = pl.get('uot') in ('1', 'true')
    if scheme == 'https' or pl.get('security') == 'tls':
        tls_params = dict(params)
        if scheme == 'https' and not tls_params.get('security'):
            tls_params['security'] = 'tls'
        _apply_common_tls_and_transport(p, tls_params)
        p['tls'] = True
    return p, []


def _parse_json_outbound(text):
    try:
        obj = json.loads(text)
    except ValueError as exc:
        raise Problem('Invalid JSON: ' + str(exc)) from None
    if not isinstance(obj, dict):
        raise Problem('Pasted JSON must be a sing-box or Xray outbound object.')
    if isinstance(obj.get('type'), str) and obj['type'].strip():
        proto = 'sing-box'
    elif isinstance(obj.get('protocol'), str) and obj['protocol'].strip():
        proto = 'xray'
    else:
        raise Problem('JSON must contain a "type" (sing-box) or "protocol" (Xray) field.')
    p = profiles.defaults(proto)
    p['custom_outbound'] = json.dumps(obj, ensure_ascii=False, indent=2)
    server, port = profiles.extract_custom_endpoint(proto, p['custom_outbound'])
    p['server'] = server
    p['port'] = port
    p['name'] = _fit_utf8(obj.get('tag') or ('Imported ' + profiles.PROTOCOL_LABELS[proto]))
    return p, ['Imported raw %s outbound JSON.' % profiles.PROTOCOL_LABELS[proto]]


def parse(raw_text):
    if not isinstance(raw_text, str) or not raw_text.strip():
        raise Problem('Paste a share link (vless://, vmess://, ss://, ...) or outbound JSON.')
    text = raw_text.strip()
    if len(text) > 32768:
        raise Problem('Imported link or JSON exceeds 32 KiB.')
    if text.startswith('{'):
        return _parse_json_outbound(text)

    if '://' not in text:
        decoded = b64decode_text(text)
        if '://' in decoded:
            text = decoded.strip().splitlines()[0].strip()
        elif decoded.lstrip().startswith('{'):
            return _parse_json_outbound(decoded.lstrip())
        else:
            raise Problem('Unsupported link or JSON format.')

    scheme, body = text.split('://', 1)
    scheme = scheme.lower().strip()
    if scheme == 'vmess':
        p, notes = _parse_vmess(body)
    elif scheme == 'vless':
        p, notes = _parse_vless(body)
    elif scheme == 'trojan':
        p, notes = _parse_trojan(body)
    elif scheme == 'ss':
        p, notes = _parse_ss(body)
    elif scheme == 'ssr':
        p, notes = _parse_ssr(body)
    elif scheme == 'hysteria':
        p, notes = _parse_hysteria(body)
    elif scheme in ('hysteria2', 'hy2'):
        p, notes = _parse_hysteria2(body)
    elif scheme == 'tuic':
        p, notes = _parse_tuic(body)
    elif scheme in ('wireguard', 'wg'):
        p, notes = _parse_wireguard(body)
    elif scheme in ('socks', 'socks5', 'socks5h', 'http', 'https'):
        p, notes = _parse_socks_http(scheme, body)
    else:
        raise Problem('Unsupported URI scheme: ' + scheme + '://')

    if not p['name']:
        p['name'] = _fit_utf8(
            '%s (%s)' % (profiles.PROTOCOL_LABELS[p['protocol']], p['server'])
            if p['server']
            else profiles.PROTOCOL_LABELS[p['protocol']]
        )
    else:
        p['name'] = _fit_utf8(p['name'])
    return p, notes


def parse_many(raw_text, limit=256):
    if not isinstance(raw_text, str) or not raw_text.strip():
        raise Problem('Paste one or more share links, base64 subscription data, or outbound JSON.')
    text = raw_text.lstrip('\ufeff').strip()
    if len(text.encode('utf-8', errors='replace')) > 2 * 1024 * 1024:
        raise Problem('Subscription payload exceeds 2 MiB.')

    items = []
    skipped = []

    def try_add(label, fn):
        if len(items) >= limit:
            return
        try:
            draft, notes = fn()
            norm = profiles.normalize(draft)
            items.append({'profile': norm, 'notes': notes})
        except (Problem, ValueError, TypeError) as exc:
            skipped.append({'index': label, 'reason': str(exc)})

    if text.startswith('{') or text.startswith('['):
        try:
            data = json.loads(text)
        except ValueError as exc:
            raise Problem('Invalid JSON: ' + str(exc)) from None
        if isinstance(data, dict) and (isinstance(data.get('outbounds'), list) or isinstance(data.get('endpoints'), list)):
            entries = [
                *(data.get('endpoints') if isinstance(data.get('endpoints'), list) else []),
                *(data.get('outbounds') if isinstance(data.get('outbounds'), list) else []),
            ]
        elif isinstance(data, list):
            entries = data
        elif isinstance(data, dict):
            entries = [data]
        else:
            raise Problem('JSON must be an outbound object, list, or sing-box/Xray config.')

        for idx, entry in enumerate(entries, 1):
            if not isinstance(entry, dict):
                skipped.append({'index': idx, 'reason': 'Expected a JSON object.'})
                continue
            kind = str(entry.get('type') or entry.get('protocol') or '').lower()
            if kind in SKIP_JSON_OUTBOUNDS:
                continue
            try_add(idx, lambda e=entry: _parse_json_outbound(json.dumps(e, ensure_ascii=False)))
    else:
        source = text
        if '://' not in source:
            decoded = b64decode_text(source)
            stripped = decoded.lstrip('\ufeff').strip()
            if stripped.startswith('{') or stripped.startswith('['):
                return parse_many(stripped, limit=limit)
            if '://' in stripped:
                source = stripped
            else:
                raise Problem('Unsupported link, subscription, or JSON format.')

        for idx, raw_line in enumerate(source.splitlines(), 1):
            line = raw_line.strip()
            if not line or line.startswith('#'):
                continue
            try_add(idx, lambda s=line: parse(s))

    if not items:
        detail = skipped[0]['reason'] if skipped else 'No supported proxy clients found.'
        raise Problem(detail)
    return items, skipped
