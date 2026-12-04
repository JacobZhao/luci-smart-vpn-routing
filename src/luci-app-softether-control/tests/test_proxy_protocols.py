"""Tests for merged PassWall2 protocols: URI/JSON import, profile validation, core configs, and routing."""

import base64
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1] / 'root'
sys.path.insert(0, str(ROOT / 'usr/libexec/softether-control'))

import clientids
import diagnostics
import l2tpprofiles
import policyroute
import proxy
import proxyclients
import proxyconfig
import proxyimport
import proxyprofiles
import routing
import servicepaths
from router import Problem


HAS_SINGBOX = shutil.which('sing-box') is not None
HAS_XRAY = shutil.which('xray') is not None


def _b64(text):
    return base64.b64encode(text.encode()).decode()


def _sb_validate(cfg):
    with tempfile.NamedTemporaryFile('w', suffix='.json') as f:
        json.dump(cfg, f)
        f.flush()
        res = subprocess.run(['sing-box', 'check', '-c', f.name], capture_output=True, text=True)
        if res.returncode != 0:
            raise AssertionError('sing-box check failed: ' + res.stderr.strip())


def _xray_validate(cfg):
    with tempfile.NamedTemporaryFile('w', suffix='.json') as f:
        json.dump(cfg, f)
        f.flush()
        res = subprocess.run(['xray', 'run', '-test', '-c', f.name], capture_output=True, text=True)
        if res.returncode != 0:
            raise AssertionError('xray run -test failed: ' + (res.stdout + res.stderr).strip())


class ProxyImportTests(unittest.TestCase):
    def test_all_protocols_uri_and_json(self):
        uid = '11111111-1111-1111-1111-111111111111'

        # 1. HTTP & HTTPS
        p, _ = proxyimport.parse('http://user1:pass1@198.51.100.1:8080#MyHTTP')
        self.assertEqual((p['protocol'], p['server'], p['port'], p['username'], p['password'], p['tls']),
                         ('http', '198.51.100.1', 8080, 'user1', 'pass1', False))
        p, _ = proxyimport.parse('https://user2:pass2@[2001:db8::1]:8443?sni=proxy.example.com#MyHTTPS')
        self.assertEqual((p['protocol'], p['server'], p['port'], p['tls'], p['sni']),
                         ('http', '2001:db8::1', 8443, True, 'proxy.example.com'))

        # 2. Socks5
        p, _ = proxyimport.parse('socks5://u1:p1@198.51.100.2:1080?uot=1#MySocks')
        self.assertEqual((p['protocol'], p['server'], p['port'], p['username'], p['password'], p['uot']),
                         ('socks5', '198.51.100.2', 1080, 'u1', 'p1', True))

        # 3. Shadowsocks (SIP002 + plugin + shadow-tls + WS/TLS)
        user_b64 = _b64('aes-256-gcm:secret-ss').rstrip('=')
        p, _ = proxyimport.parse(f'ss://{user_b64}@198.51.100.3:8388/?plugin=obfs-local%3Bobfs%3Dhttp#MySS')
        self.assertEqual((p['protocol'], p['ss_method'], p['password'], p['plugin'], p['plugin_opts']),
                         ('shadowsocks', 'aes-256-gcm', 'secret-ss', 'obfs-local', 'obfs=http'))

        st_b64 = _b64(json.dumps({'version': 3, 'password': 'st-pw', 'host': 'cdn.example.com'}))
        p, _ = proxyimport.parse(f'ss://2022-blake3-aes-256-gcm:abc%3D@198.51.100.3:8388?shadow-tls={st_b64}#SS-ST')
        self.assertTrue(p['shadowtls'])
        self.assertEqual((p['shadowtls_version'], p['shadowtls_password'], p['shadowtls_sni']),
                         ('3', 'st-pw', 'cdn.example.com'))

        # 4. ShadowsocksR
        ssr_body = f"198.51.100.4:8388:auth_aes128_md5:aes-256-cfb:tls1.2_ticket_auth:{_b64('ssr-pass').rstrip('=')}/?obfsparam={_b64('a.example.com').rstrip('=')}&remarks={_b64('MySSR').rstrip('=')}"
        p, _ = proxyimport.parse('ssr://' + _b64(ssr_body).rstrip('='))
        self.assertEqual((p['protocol'], p['server'], p['port'], p['ssr_method'], p['ssr_protocol'], p['ssr_obfs'], p['password'], p['name']),
                         ('shadowsocksr', '198.51.100.4', 8388, 'aes-256-cfb', 'auth_aes128_md5', 'tls1.2_ticket_auth', 'ssr-pass', 'MySSR'))

        # 5. Trojan
        p, _ = proxyimport.parse('trojan://trojan-pw@198.51.100.5:443?sni=t.example.com&type=grpc&serviceName=mygrpc#MyTrojan')
        self.assertEqual((p['protocol'], p['password'], p['tls'], p['transport'], p['grpc_service']),
                         ('trojan', 'trojan-pw', True, 'grpc', 'mygrpc'))

        # 6. VMess (JSON + Shadowrocket)
        vmess_json = {
            'v': '2', 'ps': 'MyVMess', 'add': '198.51.100.6', 'port': '443',
            'id': uid, 'aid': '0', 'scy': 'aes-128-gcm', 'net': 'ws',
            'host': 'ws.example.com', 'path': '/ws?ed=2048', 'tls': 'tls', 'sni': 'ws.example.com'
        }
        p, _ = proxyimport.parse('vmess://' + _b64(json.dumps(vmess_json)))
        self.assertEqual((p['protocol'], p['uuid'], p['security'], p['transport'], p['ws_path'], p['tls']),
                         ('vmess', uid, 'aes-128-gcm', 'ws', '/ws?ed=2048', True))

        # 7. VLESS (Reality + XHTTP)
        p, _ = proxyimport.parse(
            f'vless://{uid}@198.51.100.7:443?security=reality&sni=www.example.com&fp=chrome&pbk=PUBKEY&sid=0123abcd&flow=xtls-rprx-vision#MyVLESS'
        )
        self.assertEqual((p['protocol'], p['uuid'], p['tls'], p['reality'], p['reality_pbk'], p['reality_sid'], p['flow']),
                         ('vless', uid, True, True, 'PUBKEY', '0123abcd', 'xtls-rprx-vision'))

        p, _ = proxyimport.parse(f'vless://{uid}@198.51.100.7:443?type=xhttp&mode=packet-up&host=x.example.com&path=/xh&security=tls#VlessXhttp')
        self.assertEqual((p['transport'], p['xhttp_mode'], p['core']), ('xhttp', 'packet-up', 'xray'))

        # 8. Hysteria v1
        p, _ = proxyimport.parse('hysteria://198.51.100.8:443?upmbps=20&downmbps=100&auth=hy1-auth&obfsParam=hy1-obfs&mport=20000-20050#MyHy1')
        self.assertEqual((p['protocol'], p['up_mbps'], p['down_mbps'], p['auth_password'], p['obfs_password'], p['hop_ports']),
                         ('hysteria', 20, 100, 'hy1-auth', 'hy1-obfs', '20000-20050'))

        # 9. Hysteria2
        p, _ = proxyimport.parse('hy2://hy2-pass@198.51.100.9:443?sni=hy2.example.com&obfs=salamander&obfs-password=sal-pw&mport=30000-30100#MyHy2')
        self.assertEqual((p['protocol'], p['auth_password'], p['obfs_type'], p['obfs_password'], p['hop_ports']),
                         ('hysteria2', 'hy2-pass', 'salamander', 'sal-pw', '30000-30100'))

        # 10. TUIC
        p, _ = proxyimport.parse(f'tuic://{uid}:tuic-pw@198.51.100.10:443?congestion_control=bbr&udp_relay_mode=quic&alpn=h3#MyTUIC')
        self.assertEqual((p['protocol'], p['uuid'], p['password'], p['congestion'], p['udp_relay_mode'], p['alpn']),
                         ('tuic', uid, 'tuic-pw', 'bbr', 'quic', 'h3'))

        # 11. WireGuard
        priv = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='
        pub = 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB='
        p, _ = proxyimport.parse(f'wireguard://{priv}@198.51.100.11:51820?publickey={pub}&address=10.8.0.2/32&mtu=1380&reserved=1,2,3#MyWG')
        self.assertEqual((p['protocol'], p['private_key'], p['public_key'], p['local_address'], p['mtu'], p['reserved']),
                         ('wireguard', priv, pub, '10.8.0.2/32', 1380, '1,2,3'))

        # 12. sing-box & Xray raw JSON
        sb_json = json.dumps({'type': 'trojan', 'tag': 'custom-sb', 'server': '198.51.100.12', 'server_port': 443, 'password': 'pw'})
        p, _ = proxyimport.parse(sb_json)
        self.assertEqual((p['protocol'], p['server'], p['port'], p['name']), ('sing-box', '198.51.100.12', 443, 'custom-sb'))

        xray_json = json.dumps({'protocol': 'socks', 'tag': 'custom-xray', 'settings': {'servers': [{'address': '198.51.100.13', 'port': 1080}]}})
        p, _ = proxyimport.parse(xray_json)
        self.assertEqual((p['protocol'], p['server'], p['port'], p['name']), ('xray', '198.51.100.13', 1080, 'custom-xray'))


class ProxyConfigValidationTests(unittest.TestCase):
    @unittest.skipUnless(HAS_SINGBOX, 'sing-box binary not installed')
    def test_singbox_all_supported_protocols(self):
        uid = '11111111-1111-1111-1111-111111111111'
        priv = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='
        pub = 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB='

        cases = [
            ('http', {'server': '198.51.100.1', 'port': 8080, 'username': 'u', 'password': 'p', 'tls': True, 'sni': 'example.com'}),
            ('socks5', {'server': '198.51.100.2', 'port': 1080, 'username': 'u', 'password': 'p', 'uot': True}),
            ('shadowsocks', {'server': '198.51.100.3', 'port': 8388, 'ss_method': 'aes-256-gcm', 'password': 'pw', 'shadowtls': True, 'shadowtls_version': '3', 'shadowtls_password': 'stpw', 'shadowtls_sni': 'example.com'}),
            ('trojan', {'server': '198.51.100.4', 'port': 443, 'password': 'pw', 'tls': True, 'sni': 'example.com', 'transport': 'ws', 'ws_path': '/ws?ed=2048', 'ws_host': 'example.com'}),
            ('vmess', {'server': '198.51.100.5', 'port': 443, 'uuid': uid, 'security': 'auto', 'tls': True, 'sni': 'example.com', 'transport': 'grpc', 'grpc_service': 'svc'}),
            ('vless', {'server': '198.51.100.6', 'port': 443, 'uuid': uid, 'tls': True, 'reality': True, 'reality_pbk': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', 'reality_sid': '0123abcd', 'sni': 'example.com', 'flow': 'xtls-rprx-vision'}),
            ('hysteria', {'server': '198.51.100.7', 'port': 443, 'up_mbps': 10, 'down_mbps': 50, 'auth_type': 'string', 'auth_password': 'pw', 'hop_ports': '20000-20010', 'sni': 'example.com'}),
            ('hysteria2', {'server': '198.51.100.8', 'port': 443, 'auth_password': 'pw', 'obfs_type': 'salamander', 'obfs_password': 'opw', 'hop_ports': '30000-30020', 'sni': 'example.com'}),
            ('tuic', {'server': '198.51.100.9', 'port': 443, 'uuid': uid, 'password': 'pw', 'congestion': 'bbr', 'udp_relay_mode': 'native', 'sni': 'example.com'}),
            ('wireguard', {'server': '198.51.100.10', 'port': 51820, 'private_key': priv, 'public_key': pub, 'local_address': '10.0.0.2/32', 'reserved': '1,2,3'}),
            ('sing-box', {'custom_outbound': json.dumps({'type': 'http', 'server': '198.51.100.11', 'server_port': 8080})}),
        ]

        for proto, overrides in cases:
            p = dict(proxyprofiles.defaults(proto), name='test-' + proto, **overrides)
            norm = proxyprofiles.normalize(p)
            # On macOS, sing-box rejects Linux fwmark in `check`, so validate schema with mark=0
            cfg = proxyconfig.generate_singbox(norm, 'pxy00000001', proxyconfig.tun_cidr(0), mark=0, sb_version=(1, 14), has_gvisor=True)
            _sb_validate(cfg)
            # And verify Linux mark injection separately
            cfg_marked = proxyconfig.generate_singbox(norm, 'pxy00000001', proxyconfig.tun_cidr(0), mark=policyroute.TRANSPORT_MARK, sb_version=(1, 14), has_gvisor=True)
            self.assertEqual(cfg_marked['route']['default_mark'], policyroute.TRANSPORT_MARK)

        # Verify bridged SOCKS mode for SSR / SS-Rust / Xray-bridged
        bridge_cfg = proxyconfig.generate_singbox(
            proxyprofiles.defaults('shadowsocksr'), 'pxy00000002', proxyconfig.tun_cidr(1), mark=0,
            sb_version=(1, 14), has_gvisor=True, socks_bridge_port=10808,
        )
        _sb_validate(bridge_cfg)

        # Verify older sing-box < 1.11 adaptation (WireGuard in outbounds + inet4_address)
        wg_old = proxyconfig.generate_singbox(
            dict(proxyprofiles.defaults('wireguard'), server='198.51.100.10', port=51820, private_key=priv, public_key=pub, local_address='10.0.0.2/32'),
            'pxy00000003', proxyconfig.tun_cidr(2), mark=policyroute.TRANSPORT_MARK, sb_version=(1, 9), has_gvisor=False,
        )
        self.assertNotIn('endpoints', wg_old)
        self.assertEqual(wg_old['outbounds'][0]['type'], 'wireguard')
        self.assertEqual(wg_old['outbounds'][0]['routing_mark'], policyroute.TRANSPORT_MARK)
        self.assertEqual(wg_old['inbounds'][0]['inet4_address'], '198.18.202.1/30')

    @unittest.skipUnless(HAS_XRAY, 'xray binary not installed')
    def test_xray_all_supported_protocols(self):
        uid = '11111111-1111-1111-1111-111111111111'
        priv = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='
        pub = 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB='

        cases = [
            ('http', {'server': '198.51.100.1', 'port': 8080, 'username': 'u', 'password': 'p'}),
            ('socks5', {'server': '198.51.100.2', 'port': 1080, 'username': 'u', 'password': 'p'}),
            ('shadowsocks', {'server': '198.51.100.3', 'port': 8388, 'ss_method': 'aes-256-gcm', 'password': 'pw'}),
            ('trojan', {'server': '198.51.100.4', 'port': 443, 'password': 'pw', 'tls': True, 'sni': 'example.com', 'transport': 'grpc', 'grpc_service': 'svc'}),
            ('vmess', {'server': '198.51.100.5', 'port': 443, 'uuid': uid, 'tls': True, 'sni': 'example.com', 'transport': 'ws', 'ws_path': '/ws'}),
            ('vless', {'server': '198.51.100.6', 'port': 443, 'uuid': uid, 'tls': True, 'sni': 'example.com', 'transport': 'xhttp', 'xhttp_mode': 'auto'}),
            ('vless', {'server': '198.51.100.6', 'port': 443, 'uuid': uid, 'tls': True, 'reality': True, 'reality_pbk': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', 'reality_sid': '0123abcd', 'sni': 'example.com', 'flow': 'xtls-rprx-vision'}),
            ('hysteria2', {'server': '198.51.100.8', 'port': 443, 'auth_password': 'pw', 'obfs_type': 'salamander', 'obfs_password': 'opw', 'hop_ports': '30000-30020', 'sni': 'example.com'}),
            ('wireguard', {'server': '198.51.100.10', 'port': 51820, 'private_key': priv, 'public_key': pub, 'local_address': '10.0.0.2/32'}),
            ('xray', {'custom_outbound': json.dumps({'protocol': 'socks', 'settings': {'servers': [{'address': '198.51.100.11', 'port': 1080}]}})}),
        ]

        for proto, overrides in cases:
            p = dict(proxyprofiles.defaults(proto), name='xray-' + proto, **overrides)
            norm = proxyprofiles.normalize(p)
            cfg = proxyconfig.generate_xray(norm, 'pxy00000001', policyroute.TRANSPORT_MARK, mode='tun')
            _xray_validate(cfg)
            self.assertEqual(cfg['outbounds'][0]['streamSettings']['sockopt']['mark'], policyroute.TRANSPORT_MARK)

    def test_ssr_and_ssrust_and_core_resolution(self):
        ssr = proxyprofiles.normalize(dict(
            proxyprofiles.defaults('shadowsocksr'),
            name='my-ssr', server='198.51.100.4', port=8388, password='pw',
        ))
        cfg = proxyconfig.generate_ssr(ssr, '198.51.100.4', 10809)
        self.assertEqual((cfg['local_port'], cfg['method'], cfg['protocol'], cfg['obfs']),
                         (10809, 'aes-256-cfb', 'origin', 'plain'))

        ss = proxyprofiles.normalize(dict(
            proxyprofiles.defaults('shadowsocks'),
            name='my-ss', server='198.51.100.3', port=8388, password='pw', core='ss-rust',
        ))
        ss_cfg = proxyconfig.generate_ssrust(ss, '198.51.100.3', 10810, policyroute.TRANSPORT_MARK)
        self.assertEqual((ss_cfg['local_port'], ss_cfg['mode'], ss_cfg['outbound_fwmark']),
                         (10810, 'tcp_and_udp', policyroute.TRANSPORT_MARK))

        fake_cores = {
            'sing-box': {'bin': '/usr/bin/sing-box', 'version': (1, 14), 'has_gvisor': True},
            'xray': {'bin': '/usr/bin/xray', 'version': (26, 11), 'tun': True},
            'ss-rust': {'bin': '/usr/bin/sslocal'},
            'ssr': {'bin': '/usr/bin/ssr-local'},
        }
        self.assertEqual(proxyconfig.resolve_core(ssr, fake_cores), ('sing-box', 'ssr'))
        self.assertEqual(proxyconfig.resolve_core(ss, fake_cores), ('sing-box', 'ss-rust'))
        xhttp_vless = dict(proxyprofiles.defaults('vless'), transport='xhttp')
        self.assertEqual(proxyconfig.resolve_core(xhttp_vless, fake_cores), ('xray', None))
        # Missing ssr-local raises clear Problem
        with self.assertRaises(Problem):
            proxyconfig.resolve_core(ssr, dict(fake_cores, ssr=None))


class ProxyIntegrationTests(unittest.TestCase):
    def test_crud_secrets_routing_and_slots(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            run_dir = root / 'run'
            table = root / 'routes.conf'
            with patch.object(proxyprofiles, 'DATABASE', root / 'proxy.json'), \
                 patch.object(l2tpprofiles, 'DATABASE', root / 'l2tp.json'), \
                 patch.object(clientids, 'DATABASE', root / 'openvpn.json'), \
                 patch.object(clientids, 'BASE', root / 'native'), \
                 patch.object(routing, 'ROUTE_FILE', table), \
                 patch.object(policyroute, 'RUN', run_dir), \
                 patch.object(routing, 'command') as cmd:
                cmd.return_value.stdout = ''

                # Save from URI import without re-sending password in form
                uri = 'trojan://supersecret@198.51.100.5:443?sni=example.com#Node1'
                imp = proxyclients.dispatch('proxy_import', {'uri': uri})
                self.assertNotIn('supersecret', json.dumps(imp))
                self.assertIn('password', imp['profile']['present'])

                saved = proxyclients.dispatch('proxy_save', {'profile': imp['profile'], 'uri': uri})
                key = saved['id']
                self.assertTrue(clientids.named_proxy(key))
                self.assertTrue(clientids.managed(key))

                # Secret redaction on get
                got = proxyclients.dispatch('proxy_get', {'id': key})
                self.assertNotIn('supersecret', json.dumps(got))
                self.assertIn('password', got['profile']['present'])

                # Server change requires re-entering secret
                with self.assertRaises(Problem):
                    proxyclients.dispatch('proxy_save', {
                        'id': key,
                        'revision': got['revision'],
                        'profile': dict(got['profile'], server='198.51.100.99'),
                    })

                # Routing assignment & deletion guard
                initial = routing.describe(routing.read_policy(), catalog=True)
                self.assertEqual(len(initial['proxy_clients']), 1)
                self.assertEqual(initial['proxy_clients'][0]['id'], key)

                routing.save(dict(initial, destinations=['203.0.113.0/24'], via={'sources': [], 'destinations': [key], 'geoip': 'auto'}))
                policy = routing.read_policy()
                projected = servicepaths.project(policy, key)
                self.assertEqual(len(projected.forced), 1)
                projected_group = servicepaths.project(policy, 'proxy')
                self.assertEqual(len(projected_group.forced), 0)

                with self.assertRaises(Problem):
                    proxyclients.dispatch('proxy_action', {'id': key, 'revision': got['revision'], 'action': 'remove'})

                # Policy slot allocation alongside OpenVPN/L2TP
                run_dir.mkdir(parents=True, exist_ok=True)
                slot = policyroute.free_slot(key)
                self.assertEqual(slot, 0)
                (run_dir / 'clients' / key).mkdir(parents=True)
                (run_dir / 'clients' / key / 'session.json').write_text(json.dumps({'slot': slot}))
                self.assertEqual(policyroute.slot_for(key, policy), policyroute.PROXY_SLOTS[0])
                self.assertEqual(policyroute.free_slot('pxydeadbeef'), 1)

                # Diagnostics lookup
                diag = diagnostics.collect(key)
                self.assertEqual((diag['protocol'], diag['device'], diag['stage']), ('Trojan', key, 'Disconnected'))

    def test_parse_many_and_fetch_url(self):
        uid = '11111111-1111-1111-1111-111111111111'
        long_cjk = '香港节点' * 12  # 144 UTF-8 bytes -> trimmed safely to <= 64 bytes
        sub_text = '\n'.join([
            '# comment line ignored',
            f'vless://{uid}@198.51.100.1:443?security=tls&sni=a.example.com#{long_cjk}',
            'badscheme://invalid',
            'hy2://hy2pass@198.51.100.2:443?sni=b.example.com#NodeB',
            'socks5://u:p@198.51.100.3:1080#NodeC',
        ])
        # Base64 subscription with mixed valid/invalid lines
        items, skipped = proxyimport.parse_many(_b64(sub_text))
        self.assertEqual(len(items), 3)
        self.assertEqual(len(skipped), 1)
        self.assertLessEqual(len(items[0]['profile']['name'].encode('utf-8')), 64)
        self.assertEqual([i['profile']['protocol'] for i in items], ['vless', 'hysteria2', 'socks5'])

        # Full sing-box config skips direct/block/dns
        sb_full = json.dumps({
            'outbounds': [
                {'type': 'direct', 'tag': 'direct'},
                {'type': 'block', 'tag': 'block'},
                {'type': 'trojan', 'tag': 'T1', 'server': '198.51.100.4', 'server_port': 443, 'password': 'pw'},
            ]
        })
        items_json, skipped_json = proxyimport.parse_many(sb_full)
        self.assertEqual(len(items_json), 1)
        self.assertEqual(skipped_json, [])
        self.assertEqual(items_json[0]['profile']['name'], 'T1')

        # fetch_url validation
        for bad in ('', 'file:///etc/passwd', 'ftp://example.com/sub', 'https://bad host/sub'):
            with self.assertRaises(Problem):
                proxyimport.fetch_url(bad)

        with patch.object(proxyimport, '_find_fetcher', return_value=('curl', '/usr/bin/curl')), \
             patch.object(proxyimport.subprocess, 'run') as run_mock:
            run_mock.return_value.returncode = 0
            run_mock.return_value.stdout = _b64(sub_text).encode()
            run_mock.return_value.stderr = b''
            fetched = proxyimport.fetch_url('https://example.com/sub')
            self.assertEqual(fetched, _b64(sub_text))
            run_mock.return_value.stdout = b'x' * (2 * 1024 * 1024 + 1)
            with self.assertRaises(Problem):
                proxyimport.fetch_url('https://example.com/sub')

    def test_batch_resolve_and_import(self):
        uid = '11111111-1111-1111-1111-111111111111'
        lines = '\n'.join([
            f'vless://{uid}@198.51.100.1:443?security=tls&sni=a.example.com#SubOne',
            'trojan://supersecretpw@198.51.100.2:443?sni=b.example.com#SubTwo',
            'hy2://hysecret@198.51.100.3:443?sni=c.example.com#SubThree',
        ])
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            import_dir = root / 'imports'
            with patch.object(proxyprofiles, 'DATABASE', root / 'proxy.json'), \
                 patch.object(proxyclients, 'IMPORT_DIR', import_dir), \
                 patch.object(proxyimport, 'fetch_url', return_value=_b64(lines)):
                resolved = proxyclients.dispatch('proxy_resolve', {'url': 'https://example.com/sub'})
                self.assertEqual(resolved['total'], 3)
                self.assertEqual(resolved['skipped_count'], 0)
                # Ensure secrets are never returned in resolve output
                dumped = json.dumps(resolved)
                self.assertNotIn('supersecretpw', dumped)
                self.assertNotIn('hysecret', dumped)
                self.assertNotIn(uid, dumped)

                staged = import_dir / (resolved['token'] + '.json')
                self.assertTrue(staged.is_file())
                self.assertEqual(staged.stat().st_mode & 0o777, 0o600)

                res = proxyclients.dispatch('proxy_import_batch', {
                    'token': resolved['token'],
                    'indices': [0, 2],
                    'enabled': False,
                })
                self.assertEqual(res['imported'], 2)
                self.assertFalse(staged.exists())

                listed = proxyclients.dispatch('proxy_clients', {})['clients']
                self.assertEqual([(c['name'], c['proto'], c['enabled']) for c in listed], [
                    ('SubOne', 'vless', False),
                    ('SubThree', 'hysteria2', False),
                ])


if __name__ == '__main__':
    unittest.main()
