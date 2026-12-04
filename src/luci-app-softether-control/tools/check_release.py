#!/usr/bin/env python3
"""Check release IPKs against the application sources and private-data boundaries."""
import argparse
from email.parser import BytesParser
import io
import json
from pathlib import Path, PurePosixPath
import re
import stat
import struct
import tarfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
APP = 'luci-app-softether-control'
ZH = 'luci-i18n-softether-control-zh-cn'
GEOIP = 'usr/share/softether-control/geoip-ipv4.zip'
CERT_FILES = {'.pem', '.key', '.crt', '.cer', '.der', '.p12', '.pfx', '.p7b', '.p7c', '.jks'}
PRIVATE_FILES = {
    'l2tp.json',
    'openvpn-profiles.json',
    'proxy-profiles.json',
    'auth-user-pass',
    'chap-secrets',
    'pap-secrets',
    'ipsec.secrets',
    'shadow',
    'authorized_keys',
    'known_hosts',
    'proxy-auth',
    'ca',
    'cert',
    'key',
    'tls-auth',
    'tls-crypt',
    'tls-crypt-v2',
    'askpass',
    'id_rsa',
    'id_ed25519',
}
PRIVATE_TREES = ('etc/openvpn/', 'etc/config/', 'etc/softether-control/', 'etc/ppp/', 'etc/ipsec.d/',
                 'etc/swanctl/', 'etc/xl2tpd/', 'root/', 'tmp/', 'var/run/')
CONFIG_SUFFIXES = {'.conf', '.ovpn', '.vpn', '.mobileconfig', '.uci', '.routes', '.pcap', '.pcapng', '.log'}
PEM_BODY = re.compile(rb'-----BEGIN [A-Z0-9 -]{2,60}-----\s+[a-z0-9+/=]{20,}', re.I)
INLINE_MATERIAL = re.compile(
    rb'^\s*<(ca|cert|key|pkcs12|extra-certs|tls-auth|tls-crypt(?:-v2)?|auth-user-pass)>\s*\n\s*[^<\s]',
    re.I | re.M,
)
STORED_SECRET = re.compile(
    rb'''(?im)^\s*option\s+(?:username|password|passwd|psk|passphrase|api[_-]?key|auth[_-]?token)\s+["'][^"'\r\n]+["']|["'](?:username|password|passwd|psk|passphrase|api[_-]?key|auth[_-]?token)["']\s*:\s*["'][^"'\r\n]+["']'''
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_geoip(data):
    with zipfile.ZipFile(io.BytesIO(data)) as db:
        meta = json.loads(db.read('metadata.json'))
        require(set(meta) == {'countries', 'release', 'source_sha256'}, 'Unexpected GeoIP metadata')
        codes = meta['countries']
        require(
            re.fullmatch(r'\d{4}-\d{2}', meta['release'])
            and re.fullmatch(r'[a-f0-9]{64}', meta['source_sha256']),
            'Invalid GeoIP provenance',
        )
        require(
            len(codes) == len(set(codes)) and all(re.fullmatch('[A-Z]{2}', c) for c in codes),
            'Invalid country index',
        )
        require(
            sorted(db.namelist()) == sorted(['metadata.json', *codes]) and not db.comment,
            'Unexpected GeoIP archive member',
        )
        for member in db.infolist():
            require(not member.comment and not member.extra, 'Unexpected GeoIP member metadata')
        for code in codes:
            previous = -1
            for lo, hi in struct.iter_unpack('!II', db.read(code)):
                require(previous < lo <= hi, 'Invalid GeoIP range for ' + code)
                previous = hi


def check_public_file(name, data):
    path = PurePosixPath(name)
    require(
        not (
            name.startswith(PRIVATE_TREES)
            or path.name.lower() in PRIVATE_FILES
            or path.suffix.lower() in CERT_FILES | CONFIG_SUFFIXES
        ),
        'Private configuration or credential file in distribution: ' + name,
    )
    if name == GEOIP:
        check_geoip(data)
        return
    # The importer legitimately contains PEM delimiters and field names. Reject
    # material following a delimiter and nonempty credential literals.
    text = data.replace(br'\r', b'').replace(br'\n', b'\n')
    require(
        not any(pattern.search(text) for pattern in (PEM_BODY, INLINE_MATERIAL, STORED_SECRET)),
        'Embedded credential or certificate material in ' + name,
    )


def source_payload():
    payload = {}
    for folder, prefix in [('root', ''), ('htdocs', 'www/')]:
        tree = ROOT / folder
        for path in tree.rglob('*'):
            if path.is_dir() and not path.is_symlink():
                continue
            rel = path.relative_to(tree).as_posix()
            require(path.is_file() and not path.is_symlink(), 'Unexpected file type in ' + rel)
            require(
                not any(c.startswith('.') or c == '__pycache__' for c in PurePosixPath(rel).parts)
                and path.suffix != '.pyc',
                'Development artifact in source payload: ' + rel,
            )
            key = prefix + rel
            data = path.read_bytes()
            check_public_file(key, data)
            payload[key] = (stat.S_IMODE(path.stat().st_mode), data)
    return payload


def tar_files(data):
    files = {}
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for member in archive:
            path = PurePosixPath(member.name)
            require(
                not path.is_absolute() and '..' not in path.parts and member.uid == member.gid == 0,
                'Invalid member path or ownership: ' + str(path),
            )
            if member.isdir():
                continue
            require(member.isfile() and str(path) not in files, 'Unexpected member: ' + str(path))
            files[str(path)] = (member.mode, archive.extractfile(member).read())
    return files


def check_ipk(path, source):
    outer = tar_files(path.read_bytes())
    require(
        set(outer) == {'control.tar.gz', 'data.tar.gz', 'debian-binary'}
        and outer['debian-binary'][1] == b'2.0\n',
        'Invalid IPK container',
    )
    control = tar_files(outer['control.tar.gz'][1])
    for name, (_, data) in control.items():
        check_public_file('CONTROL/' + name, data)
    fields = BytesParser().parsebytes(control['control'][1])
    require(fields['Architecture'] == 'all' and
            path.name == f"{fields['Package']}_{fields['Version']}_all.ipk",
            'Unexpected package version, architecture or filename')
    payload = tar_files(outer['data.tar.gz'][1])
    if fields['Package'] == APP:
        require(payload.keys() == source.keys(), 'Application file list differs from the source manifest')
        for name, entry in payload.items():
            require(entry == source[name], 'Application bytes or permissions differ: ' + name)
        require('conffiles' not in control, 'Unexpected packaged configuration files')
    elif fields['Package'] == ZH:
        require(
            set(payload) == {'usr/lib/lua/luci/i18n/softether-control.zh-cn.lmo', 'etc/uci-defaults/' + ZH},
            'Unexpected file in the language pack',
        )
    else:
        raise ValueError('Unexpected package name')
    for name, (_, data) in payload.items():
        check_public_file(name, data)
    print(f'{path.name}: {len(payload)} payload files checked')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('ipk', type=Path, nargs='*')
    args = parser.parse_args()
    payload = source_payload()
    for po in (ROOT / 'po').rglob('*.po'):
        check_public_file(po.relative_to(ROOT).as_posix(), po.read_bytes())
    for path in args.ipk:
        check_ipk(path, payload)
    if not args.ipk:
        print('Release sources checked for private configuration and credential material.')


if __name__ == '__main__':
    main()
