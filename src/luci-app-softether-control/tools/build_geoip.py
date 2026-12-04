#!/usr/bin/env python3
"""Convert a verified DB-IP Country Lite CSV into compact, offline IPv4 interval lists."""
import argparse
from collections import defaultdict
import csv
import gzip
import hashlib
from ipaddress import IPv4Address
import json
from pathlib import Path
import re
import struct
import zipfile


def build(source, output, release, checksum):
    with gzip.open(source, 'rb') as stream:
        digest = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    if digest.hexdigest() != checksum:
        raise ValueError('The uncompressed DB-IP CSV checksum does not match.')
    by_country = defaultdict(bytearray)
    last_end = -1
    with gzip.open(source, 'rt', encoding='utf-8', newline='') as stream:
        for first, last, code in csv.reader(stream):
            if ':' in first:
                continue
            start, end = int(IPv4Address(first)), int(IPv4Address(last))
            if start > end or start <= last_end or not re.fullmatch('[A-Z]{2}', code):
                raise ValueError('Invalid or overlapping country range in source.')
            last_end = end
            if code != 'ZZ':
                by_country[code].extend(struct.pack('!II', start, end))
    with zipfile.ZipFile(output, 'w') as archive:

        def add(name, data):
            member = zipfile.ZipInfo(name)
            member.compress_type = zipfile.ZIP_DEFLATED
            member.external_attr = 0o100644 << 16
            archive.writestr(member, data, compresslevel=9)

        add(
            'metadata.json',
            json.dumps(
                {'release': release, 'source_sha256': checksum, 'countries': sorted(by_country)},
                sort_keys=True,
                separators=(',', ':'),
            ).encode(),
        )
        for code, data in sorted(by_country.items()):
            add(code, bytes(data))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('csv_gz', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--release', required=True)
    parser.add_argument('--sha256', required=True, help='SHA-256 of the uncompressed CSV')
    args = parser.parse_args()
    build(args.csv_gz, args.output, args.release, args.sha256)
