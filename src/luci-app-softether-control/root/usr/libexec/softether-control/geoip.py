"""Read only the requested country members of the packaged DB-IP IPv4 database."""

import json
from pathlib import Path
import struct
import zipfile

from router import Problem

DATABASE = Path('/usr/share/softether-control/geoip-ipv4.zip')


def metadata():
    try:
        with zipfile.ZipFile(DATABASE) as db:
            return json.loads(db.read('metadata.json'))
    except (OSError, KeyError, ValueError, zipfile.BadZipFile) as exc:
        raise Problem('Could not read the bundled GeoIP database.') from exc


def intervals(countries):
    if not countries:
        return
    try:
        with zipfile.ZipFile(DATABASE) as db:
            for code in countries:
                yield from struct.iter_unpack('!II', db.read(code))
    except (OSError, KeyError, struct.error, zipfile.BadZipFile) as exc:
        raise Problem('Could not read the selected GeoIP countries.') from exc
