#!/usr/bin/python3 -B
"""Validate the shared IPv4 policy and read both new and existing route tables."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
from dataclasses import dataclass, replace

import clientids
import l2tpprofiles
import proxyprofiles
import geoip
from nativeid import DEVICE as OPENVPN_DEVICE
from router import Problem, atomic, command

ROUTE_FILE = Path('/etc/softether-control/routes.conf')
MAX_ROUTES = 128
MAX_BYTES = 32768
PPP_DEVICE = 'se-l2tp'
POLICY_PREFIX = '# smart-vpn-policy-v1 '
SERVICE_PREFIX = '# smart-vpn-policy-v2 '
SERVICES = ('auto', 'openvpn', 'l2tp', 'proxy', 'other')


class RowError(Problem):
    def __init__(self, index, message, field='destinations'):
        self.index, self.field = index, field
        super().__init__(
            '%s %d: %s' % ('Local device' if field == 'sources' else 'Destination', index + 1, message)
        )


def parse_entry(value, index, field):
    if not isinstance(value, str) or len(value) > 96:
        raise RowError(index, 'Enter an IPv4 address, network or inclusive range.', field)
    value = value.strip()
    if '-' in value:
        try:
            left, right = (s.strip() for s in value.split('-'))
            first = ipaddress.IPv4Address(left)
            # A shortened end inherits the leading octets of the start address.
            suffix = right.split('.')
            right = '.'.join(left.split('.')[: 4 - len(suffix)] + suffix) if len(suffix) < 4 else right
            last = ipaddress.IPv4Address(right)
        except ValueError:
            raise RowError(
                index, 'Enter two IPv4 endpoints, for example 192.0.2.10-192.0.2.30.', field
            ) from None
        if first > last:
            raise RowError(index, 'The end of the range must be at or above the start.', field)
        if int(first) == 0 and int(last) == 0xFFFFFFFF:
            raise RowError(index, 'Choose a specific IPv4 range.', field)
        return str(first) + ('/32' if first == last else '-' + str(last))
    if not re.fullmatch(r'[0-9.]+(?:/[0-9]{1,2})?', value):
        raise RowError(index, 'Enter an IPv4 address, network or inclusive range.', field)
    try:
        interface = ipaddress.IPv4Interface(value)
    except ValueError:
        raise RowError(index, 'Invalid IPv4 address or prefix length.', field) from None
    network = interface.network
    if network.prefixlen == 0:
        raise RowError(
            index,
            'Choose a specific network. Use the device-only all-destinations option for a full tunnel.',
            field,
        )
    if network.network_address != interface.ip:
        raise RowError(index, 'Use the network address %s, or /32 for a single host.' % network, field)
    return str(network)


def entries(values, field):
    if not isinstance(values, list) or len(values) > MAX_ROUTES:
        raise Problem('Supply up to %d entries in each address list.' % MAX_ROUTES)
    result = []
    for index, value in enumerate(values):
        entry = parse_entry(value, index, field)
        if entry in result:
            raise RowError(index, '%s is already in this list.' % entry, field)
        result.append(entry)
    return tuple(result)


def bounds(entry):
    if '-' in entry:
        first, last = entry.split('-')
        return int(ipaddress.IPv4Address(first)), int(ipaddress.IPv4Address(last))
    network = ipaddress.IPv4Network(entry)
    return int(network.network_address), int(network.broadcast_address)


def merged_ranges(intervals):
    result = []
    for start, end in sorted(intervals):
        if result and start <= result[-1][1] + 1:
            result[-1] = (result[-1][0], max(end, result[-1][1]))
        else:
            result.append((start, end))
    return result


@dataclass(frozen=True)
class Policy:
    destinations: tuple
    sources: tuple = ()
    countries: tuple = ()
    all_destinations: bool = False
    source_services: tuple = ()
    destination_services: tuple = ()
    geo_service: str = 'auto'
    isolated: bool = False

    @property
    def assigned(self):
        return bool(self.source_services or self.destination_services or self.geo_service != 'auto')

    @property
    def parallel(self):
        return self.assigned or self.isolated

    def session_fields(self):
        return dict(self.fields(), _per_tunnel=True) if self.isolated else self.fields()

    def assignments(self):
        return {
            'sources': list(self.source_services or ('auto',) * len(self.sources)),
            'destinations': list(self.destination_services or ('auto',) * len(self.destinations)),
            'geoip': self.geo_service,
        }

    @property
    def advanced(self):
        return bool(
            self.parallel
            or self.sources
            or self.countries
            or any('-' in entry for entry in self.destinations)
        )

    def native(self):
        return () if self.advanced else tuple(ipaddress.IPv4Network(entry) for entry in self.destinations)

    def fields(self):
        data = {
            'destinations': list(self.destinations),
            'sources': list(self.sources),
            'countries': list(self.countries),
            'all_destinations': self.all_destinations,
        }
        if self.assigned:
            data['via'] = self.assignments()
        return data

    def revision(self):
        # Keep revisions valid for existing clients editing a classic destination list.
        value = (
            json.dumps(self.fields(), sort_keys=True, separators=(',', ':'))
            if self.advanced
            else '\n'.join(self.destinations)
        )
        return hashlib.sha256(value.encode()).hexdigest()


def parse_session(data):
    policy = parse_policy(data)
    return replace(policy, isolated=data.get('_per_tunnel') is True)


def valid_service(service):
    return (
        service in SERVICES
        or service in (clientids.NATIVE_TARGET, l2tpprofiles.DEFAULT_TARGET)
        or clientids.managed(service)
    )


def parse_policy(data, verify_countries=True):
    if not isinstance(data, dict):
        raise Problem('Supply a routing policy.')
    destinations = entries(data.get('destinations'), 'destinations')
    sources = entries(data.get('sources', []), 'sources')
    countries = data.get('countries', [])
    if not isinstance(countries, list) or len(countries) > 250:
        raise Problem('Select countries from the GeoIP list.')
    if any(
        not isinstance(code, str) or not re.fullmatch('[A-Z]{2}', code) or code == 'ZZ'
        for code in countries
    ):
        raise Problem('An unrecognized GeoIP country was selected.')
    if countries and verify_countries and not set(countries).issubset(geoip.metadata()['countries']):
        raise Problem('An unrecognized GeoIP country was selected.')
    all_destinations = data.get('all_destinations', False)
    if not isinstance(all_destinations, bool) or (all_destinations and not sources):
        raise Problem('All remote destinations requires at least one local device address or range.')
    via = data.get('via', {})
    if not isinstance(via, dict) or set(via) - {'sources', 'destinations', 'geoip'}:
        raise Problem('Supply a VPN service for each listed rule.')
    assignments = {}
    for field, rows in [('sources', sources), ('destinations', destinations)]:
        choices = via.get(field, ['auto'] * len(rows))
        if not isinstance(choices, list) or len(choices) != len(rows):
            raise Problem('The VPN service list must match its address rows.')
        for i, service in enumerate(choices):
            if not valid_service(service):
                raise RowError(i, 'Choose a supported VPN service.', field)
        assignments[field] = tuple(choices) if any(s != 'auto' for s in choices) else ()
    geo_service = via.get('geoip', 'auto')
    if not valid_service(geo_service):
        raise Problem('Choose a supported GeoIP VPN service.')
    return Policy(
        destinations,
        sources,
        tuple(sorted(set(countries))),
        all_destinations,
        assignments['sources'],
        assignments['destinations'],
        geo_service,
    )


def native_lines(networks):
    return ['route %s %s vpn_gateway' % (net.network_address, net.netmask) for net in networks]


def read_policy(path=None):
    saved_table = path is None
    path = ROUTE_FILE if path is None else path
    try:
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise Problem('The managed route file is missing or is not a regular file.')
        with path.open(encoding='ascii') as stream:
            content = stream.read(MAX_BYTES + 1)
        if len(content) > MAX_BYTES:
            raise ValueError()
        values, policy = [], None
        for line in content.splitlines():
            line = line.strip()
            if line.startswith((POLICY_PREFIX, SERVICE_PREFIX)):
                if policy is not None:
                    raise ValueError()
                prefix = SERVICE_PREFIX if line.startswith(SERVICE_PREFIX) else POLICY_PREFIX
                policy = parse_policy(json.loads(line[len(prefix) :]), verify_countries=False)
                if policy.assigned and prefix != SERVICE_PREFIX:
                    raise ValueError()
            elif line.startswith('# smart-vpn-policy-'):
                raise Problem('The route table uses an unsupported policy format.')
            elif line and not line.startswith('#'):
                fields = line.split()
                if len(fields) != 4 or fields[0] != 'route' or fields[3] != 'vpn_gateway':
                    raise ValueError()
                net = ipaddress.IPv4Network((fields[1], fields[2]))
                if fields[2] != str(net.netmask):
                    raise ValueError()
                values.append(str(net))
        if policy is None:
            return parse_policy({'destinations': values})
        if values != [str(net) for net in policy.native()]:
            raise ValueError()
        return policy
    except FileNotFoundError as exc:
        if saved_table:
            return Policy(())
        raise Problem('The routing session snapshot is missing.') from exc
    except (ValueError, OSError, RecursionError) as exc:
        raise Problem(
            'The managed route file contains an invalid policy or an unexpected directive.'
        ) from exc


def local_overlap(networks, addresses, exclude=()):
    for line in addresses.splitlines():
        fields = line.split()
        if (
            len(fields) < 4
            or fields[2] != 'inet'
            or fields[1].split('@')[0] in exclude
            or clientids.managed(fields[1].split('@')[0])
        ):
            continue
        local = ipaddress.IPv4Interface(fields[3]).network
        for entry in networks:
            start, end = bounds(str(entry))
            if start <= int(local.broadcast_address) and end >= int(local.network_address):
                raise Problem('%s overlaps the local network %s on %s.' % (entry, local, fields[1]))


def check_openvpn(policy, profile):
    if not policy.all_destinations:
        local_overlap(
            policy.destinations,
            command('ip', '-4', '-o', 'addr', 'show').stdout,
            (OPENVPN_DEVICE, PPP_DEVICE) if policy.parallel else (OPENVPN_DEVICE,),
        )
    for network in policy.native():
        lines = command('ip', '-4', 'route', 'show', 'exact', str(network)).stdout.splitlines()
        if any(
            (' dev ' + OPENVPN_DEVICE + ' ') not in (' ' + line.strip() + ' ')
            for line in lines
            if line.strip()
        ):
            raise Problem('An existing route already owns %s.' % network)
    if not profile or not policy.native():
        return  # Advanced policy always bypasses the negotiated transport peer.
    hosts = set()
    for line in Path(profile).read_text().splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[0] == 'remote':
            hosts.add(fields[1].strip('"\''))
    for host in hosts:
        try:
            addresses = [ipaddress.IPv4Address(host)]
        except ValueError:
            if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]*', host):
                continue
            addresses = [
                ipaddress.IPv4Address(ip)
                for ip in command('resolveip', '-4', '-t', '3', host, check=False).stdout.split()
            ]
        if any(ip in network for ip in addresses for network in policy.native()):
            raise Problem('The OpenVPN server must be reachable outside the configured VPN destinations.')


def describe(policy, catalog=False):
    result = dict(policy.fields(), via=policy.assignments(), ok=True, revision=policy.revision())
    if catalog:
        result['openvpn_clients'] = clientids.routing_catalog()
        result['l2tp_clients'] = l2tpprofiles.catalog()
        result['proxy_clients'] = proxyprofiles.catalog()
        try:
            info = geoip.metadata()
            result.update(country_options=info['countries'], geoip_release=info['release'])
        except Problem as exc:
            result.update(country_options=[], geoip_release='', geoip_error=str(exc))
    return result


def save(request):
    if not isinstance(request, dict):
        raise Problem('Supply a routing table.')
    current = read_policy()
    if request.get('revision') != current.revision():
        raise Problem('The routing table changed. Reload it before saving your edits.')
    if 'destinations' not in request:
        raise Problem('Supply the destination address list.')
    data = dict(current.fields(), **request)
    if 'via' not in request and current.assigned:
        # Older callers edit plain address arrays. Keep assignments attached to
        # the normalized address rather than transferring them by row position.
        via = current.assignments()
        for field in ('sources', 'destinations'):
            old = dict(zip(getattr(current, field), via[field]))
            via[field] = [old.get(entry, 'auto') for entry in entries(data[field], field)]
        data['via'] = via
    policy = parse_policy(data)
    if policy != current:
        assigned = policy.source_services + policy.destination_services + (policy.geo_service,)
        known = {item['id'] for item in clientids.routing_catalog()}
        known.update(item['id'] for item in l2tpprofiles.catalog())
        known.update(item['id'] for item in proxyprofiles.catalog())
        if any(
            (clientids.managed(choice) or choice == l2tpprofiles.DEFAULT_TARGET) and choice not in known
            for choice in assigned
        ):
            raise Problem('A selected VPN client was removed. Reload the routing table.')
        if not policy.all_destinations:
            local_overlap(
                policy.destinations,
                command('ip', '-4', '-o', 'addr', 'show').stdout,
                (OPENVPN_DEVICE, PPP_DEVICE),
            )
        lines = ['# Smart VPN Routing']
        if policy.advanced:
            prefix = SERVICE_PREFIX if policy.assigned else POLICY_PREFIX
            lines.append(prefix + json.dumps(policy.fields(), separators=(',', ':')))
        ROUTE_FILE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        atomic(ROUTE_FILE, '\n'.join(lines + native_lines(policy.native())) + '\n')
    return describe(policy, catalog=True)


def main():
    os.umask(0o077)
    action = sys.argv[1] if len(sys.argv) > 1 else ''
    if action in ('list', 'check'):
        try:
            policy = read_policy()
            if action == 'check':
                check_openvpn(policy, sys.argv[2] if len(sys.argv) == 3 else None)
            else:
                for value in policy.destinations:
                    print(value)
            return 0
        except (Problem, OSError, ValueError) as exc:
            print(str(exc), file=sys.stderr)
            return 1
    try:
        if action == 'routing_get':
            reply = describe(read_policy(), catalog=True)
        elif action == 'routing_save':
            raw = sys.stdin.buffer.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise Problem('The routing request is too large.')
            reply = save(json.loads(raw))
        else:
            raise Problem('Unknown routing operation.')
    except RowError as exc:
        reply = {'ok': False, 'error': str(exc), 'row': exc.index, 'field': exc.field}
    except (Problem, ValueError, OSError, RecursionError) as exc:
        reply = {
            'ok': False,
            'error': str(exc) if isinstance(exc, Problem) else 'Could not read or save the routing table.',
        }
    print(json.dumps(reply))
    return 0


if __name__ == '__main__':
    sys.exit(main())
