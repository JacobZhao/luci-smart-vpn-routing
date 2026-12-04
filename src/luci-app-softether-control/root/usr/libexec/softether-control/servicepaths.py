"""Project the shared rule list onto one independently connected VPN service."""

from dataclasses import dataclass
import itertools

import clientids
import l2tpprofiles
import geoip
from routing import bounds, merged_ranges


def subtract(spans, exclusions):
    """Subtract two sorted, merged lists of inclusive IPv4 intervals."""
    result = []
    i = 0
    for start, end in spans:
        while i < len(exclusions) and exclusions[i][1] < start:
            i += 1
        j = i
        while j < len(exclusions) and exclusions[j][0] <= end:
            lo, hi = exclusions[j]
            if start < lo:
                result.append((start, lo - 1))
            start = max(start, hi + 1)
            if start > end:
                break
            j += 1
        if start <= end:
            result.append((start, end))
        i = j
    return result


def winners(entries, services):
    """Most specific explicit row wins; equal widths keep their listed order."""
    rows = [(bounds(entry), service) for entry, service in zip(entries, services) if service != 'auto']
    rows.sort(key=lambda row: row[0][1] - row[0][0])
    covered = []
    by_service = {}
    for span, service in rows:
        by_service.setdefault(service, []).extend(subtract([span], covered))
        covered = merged_ranges([*covered, span])
    return covered, {service: merged_ranges(spans) for service, spans in by_service.items()}


@dataclass
class Paths:
    clients: list  # Eligible devices for explicit destination/country overrides.
    defaults: list  # Devices whose default is this service or Automatic.
    forced: list  # Destination or GeoIP explicitly selects this service.
    inherited: list  # Matching destinations which inherit a device's choice.


def project(policy, service):
    services = {service}
    if clientids.named(service):
        services.add('openvpn')
    elif clientids.named_l2tp(service):
        services.add('l2tp')
    elif clientids.named_proxy(service):
        services.add('proxy')
    elif service == 'l2tp':
        services.add(l2tpprofiles.DEFAULT_TARGET)
    elif service == 'openvpn':
        services.add(clientids.NATIVE_TARGET)
    clients = merged_ranges(map(bounds, policy.sources))
    explicit_clients, by_device = winners(policy.sources, policy.source_services)
    defaults = merged_ranges(
        itertools.chain(
            subtract(clients, explicit_clients),
            itertools.chain.from_iterable(by_device.get(s, []) for s in services),
        )
    )
    manual = merged_ranges(map(bounds, policy.destinations))
    explicit, by_destination = winners(policy.destinations, policy.destination_services)
    countries = (
        []
        if policy.all_destinations and policy.geo_service == 'auto'
        else merged_ranges(geoip.intervals(policy.countries))
    )
    forced = merged_ranges(itertools.chain.from_iterable(by_destination.get(s, []) for s in services))
    if policy.geo_service in services:
        forced = merged_ranges(itertools.chain(forced, subtract(countries, explicit)))
    if policy.all_destinations:
        overrides = (
            explicit
            if policy.geo_service == 'auto'
            else merged_ranges(itertools.chain(explicit, countries))
        )
        inherited = subtract([(0, 0xFFFFFFFF)], overrides)
    elif policy.geo_service == 'auto':
        inherited = subtract(merged_ranges(itertools.chain(manual, countries)), explicit)
    else:
        inherited = subtract(manual, merged_ranges(itertools.chain(explicit, countries)))
    return Paths(clients, defaults, forced, inherited)
