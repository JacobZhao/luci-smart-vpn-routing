"""Manage a single IKEv1 transport connection on the router's shared charon."""

from contextlib import contextmanager
import socket

from router import Problem, atomic
from vici.exception import CommandException

from vici import Session

VICI_SOCKET = '/var/run/charon.vici'
PORT = 41701


@contextmanager
def session(timeout=4):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(VICI_SOCKET)
        yield Session(sock)


def connection(name, peer, identity, reqid, port=PORT):
    return {
        name: {
            'version': '1',
            'unique': 'never',
            'remote_addrs': [peer],
            'encap': 'yes',
            'proposals': [
                'aes256-sha256-modp2048',
                'aes256-sha1-modp1536',
                'aes128-sha1-modp1536',
                'aes256-sha1-modp1024',
                'aes128-sha1-modp1024',
            ],
            'local': {'auth': 'psk'},
            'remote': {'auth': 'psk', 'id': identity},
            'dpd_delay': '20s',
            'dpd_timeout': '60s',
            'keyingtries': '1',
            'children': {
                name: {
                    'mode': 'transport',
                    'reqid': str(reqid),
                    'local_ts': ['dynamic[udp/%d]' % port],
                    'remote_ts': ['dynamic[udp/1701]'],
                    'esp_proposals': ['aes256-sha256', 'aes256-sha1', 'aes128-sha1'],
                    'start_action': 'none',
                    'dpd_action': 'clear',
                }
            },
        }
    }


def establish(run, peer, profile):
    name = run['name']
    identity = profile['remote_id'] or peer
    with session(22) as client:
        client.load_shared({'id': name, 'type': 'IKE', 'data': profile['psk'], 'owners': [identity]})
        client.load_conn(connection(name, peer, identity, run['reqid'], run.get('port', PORT)))
        client.request('initiate', {'ike': name, 'child': name, 'timeout': '18000'})


def ike_states(client, filters=None):
    # Consume the complete VICI event stream before issuing another command on this socket.
    return [(parent, ike) for event in client.list_sas(filters or {}) for parent, ike in event.items()]


def own_children(ike, name):
    return [child for child in ike.get('child-sas', {}).values() if child.get('name') == name.encode()]


def installed(name):
    # On the same server, charon may install this child under an earlier
    # profile's IKE SA. The CHILD_SA name still identifies the L2TP session.
    with session() as client:
        return any(
            child.get('state') == b'INSTALLED'
            for _, ike in ike_states(client, {'child': name})
            for child in own_children(ike, name)
        )


def terminate(client, selector):
    try:
        client.request('terminate', dict(selector, timeout='2000'))
    except CommandException:
        # A rekey or peer-initiated close may already have removed it.
        if 'child' in selector:
            if any(
                own_children(ike, selector['child'])
                for _, ike in ike_states(client, {'child': selector['child']})
            ):
                raise
        elif any(
            ike.get('uniqueid') == selector['ike-id']
            for _, ike in ike_states(client, {'ike-id': selector['ike-id']})
        ):
            raise


def release(name, ownership=None):
    known = {name}
    if ownership is not None:
        known.update(p.name for p in ownership.glob('se_l2tp_*'))
    with session(8) as client:
        if name.encode() in client.get_conns().get('conns', []):
            client.unload_conn({'name': name})
        parents = {parent for parent, ike in ike_states(client, {'child': name}) if own_children(ike, name)}
        candidates = {name} | (parents & known)
        if ownership is not None:
            marker = ownership / name
            if marker.exists():
                candidates.update(set(marker.read_text().splitlines()) & known)
            # Keep the observed parent for a retry after the child has disappeared.
            atomic(marker, '\n'.join(sorted(candidates)))
        if parents:
            terminate(client, {'child': name})
        # Re-read the unfiltered children. Stop only an empty managed parent;
        # a sibling or an unrelated CHILD_SA may still be using the same IKE SA.
        states = ike_states(client)
        if any(own_children(ike, name) for _, ike in states):
            raise Problem('The managed IPsec child association is still stopping.')
        for parent, ike in states:
            if parent in candidates and not ike.get('child-sas') and ike.get('uniqueid'):
                terminate(client, {'ike-id': ike['uniqueid'], 'force': 'yes'})
        if name.encode() in client.get_shared().get('keys', []):
            client.unload_shared({'id': name})
        if ownership is not None:
            remaining = {parent for parent, _ in ike_states(client)}
            for parent in candidates - remaining:
                (ownership / parent).unlink(missing_ok=True)
