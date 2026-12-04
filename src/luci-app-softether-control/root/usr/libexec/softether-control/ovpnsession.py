"""Run each saved client as an independent manual native OpenVPN instance."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import time

import clientids
import ovpnconfig
import policyroute as engine
import routing
from nativeid import BASE, INSTANCE as LEGACY
from router import Problem, atomic, command

INIT = '/etc/init.d/openvpn'
CONTROLLER = '/usr/libexec/softether-control/repair_softether_fw4.sh'
ZONE = 'svp_clients'


def instance(key):
    return LEGACY if key == clientids.NATIVE else key


def directory(key):
    return engine.RUN / 'clients' / key


def ubus(obj, method, args=None):
    result = command('ubus', 'call', obj, method, json.dumps(args or {}))
    return json.loads(result.stdout or '{}')


def instances():
    return ubus('service', 'list', {'name': 'openvpn'}).get('openvpn', {}).get('instances', {})


def zone_for_clients():
    zones = ubus('uci', 'get', {'config': 'firewall', 'type': 'zone'}).get('values', {})
    if any(z.get('name') == engine.OVPN_ZONE for z in zones.values()):
        return engine.OVPN_ZONE
    if any(z.get('name') == ZONE for z in zones.values()):
        return ZONE
    if command('uci', '-q', 'changes', 'firewall').stdout.strip():
        raise Problem('Save or revert pending firewall changes first.')
    for section in ('firewall.svp_clients', 'firewall.svp_lan'):
        if not command('uci', '-q', 'get', section, check=False).returncode:
            raise Problem('The reserved VPN firewall section is in use.')
    if not any(z.get('name') == 'lan' for z in zones.values()):
        raise Problem(
            'Create a VPN firewall zone named svp_clients and allow forwarding from the intended LAN.'
        )
    # Stage only our two sections in a private UCI delta.
    import tempfile

    with tempfile.TemporaryDirectory(dir=engine.RUN) as tmp:
        prefix = ['uci', '-t', tmp]
        for setting in (
            'svp_clients=zone',
            'svp_clients.name=svp_clients',
            'svp_clients.input=REJECT',
            'svp_clients.forward=REJECT',
            'svp_clients.output=ACCEPT',
            'svp_clients.masq=1',
            'svp_clients.mtu_fix=1',
            'svp_lan=forwarding',
            'svp_lan.src=lan',
            'svp_lan.dest=svp_clients',
        ):
            command(*prefix, 'set', 'firewall.' + setting)
        command(*prefix, 'commit', 'firewall')
    command('fw4', 'reload', timeout=20)
    return ZONE


def network_name(key):
    return 'svpmain' if key == clientids.NATIVE else key


def networks():
    return {i['interface'] for i in ubus('network.interface', 'dump').get('interface', [])}


def install_network(key, session):
    path = directory(key)
    net = network_name(key)
    dev = engine.device_for(key)
    if net in networks():
        raise Problem('The reserved client network interface is already in use.')
    (path / 'network').touch()
    ubus(
        'network',
        'add_dynamic',
        {
            'name': net,
            'proto': 'none',
            'device': dev,
            'zone': session['zone'],
            'defaultroute': False,
            'peerdns': False,
            'delegate': False,
        },
    )
    service = 'smartvpn_access_' + net
    if service in ubus('service', 'list', {'name': service}):
        raise Problem('The client firewall service name is in use.')
    (path / 'access').touch()
    ubus(
        'service',
        'add',
        {
            'name': service,
            'data': {
                'firewall': [
                    {
                        'type': 'rule',
                        'src': session['zone'],
                        'direction': 'in',
                        'device': dev,
                        'proto': 'all',
                        'target': 'ACCEPT' if session['allow_server'] else 'REJECT',
                    }
                ]
            },
        },
    )
    command('fw4', 'reload', timeout=20)


def clean(key):
    path = directory(key)
    if not path.exists():
        return
    engine.deactivate(key)
    net = network_name(key)
    if (path / 'access').exists():
        name = 'smartvpn_access_' + net
        if name in ubus('service', 'list', {'name': name}):
            ubus('service', 'delete', {'name': name})
        command('fw4', 'reload', timeout=20)
        (path / 'access').unlink()
    if (path / 'network').exists() and net in networks():
        command('ubus', 'call', 'network.interface.' + net, 'remove', check=False)
        for _ in range(30):
            if net not in networks():
                break
            time.sleep(0.1)
        else:
            raise Problem('The profile’s network interface is still stopping.')
    if key == clientids.NATIVE:
        engine.stop_openvpn()
    shutil.rmtree(path)


def start(key, p, version):
    name = instance(key)
    dev = engine.device_for(key)
    path = directory(key)
    if name in instances() or Path('/sys/class/net', dev).exists() or path.exists():
        raise Problem('This client already has a session. Stop it before starting again.')
    if (
        key != clientids.NATIVE
        and command('uci', '-q', 'get', 'openvpn.' + name, check=False).returncode == 0
    ):
        raise Problem('An existing native OpenVPN section owns this profile name.')
    if key == clientids.NATIVE:
        native_config = command(
            'uci', '-q', 'get', 'openvpn.' + name + '.config', check=False
        ).stdout.strip()
        if native_config != str(BASE / 'client.conf'):
            raise Problem('The migrated native OpenVPN instance has changed.')
        for field in ('enabled', 'enable'):
            if (
                command('uci', '-q', 'get', 'openvpn.' + name + '.' + field, check=False).stdout.strip()
                != '0'
            ):
                raise Problem('Configure split routing for the migrated client before starting it.')
    for pathopt in (
        'config',
        'up',
        'down',
        'route_up',
        'route_pre_down',
        'ipchange',
        'dev',
        'script_security',
        'enabled',
        'enable',
    ):
        changes = command(
            'uci', '-q', '-P', '/var/state', 'changes', 'openvpn.' + name + '.' + pathopt, check=False
        ).stdout.strip()
        if changes:
            raise Problem('Save or revert OpenVPN runtime overrides before starting this client.')
    policy = engine.connection_policy(key)
    routing.check_openvpn(policy, None)
    with engine.locked():
        slot = engine.free_slot() if clientids.named(key) else None
        path.mkdir(mode=0o700, parents=True)
        session = {
            'policy': policy.session_fields(),
            'slot': slot,
            'revision': version,
            'allow_server': p['allow_server'],
        }
        atomic(path / 'session.json', json.dumps(session))
    try:
        engine.preflight(policy, key)
        session['zone'] = zone_for_clients()
        atomic(path / 'session.json', json.dumps(session))
        if key == clientids.NATIVE:
            with engine.locked():
                atomic(engine.RUN / 'openvpn.json', json.dumps(policy.session_fields()))
                atomic(engine.RUN / 'openvpn-routes.conf', engine.openvpn_include(policy))
                (engine.RUN / 'openvpn.stopping').unlink(missing_ok=True)
        install_network(key, session)
        for k, v in p['material'].items():
            atomic(path / k, v.rstrip('\r\n') + '\n')
        atomic(path / 'client.conf', ovpnconfig.generate(p, dev, engine.TRANSPORT_MARK))
        # rc.common's named start adds only this instance to procd.
        confdir = path / 'uci'
        confdir.mkdir(mode=0o700)
        atomic(
            confdir / 'openvpn',
            "config openvpn '%s'\n option enabled '1'\n option dev '%s'\n option dev_type '%s'\n option config '%s'\n"
            % (name, dev, p['device'], path / 'client.conf'),
        )
        (path / 'launch').touch()
        proc = subprocess.run(
            [INIT, 'start', name],
            env=dict(os.environ, UCI_CONFIG_DIR=str(confdir)),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=25,
        )
        if proc.returncode or name not in instances():
            raise Problem('The native OpenVPN service did not register this client.')
    except BaseException:
        if (path / 'launch').exists():
            stop(key)
        else:
            clean(key)
        raise


def stop(key):
    path = directory(key)
    name = instance(key)
    if not path.exists():
        if key == clientids.NATIVE:
            command('sh', CONTROLLER, 'off', timeout=35)
        return
    (path / 'stopping').touch()
    if name in instances():
        command(INIT, 'stop', name, timeout=22)
    for _ in range(80):
        if name not in instances() and not Path('/sys/class/net', engine.device_for(key)).exists():
            break
        time.sleep(0.25)
    else:
        raise Problem('This client is still stopping. Retry Stop after its process exits.')
    clean(key)


def hook(key, action, peer=''):
    path = directory(key)
    if not engine.client_session(key).is_file():
        return

    def checkpoint():
        if (path / 'stopping').exists():
            raise engine.InstallationCancelled()

    try:
        if action in ('down', 'route-pre-down'):
            engine.deactivate(key)
            return
        if action == 'ipchange':
            if peer:
                engine.update_openvpn_peer(peer, key)
            return
        if action != 'route-up' or os.environ.get('dev') != engine.device_for(key):
            return
        checkpoint()
        state = json.loads(engine.client_session(key).read_text())
        gateway = os.environ.get('route_vpn_gateway') or os.environ.get('ifconfig_remote')
        engine.activate(
            key,
            routing.parse_session(state['policy']),
            os.environ.get('trusted_ip') or os.environ.get('trusted_ip6'),
            gateway,
            state['zone'],
            checkpoint,
        )
        (path / 'error').unlink(missing_ok=True)
    except engine.InstallationCancelled:
        pass
    except (Problem, ValueError, OSError) as exc:
        atomic(path / 'error', str(exc) if isinstance(exc, Problem) else 'Could not configure this tunnel.')
        raise
