"""
Usage of the public API for the type checker, see the ``typing`` job in tox.ini

This file is checked by mypy and never executed. With ``warn_unused_ignores``
an ignored line which stops being an error is reported as well.
"""
import logging
from pathlib import Path
from typing import List, Optional, Tuple

import paramiko
from typing_extensions import assert_type

import sshtunnel
from sshtunnel import SSHTunnelForwarder, open_tunnel

# README examples
server = SSHTunnelForwarder(
    'alfa.8iq.dev',
    ssh_username='pahaz',
    ssh_password='secret',
    remote_bind_address=('127.0.0.1', 8080)
)
server.start()
assert_type(server.local_bind_port, int)
assert_type(server.local_bind_host, str)
assert_type(server.local_bind_ports, List[int])
assert_type(server.is_active, bool)
assert_type(server.is_alive, bool)
host, port = server.local_bind_address
server.stop(force=True)

with open_tunnel(
    ('localhost', 443),
    ssh_username='',
    ssh_pkey='/var/ssh/rsa_key',
    ssh_private_key_password='secret',
    remote_bind_address=('10.0.0.1', 22),
    local_bind_address=('0.0.0.0', 10022),
    debug_level='DEBUG',
    skip_tunnel_checkup=False,
) as tunnel:
    assert_type(tunnel, SSHTunnelForwarder)
    assert_type(tunnel.tunnel_is_up[tunnel.local_bind_address], bool)

# other kinds of arguments
binds: List[Tuple[str, int]] = [('127.0.0.1', 0), ('127.0.0.1', 0)]
SSHTunnelForwarder(
    'gateway',
    ssh_port=2222,
    ssh_config_file=None,
    ssh_pkey=Path('~/.ssh/id_ed25519'),
    ssh_proxy=paramiko.ProxyCommand('ssh -W gateway:22 bastion'),
    local_bind_addresses=binds,
    remote_bind_addresses=binds,
    host_pkey_directories=[],
    logger=logging.getLogger(__name__),
)
SSHTunnelForwarder('gateway', local_bind_addresses=['/tmp/a.sock', ('', 80)],
                   remote_bind_addresses=binds)
SSHTunnelForwarder('gateway', local_bind_address=('127.0.0.1', ),
                   remote_bind_address=('127.0.0.1', 80))
key: Optional[paramiko.PKey] = SSHTunnelForwarder.read_private_key_file('key')

try:
    server.restart()
except sshtunnel.HandlerSSHTunnelForwarderError as exc:
    print(exc.value)
except sshtunnel.BaseSSHTunnelForwarderError:
    pass


# a subclass keeps its type in the ``with`` statement
class Custom(SSHTunnelForwarder):
    pass


with Custom('gateway', remote_bind_address=('127.0.0.1', 80)) as custom:
    assert_type(custom, Custom)

# mistakes which have to be reported

local = ('127.0.0.1', 80)
str_port = ('127.0.0.1', '80')
SSHTunnelForwarder('gw', remote_bind_adress=local)  # type: ignore[call-arg]
open_tunnel('gw', remote_bind_address=str_port)  # type: ignore[arg-type]
open_tunnel('gateway', ssh_password=1234)  # type: ignore[arg-type]
server.local_bind_port = 80  # type: ignore[misc]
