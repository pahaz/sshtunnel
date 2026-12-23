# Type information for sshtunnel.py (PEP 561 stub package).
#
# sshtunnel is a single-file module, which can not carry a ``py.typed`` marker,
# so the types live in this package. It is only read by type checkers. Keep it
# in sync with sshtunnel.py: ``tox -e typing`` compares both.

import logging
from collections.abc import Sequence
from os import PathLike
from pathlib import PurePath
from typing import Any

from paramiko.pkey import PKey
from typing_extensions import Self, TypeAlias

_Address: TypeAlias = tuple[str, int]
# The port is optional and a ``str`` is the path of a UNIX domain socket
_LocalBind: TypeAlias = tuple[str, int] | tuple[str] | str
# (IP, port), or a ``str`` for a UNIX domain socket. ``Any`` spares the users
# of TCP tunnels, which is nearly everyone, from narrowing the type
_BoundAddress: TypeAlias = tuple[str, int] | Any

__version__: str
__author__: str

SSH_TIMEOUT: float | None
TUNNEL_TIMEOUT: float
DEFAULT_LOGLEVEL: int
TRACE_LEVEL: int
DEFAULT_SSH_DIRECTORY: str
SSH_CONFIG_FILE: str

def check_host(host: str) -> None: ...
def check_port(port: int) -> None: ...
def check_address(address: _Address | str) -> None: ...
def check_addresses(
    address_list: Sequence[_Address | str], is_remote: bool = False
) -> None: ...
def create_logger(
    logger: logging.Logger | None = None,
    loglevel: int | str | None = None,
    capture_warnings: bool = True,
    add_paramiko_handler: bool = True,
) -> logging.Logger: ...
def address_to_str(address: object) -> str: ...
def generate_random_string(length: int) -> str: ...

class BaseSSHTunnelForwarderError(Exception):
    value: Any
    def __init__(self, *args: object, value: object = ...) -> None: ...

class HandlerSSHTunnelForwarderError(BaseSSHTunnelForwarderError): ...

class SSHTunnelForwarder:
    skip_tunnel_checkup: bool
    daemon_forward_servers: bool
    daemon_transport: bool

    logger: logging.Logger
    ssh_host: str
    ssh_port: int
    ssh_username: str
    ssh_password: str | None
    ssh_pkeys: list[PKey]
    ssh_host_key: PKey | None
    ssh_proxy: Any
    compression: bool | None
    set_keepalive: float
    is_alive: bool
    tunnel_is_up: dict[_Address | str, bool]

    def __init__(
        self,
        ssh_address_or_host: _Address | str | None = None,
        ssh_config_file: str | PathLike[str] | None = ...,
        ssh_host_key: str | PKey | None = None,
        ssh_password: str | None = None,
        ssh_pkey: str | PurePath | PKey | None = None,
        ssh_private_key_password: str | None = None,
        ssh_proxy: Any = None,  # any socket-like object or (IP, port)
        ssh_proxy_enabled: bool = True,
        ssh_username: str | None = None,
        local_bind_address: _LocalBind | None = None,
        # Has to be a list, but ``list`` is invariant and would reject
        # a variable of type ``list[tuple[str, int]]``
        local_bind_addresses: Sequence[_LocalBind] | None = None,
        logger: logging.Logger | None = None,
        mute_exceptions: bool = False,
        remote_bind_address: _Address | None = None,
        remote_bind_addresses: Sequence[_Address] | None = None,
        set_keepalive: float = 5.0,
        threaded: bool = True,
        compression: bool | None = None,
        allow_agent: bool = True,
        host_pkey_directories: Sequence[str | PathLike[str]] | None = None,
        *args: object,  # ignored
        ssh_port: int | None = ...,
        # deprecated
        ssh_address: _Address | str = ...,
        ssh_host: _Address | str = ...,
        ssh_private_key: str | PurePath | PKey | None = ...,
        raise_exception_if_any_forwarder_have_a_problem: bool = ...,
    ) -> None: ...
    def local_is_up(self, target: _Address | str) -> bool: ...
    def check_tunnels(self) -> None: ...
    @staticmethod
    def get_agent_keys(logger: logging.Logger | None = None) -> list[PKey]: ...
    @staticmethod
    def get_keys(
        logger: logging.Logger | None = None,
        host_pkey_directories: Sequence[str | PathLike[str]] | None = None,
        allow_agent: bool = False,
    ) -> list[PKey]: ...
    @staticmethod
    def read_private_key_file(
        pkey_file: str,
        pkey_password: str | None = None,
        key_type: type[PKey] | None = None,
        logger: logging.Logger | None = None,
    ) -> PKey | None: ...
    def start(self) -> None: ...
    def stop(self, force: bool = False) -> None: ...
    def close(self) -> None: ...
    def restart(self) -> None: ...
    @property
    def local_bind_port(self) -> int: ...
    @property
    def local_bind_host(self) -> str: ...
    @property
    def local_bind_address(self) -> _BoundAddress: ...
    @property
    def local_bind_ports(self) -> list[int]: ...
    @property
    def local_bind_hosts(self) -> list[str]: ...
    @property
    def local_bind_addresses(self) -> list[_BoundAddress]: ...
    @property
    def tunnel_bindings(self) -> dict[_Address, _BoundAddress]: ...
    @property
    def is_active(self) -> bool: ...
    def __enter__(self) -> Self: ...
    def __exit__(self, *args: object) -> None: ...
    def __del__(self) -> None: ...

# Same arguments as SSHTunnelForwarder, plus the ones after ``*``
def open_tunnel(
    ssh_address_or_host: _Address | str | None = None,
    ssh_config_file: str | PathLike[str] | None = ...,
    ssh_host_key: str | PKey | None = None,
    ssh_password: str | None = None,
    ssh_pkey: str | PurePath | PKey | None = None,
    ssh_private_key_password: str | None = None,
    ssh_proxy: Any = None,
    ssh_proxy_enabled: bool = True,
    ssh_username: str | None = None,
    local_bind_address: _LocalBind | None = None,
    local_bind_addresses: Sequence[_LocalBind] | None = None,
    logger: logging.Logger | None = None,
    mute_exceptions: bool = False,
    remote_bind_address: _Address | None = None,
    remote_bind_addresses: Sequence[_Address] | None = None,
    set_keepalive: float = 5.0,
    threaded: bool = True,
    compression: bool | None = None,
    allow_agent: bool = True,
    host_pkey_directories: Sequence[str | PathLike[str]] | None = None,
    *,
    debug_level: int | str | None = None,
    skip_tunnel_checkup: bool = True,
    ssh_port: int = 22,
    # deprecated
    block_on_close: bool | None = None,
    ssh_address: _Address | str = ...,
    ssh_host: _Address | str = ...,
    ssh_private_key: str | PurePath | PKey | None = ...,
    raise_exception_if_any_forwarder_have_a_problem: bool = ...,
) -> SSHTunnelForwarder: ...
