from __future__ import with_statement

import os
import sys
import random
import select
import socket
import getpass
import logging
import argparse
import warnings
import threading
from os import path, linesep
from functools import partial
from contextlib import contextmanager

try:
    from unittest import mock
except ImportError:
    import mock
import paramiko
import sshtunnel
import shutil
import tempfile

if sys.version_info[0] == 2:
    from cStringIO import StringIO
    if sys.version_info < (2, 7):
        import unittest2 as unittest
    else:
        import unittest
else:
    import unittest
    from io import StringIO


# UTILS

def get_random_string(length=12):
    """
    >>> r = get_random_string(1)
    >>> r in asciis
    True
    >>> r = get_random_string(2)
    >>> [r[0] in asciis, r[1] in asciis]
    [True, True]
    """
    ascii_lowercase = 'abcdefghijklmnopqrstuvwxyz'
    ascii_uppercase = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
    digits = '0123456789'
    asciis = ascii_lowercase + ascii_uppercase + digits
    return ''.join([random.choice(asciis) for _ in range(length)])


def get_test_data_path(x):
    return path.join(HERE, x)


@contextmanager
def capture_stdout_stderr():
    (old_out, old_err) = (sys.stdout, sys.stderr)
    try:
        out = [StringIO(), StringIO()]
        (sys.stdout, sys.stderr) = out
        yield out
    finally:
        (sys.stdout, sys.stderr) = (old_out, old_err)
        out[0] = out[0].getvalue()
        out[1] = out[1].getvalue()


# Ensure that ``ssh_config_file is None`` during tests, exceptions are not
# raised and pkey loading from an SSH agent is disabled
open_tunnel = partial(
    sshtunnel.open_tunnel,
    mute_exceptions=False,
    ssh_config_file=None,
    allow_agent=False,
    skip_tunnel_checkup=True,
    host_pkey_directories=[],
)

# CONSTANTS

SSH_USERNAME = get_random_string()
SSH_PASSWORD = get_random_string()
SSH_DSS = b'\x44\x78\xf0\xb9\xa2\x3c\xc5\x18\x20\x09\xff\x75\x5b\xc1\xd2\x6c'
SSH_RSA = b'\x60\x73\x38\x44\xcb\x51\x86\x65\x7f\xde\xda\xa2\x2b\x5a\x57\xd5'
ECDSA = b'\x25\x19\xeb\x55\xe6\xa1\x47\xff\x4f\x38\xd2\x75\x6f\xa5\xd5\x60'
FINGERPRINTS = {
    'ssh-dss': SSH_DSS,
    'ssh-rsa': SSH_RSA,
    'ecdsa-sha2-nistp256': ECDSA,
}
DAEMON_THREADS = False
HERE = path.abspath(path.dirname(__file__))
THREADS_TIMEOUT = 5.0
PKEY_FILE = 'testrsa.key'
ENCRYPTED_PKEY_FILE = 'testrsa_encrypted.key'
TEST_CONFIG_FILE = 'testconfig'
TEST_UNIX_SOCKET = get_test_data_path('test_socket')
# port the test SSH server "allocates" when a port forward to port 0 is asked
ALLOCATED_PORT = 54321
# bind address the test SSH server refuses to forward
DENIED_ADDRESS = '192.0.2.1'

sshtunnel.TRACE = True
sshtunnel.SSH_TIMEOUT = 1.0


# TESTS

class MockLoggingHandler(logging.Handler, object):
    """Mock logging handler to check for expected logs.

    Messages are available from an instance's `messages` dict, in order,
    indexed by a lowercase log level string (e.g., 'debug', 'info', etc.).
    """

    def __init__(self, *args, **kwargs):
        self.messages = {'debug': [], 'info': [], 'warning': [], 'error': [],
                         'critical': [], 'trace': []}
        super(MockLoggingHandler, self).__init__(*args, **kwargs)

    def emit(self, record):
        "Store a message from ``record`` in the instance's ``messages`` dict."
        self.acquire()
        try:
            self.messages[record.levelname.lower()].append(record.getMessage())
        finally:
            self.release()

    def reset(self):
        self.acquire()
        try:
            for message_list in self.messages:
                self.messages[message_list] = []
        finally:
            self.release()


class NullServer(paramiko.ServerInterface):
    def __init__(self, *args, **kwargs):
        # Allow tests to enable/disable specific key types
        self.__allowed_keys = kwargs.pop('allowed_keys', [])
        self.log = kwargs.pop('log', sshtunnel.create_logger(loglevel='DEBUG'))
        self.port_forward_requests = []
        self.port_forward_cancels = []
        super(NullServer, self).__init__(*args, **kwargs)

    def check_channel_forward_agent_request(self, channel):
        self.log.debug('NullServer.check_channel_forward_agent_request() {0}'
                       .format(channel))
        return False

    def get_allowed_auths(self, username):
        allowed_auths = 'publickey{0}'.format(
            ',password' if username == SSH_USERNAME else ''
        )
        self.log.debug('NullServer >> allowed auths for {0}: {1}'
                       .format(username, allowed_auths))
        return allowed_auths

    def check_auth_password(self, username, password):
        _ok = (username == SSH_USERNAME and password == SSH_PASSWORD)
        self.log.debug('NullServer >> password for {0} {1}OK'
                       .format(username, '' if _ok else 'NOT-'))
        return paramiko.AUTH_SUCCESSFUL if _ok else paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        try:
            expected = FINGERPRINTS[key.get_name()]
            _ok = (
                key.get_name() in self.__allowed_keys
                and key.get_fingerprint() == expected
            )
        except KeyError:
            _ok = False
        self.log.debug('NullServer >> pkey authentication for {0} {1}OK'
                       .format(username, '' if _ok else 'NOT-'))
        return paramiko.AUTH_SUCCESSFUL if _ok else paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        self.log.debug('NullServer.check_channel_request()')
        return paramiko.OPEN_SUCCEEDED

    def check_channel_exec_request(self, channel, command):
        self.log.debug('NullServer.check_channel_exec_request()')
        return True

    def check_port_forward_request(self, address, port):
        self.log.debug('NullServer.check_port_forward_request({0}, {1})'
                       .format(address, port))
        self.port_forward_requests.append((address, port))
        if address == DENIED_ADDRESS:
            return False
        return port or ALLOCATED_PORT

    def cancel_port_forward_request(self, address, port):
        self.log.debug('NullServer.cancel_port_forward_request({0}, {1})'
                       .format(address, port))
        self.port_forward_cancels.append((address, port))

    def check_global_request(self, kind, msg):
        self.log.debug('NullServer.check_port_forward_request()')
        return True

    def check_channel_direct_tcpip_request(self, chanid, origin, destination):
        self.log.debug('NullServer.check_channel_direct_tcpip_request'
                       '(chanid={0}) {1} -> {2}'
                       .format(chanid, origin, destination))
        return paramiko.OPEN_SUCCEEDED


class SSHClientTest(unittest.TestCase):
    def make_socket(self):
        s = socket.socket()
        s.bind(('localhost', 0))
        s.listen(5)
        addr, port = s.getsockname()
        return s, addr, port

    @classmethod
    def setUpClass(cls):
        super(SSHClientTest, cls).setUpClass()
        socket.setdefaulttimeout(sshtunnel.SSH_TIMEOUT)
        cls.log = logging.getLogger(sshtunnel.__name__)
        cls.log = sshtunnel.create_logger(logger=cls.log,
                                          loglevel='DEBUG')
        cls._sshtunnel_log_handler = MockLoggingHandler(level='DEBUG')
        cls.log.addHandler(cls._sshtunnel_log_handler)
        cls.sshtunnel_log_messages = cls._sshtunnel_log_handler.messages
        # set verbose format for logging
        _fmt = '%(asctime)s| %(levelname)-4.3s|%(threadName)10.9s/' \
               '%(lineno)04d@%(module)-10.9s| %(message)s'
        for handler in cls.log.handlers:
            handler.setFormatter(logging.Formatter(_fmt))

    def setUp(self):
        super(SSHClientTest, self).setUp()
        self.log.debug('*' * 80)
        self.log.info('setUp for: {0}()'.format(self._testMethodName.upper()))
        self.ssockl, self.saddr, self.sport = self.make_socket()
        self.esockl, self.eaddr, self.eport = self.make_socket()
        self.log.info("Socket for ssh-server: {0}:{1}"
                      .format(self.saddr, self.sport))
        self.log.info("Socket for echo-server: {0}:{1}"
                      .format(self.eaddr, self.eport))
        self.ssh_event = threading.Event()

        self.running_threads = []
        self.threads = {}

        self.is_server_working = False
        self._sshtunnel_log_handler.reset()

    def tearDown(self):
        self.log.info('tearDown for: {0}()'
                      .format(self._testMethodName.upper()))
        self.stop_echo_and_ssh_server()
        for thread in self.running_threads:
            x = self.threads[thread]
            self.log.info('thread {0} ({1})'
                          .format(thread,
                                  'alive' if x.is_alive() else 'defunct'))

        while self.running_threads:
            for thread in self.running_threads:
                x = self.threads[thread]
                self.wait_for_thread(self.threads[thread],
                                     who='tearDown')
                if not x.is_alive():
                    self.log.info('thread {0} now stopped'.format(thread))

        for attr in ['server', 'tc', 'ts', 'socks', 'ssockl', 'esockl']:
            if hasattr(self, attr):
                self.log.info('tearDown() {0}'.format(attr))
                getattr(self, attr).close()

    def wait_for_thread(self, thread, timeout=THREADS_TIMEOUT, who=None):
        if thread.is_alive():
            self.log.debug('{0}waiting for {1} to end...'
                           .format('{0} '.format(who) if who else '',
                                   thread.name))
            thread.join(timeout)

    def start_echo_and_ssh_server(self):
        self.is_server_working = True
        self.start_echo_server()
        t = threading.Thread(target=self._run_ssh_server,
                             name='ssh-server')
        t.daemon = DAEMON_THREADS
        self.running_threads.append(t.name)
        self.threads[t.name] = t
        t.start()

    def stop_echo_and_ssh_server(self):
        self.log.info('Sending STOP signal')
        self.is_server_working = False

    def _check_server_auth(self):
        # Check if authentication to server was successfulZ
        self.ssh_event.wait(sshtunnel.SSH_TIMEOUT)  # wait for transport
        self.assertTrue(self.ssh_event.is_set())
        self.assertTrue(self.ts.is_active())
        self.assertEqual(self.ts.get_username(),
                         SSH_USERNAME)
        self.assertTrue(self.ts.is_authenticated())

    @contextmanager
    def _test_server(self, *args, **kwargs):
        self.start_echo_and_ssh_server()
        server = open_tunnel(*args, **kwargs)
        server.start()
        self._check_server_auth()
        yield server
        server._stop_transport()

    def start_echo_server(self):
        t = threading.Thread(target=self._run_echo_server,
                             name='echo-server')
        t.daemon = DAEMON_THREADS
        self.running_threads.append(t.name)
        self.threads[t.name] = t
        t.start()

    def _run_ssh_server(self):
        self.log.info('ssh-server Start')
        try:
            self.socks, addr = self.ssockl.accept()
        except socket.timeout:
            self.log.error('ssh-server connection timed out!')
            self.running_threads.remove('ssh-server')
            return
        self.ts = paramiko.Transport(self.socks)
        host_key = paramiko.RSAKey.from_private_key_file(
            get_test_data_path(PKEY_FILE)
        )
        self.ts.add_server_key(host_key)
        server = NullServer(allowed_keys=FINGERPRINTS.keys(),
                            log=self.log)
        self.ssh_server = server
        t = threading.Thread(target=self._do_forwarding,
                             name='forward-server')
        t.daemon = DAEMON_THREADS
        self.running_threads.append(t.name)
        self.threads[t.name] = t
        t.start()
        self.ts.start_server(self.ssh_event, server)
        self.wait_for_thread(t,
                             timeout=None,
                             who='ssh-server')
        self.log.info('ssh-server shutting down')
        self.running_threads.remove('ssh-server')

    def _run_echo_server(self, timeout=sshtunnel.SSH_TIMEOUT):
        self.log.info('echo-server Started')
        self.ssh_event.wait(timeout)  # wait for transport
        socks = [self.esockl]
        try:
            while self.is_server_working:
                inputready, _, _ = select.select(socks,
                                                 [],
                                                 [],
                                                 timeout)
                for s in inputready:
                    if s == self.esockl:
                        # handle the server socket
                        try:
                            client, address = self.esockl.accept()
                            self.log.info('echo-server accept() {0}'
                                          .format(address))
                        except OSError:
                            self.log.info('echo-server accept() OSError')
                            break
                        socks.append(client)
                    else:
                        # handle all other sockets
                        try:
                            data = s.recv(1000)
                            self.log.info('echo-server echoing {0}'
                                          .format(data))
                            s.send(data)
                        except OSError:
                            self.log.warning('echo-server OSError')
                            continue
                        finally:
                            s.close()
                            socks.remove(s)
            self.log.info('<<< echo-server received STOP signal')
        except Exception as e:
            self.log.info('echo-server got Exception: {0}'.format(repr(e)))
        finally:
            self.is_server_working = False
            if 'forward-server' in self.threads:
                t = self.threads['forward-server']
                self.wait_for_thread(t, timeout=None, who='echo-server')
                self.running_threads.remove('forward-server')
            for s in socks:
                s.close()
            self.log.info('echo-server shutting down')
            self.running_threads.remove('echo-server')

    def _do_forwarding(self, timeout=sshtunnel.SSH_TIMEOUT):
        self.log.debug('forward-server Start')
        self.ssh_event.wait(THREADS_TIMEOUT)  # wait for SSH server's transport
        try:
            schan = self.ts.accept(timeout=timeout)
            info = "forward-server schan <> echo"
            self.log.info(info + " accept()")
            echo = socket.create_connection(
                (self.eaddr, self.eport)
            )
            while self.is_server_working:
                rqst, _, _ = select.select([schan, echo],
                                           [],
                                           [],
                                           timeout)
                if schan in rqst:
                    data = schan.recv(1024)
                    self.log.debug('{0} -->: {1}'.format(info, repr(data)))
                    echo.send(data)
                    if len(data) == 0:
                        break
                if echo in rqst:
                    data = echo.recv(1024)
                    self.log.debug('{0} <--: {1}'.format(info, repr(data)))
                    schan.send(data)
                    if len(data) == 0:
                        break
            self.log.info('<<< forward-server received STOP signal')
        except socket.error:
            self.log.critical('{0} sending RST'.format(info))
        # except Exception as e:
        #     # we reach this point usually when schan is None (paramiko bug?)
        #     self.log.critical(repr(e))
        finally:
            if schan:
                self.log.debug('{0} closing connection...'.format(info))
                schan.close()
                echo.close()
                self.log.debug('{0} connection closed.'.format(info))

    def randomize_eport(self):
        return random.randint(49152, 65535)

    def test_echo_server(self):
        with self._test_server(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            remote_bind_address=(self.eaddr, self.eport),
            logger=self.log,
        ) as server:
            message = get_random_string().encode()
            local_bind_addr = ('127.0.0.1', server.local_bind_port)
            self.log.info('_test_server(): try connect!')
            s = socket.create_connection(local_bind_addr)
            self.log.info('_test_server(): connected from {0}! try send!'
                          .format(s.getsockname()))
            s.send(message)
            self.log.info('_test_server(): sent!')
            z = (s.recv(1000))
            self.assertEqual(z, message)
            s.close()

    def test_connect_by_username_password(self):
        """ Test connecting using username/password as authentication """
        with self._test_server(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            remote_bind_address=(self.eaddr, self.eport),
            logger=self.log,
        ):
            pass  # no exceptions are raised

    def test_connect_by_rsa_key_file(self):
        """ Test connecting using a RSA key file """
        with self._test_server(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_pkey=get_test_data_path(PKEY_FILE),
            remote_bind_address=(self.eaddr, self.eport),
            logger=self.log,
        ):
            pass  # no exceptions are raised

    def test_connect_by_paramiko_key(self):
        """ Test connecting when ssh_private_key is a paramiko.RSAKey """
        ssh_key = paramiko.RSAKey.from_private_key_file(
            get_test_data_path(PKEY_FILE)
        )
        with self._test_server(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_pkey=ssh_key,
            remote_bind_address=(self.eaddr, self.eport),
            logger=self.log,
        ):
            pass

    def test_open_tunnel(self):
        """ Test wrapper method mainly used from CLI """
        server = sshtunnel.open_tunnel(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            remote_bind_address=(self.eaddr, self.eport),
            logger=self.log,
            ssh_config_file=None,
            allow_agent=False,
            host_pkey_directories=[],
        )
        self.assertEqual(server.ssh_host, self.saddr)
        self.assertEqual(server.ssh_port, self.sport)
        self.assertEqual(server.ssh_username, SSH_USERNAME)
        self.assertEqual(server.ssh_password, SSH_PASSWORD)
        self.assertEqual(server.logger, self.log)
        self.start_echo_and_ssh_server()
        server.start()
        self._check_server_auth()
        server.stop()

    def test_sshaddress_and_sshaddressorhost_mutually_exclusive(self):
        """
        Test that deprecate argument ssh_address cannot be used together with
        ssh_address_or_host
        """
        with self.assertRaises(ValueError):
            open_tunnel(
                ssh_address_or_host=(self.saddr, self.sport),
                ssh_address=(self.saddr, self.sport),
                ssh_username=SSH_USERNAME,
                ssh_password=SSH_PASSWORD,
                remote_bind_address=(self.eaddr, self.eport),
            )

    def test_sshhost_and_sshaddressorhost_mutually_exclusive(self):
        """
        Test that deprecate argument ssh_host cannot be used together with
        ssh_address_or_host
        """
        with self.assertRaises(ValueError):
            open_tunnel(
                ssh_address_or_host=(self.saddr, self.sport),
                ssh_host=(self.saddr, self.sport),
                ssh_username=SSH_USERNAME,
                ssh_password=SSH_PASSWORD,
                remote_bind_address=(self.eaddr, self.eport),
            )

    def test_sshaddressorhost_may_not_be_a_tuple(self):
        """
        Test that when ssh_address_or_host contains just the address part
        (and not the port), we'll look at the contents of ssh_port (if any)
        """
        server = open_tunnel(
            self.saddr,
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            remote_bind_address=(self.eaddr, self.eport),
        )
        self.assertEqual(server.ssh_port, 22)

    def test_unknown_argument_raises_exception(self):
        """Test that an exception is raised when setting an invalid argument"""
        with self.assertRaises(ValueError):
            open_tunnel(
                self.saddr,
                ssh_username=SSH_USERNAME,
                ssh_password=SSH_PASSWORD,
                remote_bind_address=(self.eaddr, self.eport),
                i_do_not_exist=0
            )

    def test_more_local_than_remote_bind_sizes_raises_exception(self):
        """
        Test that when the number of local_bind_addresses exceed number of
        remote_bind_addresses, an exception is raised
        """
        with self.assertRaises(ValueError):
            open_tunnel(
                self.saddr,
                ssh_username=SSH_USERNAME,
                ssh_password=SSH_PASSWORD,
                remote_bind_address=(self.eaddr, self.eport),
                local_bind_addresses=[('127.0.0.1', self.eport),
                                      ('127.0.0.1', self.randomize_eport())]
            )

    def test_localbindaddress_and_localbindaddresses_mutually_exclusive(self):
        """
        Test that arguments local_bind_address and local_bind_addresses cannot
        be used together
        """
        with self.assertRaises(ValueError):
            open_tunnel(
                (self.saddr, self.sport),
                ssh_username=SSH_USERNAME,
                ssh_password=SSH_PASSWORD,
                remote_bind_address=(self.eaddr, self.eport),
                local_bind_address=('127.0.0.1', self.eport),
                local_bind_addresses=[('127.0.0.1', self.eport),
                                      ('127.0.0.1', self.randomize_eport())]
            )

    def test_localbindaddress_host_is_optional(self):
        """
        Test that the host part of the local_bind_address tuple may be omitted
        and instead all the local interfaces (0.0.0.0) will be listening
        """
        with self._test_server(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            remote_bind_address=(self.eaddr, self.eport),
            local_bind_address=('', self.randomize_eport())
        ) as server:
            self.assertEqual(server.local_bind_host, '0.0.0.0')

    def test_localbindaddress_port_is_optional(self):
        """
        Test that the port part of the local_bind_address tuple may be omitted
        and instead a random port will be chosen
        """
        with self._test_server(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            remote_bind_address=(self.eaddr, self.eport),
            local_bind_address=('127.0.0.1', )
        ) as server:
            self.assertIsInstance(server.local_bind_port, int)

    def test_remotebindaddress_and_remotebindaddresses_are_exclusive(self):
        """
        Test that arguments remote_bind_address and remote_bind_addresses
        cannot be used together
        """
        with self.assertRaises(ValueError):
            open_tunnel(
                (self.saddr, self.sport),
                ssh_username=SSH_USERNAME,
                ssh_password=SSH_PASSWORD,
                remote_bind_address=(self.eaddr, self.eport),
                remote_bind_addresses=[(self.eaddr, self.eport),
                                       (self.eaddr, self.randomize_eport())]
            )

    def test_no_remote_bind_address_raises_exception(self):
        """
        When no remote_bind_address or remote_bind_addresses are specified, a
        ValueError exception should be raised
        """
        with self.assertRaises(ValueError):
            open_tunnel(
                (self.saddr, self.sport),
                ssh_username=SSH_USERNAME,
            )

    @unittest.skipIf(sys.version_info < (2, 7),
                     reason="Cannot intercept logging messages in py26")
    def test_reading_from_a_bad_sshconfigfile_does_not_raise_error(self):
        """
        Test that when a bad ssh_config file is found, a warning is shown
        but no exception is raised
        """
        ssh_config_file = 'not_existing_file'

        open_tunnel(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            remote_bind_address=(self.eaddr, self.eport),
            local_bind_address=('127.0.0.1', self.randomize_eport()),
            logger=self.log,
            ssh_config_file=ssh_config_file
        )
        logged_message = 'Could not read SSH configuration file: {0}'.format(
            ssh_config_file
        )
        self.assertIn(logged_message, self.sshtunnel_log_messages['warning'])

    def test_not_setting_password_or_pkey_raises_error(self):
        """
        Test that when a no authentication method is specified, an exception is
        raised
        """
        with self.assertRaises(ValueError):
            open_tunnel(
                (self.saddr, self.sport),
                ssh_username=SSH_USERNAME,
                remote_bind_address=(self.eaddr, self.eport),
                ssh_config_file=None
            )

    @unittest.skipIf(os.name == 'nt',
                     reason='Need to fix test on Windows')
    def test_deprecate_warnings_are_shown(self):
        """Test that when using deprecate arguments a warning is logged"""
        warnings.simplefilter('always')  # don't ignore DeprecationWarnings

        with warnings.catch_warnings(record=True) as w:
            for deprecated_arg in ['ssh_address', 'ssh_host']:
                _kwargs = {
                    deprecated_arg: (self.saddr, self.sport),
                    'ssh_username': SSH_USERNAME,
                    'ssh_password': SSH_PASSWORD,
                    'remote_bind_address': (self.eaddr, self.eport),
                }
                open_tunnel(**_kwargs)
                logged_message = "'{0}' is DEPRECATED use '{1}' instead"\
                    .format(deprecated_arg,
                            sshtunnel._DEPRECATIONS[deprecated_arg])
                self.assertTrue(issubclass(w[-1].category, DeprecationWarning))
                self.assertEqual(logged_message, str(w[-1].message))

        # other deprecated arguments
        with warnings.catch_warnings(record=True) as w:
            for deprecated_arg in [
                'raise_exception_if_any_forwarder_have_a_problem',
                'ssh_private_key'
            ]:
                _kwargs = {
                    'ssh_address_or_host': (self.saddr, self.sport),
                    'ssh_username': SSH_USERNAME,
                    'ssh_password': SSH_PASSWORD,
                    'remote_bind_address': (self.eaddr, self.eport),
                    deprecated_arg: (self.saddr, self.sport),
                }
                open_tunnel(**_kwargs)
                logged_message = "'{0}' is DEPRECATED use '{1}' instead"\
                    .format(deprecated_arg,
                            sshtunnel._DEPRECATIONS[deprecated_arg])
                self.assertTrue(issubclass(w[-1].category, DeprecationWarning))
                self.assertEqual(logged_message, str(w[-1].message))

        warnings.simplefilter('default')

    def test_gateway_unreachable_raises_exception(self):
        """
        BaseSSHTunnelForwarderError is raised when not able to reach the
        ssh gateway
        """
        with self.assertRaises(sshtunnel.BaseSSHTunnelForwarderError):
            with open_tunnel(
                (self.saddr, self.randomize_eport()),
                ssh_username=SSH_USERNAME,
                ssh_password=SSH_PASSWORD,
                remote_bind_address=(self.eaddr, self.eport),
                ssh_config_file=None,
            ):
                pass

    @unittest.skipIf(sys.version_info < (2, 7),
                     reason="Cannot intercept logging messages in py26")
    def test_gateway_ip_unresolvable_raises_exception(self):
        """
        BaseSSHTunnelForwarderError is raised when not able to resolve the
        ssh gateway IP address
        """
        with self.assertRaises(sshtunnel.BaseSSHTunnelForwarderError):
            with open_tunnel(
                (SSH_USERNAME, self.sport),
                ssh_username=SSH_USERNAME,
                ssh_password=SSH_PASSWORD,
                remote_bind_address=(self.eaddr, self.eport),
                ssh_config_file=None,
            ):
                pass
        self.assertIn(
            'Could not resolve IP address for {0}, aborting!'.format(
                SSH_USERNAME
            ),
            self.sshtunnel_log_messages['error']
        )

    @unittest.skipIf(sys.version_info < (2, 7),
                     reason="Cannot intercept logging messages in py26")
    def test_running_start_twice_logs_warning(self):
        """Test that when running start() twice a warning is shown"""
        with self._test_server(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            remote_bind_address=(self.eaddr, self.eport)
        ) as server:
            self.assertNotIn('Already started!',
                             self.sshtunnel_log_messages['warning'])
            server.logger.error(server.is_active)
            server.logger.error(server.is_alive)
            server.start()  # 2nd start should prompt the warning
            self.assertIn('Already started!',
                          self.sshtunnel_log_messages['warning'])

    @unittest.skipIf(sys.version_info < (2, 7),
                     reason="Cannot intercept logging messages in py26")
    def test_stop_before_start_logs_warning(self):
        """
        Test that running .stop() on an already stopped server logs a warning
        """
        server = open_tunnel(
            '10.10.10.10',
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            remote_bind_address=('10.0.0.1', 8080),
            mute_exceptions=True,
            logger=self.log,
        )
        server.stop()
        self.assertIn('Server is not started. Please .start() first!',
                      self.sshtunnel_log_messages['warning'])

    @unittest.skipIf(sys.version_info < (2, 7),
                     reason="Cannot intercept logging messages in py26")
    def test_wrong_auth_to_gateway_logs_error(self):
        """
        Test that when connecting to the ssh gateway with wrong credentials,
        an error is logged
        """
        with self.assertRaises(sshtunnel.BaseSSHTunnelForwarderError):
            with self._test_server(
                (self.saddr, self.sport),
                ssh_username=SSH_USERNAME,
                ssh_password=SSH_PASSWORD[::-1],
                remote_bind_address=(self.eaddr, self.randomize_eport()),
                logger=self.log,
            ):
                pass
        self.assertIn('Could not open connection to gateway',
                      self.sshtunnel_log_messages['error'])

    def test_failed_start_releases_local_bind_ports(self):
        """
        When the session to the gateway cannot be established, the local
        bind ports must not be left listening (#288)
        """
        local_port = self.randomize_eport()
        with self.assertRaises(sshtunnel.BaseSSHTunnelForwarderError):
            with self._test_server(
                (self.saddr, self.sport),
                ssh_username=SSH_USERNAME,
                ssh_password=SSH_PASSWORD[::-1],
                local_bind_address=('127.0.0.1', local_port),
                remote_bind_address=(self.eaddr, self.randomize_eport()),
                logger=self.log,
            ):
                pass
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            probe.bind(('127.0.0.1', local_port))
        finally:
            probe.close()

    @staticmethod
    def _fake_inactive_session(server):
        """
        Replace the gateway connection of ``server`` with a transport that
        never becomes active (like a rejected authentication does)
        """
        def connect():
            server._transport = mock.MagicMock()
            server._transport.is_active.return_value = False
        server._connect_to_gateway = connect

    def _forwarder_without_session(self, **kwargs):
        """
        Make a forwarder whose gateway connection "succeeds" without ever
        opening a session, so ``start()`` creates the local servers and then
        finds the transport inactive
        """
        server = open_tunnel(
            ('127.0.0.1', 22),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            remote_bind_address=(self.eaddr, self.eport),
            logger=self.log,
            **kwargs
        )
        self._fake_inactive_session(server)
        return server

    def _assert_port_is_free(self, port):
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            probe.bind(('127.0.0.1', port))
        finally:
            probe.close()

    def test_failed_start_keeps_parallel_tunnel_alive(self):
        """
        A failed start() must release only its own local bind ports: another
        tunnel running in parallel stays up and keeps its listening socket
        """
        failing_port = self.randomize_eport()
        with self._test_server(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            local_bind_address=('127.0.0.1', 0),
            remote_bind_address=(self.eaddr, self.eport),
            logger=self.log,
        ) as running:
            running_port = running.local_bind_port
            failing = self._forwarder_without_session(
                local_bind_address=('127.0.0.1', failing_port))
            with self.assertRaises(sshtunnel.BaseSSHTunnelForwarderError):
                failing.start()

            # the failed tunnel released its port ...
            self._assert_port_is_free(failing_port)
            # ... while the parallel tunnel is untouched
            self.assertTrue(running.is_active)
            self.assertTrue(all(running.tunnel_is_up.values()))
            self.assertEqual(len(running._server_list), 1)
            client = socket.create_connection(('127.0.0.1', running_port),
                                              timeout=sshtunnel.SSH_TIMEOUT)
            client.close()
            self.assertTrue(running.is_active)

    def test_failed_start_can_be_retried(self):
        """
        After a failed start() the same forwarder can be started again on
        the same local port once the gateway is reachable
        """
        local_port = self.randomize_eport()
        self.start_echo_and_ssh_server()
        server = open_tunnel(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            local_bind_address=('127.0.0.1', local_port),
            remote_bind_address=(self.eaddr, self.eport),
            logger=self.log,
        )
        self._fake_inactive_session(server)
        with self.assertRaises(sshtunnel.BaseSSHTunnelForwarderError):
            server.start()
        self.assertEqual(server._server_list, [])
        del server._connect_to_gateway
        try:
            server.start()
            self._check_server_auth()
            self.assertTrue(server.is_active)
            self.assertEqual(server.local_bind_port, local_port)
        finally:
            server._stop_transport()

    def test_failed_start_releases_all_local_bind_ports(self):
        """
        Every local bind of a forwarder is released, not only the first one
        """
        ports = [self.randomize_eport(), self.randomize_eport()]
        server = open_tunnel(
            ('127.0.0.1', 22),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            local_bind_addresses=[('127.0.0.1', p) for p in ports],
            remote_bind_addresses=[(self.eaddr, self.eport)] * 2,
            logger=self.log,
        )
        self._fake_inactive_session(server)
        with self.assertRaises(sshtunnel.BaseSSHTunnelForwarderError):
            server.start()
        for port in ports:
            self._assert_port_is_free(port)
        self.assertEqual(server.tunnel_is_up, {})

    def test_failed_start_with_muted_exceptions(self):
        """
        With ``mute_exceptions`` the failed start() does not raise, but still
        releases the local bind port
        """
        local_port = self.randomize_eport()
        server = self._forwarder_without_session(
            local_bind_address=('127.0.0.1', local_port),
            mute_exceptions=True,
        )
        server.start()
        self._assert_port_is_free(local_port)

    def test_stop_after_failed_start(self):
        """
        stop() after a failed start() is safe and does not touch the ports
        again
        """
        local_port = self.randomize_eport()
        server = self._forwarder_without_session(
            local_bind_address=('127.0.0.1', local_port))
        with self.assertRaises(sshtunnel.BaseSSHTunnelForwarderError):
            server.start()
        server.stop()
        server.stop()
        self._assert_port_is_free(local_port)

    def test_failed_start_twice_on_the_same_forwarder(self):
        """
        Calling start() again on a forwarder that failed to start fails the
        same way and leaves no servers behind
        """
        local_port = self.randomize_eport()
        server = self._forwarder_without_session(
            local_bind_address=('127.0.0.1', local_port))
        for _ in range(2):
            with self.assertRaises(sshtunnel.BaseSSHTunnelForwarderError):
                server.start()
            self.assertEqual(server._server_list, [])
            self.assertEqual(server.tunnel_is_up, {})
            self._assert_port_is_free(local_port)

    def test_failed_start_with_wrong_password_in_context_manager(self):
        """
        ``with open_tunnel(...)`` against a gateway that rejects the
        credentials raises and leaves nothing listening (#288)
        """
        local_port = self.randomize_eport()
        self.start_echo_and_ssh_server()
        with self.assertRaises(sshtunnel.BaseSSHTunnelForwarderError):
            with open_tunnel(
                (self.saddr, self.sport),
                ssh_username=SSH_USERNAME,
                ssh_password=SSH_PASSWORD[::-1],
                local_bind_address=('127.0.0.1', local_port),
                remote_bind_address=(self.eaddr, self.randomize_eport()),
                logger=self.log,
            ):
                pass  # pragma: no cover
        self._assert_port_is_free(local_port)

    @unittest.skipIf(not hasattr(socket, 'AF_UNIX'),
                     reason="Unix sockets are not available")
    def test_failed_start_removes_unix_socket_file(self):
        """
        A failed start() removes the Unix socket file it has created
        """
        import tempfile
        tmpdir = tempfile.mkdtemp()
        path = os.path.join(tmpdir, 'tunnel.sock')
        try:
            server = open_tunnel(
                ('127.0.0.1', 22),
                ssh_username=SSH_USERNAME,
                ssh_password=SSH_PASSWORD,
                local_bind_address=path,
                remote_bind_address=(self.eaddr, self.eport),
                logger=self.log,
            )
            self._fake_inactive_session(server)
            with self.assertRaises(sshtunnel.BaseSSHTunnelForwarderError):
                server.start()
            self.assertFalse(os.path.exists(path))
        finally:
            os.rmdir(tmpdir)

    @unittest.skipIf(sys.version_info < (3, 4),
                     reason="pathlib is not available")
    def test_pkey_accepts_pathlib_path(self):
        """
        Test that ``ssh_pkey`` can be a ``pathlib.Path``
        """
        import pathlib
        with self._test_server(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_pkey=pathlib.Path(get_test_data_path(PKEY_FILE)),
            remote_bind_address=(self.eaddr, self.eport),
            logger=self.log,
        ) as server:
            self.assertTrue(any(
                isinstance(k, paramiko.pkey.PKey) for k in server.ssh_pkeys))
            self.assertNotIn('Private key file not found',
                             ' '.join(self.sshtunnel_log_messages['warning']))

    def test_host_key_accepts_known_hosts_line(self):
        """
        Test that ``ssh_host_key`` can be a "known hosts" line, with or
        without the host name, or an already loaded ``PKey``
        """
        key = paramiko.RSAKey.generate(1024)
        b64 = key.get_base64()
        for line in ('example.com ssh-rsa ' + b64,
                     '[example.com]:2222 ssh-rsa ' + b64 + ' comment',
                     'ssh-rsa ' + b64):
            parsed = sshtunnel.SSHTunnelForwarder._parse_host_key(line)
            self.assertIsInstance(parsed, paramiko.RSAKey)
            self.assertEqual(parsed.get_base64(), b64)
        self.assertIs(sshtunnel.SSHTunnelForwarder._parse_host_key(key), key)
        self.assertIsNone(sshtunnel.SSHTunnelForwarder._parse_host_key(None))

    def test_host_key_invalid_line_raises(self):
        """
        Test that an invalid ``ssh_host_key`` string raises ``ValueError``
        """
        for bad in ('', 'garbage', 'example.com ssh-rsa not-base64!!'):
            with self.assertRaises(ValueError):
                sshtunnel.SSHTunnelForwarder._parse_host_key(bad)

    def test_host_key_string_is_passed_as_pkey(self):
        """
        Test that a string ``ssh_host_key`` is stored as a PKey
        """
        key = paramiko.RSAKey.generate(1024)
        server = sshtunnel.SSHTunnelForwarder(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            ssh_host_key='example.com ssh-rsa ' + key.get_base64(),
            remote_bind_address=(self.eaddr, self.eport),
            logger=self.log,
        )
        self.assertIsInstance(server.ssh_host_key, paramiko.RSAKey)
        self.assertEqual(server.ssh_host_key.get_base64(), key.get_base64())

    @unittest.skipIf(sys.version_info < (2, 7),
                     reason="Cannot intercept logging messages in py26")
    def test_missing_pkey_file_logs_warning(self):
        """
        Test that when the private key file is missing, a warning is logged
        """
        bad_pkey = 'this_file_does_not_exist'
        with self._test_server(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            ssh_pkey=bad_pkey,
            remote_bind_address=(self.eaddr, self.eport),
            logger=self.log,
        ):
            self.assertIn('Private key file not found: {0}'.format(bad_pkey),
                          self.sshtunnel_log_messages['warning'])

    def test_connect_via_proxy(self):
        """ Test connecting using a ProxyCommand """
        proxycmd = paramiko.proxy.ProxyCommand('ssh proxy -W {0}:{1}'
                                               .format(self.saddr, self.sport))
        server = open_tunnel(
            self.saddr,
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            remote_bind_address=(self.eaddr, self.eport),
            ssh_proxy=proxycmd,
            ssh_proxy_enabled=True,
            logger=self.log,
        )
        self.assertEqual(server.ssh_proxy.cmd[1], 'proxy')

    @unittest.skipUnless(sys.platform.startswith('linux'),
                         reason="Needs /proc to find zombie processes")
    def test_stop_reaps_proxy_command_process(self):
        """ Test that stop() does not leave a defunct ProxyCommand process """
        bridge = (
            'import socket, sys, threading\n'
            's = socket.create_connection(({0!r}, {1}))\n'
            'def pump():\n'
            '    while True:\n'
            '        data = s.recv(4096)\n'
            '        if not data:\n'
            '            break\n'
            '        sys.stdout.buffer.write(data)\n'
            '        sys.stdout.buffer.flush()\n'
            'threading.Thread(target=pump, daemon=True).start()\n'
            'while True:\n'
            '    data = sys.stdin.buffer.read1(4096)\n'
            '    if not data:\n'
            '        break\n'
            '    s.sendall(data)\n'
        ).format(self.saddr, self.sport)
        proxycmd = paramiko.proxy.ProxyCommand(
            '{0} -c "{1}"'.format(sys.executable, bridge)
        )
        pid = proxycmd.process.pid
        with self._test_server(
            self.saddr,
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            remote_bind_address=(self.eaddr, self.eport),
            ssh_proxy=proxycmd,
            logger=self.log,
        ) as server:
            server.stop()
        # a process that was killed but not waited for stays as a zombie
        self.assertFalse(path.exists('/proc/{0}'.format(pid)))

    @unittest.skipIf(sys.version_info < (2, 7),
                     reason="Cannot intercept logging messages in py26")
    def test_can_skip_loading_sshconfig(self):
        """ Test that we can skip loading the ~/.ssh/config file """
        server = open_tunnel(
            (self.saddr, self.sport),
            ssh_password=SSH_PASSWORD,
            remote_bind_address=(self.eaddr, self.eport),
            ssh_config_file=None,
            logger=self.log,
        )
        self.assertEqual(server.ssh_username, getpass.getuser())
        self.assertIn('Skipping loading of ssh configuration file',
                      self.sshtunnel_log_messages['info'])

    def test_local_bind_port(self):
        """ Test local_bind_port property """
        s = socket.socket()
        s.bind(('localhost', 0))
        addr, port = s.getsockname()
        s.close()
        with self._test_server(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            local_bind_address=(addr, port),
            remote_bind_address=(self.eaddr, self.eport),
            logger=self.log,
        ) as server:
            self.assertIsInstance(server.local_bind_port, int)
            self.assertEqual(server.local_bind_port, port)

    def test_local_bind_host(self):
        """ Test local_bind_host property """
        with self._test_server(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            local_bind_address=(self.saddr, 0),
            remote_bind_address=(self.eaddr, self.eport),
            logger=self.log,
        ) as server:
            self.assertIsInstance(server.local_bind_host, str)
            self.assertEqual(server.local_bind_host, self.saddr)

    def test_local_bind_address(self):
        """ Test local_bind_address property """
        s = socket.socket()
        s.bind(('localhost', 0))
        addr, port = s.getsockname()
        s.close()
        with self._test_server(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            local_bind_address=(addr, port),
            remote_bind_address=(self.eaddr, self.eport),
            logger=self.log,
        ) as server:
            self.assertIsInstance(server.local_bind_address, tuple)
            self.assertTupleEqual(server.local_bind_address, (addr, port))

    def test_local_bind_ports(self):
        """ Test local_bind_ports property """
        with self._test_server(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            remote_bind_addresses=[(self.eaddr, self.eport),
                                   (self.saddr, self.sport)],
            logger=self.log,
        ) as server:
            self.assertIsInstance(server.local_bind_ports, list)
            with self.assertRaises(sshtunnel.BaseSSHTunnelForwarderError):
                self.log.info(server.local_bind_port)

        # Single bind should still produce a 1 element list
        with self._test_server(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            remote_bind_address=(self.eaddr, self.eport),
            logger=self.log,
        ) as server:
            self.assertIsInstance(server.local_bind_ports, list)

    def test_local_bind_hosts(self):
        """ Test local_bind_hosts property """
        with self._test_server(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            local_bind_addresses=[(self.saddr, 0)] * 2,
            remote_bind_addresses=[(self.eaddr, self.eport),
                                   (self.saddr, self.sport)],
            logger=self.log,
        ) as server:
            self.assertIsInstance(server.local_bind_hosts, list)
            self.assertListEqual(server.local_bind_hosts,
                                 [self.saddr] * 2)
            with self.assertRaises(sshtunnel.BaseSSHTunnelForwarderError):
                self.log.info(server.local_bind_host)

    def test_local_bind_addresses(self):
        """ Test local_bind_addresses property """
        with self._test_server(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            local_bind_addresses=[(self.saddr, 0)] * 2,
            remote_bind_addresses=[(self.eaddr, self.eport),
                                   (self.saddr, self.sport)],
            logger=self.log,
        ) as server:
            self.assertIsInstance(server.local_bind_addresses, list)
            self.assertListEqual(server.local_bind_addresses,
                                 list(zip([self.saddr] * 2,
                                          server.local_bind_ports)))
            with self.assertRaises(sshtunnel.BaseSSHTunnelForwarderError):
                self.log.info(server.local_bind_address)

    @unittest.skipIf(sys.version_info < (2, 7),
                     reason="Cannot intercept logging messages in py26")
    def test_check_tunnels(self):
        """ Test method checking if tunnels are up """
        remote_address = (self.eaddr, self.eport)
        with self._test_server(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            remote_bind_address=remote_address,
            logger=self.log,
            skip_tunnel_checkup=False,
        ) as server:
            self.assertIn('Tunnel to {0} is UP'.format(remote_address),
                          self.sshtunnel_log_messages['debug'])

        server.check_tunnels()
        self.assertIn('Tunnel to {0} is DOWN'.format(remote_address),
                      self.sshtunnel_log_messages['debug'])
        # Calling local_is_up() should also return the same
        server.skip_tunnel_checkup = True
        server.local_is_up((self.saddr, self.sport))
        self.assertIn('Tunnel to {0} is DOWN'.format(remote_address),
                      self.sshtunnel_log_messages['debug'])

        self.assertFalse(server.local_is_up("not a valid address"))
        self.assertIn('Target must be a tuple (IP, port), where IP '
                      'is a string (i.e. "192.168.0.1") and port is '
                      'an integer (i.e. 40000). Alternatively '
                      'target can be a valid UNIX domain socket.',
                      self.sshtunnel_log_messages['warning'])

    @mock.patch('sshtunnel.input_', return_value=linesep)
    def test_cli_main_exits_when_pressing_enter(self, input):
        """ Test that _cli_main() function quits when Enter is pressed """
        self.start_echo_and_ssh_server()
        sshtunnel._cli_main(args=[self.saddr,
                                  '-U', SSH_USERNAME,
                                  '-P', SSH_PASSWORD,
                                  '-p', str(self.sport),
                                  '-R', '{0}:{1}'.format(self.eaddr,
                                                         self.eport),
                                  '-c', '',
                                  '-n'],
                            host_pkey_directories=[])
        self.stop_echo_and_ssh_server()

    @unittest.skipIf(sys.version_info < (2, 7),
                     reason="Cannot intercept logging messages in py26")
    def test_read_private_key_file(self):
        """ Test that an encrypted private key can be opened """
        encr_pkey = get_test_data_path(ENCRYPTED_PKEY_FILE)
        pkey = sshtunnel.SSHTunnelForwarder.read_private_key_file(
            encr_pkey,
            pkey_password='sshtunnel',
            logger=self.log
        )
        _pkey = paramiko.RSAKey.from_private_key_file(
            get_test_data_path(PKEY_FILE)
        )
        self.assertEqual(pkey, _pkey)

        # Using a wrong password returns None
        self.assertIsNone(sshtunnel.SSHTunnelForwarder.read_private_key_file(
            encr_pkey,
            pkey_password='bad password',
            logger=self.log
        ))
        self.assertIn("Private key file ({0}) could not be loaded as type "
                      "{1} or bad password"
                      .format(encr_pkey, type(_pkey)),
                      self.sshtunnel_log_messages['debug'])
        # Using no password on an encrypted key returns None
        self.assertIsNone(sshtunnel.SSHTunnelForwarder.read_private_key_file(
            encr_pkey,
            logger=self.log
        ))
        self.assertIn('Password is required for key {0}'.format(encr_pkey),
                      self.sshtunnel_log_messages['error'])

    @unittest.skipIf(os.name != 'posix',
                     reason="UNIX sockets not supported on this platform")
    def test_unix_domains(self):
        """ Test use of UNIX domain sockets in local binds """
        with self._test_server(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            remote_bind_address=(self.eaddr, self.eport),
            local_bind_address=TEST_UNIX_SOCKET,
            logger=self.log,
        ) as server:
            self.assertEqual(server.local_bind_address, TEST_UNIX_SOCKET)

    @unittest.skipIf(sys.version_info < (2, 7),
                     reason="Cannot intercept logging messages in py26")
    def test_tracing_logging(self):
        """
        Test that Tracing mode may be enabled for more fine-grained logs
        """
        logger = sshtunnel.create_logger(logger=self.log,
                                         loglevel='TRACE')
        with self._test_server(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            remote_bind_address=(self.eaddr, self.eport),
            logger=logger,
        ) as server:
            server.logger = sshtunnel.create_logger(logger=server.logger,
                                                    loglevel='TRACE')
            message = get_random_string(100).encode()
            # Windows raises WinError 10049 if trying to connect to 0.0.0.0
            s = socket.create_connection(('127.0.0.1', server.local_bind_port))
            s.send(message)
            s.recv(100)
            s.close
            log = 'send to {0}'.format((self.eaddr, self.eport))

        self.assertTrue(any(log in msg for msg in
                            self.sshtunnel_log_messages['trace']))
        # set loglevel back to the original value
        logger = sshtunnel.create_logger(logger=self.log,
                                         loglevel='DEBUG')

    def test_tunnel_bindings_contain_active_tunnels(self):
        """
        Test that `tunnel_bindings` property returns only the active tunnels
        """
        remote_ports = [self.randomize_eport(), self.randomize_eport()]
        local_ports = [self.randomize_eport(), self.randomize_eport()]
        with self._test_server(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            remote_bind_addresses=[(self.eaddr, remote_ports[0]),
                                   (self.eaddr, remote_ports[1])],
            local_bind_addresses=[('127.0.0.1', local_ports[0]),
                                  ('127.0.0.1', local_ports[1])],
            skip_tunnel_checkup=False,
        ) as server:
            self.assertListEqual(server.local_bind_ports, local_ports)
            self.assertTupleEqual(
                server.tunnel_bindings[(self.eaddr, remote_ports[0])],
                ('127.0.0.1', local_ports[0])
            )
            self.assertTupleEqual(
                server.tunnel_bindings[(self.eaddr, remote_ports[1])],
                ('127.0.0.1', local_ports[1])
            )

    def _open_reverse_connection(self, bind_address):
        """
        Act as the gateway accepting a connection on ``bind_address``:
        open a ``forwarded-tcpip`` channel to the client
        """
        return self.ts.open_forwarded_tcpip_channel(('127.0.0.1', 4321),
                                                    bind_address)

    def _assert_echo(self, chan, data=b'reverse tunnel'):
        chan.settimeout(THREADS_TIMEOUT)
        chan.sendall(data)
        received = b''
        while len(received) < len(data):
            chunk = chan.recv(1024)
            if not chunk:
                break
            received += chunk
        self.assertEqual(received, data)

    def _assert_channel_is_closed(self, chan):
        chan.settimeout(THREADS_TIMEOUT)
        self.assertEqual(chan.recv(1024), b'')

    def test_reverse_forwarding(self):
        """
        Test that a connection accepted by the gateway is forwarded to the
        local target (remote port forwarding, like ``ssh -R``)
        """
        with self._test_server(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            reverse_bind_address=('127.0.0.1', 7777),
            reverse_target_address=(self.eaddr, self.eport),
            logger=self.log,
        ) as server:
            self.assertTrue(server.is_alive)
            self.assertListEqual(self.ssh_server.port_forward_requests,
                                 [('127.0.0.1', 7777)])
            self.assertListEqual(server.reverse_bind_ports, [7777])
            self.assertListEqual(server.reverse_bind_addresses,
                                 [('127.0.0.1', 7777)])
            self.assertDictEqual(server.reverse_tunnel_bindings,
                                 {('127.0.0.1', 7777):
                                  (self.eaddr, self.eport)})
            # no local side tunnels
            self.assertListEqual(server.local_bind_ports, [])
            self.assertDictEqual(server.tunnel_bindings, {})
            self.assertIn(
                'reverse binds: {0}'.format(
                    [(('127.0.0.1', 7777), (self.eaddr, self.eport))]
                ),
                str(server).split(linesep)
            )
            chan = self._open_reverse_connection(('127.0.0.1', 7777))
            self._assert_echo(chan)
            chan.close()
        # the forward is cancelled when the tunnel is stopped
        self.assertListEqual(self.ssh_server.port_forward_cancels,
                             [('127.0.0.1', 7777)])
        self.assertDictEqual(server.reverse_tunnel_bindings, {})
        self.assertFalse(server.is_alive)

    def test_reverse_forwarding_several_tunnels(self):
        """
        Test several reverse tunnels: each connection goes to the target of
        its tunnel, a port chosen by the gateway is reported and a target
        that is not reachable only closes its own connection
        """
        closed_sock, closed_addr, closed_port = self.make_socket()
        closed_sock.close()  # nothing listens on this port anymore
        with self._test_server(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            reverse_bind_addresses=[('127.0.0.1', 0), ('127.0.0.1', 7778)],
            reverse_target_addresses=[(self.eaddr, self.eport),
                                      (closed_addr, closed_port)],
            logger=self.log,
        ) as server:
            self.assertListEqual(server.reverse_bind_ports,
                                 [ALLOCATED_PORT, 7778])
            chan = self._open_reverse_connection(('127.0.0.1', 7778))
            self._assert_channel_is_closed(chan)
            self.assertTrue(any(
                msg.startswith('Could not connect to {0}:{1}'
                               .format(closed_addr, closed_port))
                for msg in self.sshtunnel_log_messages['error']
            ))
            # the gateway may report the bind address in another form
            chan = self._open_reverse_connection(('localhost',
                                                  ALLOCATED_PORT))
            self._assert_echo(chan)
            chan.close()
            # connection to a port that has no reverse tunnel
            chan = self._open_reverse_connection(('127.0.0.1', 7779))
            self._assert_channel_is_closed(chan)
            self.assertIn('No reverse tunnel is bound to 127.0.0.1:7779',
                          self.sshtunnel_log_messages['error'])
            self.assertTrue(server.is_alive)

    def test_reverse_forwarding_with_local_tunnel(self):
        """
        Test a reverse tunnel together with a regular (local) tunnel
        """
        with self._test_server(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            remote_bind_address=(self.eaddr, self.eport),
            reverse_bind_address=('', 7777),
            reverse_target_address=(self.eaddr, self.eport),
            logger=self.log,
        ) as server:
            self.assertEqual(len(server.local_bind_ports), 1)
            self.assertDictEqual(
                server.tunnel_bindings,
                {(self.eaddr, self.eport): server.local_bind_address}
            )
            self.assertListEqual(server.reverse_bind_addresses,
                                 [('', 7777)])
            chan = self._open_reverse_connection(('', 7777))
            self._assert_echo(chan)
            chan.close()
            # the regular tunnel works as well
            s = socket.create_connection(server.local_bind_address)
            s.settimeout(THREADS_TIMEOUT)
            s.sendall(b'local tunnel')
            self.assertEqual(s.recv(1024), b'local tunnel')
            s.close()

    def test_reverse_bind_ports_after_stop(self):
        """
        Test that the reverse tunnels are cancelled by `stop()` and that
        their properties need a started tunnel
        """
        with self._test_server(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            reverse_bind_address=('127.0.0.1', 7777),
            reverse_target_address=(self.eaddr, self.eport),
            logger=self.log,
        ) as server:
            server.stop()
            self.assertFalse(server.is_alive)
            with self.assertRaises(sshtunnel.BaseSSHTunnelForwarderError):
                server.reverse_bind_ports
        self.assertListEqual(self.ssh_server.port_forward_cancels,
                             [('127.0.0.1', 7777)])

    def test_reverse_forwarding_denied_by_gateway(self):
        """
        Test that an error is logged and raised when the gateway refuses
        the only requested reverse tunnel
        """
        self.start_echo_and_ssh_server()
        server = open_tunnel(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            reverse_bind_address=(DENIED_ADDRESS, 7777),
            reverse_target_address=(self.eaddr, self.eport),
            logger=self.log,
        )
        with self.assertRaises(sshtunnel.HandlerSSHTunnelForwarderError):
            server.start()
        self.assertTrue(any(
            msg.startswith('Problem setting SSH Forwarder up: could not '
                           'open reverse tunnel {0}:7777'
                           .format(DENIED_ADDRESS))
            for msg in self.sshtunnel_log_messages['error']
        ))
        self.assertFalse(server.is_alive)
        self.assertDictEqual(server.reverse_tunnel_bindings, {})
        server.stop()

    def test_reverse_forwarding_one_denied_by_gateway(self):
        """
        Test that the other reverse tunnels are open when the gateway
        refuses one of them
        """
        with self._test_server(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            reverse_bind_addresses=[(DENIED_ADDRESS, 7777),
                                    ('127.0.0.1', 7778)],
            reverse_target_addresses=[(self.eaddr, self.eport),
                                      (self.eaddr, self.eport)],
            logger=self.log,
        ) as server:
            self.assertListEqual(server.reverse_bind_addresses,
                                 [('127.0.0.1', 7778)])
            chan = self._open_reverse_connection(('127.0.0.1', 7778))
            self._assert_echo(chan)
            chan.close()

    def test_reverse_bind_does_not_need_remote_bind_address(self):
        """
        Test that `remote_bind_address` is optional with a reverse tunnel
        """
        server = open_tunnel(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            reverse_bind_address=('127.0.0.1', 7777),
            reverse_target_address=(self.eaddr, self.eport),
        )
        self.assertListEqual(server._remote_binds, [])
        self.assertListEqual(server._local_binds, [])
        # a local bind still needs its remote bind
        with self.assertRaises(ValueError):
            open_tunnel(
                (self.saddr, self.sport),
                ssh_username=SSH_USERNAME,
                ssh_password=SSH_PASSWORD,
                local_bind_address=('127.0.0.1', self.randomize_eport()),
                reverse_bind_address=('127.0.0.1', 7777),
                reverse_target_address=(self.eaddr, self.eport),
            )

    def test_reverse_bind_arguments_are_checked(self):
        """
        Test the validation of the reverse tunnel arguments
        """
        bind = ('127.0.0.1', 7777)
        target = (self.eaddr, self.eport)
        for kwargs in [
            # singular and plural forms are exclusive
            dict(reverse_bind_address=bind,
                 reverse_bind_addresses=[bind],
                 reverse_target_address=target),
            dict(reverse_bind_address=bind,
                 reverse_target_address=target,
                 reverse_target_addresses=[target]),
            # each bind address needs a target address
            dict(reverse_bind_address=bind),
            dict(reverse_target_address=target),
            dict(reverse_bind_addresses=[bind, bind],
                 reverse_target_addresses=[target]),
            # the address format is checked
            dict(reverse_bind_address=['127.0.0.1', 7777],
                 reverse_target_address=target),
        ]:
            with self.assertRaises((ValueError, AssertionError)):
                open_tunnel(
                    (self.saddr, self.sport),
                    ssh_username=SSH_USERNAME,
                    ssh_password=SSH_PASSWORD,
                    remote_bind_address=(self.eaddr, self.eport),
                    **kwargs
                )

    def check_make_ssh_forward_server_sets_daemon(self, case):
        self.start_echo_and_ssh_server()
        tunnel = sshtunnel.open_tunnel(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            remote_bind_address=(self.eaddr, self.eport),
            logger=self.log,
            ssh_config_file=None,
            allow_agent=False,
            host_pkey_directories=[],
        )
        try:
            tunnel.daemon_forward_servers = case
            tunnel.start()
            for server in tunnel._server_list:
                self.assertEqual(server.daemon_threads, case)
        finally:
            tunnel.stop()

    def test_make_ssh_forward_server_sets_daemon_true(self):
        """
        Test `make_ssh_forward_server` respects `daemon_forward_servers=True`
        """
        self.check_make_ssh_forward_server_sets_daemon(True)

    def test_make_ssh_forward_server_sets_daemon_false(self):
        """
        Test `make_ssh_forward_server` respects `daemon_forward_servers=False`
        """
        self.check_make_ssh_forward_server_sets_daemon(False)

    def test_get_keys(self):
        """ Test loading keys from the paramiko Agent """
        with self._test_server(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            remote_bind_address=(self.eaddr, self.eport),
            local_bind_address=('', self.randomize_eport()),
            logger=self.log
        ) as server:
            keys = server.get_keys(logger=self.log)
            self.assertIsInstance(keys, list)
            self.assertFalse(any('keys loaded from agent' in msg for msg in
                             self.sshtunnel_log_messages['info']))

        with self._test_server(
            (self.saddr, self.sport),
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            remote_bind_address=(self.eaddr, self.eport),
            local_bind_address=('', self.randomize_eport()),
            logger=self.log
        ) as server:
            keys = server.get_keys(logger=self.log, allow_agent=True)
            self.assertIsInstance(keys, list)
            self.assertTrue(any('keys loaded from agent' in msg for msg in
                            self.sshtunnel_log_messages['info']))

        tmp_dir = tempfile.mkdtemp()
        shutil.copy(get_test_data_path(PKEY_FILE),
                    os.path.join(tmp_dir, 'id_rsa'))

        keys = sshtunnel.SSHTunnelForwarder.get_keys(
            self.log,
            host_pkey_directories=[tmp_dir, ]
        )
        self.assertIsInstance(keys, list)
        self.assertTrue(
            any('1 key(s) loaded' in msg
                for msg in self.sshtunnel_log_messages['info'])
        )
        shutil.rmtree(tmp_dir)


class AuxiliaryTest(unittest.TestCase):
    """ Set of tests that do not need the mock SSH server or logger """

    def test_parse_arguments_short(self):
        """ Test CLI argument parsing with short parameter names """
        args = ['10.10.10.10',  # ssh_address
                '-U={0}'.format(getpass.getuser()),  # GW username
                '-p=22',  # GW SSH port
                '-P={0}'.format(SSH_PASSWORD),  # GW password
                '-R', '10.0.0.1:8080', '10.0.0.2:8080',  # remote bind list
                '-L', ':8081', ':8082',  # local bind list
                '-k={0}'.format(SSH_DSS),  # hostkey
                '-K={0}'.format(__file__),  # pkey file
                '-S={0}'.format(SSH_PASSWORD),  # pkey password
                '-t',  # concurrent connections (threaded)
                '-vvv',  # triple verbosity
                '-x=10.0.0.2:',  # proxy address
                '-c=ssh_config',  # ssh configuration file
                '-z',  # request compression
                '-n',  # disable SSH agent key lookup
                ]
        parser = sshtunnel._parse_arguments(args)
        self._test_parser(parser)

        with capture_stdout_stderr():  # silence stderr
            # First argument is mandatory
            with self.assertRaises(SystemExit):
                parser = sshtunnel._parse_arguments(args[1:])
            # -R argument is mandatory
            with self.assertRaises(SystemExit):
                parser = sshtunnel._parse_arguments(args[:4] + args[5:])

    def test_parse_arguments_long(self):
        """ Test CLI argument parsing with long parameter names """
        parser = sshtunnel._parse_arguments(
            ['10.10.10.10',  # ssh_address
             '--username={0}'.format(getpass.getuser()),  # GW username
             '--server_port=22',  # GW SSH port
             '--password={0}'.format(SSH_PASSWORD),  # GW password
             '--remote_bind_address', '10.0.0.1:8080', '10.0.0.2:8080',
             '--local_bind_address', ':8081', ':8082',  # local bind list
             '--ssh_host_key={0}'.format(SSH_DSS),  # hostkey
             '--private_key_file={0}'.format(__file__),  # pkey file
             '--private_key_password={0}'.format(SSH_PASSWORD),
             '--threaded',  # concurrent connections (threaded)
             '--verbose', '--verbose', '--verbose',  # triple verbosity
             '--proxy', '10.0.0.2:22',  # proxy address
             '--config', 'ssh_config',  # ssh configuration file
             '--compress',  # request compression
             '--noagent',  # disable SSH agent key lookup
             ]
        )
        self._test_parser(parser)

    def _test_parser(self, parser):
        self.assertEqual(parser['ssh_address'], '10.10.10.10')
        self.assertEqual(parser['ssh_username'], getpass.getuser())
        self.assertEqual(parser['ssh_port'], 22)
        self.assertEqual(parser['ssh_password'], SSH_PASSWORD)
        self.assertListEqual(parser['remote_bind_addresses'],
                             [('10.0.0.1', 8080), ('10.0.0.2', 8080)])
        self.assertListEqual(parser['local_bind_addresses'],
                             [('', 8081), ('', 8082)])
        self.assertEqual(parser['ssh_host_key'], str(SSH_DSS))
        self.assertEqual(parser['ssh_private_key'], __file__)
        self.assertEqual(parser['ssh_private_key_password'], SSH_PASSWORD)
        self.assertTrue(parser['threaded'])
        self.assertEqual(parser['verbose'], 3)
        self.assertEqual(parser['ssh_proxy'], ('10.0.0.2', 22))
        self.assertEqual(parser['ssh_config_file'], 'ssh_config')
        self.assertTrue(parser['compression'])
        self.assertFalse(parser['allow_agent'])

    def test_bindlist(self):
        """
        Test that _bindlist enforces IP:PORT format for local and remote binds
        """
        self.assertTupleEqual(sshtunnel._bindlist('10.0.0.1:8080'),
                              ('10.0.0.1', 8080))
        # Missing port in tuple is filled with port 22
        self.assertTupleEqual(sshtunnel._bindlist('10.0.0.1:'),
                              ('10.0.0.1', 22))
        self.assertTupleEqual(sshtunnel._bindlist('10.0.0.1'),
                              ('10.0.0.1', 22))
        with self.assertRaises(argparse.ArgumentTypeError):
            sshtunnel._bindlist('10022:10.0.0.1:22')
        with self.assertRaises(argparse.ArgumentTypeError):
            sshtunnel._bindlist(':')

    def test_raise_fwd_ext(self):
        """ Test that we can silence the exceptions on sshtunnel creation """
        server = open_tunnel(
            '10.10.10.10',
            ssh_username=SSH_USERNAME,
            ssh_password=SSH_PASSWORD,
            remote_bind_address=('10.0.0.1', 8080),
            mute_exceptions=True,
        )
        # This should not raise an exception
        server._raise(sshtunnel.BaseSSHTunnelForwarderError, 'test')

        server._raise_fwd_exc = True  # now exceptions are not silenced
        with self.assertRaises(sshtunnel.BaseSSHTunnelForwarderError):
            server._raise(sshtunnel.BaseSSHTunnelForwarderError, 'test')

    def test_show_running_version(self):
        """ Test that _cli_main() function quits when Enter is pressed """
        with capture_stdout_stderr() as (out, err):
            with self.assertRaises(SystemExit):
                sshtunnel._cli_main(args=['-V'])
        if sys.version_info < (3, 4):
            version = err.getvalue().split()[-1]
        else:
            version = out.getvalue().split()[-1]
        self.assertEqual(version,
                         sshtunnel.__version__)

    def test_remove_none_values(self):
        """ Test removing keys from a dict where values are None """
        test_dict = {'key1': 1, 'key2': None, 'key3': 3, 'key4': 0}
        sshtunnel._remove_none_values(test_dict)
        self.assertDictEqual(test_dict,
                             {'key1': 1, 'key3': 3, 'key4': 0})

    def test_read_ssh_config(self):
        """ Test that we can gather host information from a config file """
        (ssh_hostname,
         ssh_username,
         ssh_private_key,
         ssh_port,
         ssh_proxy,
         compression) = sshtunnel.SSHTunnelForwarder._read_ssh_config(
             'test',
             get_test_data_path(TEST_CONFIG_FILE),
        )
        self.assertEqual(ssh_hostname, 'test')
        self.assertEqual(ssh_username, 'test')
        self.assertEqual(PKEY_FILE, ssh_private_key)
        self.assertEqual(ssh_port, 22)  # fallback value
        self.assertListEqual(ssh_proxy.cmd[-2:], ['test:22', 'sshproxy'])
        self.assertTrue(compression)

        # passed parameters are not overriden by config
        (ssh_hostname,
         ssh_username,
         ssh_private_key,
         ssh_port,
         ssh_proxy,
         compression) = sshtunnel.SSHTunnelForwarder._read_ssh_config(
             'other',
             get_test_data_path(TEST_CONFIG_FILE),
             compression=False
        )
        self.assertEqual(ssh_hostname, '10.0.0.1')
        self.assertEqual(ssh_port, 222)
        self.assertFalse(compression)

    def test_read_ssh_config_ignores_invalid_config(self):
        """ A broken ssh config must not prevent returning the defaults """
        with mock.patch('paramiko.SSHConfig.parse',
                        side_effect=ValueError('bad')):
            (ssh_hostname,
             ssh_username,
             ssh_private_key,
             ssh_port,
             ssh_proxy,
             compression) = sshtunnel.SSHTunnelForwarder._read_ssh_config(
                 'test',
                 get_test_data_path(TEST_CONFIG_FILE),
                 ssh_username='user',
            )
        self.assertEqual(ssh_hostname, 'test')
        self.assertEqual(ssh_username, 'user')
        self.assertEqual(ssh_port, 22)
        self.assertIsNone(ssh_proxy)

    def test_no_return_in_finally(self):
        """ `return` in `finally` is a SyntaxWarning since Python 3.14 """
        import warnings
        with open(sshtunnel.__file__.replace('.pyc', '.py')) as f:
            source = f.read()
        with warnings.catch_warnings():
            warnings.simplefilter('error', SyntaxWarning)
            compile(source, 'sshtunnel.py', 'exec')

    def test_str(self):
        server = open_tunnel(
            'test',
            ssh_private_key=get_test_data_path(PKEY_FILE),
            remote_bind_address=('10.0.0.1', 8080),
        )
        _str = str(server).split(linesep)
        self.assertEqual(repr(server), str(server))
        self.assertIn('ssh gateway: test:22', _str)
        self.assertIn('proxy: no', _str)
        self.assertIn('username: {0}'.format(getpass.getuser()), _str)
        self.assertIn('status: not started', _str)

    def test_process_deprecations(self):
        """ Test processing deprecated API attributes """
        kwargs = {'ssh_host': '10.0.0.1',
                  'ssh_address': '10.0.0.1',
                  'ssh_private_key': 'testrsa.key',
                  'raise_exception_if_any_forwarder_have_a_problem': True}
        for item in kwargs:
            self.assertEqual(kwargs[item],
                             sshtunnel.SSHTunnelForwarder._process_deprecated(
                None,
                item,
                kwargs.copy()
            ))
        # use both deprecated and not None new attribute should raise exception
        for item in kwargs:
            with self.assertRaises(ValueError):
                sshtunnel.SSHTunnelForwarder._process_deprecated('some value',
                                                                 item,
                                                                 kwargs.copy())
        # deprecated attribute not in deprecation list should raise exception
        with self.assertRaises(ValueError):
            sshtunnel.SSHTunnelForwarder._process_deprecated('some value',
                                                             'item',
                                                             kwargs.copy())

    def test_check_address(self):
        """ Test that an exception is raised with incorrect bind addresses """
        address_list = [('10.0.0.1', 10000),
                        ('10.0.0.1', 10001)]
        if os.name == 'posix':  # UNIX sockets supported by the platform
            address_list.append('/tmp/unix-socket')
            # UNIX sockets not supported on remote addresses
            with self.assertRaises(AssertionError):
                sshtunnel.check_addresses(address_list, is_remote=True)
        self.assertIsNone(sshtunnel.check_addresses(address_list))
        with self.assertRaises(ValueError):
            sshtunnel.check_address('this is not valid')
        with self.assertRaises(ValueError):
            sshtunnel.check_address(-1)  # that's not valid either
