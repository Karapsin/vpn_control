"""Actual owned loopback controls, not native Windows routing acceptance."""
import hashlib
import importlib.machinery
import importlib.util
from pathlib import Path
import secrets
import socket
import ssl
import sys
import tempfile
import time
import unittest
from unittest import mock
from uuid import UUID

from agent_tools import windows_active_tun_network as network
from agent_tools import windows_scenario_proxy as proxy

OP = str(UUID(int=107))


def read_all(stream):
    result = bytearray()
    while True:
        value = stream.recv(65536)
        if not value:
            return bytes(result)
        result.extend(value)


def read_response_body(stream):
    head = bytearray()
    while not head.endswith(b'\r\n\r\n'):
        head.extend(network.Pair._read(stream, 1, time.monotonic() + 5))
    length = next(int(line.split(b':', 1)[1]) for line in head.split(b'\r\n')
                  if line.lower().startswith(b'content-length:'))
    return network.Pair._read(stream, length, time.monotonic() + 5)


class PolicyTests(unittest.TestCase):
    def test_custom_seed_has_real_tun_and_specific_connected_route_override(self):
        value = network.seed_config(OP, 41081)
        tun = value['inbounds'][0]
        self.assertEqual(tun['type'], 'tun')
        self.assertTrue(tun['auto_route'])
        self.assertEqual(tun['route_address'], ['10.0.2.2/32', '198.18.0.1/32'])
        self.assertEqual(tun['route_exclude_address'], ['127.0.0.0/8'])
        self.assertEqual(tun['address'], ['172.19.250.1/30'])
        self.assertTrue(value['route']['auto_detect_interface'])
        self.assertEqual(value['route']['rules'], [{'ip_cidr': ['10.0.2.2/32', '198.18.0.1/32'],
                                                  'action': 'route', 'outbound': 'owned-upstream'}])
        self.assertEqual(value['outbounds'][0]['server'], '10.0.2.2')
        # Only the production CUSTOM transformer may inject probe exemptions.
        self.assertNotIn('process_name', str(value))
        self.assertNotIn('process_path', str(value))


class ListenerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temporary.name)
        material = proxy.material(secrets.randbits, time.time())
        cls.cert, cls.key = cls.root / 'certificate.pem', cls.root / 'private.key'
        cls.cert.write_bytes(material['certificate'])
        cls.key.write_bytes(material['privateKey'])

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def setUp(self):
        self.server_tls_sockets = []
        original = ssl.SSLContext.wrap_socket
        def wrapping(context, *args, **kwargs):
            result = original(context, *args, **kwargs)
            try:
                result.getpeername()  # Do not count the preserved prototype's listening socket.
                owned = result.getsockname()[1] == getattr(getattr(self, 'pair', None), 'https_port', None)
            except OSError:
                owned = False
            if kwargs.get('server_side') and owned:
                self.server_tls_sockets.append(result)
            return result
        patch = mock.patch.object(ssl.SSLContext, 'wrap_socket', wrapping)
        patch.start()
        self.addCleanup(patch.stop)
        self.pair = network.Pair(OP, self.cert, self.key)
        self.ready = self.pair.start()
        self.addCleanup(self.close_pair)

    def close_pair(self):
        deadline = time.monotonic() + 12
        while self.pair.active and time.monotonic() < deadline:
            time.sleep(.01)
        if not self.pair.closed:
            self.pair.close()
        self.assertFalse(self.pair.active)
        self.assertTrue(all(not thread.is_alive() for thread in self.pair.threads))
        self.assertTrue(all(stream.fileno() == -1 for stream in self.server_tls_sockets),
                        'every retained original server TLS socket must be explicitly closed')

    def connect(self, port):
        return socket.create_connection(('127.0.0.1', port), timeout=5)

    def socks(self, port, host, destination):
        stream = self.connect(port)
        stream.sendall(b'\x05\x01\x00')
        self.assertEqual(stream.recv(2), b'\x05\x00')
        encoded = host.encode()
        stream.sendall(b'\x05\x01\x00\x03' + bytes([len(encoded)]) + encoded + destination.to_bytes(2, 'big'))
        reply = network.Pair._read(stream, 10, time.monotonic() + 5)
        return stream, reply

    def witness(self, stream):
        stream.sendall(('GET /witness/' + OP + ' HTTP/1.1\r\nHost: owned\r\nConnection: close\r\n\r\n').encode())
        return read_all(stream).split(b'\r\n\r\n', 1)[1]

    def test_same_destination_has_distinct_direct_and_caught_tokens_and_ledger(self):
        with self.connect(self.ready['bPort']) as stream:
            self.assertEqual(self.witness(stream), network.token(OP, 'direct'))
        stream, reply = self.socks(self.ready['seedPort'], network.GUEST_HOST, self.ready['bPort'])
        with stream:
            self.assertEqual(reply[1], 0)
            self.assertEqual(self.witness(stream), network.token(OP, 'seed'))
        ledger = self.pair.snapshot()
        self.assertEqual(sum(row['kind'] == 'direct-witness' for row in ledger), 1)
        self.assertEqual(sum(row['kind'] == 'caught-witness' for row in ledger), 1)
        self.assertIn({'ordinal': 3, 'kind': 'socks-destination', 'role': 'seed',
                       'host': network.GUEST_HOST, 'port': self.ready['bPort']}, ledger)
        self.assertNotEqual(self.ready['caughtSha256'], self.ready['directSha256'])
        self.assertTrue(all(server.server_address[0] == '127.0.0.1' for server in self.pair.servers))

    def test_foreign_destination_is_refused_without_forwarding(self):
        stream, reply = self.socks(self.ready['bPort'], '203.0.113.25', 443)
        with stream:
            self.assertEqual(reply[1], 2)
        self.assertTrue(any(row['kind'] == 'destination-refused' for row in self.pair.snapshot()))

    def test_both_candidate_socks_servers_reach_only_owned_https_with_a_delayed(self):
        durations = {}
        context = ssl.create_default_context(cafile=str(self.cert))
        for role in ('b', 'a'):
            started = time.monotonic()
            stream, reply = self.socks(self.ready[role + 'Port'], 'localhost', self.ready['httpsPort'])
            self.assertEqual(reply[1], 0)
            with context.wrap_socket(stream, server_hostname='localhost') as secure:
                secure.sendall(('GET /traffic/' + OP + ' HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n').encode())
                body = read_response_body(secure)
                self.assertEqual(body, network.token(OP, 'traffic'))
            durations[role] = time.monotonic() - started
        self.assertGreaterEqual(durations['a'], network.SLOW_SECONDS)
        self.assertTrue(all(row.get('host') in (None, '127.0.0.1', 'localhost') for row in self.pair.snapshot()))

    def test_live_client_prevents_close_then_original_listeners_close_once(self):
        stream = self.connect(self.ready['bPort'])
        try:
            until = time.monotonic() + 2
            while not self.pair.active and time.monotonic() < until:
                time.sleep(.01)
            with self.assertRaisesRegex(ValueError, 'client-outcome-unresolved'):
                self.pair.close()
        finally:
            stream.close()
        self.close_pair()
        with self.assertRaisesRegex(ValueError, 'close-once'):
            self.pair.close()

    @unittest.skipUnless(hasattr(__import__('os'),'memfd_create'),'Linux anonymous TLS files')
    def test_memory_tls_inputs_close_both_anonymous_files_on_success_and_failure(self):
        from os import readlink
        def held():
            result=[]
            for path in Path('/proc/self/fd').iterdir():
                try:
                    if 'memfd:active-tun-tls' in readlink(path):result.append(path.name)
                except FileNotFoundError:pass
            return result
        before=held()
        value=network.Pair.from_memory(OP,self.cert.read_bytes(),self.key.read_bytes())
        self.assertIsNone(value.certificate)
        self.assertIsNone(value.private_key)
        self.assertEqual(held(),before)
        with self.assertRaises(ssl.SSLError):
            network.Pair.from_memory(OP,self.cert.read_bytes(),b'invalid key')
        self.assertEqual(held(),before)


class TlsCausalTests(unittest.TestCase):
    def test_same_positive_tls_close_oracle_is_red_on_retained_prototype_and_green_current(self):
        path=Path(__file__).parent/'fixtures'/'windows_active_tun_network'/'before.source'
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),
            'f904e8bfd8b830aa4b84c3e530e8d7c847541a06d3b103776825736a96ba7a61')
        name='_owned_active_tun_tls_before'
        loader=importlib.machinery.SourceFileLoader(name,str(path))
        spec=importlib.util.spec_from_loader(name,loader)
        before=importlib.util.module_from_spec(spec);sys.modules[name]=before
        self.addCleanup(sys.modules.pop,name,None);loader.exec_module(before)
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup)
        root=Path(temporary.name);material=proxy.material(secrets.randbits,time.time())
        cert,key=root/'certificate.pem',root/'private.key'
        cert.write_bytes(material['certificate']);key.write_bytes(material['privateKey'])

        def oracle(case,module):
            sockets=[];original=ssl.SSLContext.wrap_socket
            pair=None
            def wrapping(context,*args,**kwargs):
                result=original(context,*args,**kwargs)
                try:
                    result.getpeername()
                    owned=result.getsockname()[1]==getattr(pair,'https_port',None)
                except OSError:
                    owned=False
                if kwargs.get('server_side') and owned:sockets.append(result)
                return result
            with mock.patch.object(ssl.SSLContext,'wrap_socket',wrapping):
                pair=module.Pair(OP,cert,key);ready=pair.start()
                try:
                    with socket.create_connection(('127.0.0.1',ready['bPort']),timeout=5) as stream:
                        stream.sendall(b'\x05\x01\x00');case.assertEqual(stream.recv(2),b'\x05\x00')
                        host=b'localhost';stream.sendall(b'\x05\x01\x00\x03'+bytes([len(host)])+host+ready['httpsPort'].to_bytes(2,'big'))
                        case.assertEqual(module.Pair._read(stream,10,time.monotonic()+5)[1],0)
                        context=ssl.create_default_context(cafile=str(cert))
                        with context.wrap_socket(stream,server_hostname='localhost') as secure:
                            secure.sendall(('GET /traffic/'+OP+' HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n').encode())
                            read_response_body(secure)
                    until=time.monotonic()+5
                    while pair.active and time.monotonic()<until:time.sleep(.01)
                    pair.close()
                    case.assertTrue(sockets and all(value.fileno()==-1 for value in sockets),
                        'every retained original server TLS socket must be explicitly closed')
                finally:
                    # Own failed-before handles are rescued only after the oracle.
                    for value in sockets:value.close()
                    if not pair.closed:pair.close()

        class Oracle(unittest.TestCase):
            def __init__(self,module):super().__init__();self.module=module
            def runTest(self):oracle(self,self.module)
        red=unittest.TestResult();Oracle(before).run(red)
        self.assertEqual(len(red.failures),1);self.assertEqual(red.errors,[])
        self.assertIn('must be explicitly closed',red.failures[0][1])
        green=unittest.TestResult();Oracle(network).run(green)
        self.assertTrue(green.wasSuccessful(),green.failures+green.errors)


if __name__ == '__main__':
    unittest.main()
