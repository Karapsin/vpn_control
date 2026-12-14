"""Owned loopback listeners for the fixed active-TUN discrimination case.

The guest reaches these through its existing user-network host address. Nothing
binds a host interface or forwards to an external destination. Native admission
must still prove the guest mapping and caught/direct witness before using the
Find Best result as parity evidence.
"""
from __future__ import annotations

import hashlib
import http.server
import json
import select
import socket
import socketserver
import ssl
import threading
import time
from pathlib import Path
from uuid import UUID

GUEST_HOST = "10.0.2.2"
SLOW_SECONDS = 2.0
IO_SECONDS = 10.0
CONNECTION_SECONDS = 30.0
STREAM_BYTES = 8 * 1024 * 1024


def require(value, reason):
    if not value:
        raise ValueError(reason)


def token(operation, role):
    require(type(operation) is str and str(UUID(operation)) == operation
            and role in {"seed", "direct", "traffic"}, "active-tun-token-input")
    return (("vpn-control-proxy-" if role == "traffic" else "active-tun-" + role + "-") + operation).encode("ascii")


def seed_config(operation, upstream_port):
    """A supported CUSTOM policy narrowly catches the host endpoint and sampler.

    A /32 is necessary: the guest's connected 10.0.2.0/24 route would beat an
    ordinary default-TUN route. The product's existing CUSTOM transformer adds
    its trusted direct-probe rules; this input does not add an exemption itself.
    """
    token(operation, "seed")
    require(type(upstream_port) is int and 1 <= upstream_port <= 65535,
            "active-tun-upstream-port")
    return {"log": {"level": "error"},
            "inbounds": [{"type": "tun", "tag": "tun-in", "interface_name": "vpn-control",
                          "address": ["172.19.250.1/30"], "mtu": 1400, "auto_route": True,
                          "route_address": [GUEST_HOST + "/32", "198.18.0.1/32"],
                          "route_exclude_address": ["127.0.0.0/8"],
                          "strict_route": True, "stack": "gvisor"}],
            "outbounds": [{"type": "socks", "tag": "owned-upstream", "server": GUEST_HOST,
                           "server_port": upstream_port, "version": "5"}],
            "route": {"auto_detect_interface": True, "final": "owned-upstream",
                      "rules": [{"ip_cidr": [GUEST_HOST + "/32", "198.18.0.1/32"],
                                 "action": "route", "outbound": "owned-upstream"}]}}


class _Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = False
    block_on_close = True
    allow_reuse_address = False


class _HttpServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = False
    block_on_close = True
    allow_reuse_address = False


class Pair:
    """One create-only A/B fixture. Close is legal only after all clients ended."""
    def __init__(self, operation, certificate, private_key):
        token(operation, "seed")
        self.operation = operation
        self.certificate = None if certificate is None else Path(certificate)
        self.private_key = None if private_key is None else Path(private_key)
        require((self.certificate is not None and self.private_key is not None)
                or hasattr(self, '_context'), 'active-tun-tls-source')
        self.lock = threading.Lock()
        self.events = []
        self.servers = []
        self.threads = []
        self.active = set()
        self.started = False
        self.closed = False

    @classmethod
    def from_memory(cls, operation, certificate, private_key):
        """Load the job's TLS bytes through owned anonymous files, never disk."""
        import os
        require(type(certificate) is bytes and 0 < len(certificate) <= 32768
                and type(private_key) is bytes and 0 < len(private_key) <= 32768,
                'active-tun-bounded-tls-material')
        require(hasattr(os, 'memfd_create'), 'active-tun-linux-host-required')
        descriptors=[]
        try:
            for body in (certificate, private_key):
                descriptor=os.memfd_create('active-tun-tls', os.MFD_CLOEXEC)
                descriptors.append(descriptor)
                view=memoryview(body)
                while view:
                    count=os.write(descriptor,view)
                    require(count>0,'active-tun-tls-full-write')
                    view=view[count:]
            context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain('/proc/self/fd/'+str(descriptors[0]), '/proc/self/fd/'+str(descriptors[1]))
        finally:
            for descriptor in descriptors:
                os.close(descriptor)
        result=cls.__new__(cls)
        result._context=context
        result.__init__(operation,None,None)
        return result

    def event(self, kind, **facts):
        with self.lock:
            require(len(self.events) < 8192, "active-tun-ledger-bound")
            self.events.append({"ordinal": len(self.events) + 1, "kind": kind, **facts})

    def snapshot(self):
        with self.lock:
            return json.loads(json.dumps(self.events))

    def start(self):
        require(not self.started and not self.closed, "active-tun-fixture-once")
        self.started = True
        try:
            return self._start()
        except BaseException:
            # No fixture is returned on a failed start. Close every socket this
            # start itself allocated; nothing outside self.servers is touched.
            for index, server in enumerate(self.servers):
                if index < len(self.threads) and self.threads[index].is_alive():
                    server.shutdown()
                server.server_close()
            for thread in self.threads:
                thread.join(2)
            self.closed = True
            raise

    def _start(self):
        pair = self
        context = getattr(self, '_context', None)
        if context is None:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(str(self.certificate), str(self.private_key))

        class Http(http.server.BaseHTTPRequestHandler):
            def setup(self):
                self.original_request = self.request
                with pair.lock:
                    pair.active.add(self.original_request)
                try:
                    self.request.settimeout(IO_SECONDS)
                    self.request = context.wrap_socket(self.request, server_side=True)
                    super().setup()
                except BaseException:
                    self.request.close()
                    with pair.lock:
                        pair.active.remove(self.original_request)
                    raise

            def finish(self):
                try:
                    super().finish()
                finally:
                    self.request.close()
                    with pair.lock:
                        pair.active.remove(self.original_request)

            def log_message(self, *_args):
                pass

            def do_GET(self):
                if self.path != "/traffic/" + pair.operation:
                    self.send_error(404)
                    return
                self.connection.settimeout(IO_SECONDS)
                body = token(pair.operation, "traffic")
                pair.event("https-traffic", bodySha256=hashlib.sha256(body).hexdigest())
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

        https = _HttpServer(("127.0.0.1", 0), Http)
        self.servers.append(https)
        self.https_port = https.server_address[1]

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                role = self.server.role
                deadline = time.monotonic() + CONNECTION_SECONDS
                self.request.settimeout(IO_SECONDS)
                with pair.lock:
                    pair.active.add(self.request)
                try:
                    first = self.request.recv(1, socket.MSG_PEEK)
                    if not first:  # A product TCP-only preflight legitimately closes here.
                        pair.event("tcp-preflight", role=role)
                        return
                    if first == b"G":
                        pair._http(self.request, deadline, role, "direct-witness")
                        return
                    require(pair._read(self.request, 1, deadline) == b"\x05", "active-tun-socks-version")
                    methods = pair._read(self.request, pair._read(self.request, 1, deadline)[0], deadline)
                    require(b"\x00" in methods, "active-tun-socks-method")
                    self.request.sendall(b"\x05\x00")
                    version, command, reserved, address_type = pair._read(self.request, 4, deadline)
                    require((version, command, reserved) == (5, 1, 0), "active-tun-socks-command")
                    if address_type == 1:
                        host = socket.inet_ntoa(pair._read(self.request, 4, deadline))
                    elif address_type == 3:
                        host = pair._read(self.request, pair._read(self.request, 1, deadline)[0], deadline).decode("ascii")
                    else:
                        raise ValueError("active-tun-socks-address")
                    port = int.from_bytes(pair._read(self.request, 2, deadline), "big")
                    pair.event("socks-destination", role=role, host=host, port=port)
                    if role in {"a", "b"} and host == "localhost" and port == pair.https_port:
                        if role == "a":
                            time.sleep(SLOW_SECONDS)
                        with socket.create_connection(("127.0.0.1", pair.https_port), IO_SECONDS) as upstream:
                            self.request.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
                            pair._relay(self.request, upstream, deadline)
                    elif role == "seed" and host == GUEST_HOST and port == pair.b_port:
                        self.request.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
                        pair._http(self.request, deadline, "seed", "caught-witness")
                    elif role in {"a", "b"} and host == "198.18.0.1" and port == 80:
                        self.request.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
                        pair._http(self.request, deadline, "traffic", "tun-traffic", path="/probe")
                    else:
                        self.request.sendall(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
                        pair.event("destination-refused", role=role, host=host, port=port)
                except (OSError, ValueError, UnicodeError) as error:
                    pair.event("connection-refused", role=role, reason=type(error).__name__)
                finally:
                    with pair.lock:
                        pair.active.remove(self.request)

        for role in ("seed", "a", "b"):
            server = _Server(("127.0.0.1", 0), Handler)
            server.role = role
            self.servers.append(server)
            setattr(self, role + "_port", server.server_address[1])
        for number, server in enumerate(self.servers):
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1},
                                      name="active-tun-fixture-" + self.operation + "-" + str(number))
            self.threads.append(thread)
            thread.start()
        self.event("started", host="127.0.0.1", aPort=self.a_port, bPort=self.b_port, httpsPort=self.https_port)
        return {"schemaVersion": 1, "operationId": self.operation, "guestHost": GUEST_HOST,
                "seedPort": self.seed_port, "aPort": self.a_port, "bPort": self.b_port, "httpsPort": self.https_port,
                "trafficUrl": "https://localhost:" + str(self.https_port) + "/traffic/" + self.operation,
                "witnessPath": "/witness/" + self.operation,
                "caughtSha256": hashlib.sha256(token(self.operation, "seed")).hexdigest(),
                "directSha256": hashlib.sha256(token(self.operation, "direct")).hexdigest(),
                "aDelaySeconds": SLOW_SECONDS, "hostBind": "127.0.0.1"}

    @staticmethod
    def _read(stream, length, deadline):
        require(0 < length <= 4096, "active-tun-read-bound")
        result = bytearray()
        while len(result) < length:
            require(time.monotonic() < deadline, "active-tun-connection-deadline")
            chunk = stream.recv(length - len(result))
            require(bool(chunk), "active-tun-short-request")
            result.extend(chunk)
        return bytes(result)

    def _http(self, stream, deadline, role, kind, *, path=None):
        raw = bytearray()
        while not raw.endswith(b"\r\n\r\n"):
            require(len(raw) < 4096, "active-tun-http-bound")
            raw.extend(self._read(stream, 1, deadline))
        path = "/witness/" + self.operation if path is None else path
        require(raw.split(b"\r\n", 1)[0] == ("GET " + path + " HTTP/1.1").encode(),
                "active-tun-exact-witness-request")
        body = token(self.operation, "direct" if role == "b" else "traffic" if role == "traffic" else "seed")
        stream.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode()
                       + b"\r\nConnection: close\r\n\r\n" + body)
        self.event(kind, role=role, bodySha256=hashlib.sha256(body).hexdigest())

    def _relay(self, left, right, deadline):
        size = 0
        while time.monotonic() < deadline:
            ready, _, _ = select.select((left, right), (), (), 0.1)
            for source in ready:
                data = source.recv(65536)
                if not data:
                    return
                size += len(data)
                require(size <= STREAM_BYTES, "active-tun-relay-bound")
                (right if source is left else left).sendall(data)
        raise ValueError("active-tun-relay-deadline")

    def close(self):
        require(self.started and not self.closed, "active-tun-close-once")
        with self.lock:
            require(not self.active, "active-tun-client-outcome-unresolved")
        for server in self.servers:
            server.shutdown()
        for server in self.servers:
            server.server_close()
        for thread in self.threads:
            thread.join(2)
        require(all(not thread.is_alive() for thread in self.threads), "active-tun-listener-still-live")
        self.closed = True
        self.event("closed", allOriginalListenerThreadsTerminal=True, hostBind="127.0.0.1")


def validate_evidence(operation, ready, ledger, events):
    """Join actual host listeners to the ordinary/native case's ordered facts."""
    require(type(ledger) is list and ledger and ledger[-1]['kind']=='closed'
            and [row['ordinal'] for row in ledger]==list(range(1,len(ledger)+1)),
            'active-tun-complete-host-ledger')
    kinds=('active-tun-direct-endpoint-baseline','active-tun-off-baseline',
           'active-tun-ordinary-request-caught','active-tun-direct-probe-witness',
           'active-tun-find-best-replaced-seed','scoped-tun-exact-off-observed',
           'scoped-tun-closing-census','active-tun-exact-routes-restored','dedicated-proxy-lifecycle-known-closed')
    facts={};indices=[]
    for kind in kinds:
        rows=[(index,event) for index,(_,event) in enumerate(sorted(events)) if event.get('kind')==kind]
        require(len(rows)==1 and rows[0][1].get('operationId')==operation,'active-tun-one-owned-event-'+kind)
        indices.append(rows[0][0]);facts[kind]=rows[0][1]['value']
    require(indices==sorted(indices),'active-tun-event-order')
    direct=facts[kinds[0]];caught=facts[kinds[2]];replacement=facts[kinds[4]]
    require(direct['bodySha256']==ready['directSha256'] and caught['bodySha256']==ready['caughtSha256']
        and all(value['host']==GUEST_HOST and value['port']==ready['bPort']
                and value['path']==ready['witnessPath'] for value in (direct,caught)),
        'active-tun-same-destination-positive-witness')
    caught_rows=[row for row in ledger if row['kind']=='caught-witness']
    require(len(caught_rows)==1 and caught_rows[0]['role']=='seed'
        and caught_rows[0]['bodySha256']==ready['caughtSha256'],'active-tun-one-caught-host-witness')
    boundary=caught_rows[0]['ordinal']
    sink=[row for row in ledger if row['kind']=='socks-destination' and row['role']=='seed'
          and row['host']==GUEST_HOST and row['port']==ready['bPort']]
    require(len(sink)==1 and sink[0]['ordinal']<boundary,'active-tun-probe-was-contaminated')
    for role,minimum in (('a',1),('b',2)):
        reached=[row for row in ledger if row['kind']=='socks-destination' and row['role']==role
                 and row['ordinal']>boundary and row['host']=='localhost' and row['port']==ready['httpsPort']]
        require(len(reached)>=minimum,'active-tun-direct-candidate-not-reached-'+role)
    require(replacement['baselineWinner']==replacement['activeTunWinner']
        and replacement['seedRetired']['explicitOffProven'] is False
        and facts[kinds[5]]['exitedAfterOffRequest'] is True
        and facts[kinds[6]]['closing']['brokers']==[] and facts[kinds[6]]['closing']['routes']==[]
        and facts[kinds[7]]['before']==facts[kinds[7]]['after'],
        'active-tun-replacement-and-final-off-oracle')
    return {'schemaVersion':1,'operationId':operation,'positiveCaughtDirectWitness':True,
            'sameWinnerWithVpnOffAndOn':True,'seedRetirementDistinctFromOff':True,
            'hostListenersClosed':True,'ledgerSha256':hashlib.sha256(json.dumps(ledger,sort_keys=True,
                separators=(',',':')).encode()).hexdigest()}
