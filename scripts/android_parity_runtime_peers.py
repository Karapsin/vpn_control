"""Loopback-only Android runtime fixtures. No path connects to an external upstream."""
from __future__ import annotations

import base64
from contextlib import ExitStack
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import socketserver
import ssl
import struct
import threading
import time

from scripts.integration.linux_acceptance_traffic import destination

GATEWAY = "10.0.2.2"  # Android emulator alias of the host's loopback.
TARGET = "198.51.100.42"  # Non-routable test destination, served *only* inside SOCKS.
VALIDATION = "192.0.2.23"
RESOLVERS = {("1.1.1.1", 443): "automatic", ("192.0.2.23", 443): "custom-doh",
             ("192.0.2.24", 853): "custom-dot"}


def read_exact(sock: socket.socket, length: int) -> bytes:
    data = bytearray()
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise EOFError()
        data.extend(chunk)
    return bytes(data)


def dns_reply(data: bytes) -> tuple[str | None, int, bytes]:
    """Answer only a nonce.route.test A question. Never log or forward other names."""
    if not 17 <= len(data) <= 4096:
        raise ValueError("Invalid DNS size")
    key, flags, count, answers, authority, _ = struct.unpack(">6H", data[:12])
    if count != 1 or answers or authority or flags & 0xf800:
        raise ValueError("Invalid DNS query")
    index, labels = 12, []
    while index < len(data) and data[index]:
        length = data[index]
        if length > 63 or index + 1 + length > min(267, len(data)):
            raise ValueError("Invalid DNS name")
        labels.append(data[index + 1:index + 1 + length].decode("ascii").lower())
        index += 1 + length
    if index + 5 > len(data):
        raise ValueError("Missing DNS question")
    qtype, qclass = struct.unpack(">HH", data[index + 1:index + 5])
    if qclass != 1:
        raise ValueError("Invalid DNS class")
    accepted = len(labels) == 3 and labels[1:] == ["route", "test"] and re.fullmatch(
        "[a-f0-9]{32}", labels[0])
    answer = b""
    if accepted and qtype == 1:
        answer = struct.pack(">HHHIH", 0xc00c, 1, 1, 1, 4) + ipaddress.IPv4Address(TARGET).packed
    header = struct.pack(">6H", key, 0x8180 if accepted else 0x8183, 1, int(bool(answer)), 0, 0)
    return labels[0] if accepted else None, qtype, header + data[12:index + 5] + answer


def _request(sock):
    source = sock.makefile("rb")
    with source:
        line = source.readline(8193)
        if len(line) > 8192 or not line.endswith(b"\r\n"):
            raise ValueError("Bad request line")
        method, path, version = line.strip().decode("ascii").split(" ")
        if method not in ("GET", "HEAD", "POST") or version not in ("HTTP/1.0", "HTTP/1.1"):
            raise ValueError("Invalid request")
        headers = {}
        for _ in range(64):
            line = source.readline(8193)
            if len(line) > 8192 or not line.endswith(b"\r\n"):
                raise ValueError("Invalid headers")
            if line == b"\r\n":
                break
            key, value = line.strip().split(b":", 1)
            headers[key.lower()] = value.strip()
        else:
            raise ValueError("Too many headers")
        length = int(headers.get(b"content-length", b"0"))
        if not 0 <= length <= 4096 or b"transfer-encoding" in headers:
            raise ValueError("Invalid request body")
        body = source.read(length)
        if len(body) != length:
            raise EOFError()
        return method, path, body


def _respond(sock, body, content_type="text/plain", *, status=200, head=False, release=None):
    reason = "OK" if status == 200 else "Unavailable"
    header = (f"HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\n"
              f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n")
    if release is None or head:
        sock.sendall(header.encode("ascii") + (b"" if head else body))
        return
    # Exercise a slow, live download while the packaged CLI loses an
    # observer. A completely silent socket hits Android's idle-read timeout
    # before the second client can detach on API 35.
    sock.sendall(header.encode("ascii"))
    sent = 0
    for _ in range(15):
        if release.wait(5):
            sock.sendall(body[sent:])
            return
        if sent + 1 < len(body):
            sock.sendall(body[sent:sent + 1])
            sent += 1
    raise ValueError("Held download expired")


def _context(certificate, *, dot=False):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*certificate)
    context.set_alpn_protocols(["dot"] if dot else ["http/1.1"])
    return context


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = False
    daemon_threads = True


class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        server = self.server
        self.request.settimeout(8)
        try:
            server.peers.serve(self.request, server.role)
        except (OSError, ValueError, EOFError) as error:
            # TCP preflight and cancelled TLS can close without an HTTP request.
            server.peers.record("closed", role=server.role, error=type(error).__name__)
        except Exception as error:
            server.peers.record("fixture-error", role=server.role, error=type(error).__name__)


class Peers:
    """One case owns all ephemeral host ports, tokens and endpoint observations."""

    def __init__(self, root: Path, certificate=None):
        self.root = root
        self.certificate = certificate
        self.http = _context(certificate) if certificate else None
        self.dot = _context(certificate, dot=True) if certificate else None
        self.events = []
        self.lock = threading.Lock()
        self.ports = {}
        self.closing = threading.Event()
        self.drop_relay = False
        self.fail = set()
        self.delays = {"B": 0.12, "slow": 4.0}
        self.benchmark_failures = set()
        self.benchmark_attempts = {}
        self.subscriptions = {}
        self.blocks = {}
        self.progressive = set()
        self.leases = ExitStack()

    def record(self, kind, **fields):
        with self.lock:
            event = dict(kind=kind, timeNs=time.monotonic_ns(), wallNs=time.time_ns(), **fields)
            raw = json.dumps(event, sort_keys=True).encode() + b"\n"
            fd = os.open(self.root / "endpoints.jsonl",
                         os.O_APPEND | os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "ab") as file:
                file.write(raw)
                file.flush()
                os.fsync(file.fileno())
            self.events.append(event)

    def seen(self, kind, start=0, **fields):
        with self.lock:
            return [x for x in self.events[start:] if x["kind"] == kind
                    and all(x.get(k) == v for k, v in fields.items())]

    def listen(self, role):
        if role in self.ports:
            raise ValueError("Duplicate endpoint")
        server = self.leases.enter_context(_Server(("127.0.0.1", 0), _Handler))
        server.role = role
        server.peers = self
        self.ports[role] = server.server_address[1]
        listener = threading.Thread(target=server.serve_forever, args=(.05,), daemon=True)
        listener.start()
        self.leases.callback(listener.join)
        self.leases.callback(server.shutdown)
        return self.ports[role]

    def __enter__(self):
        with self.leases:
            roles = ["direct", "A", "B", "slow", "relay"]
            if self.http:
                roles.append("https")
            for role in roles:
                self.listen(role)
            self.subscriptions["primary"] = self.body("A", "B")
            self.subscriptions["secondary"] = self.body("slow")
            self.record("ready", ports=self.ports)
            self.leases = self.leases.pop_all()
        return self

    def __exit__(self, *args):
        self.closing.set()
        for gate in self.blocks.values():
            gate.set()
        self.leases.close()
        self.record("stopped", ports=self.ports)
        if not args[0] and self.seen("fixture-error"):
            raise AssertionError("Unexpected local peer failure")

    def location(self, name):
        return f"socks://{GATEWAY}:{self.ports[name]}#{name}"

    def body(self, *names):
        return ("\n".join(self.location(name) for name in names) + "\n").encode()

    def url(self, name="primary"):
        return f"https://{GATEWAY}:{self.ports['https']}/sub/{name}"

    @property
    def validation_url(self):
        return f"https://{VALIDATION}:{self.ports['https']}/benchmark"

    def _dns(self, sock, kind, via):
        if kind == "custom-dot":
            while not self.closing.is_set():
                length = int.from_bytes(read_exact(sock, 2), "big")
                if length > 4096:
                    raise ValueError("Oversized DNS")
                raw = read_exact(sock, length)
                nonce, query_type, reply = dns_reply(raw)
                self.record("dns", via=via, transport=kind, nonce=nonce, qtype=query_type)
                sock.sendall(len(reply).to_bytes(2, "big") + reply)
            return
        method, path, raw = _request(sock)
        if method == "GET" and path.startswith("/dns-query?dns="):
            raw = base64.b64decode(path.partition("=")[2] + "===", altchars=b"-_")
        elif method != "POST" or path != "/dns-query":
            raise ValueError("Invalid DoH endpoint")
        nonce, query_type, reply = dns_reply(raw)
        self.record("dns", via=via, transport=kind, nonce=nonce, qtype=query_type, method=method)
        _respond(sock, reply, "application/dns-message")

    def _https(self, sock, via, *, relayed=False):
        with self.http.wrap_socket(sock, server_side=True) as secure:
            method, path, _ = _request(secure)
            if method not in {"GET", "HEAD"}:
                raise ValueError("Unexpected request")
            if path == "/benchmark":
                with self.lock:
                    attempt = self.benchmark_attempts.get(via, 0) + 1
                    self.benchmark_attempts[via] = attempt
                status = 503 if (via, attempt) in self.benchmark_failures else 200
                self.record("benchmark", via=via, attempt=attempt, status=status, relayed=relayed)
                delay = self.delays.get(via, 0)
                if delay and self.closing.wait(delay):
                    return
                _respond(secure, b"Android benchmark fixture", status=status, head=method == "HEAD")
                return
            name = path.removeprefix("/sub/")
            if path != "/sub/" + name or name not in self.subscriptions:
                raise ValueError("Unexpected target")
            body = self.subscriptions[name]
            status = 503 if name in self.fail else 200
            self.record("subscription", via=via, name=name, status=status, relayed=relayed,
                        sha256=hashlib.sha256(body).hexdigest())
            gate = self.blocks.get(name)
            if gate is not None and name in self.progressive:
                _respond(secure, body, status=status, head=method == "HEAD", release=gate)
                return
            if gate is not None and not gate.wait(75):
                raise ValueError("Held subscription expired")
            if not self.closing.is_set():
                _respond(secure, body, status=status, head=method == "HEAD")

    def _traffic(self, sock, via, *, relayed=False):
        method, path, _ = _request(sock)
        match = re.fullmatch("/traffic/([0-9a-f]{32})", path)
        if method != "GET" or not match:
            raise ValueError("Unexpected test request")
        nonce = match.group(1)
        reply = f"{via} {nonce} {secrets.token_hex(16)}"
        self.record("traffic", via=via, nonce=nonce, relayed=relayed, sha256=hashlib.sha256(reply.encode()).hexdigest())
        _respond(sock, (reply + "\n").encode())

    def serve(self, sock, via, *, relayed=False):
        if via == "relay" and self.drop_relay:
            self.record("relay-drop")
            sock.shutdown(socket.SHUT_RDWR)
            return
        if via == "offline":
            line = sock.makefile("rb").readline(1024)
            country = bool(re.fullmatch(rb"CONNECT ipapi\.co:443 HTTP/1\.[01]\r\n", line))
            self.record("denied-proxy", country=country)
            sock.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        if via == "direct":
            self._traffic(sock, via)
            return
        if via == "https":
            self._https(sock, "direct")
            return
        host, port = destination(sock)
        # Resolve the emulator's gateway alias only to these exact local roles.
        # All destinations are handled in-process, including nested SSH relay requests.
        role = next((k for k in ("A", "B", "slow")
                     if via == "relay" and host == GATEWAY and port == self.ports[k]), None)
        request = "reject"
        if role:
            request = "selected"
        elif (host, port) == (TARGET, self.ports["direct"]):
            request = "traffic"
        elif self.http and (host, port) in RESOLVERS:
            request = RESOLVERS[(host, port)]
        elif self.http and host in {GATEWAY, VALIDATION} and port == self.ports["https"]:
            request = "https"
        if request == "reject" or via in self.fail:
            self.record("rejected", via=via, request=request)
            sock.sendall(b"\x05\x02\x00\x01" + bytes(6))
            return
        self.record("connect", via=via, request=request, role=role, relayed=relayed)
        sock.sendall(b"\x05\x00\x00\x01" + bytes(6))
        if request == "selected":
            self.serve(sock, role, relayed=True)
        elif request == "traffic":
            self._traffic(sock, via, relayed=relayed)
        elif request == "https":
            self._https(sock, via, relayed=relayed or via == "relay")
        else:
            context = self.dot if request == "custom-dot" else self.http
            with context.wrap_socket(sock, server_side=True) as secure:
                self._dns(secure, request, via)


def confirm_traffic(sample: dict, endpoints: list[dict], via: str, started: int, finished: int):
    """Join a single app socket to a single matching host response inside its interval."""
    matching = [x for x in endpoints if x.get("nonce") == sample["nonce"] and x["kind"] == "traffic"]
    if (len(matching) != 1 or matching[0]["via"] != via or
            not started <= matching[0]["timeNs"] <= finished or
            not sample["body"].startswith(f"{via} {sample['nonce']} ") or
            hashlib.sha256(sample["body"].encode()).hexdigest() != matching[0]["sha256"]):
        raise AssertionError("Missing, repeated or mismatched fixture arrival")
