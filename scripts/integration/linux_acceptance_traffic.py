"""Guest-only TLS probe and closed SOCKS fixture. Never forwards to an external host."""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import socket
import socketserver
import ssl
import subprocess
import threading
import time
import uuid

HOST = "198.51.100.42"
PORT = 28443
URL = f"https://{HOST}:{PORT}/traffic"
PORTS = {"A": 28081, "B": 28082, "slow": 28083}
SUBSCRIPTION = ("127.0.0.1", 28444)
DEFAULT_BODY = b"socks://127.0.0.1:28081#A\nsocks://127.0.0.1:28082#B\n"


def log(root: Path, name: str, **fields) -> None:
    line = json.dumps(dict(t=time.time_ns(), **fields)).encode() + b"\n"
    fd = os.open(root / name, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        if os.write(fd, line) != len(line):
            raise OSError("Short traffic record")
    finally:
        os.close(fd)


def subscription(root: Path, via: str) -> bytes:
    with (root / "subscription").open("rb") as f:
        body = f.read(1024 * 1024 + 1)
    if not body or len(body) > 1024 * 1024:
        raise ValueError("Invalid subscription fixture size")
    log(root, "subscription.jsonl", path="/sub", via=via, sha=hashlib.sha256(body).hexdigest())
    return body


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/sub":
            self.send_error(404)
            return
        body = subscription(self.server.root, "local")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class _Subscription(ThreadingHTTPServer):
    def get_request(self):
        sock, address = super().get_request()
        sock.settimeout(5)
        try:
            return self.tls.wrap_socket(sock, server_side=True), address
        except BaseException:
            sock.close()
            raise


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def _take(sock, size):
    data = sock.recv(size, socket.MSG_WAITALL)
    if len(data) != size:
        raise EOFError()
    return data


def destination(sock):
    if _take(sock, 1) != b"\x05" or 0 not in _take(sock, _take(sock, 1)[0]):
        raise ValueError("Unsupported SOCKS negotiation")
    sock.sendall(b"\x05\x00")
    if _take(sock, 3) != b"\x05\x01\x00":
        raise ValueError("Expected SOCKS CONNECT")
    kind = _take(sock, 1)[0]
    if kind == 3:
        host = _take(sock, _take(sock, 1)[0]).decode("ascii")
    elif kind in (1, 4):
        host = str(ipaddress.ip_address(_take(sock, 4 if kind == 1 else 16)))
    else:
        raise ValueError("Not a SOCKS target")
    return host, int.from_bytes(_take(sock, 2), "big")


class _Relay(socketserver.BaseRequestHandler):
    def handle(self):
        sock, name, root = self.request, self.server.name, self.server.root
        sock.settimeout(8)
        try:
            host, port = destination(sock)
            sub = (host, port) == SUBSCRIPTION
            valid = port == PORT and host in (HOST, "traffic.test", "localhost", "127.0.0.1")
            if not (sub or valid) or (root / ("down-" + name)).exists():
                log(root, "traffic.jsonl", via=name, blocked=True, port=port)
                sock.sendall(b"\x05\x02\x00\x01" + bytes(6))
                return
            time.sleep({"A": 0, "B": .09, "slow": 1.5}[name])
            sock.sendall(b"\x05\x00\x00\x01" + bytes(6))
            with self.server.tls.wrap_socket(sock, server_side=True) as stream:
                header = bytearray()
                while b"\r\n\r\n" not in header:
                    part = stream.recv(2048)
                    if not part or len(header) + len(part) > 16384:
                        return
                    header.extend(part)
                method, path, _ = header.split(b"\r\n", 1)[0].decode("ascii").split(" ")
                if method not in ("GET", "HEAD"):
                    return
                if sub and path == "/sub":
                    body = subscription(root, name)
                elif valid and (path == "/traffic" or path.startswith("/traffic/")):
                    body = f"vpn-control-{name} {path}\n".encode()
                    log(root, "traffic.jsonl", via=name, host=host, port=port, method=method,
                        path=path, sha256=hashlib.sha256(body).hexdigest())
                else:
                    return
                stream.sendall(("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode()
                               + (body if method == "GET" else b""))
        except (OSError, ValueError, EOFError) as exc:
            log(root, "traffic.jsonl", via=name, error=type(exc).__name__)


def serve(root: Path, peer=False) -> None:
    if (root / "stop").exists() or (root / "ready.json").exists():
        raise ValueError("Expected a fresh endpoint generation")
    if not (root / "subscription").exists():
        (root / "subscription").write_bytes(DEFAULT_BODY)
    cert, key = root / "traffic.crt", root / "traffic.key"
    if not cert.exists() and not key.exists():
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "5",
                        "-keyout", key, "-out", cert, "-subj", "/CN=traffic.test", "-addext",
                        f"subjectAltName=IP:{HOST},DNS:traffic.test,DNS:localhost,IP:127.0.0.1"],
                       check=True, stderr=subprocess.DEVNULL, timeout=30)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    bind = "127.0.0.1"
    if peer:
        addresses = json.loads(subprocess.check_output(["ip", "-j", "-4", "address", "show"]))
        if {link["ifname"] for link in addresses} != {"lo", "vctest1"}:
            raise ValueError("Expected the isolated validation namespace")
        bind = "192.0.2.2"
    with ExitStack() as stack:
        servers = [] if peer else [stack.enter_context(_Subscription(SUBSCRIPTION, _Handler))]
        for name, port in PORTS.items():
            server = stack.enter_context(_Server((bind, port), _Relay))
            server.name = name
            servers.append(server)
        for server in servers:
            server.tls, server.root = context, root
            threading.Thread(target=server.serve_forever, args=(.1,), daemon=True).start()
            stack.callback(server.shutdown)
        data = dict(pid=os.getpid(), socks=PORTS, url=URL, subscription="https://127.0.0.1:28444/sub",
                    boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                    start=Path("/proc/self/stat").read_text().rsplit(")", 1)[1].split()[19])
        with (root / "ready.tmp").open("x") as output:
            json.dump(data, output)
        (root / "ready.tmp").rename(root / "ready.json")
        while not (root / "stop").exists():
            time.sleep(.15)


def owned_process(status: str, uid: int) -> bool:
    # Linux may make cmdline root-owned after exec with file capabilities.
    rows = [line.split()[1:] for line in status.splitlines() if line.startswith("Uid:")]
    return rows == [[str(uid)] * 4]


def proxy(state: Path) -> int:
    state = state.resolve(strict=True)
    paths = []
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            if not owned_process((proc / "status").read_text(errors="replace"), os.getuid()):
                continue
            args = (proc / "cmdline").read_bytes().split(b"\x00")
            if len(args) < 4 or args[0] != os.fsencode(state / "runtime/tools/sing-box"):
                continue
            if args[1:3] != [b"run", b"-c"]:
                continue
            path = Path(os.fsdecode(args[3]))
            if (path.parent.parent == state / "runtime" and path.name == "config.json"
                    and path.resolve(strict=True) == path):
                paths.append(path)
        except (PermissionError, FileNotFoundError, ProcessLookupError):
            continue
    if len(paths) != 1:
        raise RuntimeError("Expected exactly one owned runtime configuration")
    doc = json.loads(paths[0].read_bytes())
    port, = [i["listen_port"] for i in doc["inbounds"]
             if i.get("tag") == "mixed-in" and i.get("listen") == "127.0.0.1"]
    if type(port) is not int or not 0 < port < 65536:
        raise ValueError("Invalid mixed proxy port")
    return port


def probe(root: Path, mode: str, via: str, state: Path) -> None:
    token, started = uuid.uuid4().hex, time.time_ns()
    args = ["curl", "--disable", "--silent", "--show-error", "--fail", "--max-time", "5",
            "--cacert", str(root / "traffic.crt")]
    if mode == "vpn":
        if not subprocess.check_output(["ip", "-o", "link", "show", "type", "tun"]).strip():
            raise RuntimeError("Expected a real tunnel")
        args.extend(["--noproxy", "*"])
    else:
        port = PORTS[via] if mode == "self" else proxy(state)
        args.extend(["--noproxy", "", "--proxy", f"socks5h://127.0.0.1:{port}"])
    result = subprocess.run([*args, URL + "/" + token], capture_output=True, timeout=7)
    good = (result.returncode == 0 and result.stdout == f"vpn-control-{via} /traffic/{token}\n".encode()
            and not result.stderr)
    log(root, "probes.jsonl", started=started, mode=mode, via=via, token=token, rc=result.returncode,
        err=result.stderr.decode(errors="replace")[:240], success=good)
    if not good:
        raise RuntimeError(f"Failed traffic sample {token}")
    print(mode, via, token, flush=True)


def main() -> None:
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("action", choices=("serve", "serve-peer", "proxy", "vpn", "self", "port"))
    parser.add_argument("args", nargs="*")
    options = parser.parse_args()
    root = options.directory
    if (os.geteuid() == 0 or not root.is_absolute() or root.resolve(strict=True) != root
            or root.stat().st_uid != os.getuid() or root.stat().st_mode & 0o077):
        parser.error("Expected a private guest user directory")
    if options.action in ("serve", "serve-peer") and not options.args:
        serve(root, peer=options.action == "serve-peer")
    elif options.action == "port" and len(options.args) == 1:
        print(proxy(Path(options.args[0])))
    elif (options.action in ("vpn", "proxy", "self") and 1 <= len(options.args) <= 2
          and options.args[0] in PORTS):
        state = Path(options.args[1]) if len(options.args) == 2 else Path.home() / ".vpn-control-desktop"
        probe(root, options.action, options.args[0], state)
    else:
        parser.error("Unexpected traffic arguments")


if __name__ == "__main__":
    main()
