"""Guest-only TLS probe and closed SOCKS fixture. Never forwards to an external host."""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
import re
import stat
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


def destination(sock, diagnostic=None):
    if diagnostic is None:
        diagnostic = {}
    diagnostic.update(stage="greeting", command="none")
    if _take(sock, 1) != b"\x05":
        raise ValueError("Unsupported SOCKS negotiation")
    diagnostic["stage"] = "methods"
    if 0 not in _take(sock, _take(sock, 1)[0]):
        raise ValueError("Unsupported SOCKS negotiation")
    sock.sendall(b"\x05\x00")
    diagnostic["stage"] = "command"
    header = _take(sock, 3)
    if header != b"\x05\x01\x00":
        diagnostic["command"] = ({2: "bind", 3: "udp-associate"}.get(header[1], "unknown")
                                 if header[0] == 5 and header[2] == 0 else "malformed")
        raise ValueError("Expected SOCKS CONNECT")
    diagnostic.update(stage="address", command="connect")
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
        # Only closed categories reach exception records. Never retain peer or wire bytes.
        diagnostic = {}
        try:
            host, port = destination(sock, diagnostic)
            diagnostic["stage"] = "policy"
            sub = (host, port) == SUBSCRIPTION
            valid = port == PORT and host in (HOST, "traffic.test", "localhost", "127.0.0.1")
            if not (sub or valid) or (root / ("down-" + name)).exists():
                log(root, "traffic.jsonl", via=name, blocked=True, port=port)
                sock.sendall(b"\x05\x02\x00\x01" + bytes(6))
                return
            time.sleep({"A": 0, "B": .09, "slow": 1.5}[name])
            sock.sendall(b"\x05\x00\x00\x01" + bytes(6))
            diagnostic["stage"] = "tls"
            with self.server.tls.wrap_socket(sock, server_side=True) as stream:
                diagnostic["stage"] = "http"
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
                diagnostic["stage"] = "response"
                stream.sendall(("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode()
                               + (body if method == "GET" else b""))
        except (OSError, ValueError, EOFError) as exc:
            log(root, "traffic.jsonl", via=name, error=type(exc).__name__, **diagnostic)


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


_ARCH_ROOT = Path("/")


def _arch_file(path, uid, *, executable=False):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_nlink != 1
            or info.st_mode & (0o077 if uid else (0o022 if executable else 0o222))
            or path.resolve(strict=True) != path
            or (executable and not info.st_mode & 0o111)):
        raise RuntimeError("Unsafe Arch traffic input")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _arch_json(path, uid):
    stamp = _arch_file(path, uid)
    if stamp[2] > 4 << 20:
        raise RuntimeError("Oversized Arch traffic input")
    data = json.loads(path.read_bytes())
    if _arch_file(path, uid) != stamp:
        raise RuntimeError("Arch input changed during read")
    return data


def _arch_actor(pid, start, args, uid, parent=None):
    proc = _ARCH_ROOT / "proc" / str(pid)
    fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    if (fields[0] in ("X", "Z") or int(fields[19]) != start or (parent and int(fields[1]) != parent)
            or not owned_process((proc / "status").read_text(errors="replace"), uid)
            or (proc / "cmdline").read_bytes() != b"\0".join(map(os.fsencode, args))):
        raise RuntimeError("Arch runtime or owner generation changed")
    return proc / "exe"


def _arch_proxy(root, state):
    """Admit only this Arch stage's recorded owner and installed, capability-bearing child."""
    uid = os.getuid()
    stage = Path(__file__).parents[3]
    run_id = stage.name
    home = _ARCH_ROOT / "home/vpnfixture"
    work = home / (".vpn-arch-" + run_id)
    if (not uid or os.geteuid() != uid or str(uuid.UUID(run_id, version=4)) != run_id
            or stage != _ARCH_ROOT / "var/lib/vpn-control-test" / run_id
            or Path(__file__).resolve(strict=True) != stage / "source/scripts/integration/linux_acceptance_traffic.py"
            or root != work / "traffic"):
        raise RuntimeError("Unbound Arch traffic probe")
    _arch_file(Path(__file__), 0)
    request = _arch_json(stage / "request.json", 0)
    if (request["family"] != "arch" or request["correlationId"] != run_id or
            request["bootId"] != (_ARCH_ROOT / "proc/sys/kernel/random/boot_id").read_text().strip()):
        raise RuntimeError("Wrong Arch stage")
    records = home / "acceptance" / run_id / "run"
    case = request["caseId"]
    expected = {"I13": work / "workspace", "O07": work / "custom 東京 workspace"}.get(case)
    if case == "I15":
        expected = Path(_arch_json(records / "harness-workspace.json", uid)["path"])
        if (expected.parent.parent != _ARCH_ROOT / "tmp" or expected.name != "workspace"
                or not re.fullmatch(r"vpn-public-install-evidence-[a-z0-9_]+", expected.parent.name)):
            raise RuntimeError("Unexpected rollback workspace")
    if state != expected or state.resolve(strict=True) != state:
        raise RuntimeError("Wrong Arch traffic workspace")
    owner = _arch_json(records / "traffic-owner-handle.json", uid)
    (number, runtime), = _arch_json(records / "proxy-process.json", uid).items()
    pid = int(number)
    if (str(pid) != number or owner["uid"] != uid or pid == owner["pid"]
            or not all(type(v) is int and v > 0 for v in (pid, owner["pid"], runtime["start"], owner["start"]))):
        raise RuntimeError("Invalid Arch traffic generation")

    binary = _ARCH_ROOT / "opt/vpn-control/bin"
    tool, app = binary / "sing-box", binary / "vpn-control"
    for directory in (binary, binary.parent, binary.parent.parent, stage, stage.parent):
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise RuntimeError("Unprotected Arch installation or stage")
    args = runtime["args"]
    config = Path(args[3])
    if (args != [str(tool), "run", "-c", str(config), ""] or config.name != "config.json"
            or config.parent.parent != state / "runtime" or not re.fullmatch(r"candidate-[0-9]+", config.parent.name)):
        raise RuntimeError("Unexpected Arch runtime command")
    for directory in (records, work, state.parent, state, config.parent.parent, config.parent):
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_mode & 0o077:
            raise RuntimeError("Non-private Arch runtime directory")

    def generation():
        actors = []
        for path in (_ARCH_ROOT / "proc").glob("[0-9]*/comm"):
            try:
                if path.read_bytes().strip() == b"sing-box":
                    actors.append(path.parent.name)
            except (FileNotFoundError, ProcessLookupError):
                continue
        if actors != [number]:
            raise RuntimeError("Expected one Arch runtime")
        child = _arch_actor(pid, runtime["start"], args, uid, owner["pid"])
        parent = _arch_actor(owner["pid"], owner["start"], [app, "--state-dir", state, "serve", ""], uid)
        stamp = [_arch_file(path, 0, executable=True) for path in (tool, app)]
        # File capabilities can deny unprivileged access to /proc/PID/exe and socket ownership.
        actual = subprocess.check_output(["/usr/bin/sudo", "-n", "--", "/usr/bin/stat", "-Lc", "%d:%i", "--",
                                          str(child), str(parent)], timeout=2).splitlines()
        if actual != [f"{s[0]}:{s[1]}".encode() for s in stamp]:
            raise RuntimeError("Arch process executable differs")
        return stamp, _arch_file(config, uid)

    before = generation()
    with tool.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != request["runtimeSha256"]:
            raise RuntimeError("Arch runtime digest differs")
    inbound, = [i for i in _arch_json(config, uid)["inbounds"] if i.get("tag") == "mixed-in"]
    port = inbound["listen_port"]
    if (inbound.get("type") != "mixed" or inbound.get("listen") != "127.0.0.1"
            or type(port) is not int or not 0 < port < 65536):
        raise RuntimeError("Invalid Arch mixed listener")
    line, = subprocess.check_output(["/usr/bin/sudo", "-n", "--", "/usr/bin/ss", "-Hlnpt",
                                     "sport", "=", f":{port}"], timeout=2).splitlines()
    if (not line.startswith(b"LISTEN ") or line.split()[3] != f"127.0.0.1:{port}".encode()
            or re.findall(rb"pid=([0-9]+),", line) != [number.encode()]
            or generation() != before):
        raise RuntimeError("Unbound Arch mixed listener")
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
        if mode == "arch-proxy":
            port = _arch_proxy(root, state)
            mode = "proxy"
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
    parser.add_argument("action", choices=("serve", "serve-peer", "arch-proxy", "proxy", "vpn", "self", "port"))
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
    elif options.action == "arch-proxy" and len(options.args) == 2 and options.args[0] == "A":
        probe(root, options.action, "A", Path(options.args[1]))
    elif (options.action in ("vpn", "proxy", "self") and 1 <= len(options.args) <= 2
          and options.args[0] in PORTS):
        state = Path(options.args[1]) if len(options.args) == 2 else Path.home() / ".vpn-control-desktop"
        probe(root, options.action, options.args[0], state)
    else:
        parser.error("Unexpected traffic arguments")


if __name__ == "__main__":
    main()
