"""Private Ubuntu acceptance peer. Only the isolated veth and loopback are present."""

from __future__ import annotations

import json
import os
from pathlib import Path
import ssl
import subprocess as sp
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def check_peer(root, namespace):
    if (not namespace.startswith("vc-") or Path(namespace).name != namespace
            or not Path("/proc/self/ns/net").samefile(Path("/run/netns") / namespace)
            or root.resolve(strict=True) != root or root.stat().st_mode & 0o077
            or root.name != "ssh" or root.parent.name != ".desktop-state"
            or sp.check_output(["systemd-detect-virt", "--vm"]).strip() != b"kvm"):
        raise RuntimeError("Refused SSH peer outside isolated guest")


def server(root):
    if os.geteuid() != 0:
        raise RuntimeError("Expected isolated SSH service")
    args = ["/usr/sbin/sshd", "-D", "-e", "-f", "/dev/null", "-h", str(root / "host")]
    for setting in (
        "Port 28722", "AddressFamily inet", "ListenAddress 192.0.2.2", "UsePAM yes",
        "AuthenticationMethods publickey", "PasswordAuthentication no", "KbdInteractiveAuthentication no",
        "PubkeyAuthentication yes", "PermitRootLogin no", "AllowUsers vpnfixture", "AllowTcpForwarding local",
        "PermitOpen 127.0.0.1:28888", "AllowAgentForwarding no", "AllowStreamLocalForwarding no",
        "X11Forwarding no", "PermitTTY no", "MaxSessions 0", "LogLevel DEBUG1", "PidFile none",
        "AuthorizedKeysFile " + str(root / "authorized"),
    ):
        args += ["-o", setting]
    child = sp.Popen(args, stdin=sp.DEVNULL)
    print("sshd", child.pid, time.monotonic_ns(), flush=True)
    while not (root / "finish").exists():
        if child.poll() is not None:
            raise RuntimeError("SSH service exited early")
        time.sleep(.1)
    if child.poll() is not None:
        raise RuntimeError("SSH service already stopped")
    child.terminate()
    print("exit", child.wait(timeout=10), flush=True)


def response(path):
    if path == "/sub":
        return b"socks://127.0.0.1:28081#remote\n"
    if path.startswith("/traffic/"):
        return ("vpn-control-SSH " + path + "\n").encode()
    if path in ("/rules/vpn", "/rules/proxy"):
        return json.dumps(dict(version=3, rules=[dict(ip_cidr=["198.51.100.42/32"], port=[28445])])).encode()
    return None


def endpoints(root):
    import linux_acceptance_traffic as traffic

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = response(self.path)
            if body is None:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            traffic.log(root, "direct.jsonl", path=self.path, via="SSH", port=self.server.server_port,
                        tls=isinstance(self.request, ssl.SSLSocket))
            self.wfile.write(body)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(root / "traffic.crt", root / "traffic.key")
    servers = []
    for port in (28443, 28444, 28445, 28446):
        site = ThreadingHTTPServer((traffic.HOST, port), Handler)
        if port != 28446:
            site.socket = ctx.wrap_socket(site.socket, server_side=True)
        threading.Thread(target=site.serve_forever, args=(.1,), daemon=True).start()
        servers.append(site)
    traffic.serve(root)
    for site in servers:
        site.shutdown()
        site.server_close()


def relay(root):
    index = 0
    while not (root / "finish").exists():
        child = sp.Popen([root / "relay", "run", "-c", root / "relay.json"], stdin=sp.DEVNULL)
        print("relay", index, child.pid, time.monotonic_ns(), flush=True)
        while not (root / "finish").exists() and not (root / f"down{index}").exists():
            if child.poll() is not None:
                raise RuntimeError("Lost SSH relay")
            time.sleep(.1)
        if child.poll() is not None:
            raise RuntimeError("Relay exited early")
        child.terminate()
        print("exit", child.wait(timeout=10), flush=True)
        (root / f"stopped{index}").touch(exist_ok=False)
        while not (root / "finish").exists() and not (root / f"up{index}").exists():
            time.sleep(.1)
        index += 1


def main():
    os.umask(0o077)
    action, path, namespace = sys.argv[1:]
    root = Path(path)
    check_peer(root, namespace)
    if action == "server":
        server(root)
    elif action in ("endpoints", "relay") and os.getuid() == root.stat().st_uid != 0:
        sys.path.append(str(Path(__file__).resolve().parent))
        (endpoints if action == "endpoints" else relay)(root)
    else:
        raise RuntimeError("Invalid peer action")


if __name__ == "__main__":
    main()
