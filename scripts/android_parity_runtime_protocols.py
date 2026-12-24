"""Ephemeral, loopback-only protocol endpoints for ordinary Android client traffic."""
from __future__ import annotations

import base64
from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import time
import uuid

from scripts.android_parity import digest, generation, require, write_once
from scripts.android_parity_runtime_peers import GATEWAY

PROTOCOLS = ("vless", "shadowsocks", "vmess", "trojan")
LOOPBACK = "127.0.0.1"


def _listeners(pid: int):
    inodes = set()
    for path in Path(f"/proc/{pid}/fd").iterdir():
        try:
            fd = os.readlink(path)
        except FileNotFoundError:
            continue
        if fd.startswith("socket:["):
            inodes.add(fd[8:-1])
    addresses = []
    for proto in ("tcp", "tcp6"):
        for line in Path(f"/proc/{pid}/net/{proto}").read_text().splitlines()[1:]:
            fields = line.split()
            if fields[3] == "0A" and fields[9] in inodes:
                address, port = fields[1].split(":")
                require(address == "0100007F", "Fixture listener is not IPv4 loopback")
                addresses.append(int(port, 16))
    return sorted(addresses)


@contextmanager
def reserved(count):
    with ExitStack() as held:
        sockets = [held.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) for _ in range(count)]
        for sock in sockets:
            sock.bind((LOOPBACK, 0))
        yield [sock.getsockname()[1] for sock in sockets]


@contextmanager
def local_process(d, name, argv, ports, data=b"", *, env=None):
    """Retain a child handle, prove exactly its listeners and reap only this child."""
    path = d.root / name
    path.mkdir(mode=0o700)
    expected = sorted(ports)
    argv = list(map(str, argv))
    executable = Path(argv[0]).resolve(strict=True)
    write_once(path / "intent.json", dict(argv=argv, sha256=digest(executable), ports=expected,
                                           inputSha256=hashlib.sha256(data).hexdigest(), startNs=time.time_ns()))
    with (path / "stdout").open("xb") as stdout, (path / "stderr").open("xb") as stderr:
        child = subprocess.Popen(argv, env=env or d.env, stdin=subprocess.PIPE, stdout=stdout, stderr=stderr,
                                 cwd=path, start_new_session=True)
        try:
            original = generation(child.pid)
            require(executable.samefile(original["exe"]) and original["uid"] == os.getuid(),
                    "Owned fixture process changed")
            write_once(path / "actor.json", original)
            with child.stdin:
                child.stdin.write(data)

            def listening():
                require(child.poll() is None, f"Private {name} process exited before readiness")
                return _listeners(child.pid) == expected

            d.wait(listening)
            write_once(path / "ready.json", dict(ports=expected, readyNs=time.time_ns()))
            yield child
            require(listening(), f"Private {name} process or its owned listeners changed")
        finally:
            if child.poll() is None:
                # An unreaped Popen child owns this PID until wait, even on a concurrent exit.
                child.terminate()
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
            write_once(path / "exit.json", dict(returncode=child.returncode, endNs=time.time_ns(),
                                                 stdout=digest(path / "stdout"), stderr=digest(path / "stderr")))


def protocol_configuration(ports, destinations, certificate):
    leaf, key = certificate
    uid, vmess_id = str(uuid.uuid4()), str(uuid.uuid4())
    passwd, secret = secrets.token_hex(16), secrets.token_hex(16)
    method = "aes-128-gcm"
    options = {
        "vless": dict(users=[dict(uuid=uid)]),
        "shadowsocks": dict(method=method, password=passwd, network="tcp"),
        "vmess": dict(users=[dict(uuid=vmess_id)]),
        "trojan": dict(users=[dict(password=secret)], tls=dict(
            enabled=True, certificate_path=str(leaf), key_path=str(key))),
    }
    configuration = dict(
        log=dict(level="error"),
        inbounds=[dict(type=p, tag=p, listen=LOOPBACK, listen_port=ports[p], **options[p]) for p in PROTOCOLS],
        outbounds=[dict(type="socks", tag=f"test-{p}", server=LOOPBACK, server_port=destinations[p], version="5")
                   for p in PROTOCOLS],
        route=dict(rules=[dict(inbound=[p], action="route", outbound=f"test-{p}") for p in PROTOCOLS],
                   final="test-vless"),
    )
    ss = base64.urlsafe_b64encode(f"{method}:{passwd}".encode()).decode().rstrip("=")
    vmess = dict(v="2", ps="vmess", add=GATEWAY, port=str(ports["vmess"]), id=vmess_id, aid="0",
                 scy="auto", net="tcp", type="none", host="", path="", tls="")
    custom = dict(inbounds=[dict(type="mixed", listen=LOOPBACK, listen_port=2080, tag="local")],
                  outbounds=[dict(type="socks", tag="test", server=GATEWAY, server_port=destinations["custom"],
                                  version="5")], route=dict(final="test"))
    profiles = {
        "vless": f"vless://{uid}@{GATEWAY}:{ports['vless']}?encryption=none&security=none&type=tcp#vless",
        "shadowsocks": f"ss://{ss}@{GATEWAY}:{ports['shadowsocks']}#shadowsocks",
        "vmess": "vmess://" + base64.b64encode(json.dumps(vmess).encode()).decode(),
        "trojan": f"trojan://{secret}@{GATEWAY}:{ports['trojan']}#trojan",
        "custom": json.dumps(dict(remarks="custom", custom_config_json=json.dumps(custom))),
    }
    return configuration, profiles


@contextmanager
def endpoints(d, peers):
    binary = Path(d.env["VPN_CONTROL_PARITY_SING_BOX"]).resolve(strict=True)
    destinations = {p: peers.listen(p) for p in (*PROTOCOLS, "custom")}
    with reserved(len(PROTOCOLS)) as available:
        ports = dict(zip(PROTOCOLS, available))
        config, profiles = protocol_configuration(ports, destinations, peers.certificate)
    peers.record("protocols", inbound=ports, outbound=destinations)
    with local_process(d, "protocol-peer", [binary, "run", "-c", "stdin"], available, json.dumps(config).encode()):
        yield profiles


def protocols(r):
    with endpoints(r.d, r.peers) as profiles:
        r.seed("proxy-only", names=("A",))
        active = r.start("proxy-only")
        r.traffic("proxy-only", "A")
        via = "A"
        measured = ["socks"]
        for name, profile in profiles.items():
            r.call("locations", "add", "--input", "-", data=profile.encode())
            r.call("locations", "select", r.saved(name))
            pending = r.status("proxy-only")
            require(pending["runtimeId"] == active["runtimeId"] and pending["restartRequired"],
                    "Selecting a protocol replaced the previous runtime")
            r.traffic("proxy-only", via)
            r.call("restart")
            active = r.status("proxy-only")
            require(active["runtimeId"] != pending["runtimeId"] and not active["restartRequired"]
                    and active["activeLocationId"] == pending["selectedLocationId"],
                    "New profile did not become active")
            r.traffic("proxy-only", name)
            via = name
            measured.append(name)
        r.off()
        for name in profiles:
            r.call("locations", "delete", r.saved(name))
        rows = r.call("locations", "list")["data"]["locations"]
        require([x["name"] for x in rows] == ["Saved location: A"], "Ephemeral credentials left installed")
        return dict(protocols=measured)
