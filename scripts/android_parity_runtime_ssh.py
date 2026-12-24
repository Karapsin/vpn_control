"""Task-scoped, unprivileged loopback SSH forwarding with a single allowed destination."""
from __future__ import annotations

import base64
from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory
import time
import uuid

from scripts.android_parity import digest, generation, require, write_once
from scripts.android_parity_runtime_benchmark import _failed_activation, _offline
from scripts.android_parity_runtime_peers import GATEWAY, Peers
from scripts.android_parity_runtime_probe import PACKAGES
from scripts.android_parity_runtime_protocols import _listeners, reserved
from scripts.android_parity_runtime_underlay import handoff
from scripts.android_ssh_fixture import start_task_sshd


def _public(path):
    algorithm, payload, *_ = path.with_suffix(".pub").read_text().strip().split()
    require(algorithm == "ssh-ed25519", "Unexpected SSH test key algorithm")
    return f"{algorithm} {payload}"


def fingerprint(public):
    digest = hashlib.sha256(base64.b64decode(public.split()[1], validate=True)).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def _config(root, port, user, relay):
    require(re.fullmatch("[a-z_][a-z0-9_-]*", user) and os.getuid() > 0 and
            1024 <= port <= 65535 and 1024 <= relay <= 65535 and port != relay and
            re.fullmatch("[/a-zA-Z0-9._-]+", str(root)), "Unsafe SSH forwarding parameters")
    return f"""ListenAddress 127.0.0.1
Port {port}
HostKey {root}/host
AuthorizedKeysFile {root}/authorized_keys
PidFile {root}/sshd.pid
AllowUsers {user}
UsePAM no
PubkeyAuthentication yes
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
StrictModes yes
AllowTcpForwarding local
PermitOpen 127.0.0.1:{relay}
AllowAgentForwarding no
AllowStreamLocalForwarding no
PermitTTY no
MaxSessions 0
X11Forwarding no
PermitTunnel no
PermitUserRC no
PermitUserEnvironment no
GatewayPorts no
LogLevel VERBOSE
"""


class Ssh:
    def __init__(self, directory, user, port, relay, capture):
        self.directory, self.capture = directory, capture
        self.settings = {"ssh.enabled": True, "ssh.host": GATEWAY, "ssh.user": user,
                         "ssh.port": port, "ssh.relay-port": relay, "ssh.host-keys": [_public(directory / "host")]}
        self.client = {name: fingerprint(_public(directory / name)) for name in ("old", "new")}

    def private(self, name):
        return (self.directory / name).read_bytes()

    def verify_private(self, data):
        require(not any(value in data for value in (b"PRIVATE KEY", b"home-ssh-private-key", b"home-ssh-key-versions",
                                                    str(self.directory).encode())), "Credential or private path leaked")
        for name in self.client:
            require(all(line not in data for line in self.private(name).splitlines()[1:-1] if len(line) >= 16),
                    "SSH private key body leaked")

    def auth(self, key):
        return [line for line in self.capture.current_authentication_lines() if self.client[key] in line]

    def routed(self, r, mode, via, key):
        sample = r.traffic(mode, via)
        require(self.auth(key), "No fresh SSH authentication with the expected key")
        hits = r.peers.seen("traffic", nonce=sample["nonce"], via=via, relayed=True)
        require(len(hits) == 1, "Selection was reached without the authenticated relay")

    def blocked(self, r, mode):
        start = time.monotonic_ns()
        sample = r.observe("included", "blocked-vpn" if mode == "vpn" else "blocked-proxy",
                           r.peers.ports["direct"])
        end = time.monotonic_ns()
        require(sample["blocked"] and not r.peers.seen("traffic", nonce=sample["nonce"]),
                "Inaccessible route fell back to direct traffic")
        r.samples.append(dict(startedNs=start, finishedNs=end, via=None, **sample))


def _executable(d, name):
    pins = d.env.get("VPN_CONTROL_PARITY_SSH_TOOLS")
    if pins is None:
        return Path(shutil.which(name) or "").resolve(strict=True)
    pin = json.loads(pins)[name]
    path = Path(pin["path"])
    require(path.resolve(strict=True) == path and digest(path) == pin["sha256"], "Frozen OpenSSH tool changed")
    return path


@contextmanager
def relay(d, peers: Peers):
    binary = _executable(d, "sshd")
    keygen = _executable(d, "ssh-keygen")
    require(binary.is_file() and keygen.is_file(), "Missing system OpenSSH tools")
    import pwd
    user = pwd.getpwuid(os.getuid()).pw_name
    relay_port = peers.ports["relay"]
    with TemporaryDirectory(dir=d.root, prefix="private-ssh-") as directory:
        root = Path(directory)
        for name in ("host", "old", "new", "other"):
            d.command([keygen, "-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f", root / name])
        allowed = f'restrict,port-forwarding,permitopen="127.0.0.1:{relay_port}" '
        authorized = root / "authorized_keys"
        authorized.write_text("".join(allowed + _public(root / name) + "\n" for name in ("old", "new")))
        authorized.chmod(0o600)
        config = root / "sshd_config"
        with reserved(1) as ports:
            port, = ports
            config.write_text(_config(root, port, user, relay_port))
            config.chmod(0o600)
            d.command([binary, "-t", "-f", config])
        write_once(d.root / "ssh-intent.json", dict(port=port, relay=relay_port, server=digest(binary),
                    keygen=digest(keygen), config=digest(config), keys={name: fingerprint(_public(root / name))
                                                for name in ("host", "old", "new", "other")}))
        children = []

        def spawn(*args, **kwargs):
            # A minimal environment keeps host SSH agents and user settings out.
            child = subprocess.Popen(*args, env={"PATH": "/usr/bin:/bin", "LANG": "C"}, **kwargs)
            children.append(child)
            return child

        try:
            capture = start_task_sshd(sshd=binary, config=config, log_path=d.root / "ssh.log",
                                      receipt_path=d.root / "ssh-startup.json", spawn=spawn, attempts=80)
            actor = generation(capture.pid)
            require(os.getuid() == actor["uid"] and binary.samefile(actor["exe"]) and
                    _listeners(capture.pid) == [port], "Unexpected SSH listener process")
            write_once(d.root / "ssh-actor.json", actor)
            yield Ssh(root, user, port, relay_port, capture)
            require(capture.process.poll() is None and _listeners(capture.pid) == [port],
                    "SSH fixture ownership changed")
        finally:
            for child in children:
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait()
                write_once(d.root / "ssh-exit.json", dict(pid=child.pid, returncode=child.returncode,
                                                          endedNs=time.time_ns()))
    require(not root.exists(), "Temporary SSH materials survived cleanup")
    write_once(d.root / "ssh-cleanup.json", {"removed": True})


def _import(r, key, *, invalid=False):
    return r.call("ssh", "key", "import", "--input", "-", data=key,
                  code="INVALID_ARGUMENT" if invalid else "OK", expect=1 if invalid else 0)


def _replace_in_picker(r, ssh):
    """Transfer the disposable key by stdin, with no private file in retained evidence."""
    from scripts.android_parity_product import Ui, menu, pick_document, remove_download
    d, key = r.d, ssh.private("new")
    ui = Ui(d)
    menu(ui, "SSH Routing")
    ui.node("A private key is imported in protected app storage.", scroll=True)
    name = "vpn-" + uuid.uuid4().hex[:12] + ".txt"
    remote, sha = "/sdcard/Download/" + name, hashlib.sha256(key).hexdigest()
    d.shell("test", "!", "-e", remote)
    write_once(d.root / (name + ".intent.json"), dict(path=remote, sha256=sha))
    d.shell("sh", "-c", 'set -C; cat > "$1"', "sh", remote, data=key)
    try:
        require(d.shell("sha256sum", remote).split() == [sha, remote], "Private picker fixture mismatch")
        d.shell("am", "broadcast", "-a", "android.intent.action.MEDIA_SCANNER_SCAN_FILE", "-d", "file://" + remote)
        ui.tap("Import Private Key")
        outcome = r.gui("ssh.key.import", lambda: pick_document(ui, name))
        r.ui("Restart connection?", "Restart Now", "Later")
        require(r.call("ssh", "key", "status")["data"] == {"present": True},
                "The picked key did not reach protected storage")
        return outcome, name
    finally:
        remove_download(d, remote, sha)


def _privacy(r, ssh):
    key = r.call("ssh", "key", "status")
    require(key["data"] == {"present": True}, "Credential status disclosed more than presence")
    r.call("settings", "show")
    r.call("logs", "--limit", "50")
    report = r.d.public("diagnostics", "export", "--output", "-")
    require(len(report.stdout) > 20, "Empty diagnostics export")
    checked = 0
    for receipt in r.d.root.glob("[0-9]*/intent.json"):
        args = json.loads(receipt.read_bytes())["argv"]
        if args[0] != str(r.d.cli) and args[3:6] != ["exec-out", "uiautomator", "dump"]:
            continue
        for path in (receipt, receipt.parent / "stdout", receipt.parent / "stderr"):
            ssh.verify_private(path.read_bytes())
        checked += 1
    return checked


def credentials(r):
    with relay(r.d, r.peers) as ssh:
        r.seed("proxy-only", names=("A",))
        empty = r.call("ssh", "key", "status")
        require(empty["data"] == {"present": False}, "Unexpected existing SSH credential")
        r.settings(ssh.settings, code="INVALID_ARGUMENT", expect=1)
        _import(r, b"-----BEGIN PRIVATE KEY-----\nYmFk\n-----END PRIVATE KEY-----\n", invalid=True)
        require(r.call("ssh", "key", "status")["data"] == empty["data"], "Malformed import armed SSH")
        imported = _import(r, ssh.private("old"))
        repeated = _import(r, ssh.private("old"))
        require(imported["configurationRevision"] == repeated["configurationRevision"] and
                imported["configurationRevision"] > empty["configurationRevision"],
                "Identical SSH key import created a second activation")
        r.settings({**ssh.settings, "ssh.host-keys": []}, code="INVALID_ARGUMENT", expect=1)
        r.settings(ssh.settings)
        active = r.start("proxy-only")
        ssh.routed(r, "proxy-only", "A", "old")

        replacement, picker = _replace_in_picker(r, ssh)
        pending = r.status("proxy-only")
        require(pending["runtimeId"] == active["runtimeId"] and pending["restartRequired"]
                and not ssh.auth("new"), "Credential replacement bypassed the pending restart")
        invalid = _import(r, b"-----BEGIN PRIVATE KEY-----\n!invalid!\n-----END PRIVATE KEY-----\n", invalid=True)
        require(invalid["configurationRevision"] == replacement["configurationRevision"] and
                r.status("proxy-only") == pending, "Malformed replacement mutated the committed credential")
        ssh.routed(r, "proxy-only", "A", "old")
        restart = r.gui("restart", lambda: r.d.tap("Restart Now"))
        refreshed = r.status("proxy-only")
        require(refreshed["runtimeId"] != active["runtimeId"] and not refreshed["restartRequired"],
                "Key replacement was not applied")
        ssh.routed(r, "proxy-only", "A", "new")

        r.settings({"ssh.host-keys": [_public(ssh.directory / "other")]})
        ssh.routed(r, "proxy-only", "A", "new")
        accepted = len(ssh.capture.current_authentication_lines())
        offset = ssh.capture.log_path.stat().st_size
        r.call("restart")
        r.status("proxy-only")
        ssh.blocked(r, "proxy-only")
        failure_log = ssh.capture.log_path.read_bytes()[offset:]
        require(len(ssh.capture.current_authentication_lines()) == accepted and b"[preauth]" in failure_log,
                "Mismatched host pin did not stop authentication")
        r.settings({"ssh.host-keys": ssh.settings["ssh.host-keys"]})
        r.off()
        r.history()
        r.d.stop_app()
        r.d.launch()
        r.status()
        r.start("proxy-only")
        ssh.routed(r, "proxy-only", "A", "new")
        require(len(ssh.capture.current_authentication_lines()) > accepted,
                "Cold activation did not use a fresh authenticated session")
        verified = _privacy(r, ssh)
        r.off()
        r.call("settings", "set", "ssh.enabled", "false")
        return dict(authenticated={key: len(ssh.auth(key)) for key in ssh.client}, privateChecks=verified,
                    picker=picker, replacement=replacement["operationId"], restart=restart["operationId"])


def reject_relay_fallback(events, start, end):
    require(not [x for x in events if start < x["timeNs"] < end and x["kind"] in
                 ("traffic", "subscription", "benchmark")], "Relay interruption caused a route fallback")


def interrupted(r):
    peers = r.peers
    with relay(r.d, peers) as ssh, ExitStack() as policies:
        sub = r.call("subscriptions", "add", "--input", "-", "--name", "primary",
                     data=peers.url().encode())["data"]["id"]
        r.seed()
        _import(r, ssh.private("old"))
        require(r.call("ssh", "key", "status")["data"] == {"present": True}, "SSH credential missing")
        r.settings({**ssh.settings, "validation.test-url": peers.validation_url, "validation.retry-count": 0,
                    "validation.active-verification-window-size": 1, "refresh.find-best-after-refresh": False})
        names = [PACKAGES["included"]]
        assigned = r.call("routing", "apps", "set", "--input", "-", data=json.dumps(names).encode())
        require(assigned["data"]["proxyPackages"] == names, "Missing independent physical route")
        active = r.start("vpn")
        r.d.launch()
        change = handoff(r, ssh, active)
        # API 35 validates restored Wi-Fi through the global HTTP proxy.
        # Keep it available until Android has selected it again, then deny
        # external country lookups for the candidate checks.
        policies.enter_context(_offline(r))
        r.call("locations", "select", r.saved("B"))
        pending = r.status("vpn")
        require(pending["runtimeId"] == active["runtimeId"] and pending["restartRequired"],
                "SSH test lost its pending selection")
        r.call("subscriptions", "refresh", sub)
        require(peers.seen("subscription", via="A", relayed=True), "Refresh skipped the selected SSH route")

        peers.record("disconnect-relay")
        peers.drop_relay = True
        since = time.monotonic_ns()
        try:
            ssh.blocked(r, "vpn")
            failed = r.call("subscriptions", "refresh", sub, code="RUNTIME_FAILED", expect=1)
            require(failed["data"]["failedCount"] == 1 and len(peers.seen("relay-drop")) >= 2,
                    "Interrupted relay did not refuse management traffic")
            refused = r.call("find-best", code="RUNTIME_FAILED", expect=1, timeout=240)
            require("RUNTIME_NOT_CHANGED" in refused["warnings"] and r.status("vpn") == pending,
                    "A blocked preflight altered the running VPN or staged selection")
            ssh.blocked(r, "vpn")
            reject_relay_fallback(peers.events, since, time.monotonic_ns())
        finally:
            peers.drop_relay = False
            peers.record("resume-relay")

        ssh.routed(r, "vpn", "A", "old")
        # A blocked relay now prevents preflight itself. Exercise rollback
        # separately by failing only the live verification through the relay.
        rollback = _failed_activation(r, "vpn", pending, ("A", "B"))
        require(all(x["relayed"] for x in peers.seen("benchmark")) and not peers.seen("denied-proxy", country=True),
                "Candidate validation bypassed the pinned SSH route")
        r.call("restart")
        applied = r.status("vpn")
        require(applied["activeLocationId"] == pending["selectedLocationId"] and not applied["restartRequired"],
                "Restored relay did not allow explicit application of B")
        ssh.routed(r, "vpn", "B", "old")
        r.off()
        r.call("subscriptions", "refresh", sub)
        require(peers.seen("subscription", via="relay", relayed=True) and not peers.seen("subscription", via="direct"),
                "Disconnected refresh bypassed SSH")
        r.call("settings", "set", "ssh.enabled", "false")
        return dict(handoff=change, interrupted=failed["operationId"], refused=refused["operationId"], restored=rollback,
                    authenticated=len(ssh.auth("old")), refusals=len(peers.seen("relay-drop")))
