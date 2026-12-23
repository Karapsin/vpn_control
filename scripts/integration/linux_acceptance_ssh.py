"""C19 and C20. Synthetic SSH import and routing over an isolated guest veth."""

from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import subprocess as sp
import sys
import time
import zipfile

from linux_acceptance_desktop_session import need, sha, ticks
from linux_acceptance_tray import census, grant, seat_environment, until
from linux_acceptance_traffic import HOST, PORT, URL, proxy

ADDRESS = "192.0.2.2"
SSH = "vpn-control-home-ssh"
EGRESS = "vpn-control-home-egress"


def text(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def topology(config, custom):
    out = {o["tag"]: o for o in config["outbounds"]}
    need(out[SSH]["type"] == "ssh" and out[SSH]["server"] == ADDRESS and out[SSH]["server_port"] == 28722,
         "SSH endpoint differs")
    need(out[EGRESS]["detour"] == SSH and out[EGRESS]["udp_over_tcp"] == dict(enabled=True, version=2)
         and out["ordinary" if custom else "proxy"]["detour"] == EGRESS, "SSH relay differs")
    management, = [i for i in config["inbounds"] if i.get("tag") in ("vpn-control-management", "active-verify-in")]
    need(management["listen"] == "127.0.0.1", "Public management listener")
    if custom:
        rule, = config["route"]["rule_set"]
        need(rule["download_detour"] == EGRESS and out["special"]["detour"] == SSH, "Rule detour differs")
    return {k: v.get("detour") for k, v in out.items()}


def custom_profile(mode):
    inbound = (dict(type="mixed", tag="mixed-in", listen="127.0.0.1", listen_port=28189)
               if mode == "proxy" else dict(type="tun", tag="remote-tun", interface_name="rulepeer",
                                             address=["172.23.1.1/30"], auto_route=True, strict_route=True,
                                             stack="system"))
    route = dict(auto_detect_interface=True, final="ordinary",
                 rules=[dict(rule_set=["owned"], action="route", outbound="special")],
                 rule_set=[dict(type="remote", tag="owned", format="source", url=f"http://{HOST}:28446/rules/{mode}")])
    config = dict(log=dict(level="info"), inbounds=[inbound], route=route,
                  outbounds=[dict(type="socks", tag="ordinary", server="127.0.0.1", server_port=28081, version="5"),
                             dict(type="direct", tag="special")])
    return dict(type="custom", remarks="Rules-" + mode, custom_config_json=text(config))


def reject_exposure(data, keys):
    need(b"BEGIN OPENSSH PRIVATE KEY" not in data and
         all(line not in data for key in keys for line in key.splitlines()[1:-1] if len(line) >= 32),
         "Private key exposure")


class Peer:
    def __init__(self, session):
        self.s = s = session
        self.ns = "vc-" + s.request["correlationId"][:8]
        self.src, self.dst = self.ns + "s", self.ns + "d"
        self.root = d = s.scratch / "ssh"
        d.mkdir(mode=0o700)
        self.script = Path(__file__).with_name("linux_acceptance_ssh_peer.py")
        self.jobs = []
        self.key = "profile"
        self.keys = ("profile", "host", "wrong", "replacement")
        need(not census() and s.util("systemd-detect-virt", "--vm").strip() == b"kvm", "Expected idle guest")
        need(not s.util("ip", "-o", "link", "show", "type", "tun")
             and not s.util("ip", "-o", "route", "show", "192.0.2.0/30")
             and not (Path("/run/netns") / self.ns).exists(), "Existing fixture")
        for name in self.keys:
            s.util("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "linux-parity", "-f", d / name)
        self.authorize("profile")
        s.util("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", 5,
               "-keyout", d / "traffic.key", "-out", d / "traffic.crt", "-subj", "/CN=traffic.test", "-addext",
               f"subjectAltName=IP:{HOST},DNS:traffic.test,DNS:localhost,IP:127.0.0.1")
        store = d / "trust.p12"
        s.util("keytool", "-importcert", "-noprompt", "-alias", "traffic", "-file", d / "traffic.crt",
               "-keystore", store, "-storetype", "PKCS12", "-storepass", "fixtureonly")
        s.owner_env["JAVA_TOOL_OPTIONS"] = (f"-Djavax.net.ssl.trustStore={store} "
                                           "-Djavax.net.ssl.trustStorePassword=fixtureonly")
        jar, = Path("/opt/vpn-control/lib/app").glob("desktopApp-*.jar")
        with zipfile.ZipFile(jar) as archive:
            runtime = archive.read("bin/linux-amd64/sing-box")
        need(sha(runtime) == s.request["runtimeSha256"], "Unexpected SSH peer runtime")
        (d / "relay").write_bytes(runtime)
        (d / "relay").chmod(0o700)
        config = dict(log=dict(level="info"), inbounds=[dict(type="socks", listen="127.0.0.1", listen_port=28888)],
                      outbounds=[dict(type="direct", tag="direct")],
                      dns=dict(servers=[dict(type="hosts", tag="private", predefined={"traffic.test": HOST})]),
                      route=dict(default_domain_resolver="private", final="direct"))
        (d / "relay.json").write_text(text(config))

    def authorize(self, name):
        self.key = name
        public = self.root / (name + ".pub")
        pending = self.root / "authorized.new"
        with pending.open("xb") as f:
            f.write(public.read_bytes())
        pending.replace(self.root / "authorized")
        self.fingerprint = self.s.util("ssh-keygen", "-lf", public).split()[1]

    def ip(self, *args):
        return self.s.util("sudo", "-n", "ip", *args)

    def listening(self, port):
        return bool(self.ip("netns", "exec", self.ns, "ss", "-H", "-lnt", "sport", "=", f":{port}").strip())

    def start(self):
        self.ip("netns", "add", self.ns)
        self.inode = (Path("/run/netns") / self.ns).stat().st_ino
        self.ip("link", "add", self.src, "type", "veth", "peer", "name", self.dst, "netns", self.ns)
        self.ip("addr", "add", "192.0.2.1/30", "dev", self.src)
        self.ip("link", "set", self.src, "up")
        self.ip("-n", self.ns, "addr", "add", ADDRESS + "/30", "dev", self.dst)
        for link in ("lo", self.dst):
            self.ip("-n", self.ns, "link", "set", link, "up")
        self.ip("-n", self.ns, "addr", "add", HOST + "/32", "dev", "lo")
        need(not self.ip("-n", self.ns, "route", "show", "default"), "External peer route")
        for action in ("server", "endpoints", "relay"):
            user = [] if action == "server" else ["runuser", "-u", "vpnfixture", "--"]
            job = self.s.start(["sudo", "-n", "ip", "netns", "exec", self.ns, *user,
                                "/usr/bin/python3", "-IB", self.script, action, self.root, self.ns])
            self.jobs.append(job)
        until(lambda: (self.root / "ready.json").exists() and self.listening(28722) and self.listening(28888),
              "SSH peer unavailable")
        self.guard()

    def guard(self):
        need(all(job.poll() is None for job in self.jobs)
             and (Path("/run/netns") / self.ns).stat().st_ino == self.inode, "Peer replaced")

    def relay(self, index, up):
        self.guard()
        path = self.root / (("up" if up else "down") + str(index))
        self.s.event("relay", dict(index=index, up=up))
        path.touch(exist_ok=False)
        if not up:
            until((self.root / f"stopped{index}").exists, "Relay stop")
        until(lambda: self.listening(28888) == up, "Relay state")
        self.guard()

    def close(self):
        self.guard()
        for marker in ("finish", "stop"):
            (self.root / marker).touch(exist_ok=False)
        for job in self.jobs:
            need(self.s.finish(job, 20)[0] == 0, "Namespace child exit")
        need((Path("/run/netns") / self.ns).stat().st_ino == self.inode
             and not self.ip("netns", "pids", self.ns).strip(), "Namespace busy or changed")
        self.ip("netns", "del", self.ns)
        until(lambda: not Path("/sys/class/net", self.src).exists(), "Veth remains")
        for name in ("direct.jsonl", "traffic.jsonl"):
            log = self.root / name
            if log.exists():
                self.s.put(name, log.read_bytes())

    def logs(self, direct):
        log = self.root / ("direct.jsonl" if direct else "traffic.jsonl")
        return list(map(json.loads, log.read_bytes().splitlines())) if log.exists() else []

    def probe(self, mode, direct=False, rule=False, fail=False):
        self.guard()
        s = self.s
        path = "/traffic/" + secrets.token_hex(14)
        host, port = ("traffic.test" if direct and not rule else HOST), (28445 if rule else PORT)
        args = ["curl", "--disable", "--silent", "--show-error", "--fail", "--max-time", 6,
                "--cacert", self.root / "traffic.crt"]
        if mode == "proxy":
            args += ["--noproxy", "", "--proxy", f"socks5h://127.0.0.1:{proxy(s.work)}"]
        else:
            need(s.util("ip", "-o", "link", "show", "type", "tun").strip(), "Missing VPN tunnel")
            args += ["--noproxy", "*", "--resolve", f"{host}:{port}:{HOST}"]
        rc, body, _ = s.finish(s.start([*args, f"https://{host}:{port}{path}"]), 12)
        hits = [row for via in (False, True) for row in self.logs(via) if row.get("path") == path]
        if fail:
            need(rc and not hits and not body, "Traffic bypassed failed SSH path")
        else:
            via = "SSH" if direct else "A"
            need(rc == 0 and body == f"vpn-control-{via} {path}\n".encode() and len(hits) == 1
                 and hits[0]["via"] == via and hits[0]["port"] == port, "Wrong SSH route")

    def connect(self, mode, custom=False):
        s = self.s
        log = self.jobs[0].folder / "stderr"
        prior = log.stat().st_size
        s.call("on", code="OK")
        data = s.data("status")
        need(data["runtimeRunning"] and data["activeMode"] == ("proxy-only" if mode == "proxy" else mode),
             "SSH runtime mode")
        s.record_runtime()
        config, = (s.work / "runtime").glob("candidate-*/config.json")
        s.event("topology", topology(json.loads(config.read_bytes()), custom))
        self.probe(mode)
        need(any(b"Accepted publickey for vpnfixture" in line and self.fingerprint in line
                 for line in log.read_bytes()[prior:].splitlines()), "Unexpected SSH authentication key")

    def off(self):
        self.s.call("off", code="OK")
        need(not self.s.data("status")["runtimeRunning"], "Runtime remained active")


def key_from_stdin(s, key):
    # The desktop transcript normally retains stdin. Give this one process a
    # descriptor for a private fixture key, recording only its operation identity.
    s.guard()
    folder = s.root / f"op-{s.counter:04d}"
    s.counter += 1
    folder.mkdir()
    args = [s.exe, "--state-dir", s.work, "--json", "--controller-id", s.ep["controllerId"],
            "ssh", "key", "import", "--input", "-"]
    s.event("secret-stdin", dict(args=list(map(str, args)), dir=folder.name))
    with key.open("rb") as src, (folder / "stdout").open("xb") as out, (folder / "stderr").open("xb") as err:
        child = sp.Popen(args, stdin=src, stdout=out, stderr=err, start_new_session=True)
    child.folder = folder
    s.active[child.pid] = child
    s.event("started", dict(dir=folder.name, pid=child.pid, ticks=ticks(child.pid)))
    s.read(child, code="OK")


def configure(peer, key):
    pin = " ".join((peer.root / (key + ".pub")).read_text().split()[:2])
    values = {"ssh.enabled": True, "ssh.host": ADDRESS, "ssh.user": "vpnfixture", "ssh.port": 28722,
              "ssh.host-keys": [pin], "ssh.relay-port": 28888}
    result = peer.s.data("settings", "apply", "--input", "-", inp=text(values))
    need(all(result[k] == v for k, v in values.items()), "SSH settings mismatch")


def open_route(s):
    s.click(786, 118)
    s.expect("SSH Routing", "ssh-menu", (544, 122, 167, 35))
    s.click(594, 143)
    s.expect("SSH Routing", "ssh-detail", (239, 89, 210, 42))


def port_field(s, value):
    screen = s.observe("ssh-port")
    digits = s._ocr(screen, screen.with_suffix(".ocr.png"), (256, 366, 360, 30), "300%")
    need(digits == str(value), "SSH port field differs")


def edit_port(s, current, replacement, revision):
    port_field(s, current)
    s.click(310, 379)
    # Ctrl+A can miss selection, appending the new port to the old one.
    s.act("key", "End")
    s.act("key", "--delay", "60", *("BackSpace" for _ in str(current)))
    s.act("type", "--delay", "20", str(replacement))
    s.click(310, 306)  # Move the caret to the host before reading the entire port.
    port_field(s, replacement)
    need(s.rev() == revision, "SSH draft revision changed")


def gui_import(peer):
    s = peer.s
    s.xenv = seat_environment(s)
    s.shot = 0
    s.attach()
    s.observe("vpn-capabilities")
    original = s.data("settings", "show")
    revision = s.rev()
    for name in ("malformed", "replacement"):
        open_route(s)
        if name == "replacement":
            edit_port(s, 28722, 28723, revision)
        s.scroll(475, 469)
        s.expect("Import Private Key", "ssh-key", (338, 472, 217, 36))
        s.click(443, 491)
        s.wait_picker()
        s.observe("picker-" + name)
        dialog = s.x("xdotool", "search", "--onlyvisible", "--all", "--pid", s.frontend.pid,
                     "--name", "^Import Private Key$")
        need(dialog.isdigit(), "Unexpected key picker owner")
        need(s.x("xdotool", "getactivewindow") == dialog, "Lost key picker focus")
        s.act("key", "ctrl+l")
        s.type_value(str(peer.root / name))
        s.act("key", "Return")
        time.sleep(.8)
        s.observe("result-" + name)
        s.scroll(476, 467)
        if name == "malformed":
            s.expect("Retry", "failed-import", (377, 471, 131, 40))
            need(s.rev() == revision and s.data("ssh", "key", "status")["present"],
                 "Failed replacement lost the original")
            # Retry retains the failed request. Close that edit before selecting a different file.
            s.click(536, 594)
            s.observe("dismiss-malformed")
        else:
            s.expect("Import Private Key", "import-settled", (338, 472, 217, 36))
            s.expect("protected app storage", "stored", (237, 519, 411, 36))
    s.wait_change(revision)
    # A successful credential import must not rebase an open configuration draft.
    revision = s.rev()
    s.click(611, 594)
    s.act("mousemove", s.left + 475 - 49, s.top + 469 - 70, "click", "--repeat", "9", "--delay", "55", 4)
    s.expect("CONFLICT", "ssh-stale-save")
    s.expect("28723", "ssh-stale-draft")
    need(s.rev() == revision and s.data("settings", "show") == original, "stale SSH save changed settings")
    s.click(536, 594)
    s.expect("SSH Routing private key imported", "home-after-import", (77, 258, 570, 39))
    need(s.data("ssh", "key", "status")["present"], "GUI import lost key")
    open_route(s)
    port_field(s, 28722)
    s.click(536, 594)
    peer.connect("vpn")
    s.observe("vpn-connected")
    peer.off()


def imports(peer):
    s = peer.s
    name = peer.root / "Ключ SSH для теста"
    name.write_bytes((peer.root / "profile").read_bytes())
    s.call("ssh", "key", "import", "--input", name, code="OK")
    malformed = "malformed-synthetic-key"
    (peer.root / "malformed").write_text(malformed)
    s.call("ssh", "key", "import", "--input", "-", inp=malformed, rc=1, code="INVALID_ARGUMENT")
    need(s.data("ssh", "key", "status")["present"], "Malformed key replaced the original")
    configure(peer, "wrong")
    log = peer.jobs[0].folder / "stderr"
    old = log.stat().st_size
    # The local listener can be started before its first SSH handshake.
    s.call("on", code="OK")
    peer.probe("proxy", fail=True)
    peer.off()
    rejection = log.read_bytes()[old:]
    need(rejection and b"Accepted publickey" not in rejection and not peer.logs(False), "Pin mismatch bypass")
    configure(peer, "host")
    peer.connect("proxy")
    peer.off()
    peer.authorize("replacement")
    s.call("settings", "set", "mode", "vpn")
    gui_import(peer)
    s.call("logs", "--limit", "200")
    s.call("diagnostics", "export", "--output", s.root / "diagnostic.txt")


def gui_route(s):
    original = s.data("settings", "show")
    need(original["ssh.port"] == 28722, "SSH route fixture")
    s.call("settings", "set", "ssh.port", "28723")
    revision = s.rev()
    s.xenv = seat_environment(s)
    s.shot = 0
    s.attach()
    open_route(s)
    edit_port(s, 28723, 28722, revision)
    s.click(611, 594)
    s.observe("ssh-after-save")
    s.wait_change(revision)
    need(s.data("settings", "show") == original, "GUI SSH port or other routing settings")
    s.cold()
    need(s.data("settings", "show") == original and s.data("ssh", "key", "status")["present"],
         "cold SSH settings or private key")


def routes(peer):
    s = peer.s
    configure(peer, "host")
    gui_route(s)
    s.call("routing", "set", "ignore-rules", "false")
    s.call("routing", "set", "direct-domains", '["test"]')
    source = s.data("subscriptions", "add", "--source", f"https://{HOST}:28444/sub", "--name", "SSH-controlled")
    s.call("source", "set", "current-locations")
    s.call("locations", "select", "Endpoint")
    for index, mode in enumerate(("proxy", "vpn")):
        if index:
            s.call("settings", "set", "mode", "vpn")
        peer.connect(mode)
        peer.probe(mode, direct=True)
        offset = len(peer.logs(True))
        refresh = s.data("subscriptions", "refresh", source["id"])
        item, = refresh["sources"]
        need(item["id"] == source["id"] and item["ok"] and item["locationCount"] == 1
             and any(r["path"] == "/sub" and r["port"] == 28444 and r["tls"]
                     for r in peer.logs(True)[offset:]), "Subscription escaped SSH")
        peer.relay(index, up=False)
        for direct in (False, True):
            peer.probe(mode, direct=direct, fail=True)
        peer.relay(index, up=True)
        for direct in (False, True):
            peer.probe(mode, direct=direct)
        peer.off()
    for mode in ("proxy", "vpn"):
        s.call("settings", "set", "mode", "proxy-only" if mode == "proxy" else mode)
        profile = custom_profile(mode)
        s.call("locations", "add", "--input", "-", inp=text(profile))
        s.call("locations", "select", profile["remarks"])
        offset = len(peer.logs(True))
        peer.connect(mode, custom=True)
        peer.probe(mode, direct=True, rule=True)
        need(any(r["path"] == "/rules/" + mode and r["port"] == 28446 for r in peer.logs(True)[offset:]),
             "Missing remote rule download")
        peer.off()


def exercise(session):
    s = session
    case = s.request["caseId"]
    need(case in ("C19", "C20") and s.request["route"] in ("direct", "mcp"), "Unexpected SSH case")
    peer = Peer(s)
    peer.start()
    s.boot()
    need(not s.data("status")["runtimeRunning"] and not s.data("ssh", "key", "status")["present"],
         "Unexpected SSH state")
    key_from_stdin(s, peer.root / "profile")
    need(s.data("ssh", "key", "status")["present"], "Key import failed")
    s.call("source", "set", "current-locations")
    s.call("locations", "add", "--input", "-", inp="socks://127.0.0.1:28081#Endpoint\n")
    s.call("locations", "select", "Endpoint")
    s.call("routing", "set", "ignore-rules", "true")
    s.call("settings", "set", "mode", "proxy-only")
    s.call("settings", "set", "validation.test-url", URL)
    grant(s)
    if case == "C19":
        imports(peer)
    else:
        routes(peer)
    s.close()
    peer.close()
    need(not census() and not s.util("ip", "-o", "link", "show", "type", "tun"), "Runtime remains")
    grant(s, remove=True)
    keys = [(peer.root / name).read_bytes() for name in peer.keys]
    for path in [*s.root.rglob("*"), *s.work.glob("runtime/*.log")]:
        if path.is_file():
            reject_exposure(path.read_bytes(), keys)
