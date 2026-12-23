#!/usr/bin/env python3
"""Single-use Arch guest actions. Only the coordinator may stage a run or reboot."""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess as sp
import sys
import tarfile
import tempfile
import time
import traceback
import uuid


STAGES = Path("/var/lib/vpn-control-test")
IMAGE = Path("/opt/vpn-control")
BIN = IMAGE / "bin/vpn-control"
LAUNCHER = Path("/usr/local/bin/vpn-control")
ICON = Path("/usr/share/icons/hicolor/256x256/apps/vpn-control.png")
DESKTOP = Path("/usr/share/applications/vpn-control.desktop")
JOBS = Path("/var/lib/vpn-control-install-jobs")


def check(value, reason):
    if not value:
        raise ValueError(reason)


def save(path, value):
    with path.open("x") as stream:
        json.dump(value, stream, sort_keys=True)
        stream.flush()
        os.fsync(stream.fileno())
    sync_parent(path)


def sync_parent(path):
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def private(path):
    info = path.lstat()
    check(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
          and stat.S_IMODE(info.st_mode) == 0o700, "Unsafe Arch evidence directory")


def preserve_harness(evidence, original, root):
    """Collect completed command streams even if the post-install assertion raised."""
    public = {"retained-terminal-observation.json", "install-result.json", "download-accepted.public.json",
              "lost-wait.handle.public.json", "lost-wait-termination.intent.public.json", "download-recovery.public.json"}

    def generation(info):
        return info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size, info.st_ctime_ns, info.st_mtime_ns

    directory = os.open(evidence, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(directory)
        check(os.path.samestat(original, opened) and opened.st_uid == os.getuid()
              and stat.S_IMODE(opened.st_mode) == 0o700, "Arch harness directory replaced")
        for name in sorted(os.listdir(directory)):
            if name not in public and not re.fullmatch(r"cli-[1-9][0-9]*\.(json|stderr|exit)|serve-[0-9]+\.log", name):
                continue
            before = os.stat(name, dir_fd=directory, follow_symlinks=False)
            check(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_uid == os.getuid()
                  and before.st_dev == opened.st_dev and before.st_size < 4 * 1024 ** 2, "Unsafe Arch harness file")
            fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
            with os.fdopen(fd, "rb") as stream:
                check(generation(os.fstat(fd)) == generation(before), "Arch harness file replaced")
                data = stream.read(before.st_size + 1)
                check(len(data) == before.st_size and generation(os.fstat(fd)) == generation(before),
                      "Arch harness file changed")
            with (root / ("public-" + name)).open("xb") as output:
                output.write(data)
        check(generation(evidence.lstat()) == generation(opened), "Arch harness directory changed")
    finally:
        os.close(directory)


def claim(home, run_id, phase):
    parent = home / "acceptance"
    parent.mkdir(mode=0o700, exist_ok=True)
    private(parent)
    run = parent / run_id
    if phase != "after-reboot":
        run.mkdir(mode=0o700)
        sync_parent(run)
    private(run)
    root = run / phase
    root.mkdir(mode=0o700)
    sync_parent(root)
    return root


def birth(pid):
    return int(Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19])


def wait_until(condition, reason, seconds=30):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if condition():
            return
        time.sleep(.15)
    raise RuntimeError(reason)


def require_idle():
    check(not Path("/var/lib/pacman/db.lck").exists() and not list(IMAGE.parent.glob(".vpn-control-arch-*")),
          "Unresolved Arch package transaction")
    if JOBS.exists():
        policy.root_path(JOBS, directory=True)
        for item in JOBS.iterdir():
            if item.name in ("gate-linux", "reservation-linux"):
                continue
            receipt = harness.protected_receipt(policy.uuid4(item.name))
            check(receipt["phase"] in ("SUCCEEDED", "FAILED", "CANCELLED"), "Unresolved protected job")
    for entry in Path("/proc").glob("[0-9]*/comm"):
        try:
            name = entry.read_text().strip()
            args = (entry.parent / "cmdline").read_bytes()
        except FileNotFoundError:
            continue
        check(name not in ("sing-box", "vpn-control", "pacman", "pkexec", "pkttyagent")
              and b"/opt/vpn-control/bin/" not in args, "Live Arch workload")


def package(stage, build):
    return stage / "fixture/packages" / build["label"] / build["assets"][0]["fileName"]


def inspect_tree(bundle, installed):
    """Compare every member, including jlink internal aliases and the runtime."""
    members = {}
    with tarfile.open(bundle, "r:gz") as archive:
        for member in archive:
            parts = Path(member.name).parts
            if parts[:2] == ("vpn-control-arch-update", "app"):
                rel = Path(*parts[2:])
            elif parts == ("vpn-control-arch-update", "sing-box"):
                rel = Path("bin/sing-box")
            else:
                continue
            check(not rel.is_absolute() and ".." not in rel.parts and str(rel) not in members,
                  "Unexpected Arch bundle path")
            path = installed / rel
            info = path.lstat()
            check(info.st_uid == 0 and path.resolve(strict=True).is_relative_to(installed)
                  and (member.issym() or not info.st_mode & 0o022), "Untrusted installed path")
            row = {"inode": info.st_ino, "device": info.st_dev, "mode": info.st_mode}
            if member.isfile():
                check(stat.S_ISREG(info.st_mode) and member.size == info.st_size, "Installed size differs")
                with archive.extractfile(member) as source:
                    row["sha256"] = hashlib.file_digest(source, "sha256").hexdigest()
                check(policy.sha256(path) == row["sha256"], "Installed file differs")
            elif member.issym():
                check(stat.S_ISLNK(info.st_mode) and os.readlink(path) == member.linkname, "Alias differs")
                row["link"] = member.linkname
            else:
                check(member.isdir() and stat.S_ISDIR(info.st_mode), "Installed type differs")
            members[str(rel)] = row
    actual = {"."} | {str(p.relative_to(installed)) for p in installed.rglob("*")}
    check(set(members) == actual and {"bin/sing-box", "bin/vpn-control"} <= actual, "Incomplete Arch tree")
    return members


class Guest:
    def __init__(self, request, phase, root, stage, receipt, work):
        self.request, self.phase, self.root, self.stage = request, phase, root, stage
        self.case = request["caseId"]
        self.work, self.workspace = work, work / "workspace"
        self.scripts = stage / "source/scripts"
        self.base, self.target = receipt["builds"]
        self.environment = dict(os.environ, VPN_CONTROL_STATE_DIR=str(self.workspace))
        self.headless = {k: v for k, v in self.environment.items() if k not in ("DISPLAY", "WAYLAND_DISPLAY")}
        self.harness_root = None
        self.observations = {}
        self.sequence = 0
        self.pending = False

    def log(self, name, value):
        save(self.root / (name + ".json"), value)

    def stream(self, name):
        return (self.root / name).open("xb")

    def run(self, *args, env=None, expected=0, mutates=False, umask=0o077):
        self.sequence += 1
        label = f"cmd-{self.sequence:03}"
        self.log(label + "-intent", {"argv": list(map(str, args)), "timeNs": time.time_ns(),
                                    "monotonicNs": time.monotonic_ns()})
        if mutates:
            self.pending = True
        with self.stream(label + ".out") as out, self.stream(label + ".err") as err:
            child = sp.Popen(args, env=env, stdout=out, stderr=err, stdin=sp.DEVNULL, umask=umask)
            self.log(label + "-child", {"pid": child.pid, "start": birth(child.pid)})
            rc = child.wait(timeout=180)
        self.log(label + "-exit", {"exit": rc, "monotonicNs": time.monotonic_ns()})
        check(rc == expected, f"Unexpected exit in {label}")
        if mutates:
            self.pending = False
        output = self.root / (label + ".out")
        check(output.stat().st_size <= 4 * 1024 ** 2, "Command output too large")
        return output.read_text()

    def spawn(self, label, *args, env=None):
        self.log(label + "-intent", {"argv": list(map(str, args)), "timeNs": time.time_ns()})
        with self.stream(label + ".log") as log:
            child = sp.Popen(args, stdin=sp.DEVNULL, env=env, stdout=log, stderr=sp.STDOUT, start_new_session=True)
        self.log(label + "-handle", {"pid": child.pid, "start": birth(child.pid), "uid": os.getuid()})
        return child

    def cli(self, *args, controller=None, code="OK", binary=LAUNCHER, graphical=False):
        flags = ("--controller-id", controller) if controller else ()
        raw = self.run(binary, "--state-dir", self.workspace, "--json", *flags, *args,
                       expected=0 if code == "OK" else 1, env=self.environment if graphical else self.headless,
                       mutates=args[0] not in ("status", "stats", "logs"))
        reply = json.loads(raw)
        check(reply["final"] is True and reply["code"] == code and reply["ok"] == (code == "OK")
              and (not controller or reply["controllerId"] == controller), "Arch public response differs")
        return reply

    def owner(self, label):
        process = self.spawn(label, LAUNCHER, "--state-dir", self.workspace, "serve", env=self.headless)
        wait_until(lambda: (self.workspace / "activation.port").exists() or process.poll() is not None,
                   "Arch owner not ready")
        check(process.poll() is None, "Arch owner exited")
        return process

    def privacy(self):
        private(self.workspace)
        for name in ("workspace.json", "activation.port"):
            path = self.workspace / name
            info = path.lstat()
            check(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077,
                  "Public workspace state")
            self.run("sudo", "-n", "-u", "nobody", "test", "-r", path, expected=1)
        self.observations["privateState"] = True

    def close(self, controller, process=None):
        check(self.cli("status", controller=controller)["data"]["runtimeRunning"] is False, "Runtime not OFF")
        self.privacy()
        self.cli("quit", controller=controller)
        if process:
            check(process.wait(timeout=30) == 0, "Arch owner exit differs")
        wait_until(lambda: not (self.workspace / "activation.port").exists(), "Arch endpoint remains")
        time.sleep(1)

    def verify(self, label, build):
        tree = inspect_tree(package(self.stage, build), IMAGE)
        check(tree["bin/sing-box"]["sha256"] == self.request["runtimeSha256"], "Runtime differs")
        check(harness.image_identity(IMAGE, build["version"]) ==
              {key: build[key] for key in ("codeFingerprint", "mainJar", "mainJarSha256")}, "Code differs")
        for path in (LAUNCHER, DESKTOP, ICON):
            policy.root_path(path)
            tree[str(path)] = {"sha256": policy.sha256(path), "inode": path.stat().st_ino}
        source = (self.scripts / "arch_install.sh").read_text()
        wrapper = source.split('sudo tee "$launcher_path" >/dev/null <<EOF\n', 1)[1].split("\nEOF\n", 1)[0]
        wrapper = wrapper.replace("$install_dir", str(IMAGE)).replace("\\$", "$") + "\n"
        check(LAUNCHER.read_text() == wrapper and f'Exec="{LAUNCHER}"' in DESKTOP.read_text()
              and "Icon=vpn-control" in DESKTOP.read_text() and policy.sha256(ICON) == tree["lib/vpn-control.png"]["sha256"],
              "Arch integration differs")
        self.run("desktop-file-validate", DESKTOP)
        self.run("pacman", "-Dk")
        caps = self.run("getcap", IMAGE / "bin/sing-box")
        check("cap_net_admin" in caps and "cap_net_raw" in caps and "=ep" in caps, "Arch capabilities missing")
        check(self.run(LAUNCHER, "--version", env=self.headless).strip() == build["version"], "Version differs")
        self.log(label + "-tree", tree)
        return tree

    def install(self):
        check(not any(os.path.lexists(path) for path in (IMAGE, LAUNCHER, DESKTOP, ICON)), "Arch install not fresh")
        repo = self.work / "installer"
        repo.mkdir()
        unpacked = self.work / "unpacked"
        unpacked.mkdir()
        with tarfile.open(package(self.stage, self.base), "r:gz") as archive:
            for member in archive:
                parts = Path(member.name).parts
                check(parts and parts[0] == "vpn-control-arch-update" and ".." not in parts
                      and (member.isdir() or member.isfile() or member.issym()), "Unexpected Arch member")
            # The outer tree is private. Preserve the packaged executable roles inside it.
            previous = os.umask(0o022)
            try:
                archive.extractall(unpacked, filter="data")
            finally:
                os.umask(previous)
        bundle = unpacked / "vpn-control-arch-update"
        check((bundle / "VERSION").read_text().strip() == self.base["version"]
              and policy.sha256(bundle / "install.sh") == policy.sha256(self.scripts / "install_arch_desktop_update.sh")
              and policy.sha256(bundle / "sing-box") == self.request["runtimeSha256"], "Arch base inputs differ")
        for source, relative in (("app", "desktopApp/build/compose/binaries/main/app/vpn-control"),
                                 ("sing-box", "desktopApp/src/main/resources/bin/linux-amd64/sing-box")):
            target = repo / relative
            target.parent.mkdir(parents=True)
            (bundle / source).rename(target)
        (repo / "scripts").mkdir()
        installer = repo / "scripts/arch_install.sh"
        shutil.copyfile(self.scripts / "arch_install.sh", installer)
        require_idle()
        self.run("bash", installer, "--skip-deps", "--skip-build", "--no-start", mutates=True, umask=0o022)
        self.observations["installedBase"] = True

    def start_fixture(self):
        # The TLS key and workspace are guest-private, outside the evidence export.
        tls = self.work / "tls"
        tls.mkdir()
        cert, private_key, store = tls / "fixture.crt", tls / "key.pem", tls / "trust.jks"
        self.run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                 "-subj", "/CN=github.com", "-addext", "subjectAltName=DNS:github.com",
                 "-keyout", private_key, "-out", cert)
        self.run("keytool", "-importcert", "-noprompt", "-alias", "arch-fixture", "-file", cert,
                 "-keystore", store, "-storetype", "PKCS12", "-storepass", "fixtureonly")
        original = self.stage / "fixture/fixture-receipt.json"
        shutil.copyfile(original, tls / original.name)
        (tls / "packages").symlink_to(self.stage / "fixture/packages", target_is_directory=True)
        ready = tls / "ready.json"
        server = self.spawn("fixture", sys.executable, "-B", self.scripts / "prepare_desktop_update_fixture.py",
                            "serve", "--directory", tls, "--certificate", cert, "--private-key", private_key,
                            "--ready-file", ready, "--confirm-owned-disposable-guest", "--linux-update-wait-loss")
        wait_until(lambda: ready.exists() or server.poll() is not None, "Arch update fixture unavailable")
        state = policy.read_json(ready)
        port = state["port"]
        check(server.poll() is None and state["serverPid"] == server.pid and type(port) is int and 1024 <= port <= 65535
              and state["serverProcessStartIdentity"] == f"linux:{self.request['bootId']}:{birth(server.pid)}"
              and state["fixtureReceiptSha256"] == policy.sha256(original)
              and state["manifest"] == policy.read_json(original)["manifest"], "Arch fixture generation differs")
        self.log("fixture-ready", dict(state, trustSha256=policy.sha256(store)))
        options = (f"-Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort={port} "
                   f"-Dhttp.proxyHost=127.0.0.1 -Dhttp.proxyPort={port} "
                   f"-Djavax.net.ssl.trustStore={store} -Djavax.net.ssl.trustStorePassword=fixtureonly")
        return server, options

    def seed(self, ok, workspace):
        self.workspace = workspace
        self.harness_root = workspace.parent.lstat()
        self.log("harness-workspace", {"path": str(workspace)})
        ok("settings", "set", "validation.batch-size", "9")
        ok("settings", "set", "language", "de")
        sub = ok("subscriptions", "add", "--name", "Arch discovery",
                 "--source", "https://example.test/arch-discovery.txt")["data"]["id"]
        self.selection = ok("source", "show")["data"]
        check(self.selection == {"mode": "subscription", "subscriptionId": sub}
              and ok("status")["data"]["runtimeRunning"] is False, "Arch pre-install state differs")
        self.log("selection", self.selection)
        self.privacy()

    def ready(self, ok, workspace):
        asset, = self.target["assets"]
        check(workspace == self.workspace and ok("updates", "status")["data"]["phase"] == "ready",
              "Ready workspace differs")
        matches = []
        modes = {}
        for file in workspace.rglob("*"):
            info = file.lstat()
            modes[str(file.relative_to(workspace))] = [info.st_uid, info.st_mode, info.st_size]
            if stat.S_ISREG(info.st_mode) and info.st_size == asset["sizeBytes"]:
                if policy.sha256(file) == asset["sha256"]:
                    matches.append(file)
        self.log("ready-modes", modes)
        check(len(matches) == 1 and not matches[0].stat().st_mode & 0o077, "Verified ready package differs")
        for permission in ("-r", "-w"):
            self.run("sudo", "-n", "-u", "nobody", "test", permission, matches[0], expected=1)
        self.log("ready", {"bytes": asset["sizeBytes"], "digest": asset["sha256"]})
        self.observations["ready"] = True

    def invoke_harness(self, options, rollback):
        asset, = self.target["assets"]
        with (self.root / "harness.stdout").open("x") as out, (self.root / "harness.stderr").open("x") as err:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                os.environ["JAVA_TOOL_OPTIONS"] = options
                try:
                    harness.run(BIN, self.target["version"], True, same_source_recovery=True,
                                arch_source_fixture=self.stage / "fixture", retained_fixture_auth=True,
                                download_wait_client_loss=not rollback, download_target_bytes=asset["sizeBytes"],
                                download_target_sha256=asset["sha256"], before_check=self.seed, before_install=self.ready)
                except RuntimeError:
                    traceback.print_exc()
                    if not rollback:
                        raise
                else:
                    check(not rollback, "Arch rollback unexpectedly succeeded")
                finally:
                    del os.environ["JAVA_TOOL_OPTIONS"]

    def update(self, previous):
        rollback = self.case == "I15"
        check(self.run("passwd", "-S", "vpnfixture").split()[1] == "L", "Arch account not locked")
        server, options = self.start_fixture()
        attrs = self.run("lsattr", "-d", ICON)
        check("i" not in attrs.split()[0], "Unexpected Arch immutable icon")
        trace = moves.MoveTrace()
        self.pending = True
        try:
            if rollback:
                self.run("sudo", "-n", "/usr/bin/chattr", "+i", ICON)
                check("i" in self.run("lsattr", "-d", ICON).split()[0], "Arch fault injection failed")
            self.invoke_harness(options, rollback)
        finally:
            observed = trace.close()
            self.log("trace", observed)
            if self.harness_root is not None:
                evidence = moves._evidence_path((self.root / "harness.stdout").read_text())
                check(self.workspace == evidence / "workspace", "Unexpected Arch harness directory")
                preserve_harness(evidence, self.harness_root, self.root)
        check(self.harness_root is not None, "Missing Arch harness workspace")
        accepted = moves._accepted(evidence)
        terminal = policy.read_json(evidence / "retained-terminal-observation.json")
        job, operation = harness.terminal_install_handoff({"childExit": terminal["exit"], "envelope": accepted})
        receipt = harness.protected_receipt(job)
        self.log("protected", receipt)
        check(receipt["phase"] in ("FAILED", "SUCCEEDED", "CANCELLED"), "Arch installer pending")
        self.pending = False
        if rollback:
            self.run("sudo", "-n", "/usr/bin/chattr", "-i", ICON, mutates=True)
            check(self.run("lsattr", "-d", ICON) == attrs, "Arch icon flags not restored")
        check(not (evidence / "private-fixture-auth").exists() and terminal["credentialWritten"] is True
              and self.run("passwd", "-S", "vpnfixture").split()[1] == "L", "Arch authorization unproven")
        self.run("sudo", "-n", "find", JOBS / job, "-printf", "%M %u:%g %s %i %p\\n")
        self.run("sudo", "-n", "-u", "nobody", "test", "-w", JOBS / job / "status.json", expected=1)
        check(server.poll() is None, "Arch fixture exited before receipt")
        server.terminate()
        server.wait(timeout=15)
        if rollback:
            check(moves._protected(job) == receipt and moves.classify_move_trace(observed)["inodeTraceMatched"],
                  "Arch rollback trace or protected result differs")
            recovery = moves._recover_owner(evidence, accepted, receipt)
            self.log("recovery", recovery)
            check(previous == self.verify("restored", self.base), "Arch original tree not restored")
            self.observations.update(restoredBase=True, inodeTrace=True, attributes=True)
            owner = self.owner("restored-owner")
        else:
            result = policy.read_json(evidence / "install-result.json")
            recovery = result["replacementRecoveryObservation"]
            harness.verify_recovered_install(accepted, receipt, recovery)
            loss = result["downloadWaitClientLoss"]
            check(all(loss[name] is True for name in ("singleDownloadOperation", "ownerUnaffected",
                      "socketConnectedBeforeLoss", "targetBytesVerified", "runtimeStayedOff")),
                  "Arch original download not recovered")
            target = self.verify("installed", self.target)
            check(target["."]["inode"] != previous["."]["inode"]
                  and all(target[str(p)] == previous[str(p)] for p in (LAUNCHER, DESKTOP)),
                  "Arch replacement identity differs")
            self.observations.update(installedTarget=True, waiterLoss=True, singleDownload=True)
            owner = None
        # Rollback explicitly starts a fresh owner. A successful update must
        # keep the owner that recovered the original install through quit.
        expected = None if rollback else recovery["controllerId"]
        current = self.cli("status", controller=expected)["controllerId"]
        check(self.cli("source", "show", controller=current)["data"] == self.selection
              and self.cli("settings", "show", "validation.batch-size", controller=current)["data"]["validation.batch-size"] == 9
              and self.cli("settings", "show", "language", controller=current)["data"]["language"] == "de",
              "Arch saved state changed")
        self.close(current, owner)
        self.observations.update(controllerId=recovery["controllerId"], originControllerId=accepted["controllerId"],
                                 jobId=job, operationId=operation, authorized=True, recovered=True, savedState=True)


def execute(guest):
    case = guest.case
    if guest.phase != "after-reboot":
        require_idle()
    else:
        # SSH availability does not imply that LightDM has started i3.
        gui.until(lambda: gui.processes("i3bar"), "Missing postboot i3bar")
        # The fresh boot can activate polkit on the first policy query.
        guest.run("pkaction")
    guest.run("sudo", "-n", "true")
    guest.run("sudo", "-n", "-u", "nobody", "true")
    guest.run("pacman", "-Q", *policy.PACKAGES)
    guest.run("systemctl", "is-active", "polkit")
    guest.run("i3-msg", "-t", "get_outputs")
    check(stat.S_ISCHR(Path("/dev/net/tun").stat().st_mode) and "wheel" in guest.run("id", "-Gn").split(),
          "Tun device or terminal authorization unavailable")
    for command in ("pkexec", "pkttyagent", "getcap", "setcap", "keytool", "magick", "xdotool", "chattr"):
        check(shutil.which(command), "Arch prerequisite unavailable: " + command)
    if case == "I13":
        guest.install()
    build = guest.target if case in ("O07", "O13") else guest.base
    before = guest.verify("before", build)
    if case in ("I14", "I15"):
        guest.update(before)
    if case == "O13":
        gui.autostart(guest)
    elif case != "I14":
        gui.exercise(guest, lifecycle=case == "O07")
    if case != "I14":
        check(before == guest.verify("after", build), "Installed Arch tree changed")
    require_idle()
    guest.observations.update(tree=True, quiet=True)


def main():
    global harness, moves, gui, policy
    import pwd
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--phase", required=True, choices=("run", "before-reboot", "after-reboot"))
    args = parser.parse_args()
    os.umask(0o077)
    check(str(uuid.UUID(args.run_id, version=4)) == args.run_id, "Arch run ID differs")
    stage = STAGES / args.run_id
    source = stage / "source"
    scripts = source / "scripts"
    here = scripts / "integration"
    check(Path(__file__).resolve() == here / "linux_acceptance_arch.py" and sys.flags.isolated
          and sys.dont_write_bytecode, "Arch entrypoint requires sealed staging and python3 -IB")
    for path in (here, scripts, source / "agent_tools", source, stage, *stage.parents):
        info = path.lstat()
        check(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022, "Arch stage unsafe")
    module = source / "agent_tools/linux_acceptance_arch.py"
    info = module.lstat()
    check(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022, "Arch module unsafe")
    sys.path[:0] = [str(source / "agent_tools"), str(scripts), str(here)]
    import linux_acceptance_arch as policy
    request, receipt = policy.verify_stage(stage, args.phase)
    import linux_acceptance_common as common
    import linux_deb_arch_rollback as moves
    import test_linux_public_install as harness
    import linux_acceptance_arch_gui as gui
    user = pwd.getpwuid(os.getuid())
    home = Path(user.pw_dir)
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    check(os.getuid() == os.geteuid() != 0 and user.pw_name == "vpnfixture" and home == Path.home()
          and os.uname().machine == "x86_64" and "ID=arch" in Path("/etc/os-release").read_text().splitlines()
          and sp.check_output(["/usr/bin/systemd-detect-virt", "--vm"], text=True).strip() == "kvm"
          and (boot != request["bootId"]) == (args.phase == "after-reboot"), "Arch guest identity differs")
    os.environ.clear()
    os.environ.update(HOME=str(home), USER=user.pw_name, LOGNAME=user.pw_name, LC_ALL="C.UTF-8",
                      PATH="/usr/local/bin:/usr/bin:/bin", XDG_RUNTIME_DIR=f"/run/user/{user.pw_uid}",
                      DBUS_SESSION_BUS_ADDRESS=f"unix:path=/run/user/{user.pw_uid}/bus",
                      XDG_CURRENT_DESKTOP="i3", DESKTOP_SESSION="i3", DISPLAY=":0", XAUTHORITY=str(home / ".Xauthority"))
    tempfile.tempdir = "/tmp"
    if args.phase == "after-reboot":
        previous = home / "acceptance" / args.run_id / "before-reboot"
        private(previous)
        prior = policy.validate_result(policy.read_json(previous / "result.json"), request, "before-reboot")
        check(prior["status"] == "reboot_required" and prior["evidenceSha256"] == common.evidence_digest(previous),
              "Arch preboot proof missing")
    root = claim(home, args.run_id, args.phase)
    save(root / "intent.json", dict(request, phase=args.phase, observedBootId=boot, pid=os.getpid(),
                                    startTicks=birth(os.getpid()), stageSha256=policy.sha256(stage / "stage-manifest.json")))
    work = home / (".vpn-arch-" + args.run_id)
    if args.phase != "after-reboot":
        work.mkdir(mode=0o700)
    private(work)
    guest = Guest(request, args.phase, root, stage, receipt, work)
    try:
        execute(guest)
        status = "reboot_required" if args.phase == "before-reboot" else "passed"
        policy.validate_result(dict(request, phase=args.phase, observedBootId=boot, status=status,
                                    observations=guest.observations, evidenceSha256=common.evidence_digest(root)),
                               request, args.phase)
    except Exception:
        (root / "failure.log").write_text(traceback.format_exc())
        common.write_result(root, request, args.phase, "unknown" if guest.pending else "failed", {})
        raise
    common.write_result(root, request, args.phase, status, guest.observations)


if __name__ == "__main__":
    main()
