#!/usr/bin/env python3
"""One-shot native acceptance on a sealed disposable Fedora 44 x86-64 guest.

Prerequisites beyond the RPM dependencies are java-25-openjdk-devel, polkit,
rpm-build, xorg-x11-server-Xvfb, xorg-x11-xauth, xdotool, xprop, xdpyinfo,
openbox, mate-polkit, ImageMagick, openssl, curl, libcap and util-linux.
Use the Fedora 44 cloud image with sudo, Python 3, iproute, curl, shadow-utils,
dnf and /dev/net/tun. I08 observes NETLINK_CONNECTOR process events. Keep
SELinux enabled. Use the locked vpnfixture account (tested UID/GID 1000,
wheel, sudo -n, user D-Bus) and the stock nobody account. The driver supplies
its own Xvfb, Openbox and temporary authentication agent. I07–I11 use the
driver's retained PTY. I10 requires a separate observer to reconnect.

I05 requires an absent application and dnf access to its dependencies. For
I06–I12 and O17 install the exact base RPM before entry. Require an idle
package manager, no live application or installer, no unresolved protected
jobs and free ports 28081–28083 and 28443–28444. Run with python3 -IB
under the disposable account, never as root.
"""
from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import pwd
import stat
import subprocess as sp
import sys
import time
import traceback
import uuid
import zipfile


LAUNCH = Path("/opt/vpn-control/bin/vpn-control")
JOBS = Path("/var/lib/vpn-control-install-jobs")


def need(value, message):
    if not value:
        raise ValueError(message)


def proc(pid):
    path = Path("/proc") / str(pid)
    fields = (path / "stat").read_text().rsplit(")", 1)[1].split()
    return dict(pid=pid, ticks=int(fields[19]), uid=path.stat().st_uid,
                ppid=int(fields[1]), state=fields[0])


def wait_for(predicate, message, seconds=30):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = predicate()
        if result:
            return result
        time.sleep(.1)
    raise TimeoutError(message)


def private(path):
    info = path.lstat()
    need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
         and not info.st_mode & 0o077 and path.resolve(strict=True) == path, "Expected private guest directory")


def claim(run_id):
    home = Path.home()
    for folder in (home / "acceptance", home / "acceptance" / run_id):
        folder.mkdir(mode=0o700, exist_ok=True)
        private(folder)
    root = folder / "run"
    root.mkdir(mode=0o700)
    return root


class Guest:
    def __init__(self, root, stage, request, receipt):
        self.root = root
        self.stage = stage
        self.request = request
        self.case = request["caseId"]
        self.receipt = receipt
        self.workspace = root / "workspace"
        self.traffic = root / "traffic"
        self.env = dict(os.environ)
        self.seq = 0
        self.uncertain = False
        self.observations = {}

    def event(self, kind, **values):
        self.seq += 1
        fixture.save(self.root / f"{self.seq:04d}-{kind}.json",
                     dict(values, time_ns=time.time_ns(), monotonic_ns=time.monotonic_ns()))

    def spawn(self, role, args, env=None, **kwargs):
        self.event("intent", role=role, argv=list(map(str, args)))
        stem = f"{self.seq:04d}-{role}"
        out, err = self.root / (stem + ".out"), self.root / (stem + ".err")
        with out.open("xb") as output, err.open("xb") as errors:
            child = sp.Popen(args, env=env, stdin=sp.DEVNULL, stdout=output, stderr=errors, **kwargs)
        self.event("started", role=role, process=proc(child.pid), stdout=out.name, stderr=err.name)
        return child, out, err

    def run(self, role, args, env=None, seconds=90, ok=(0,)):
        child, out, err = self.spawn(role, args, env)
        code = child.wait(timeout=seconds)
        self.event("exit", role=role, exit=code, stdout=out.name, stderr=err.name,
                   stdoutSha256=fixture.digest(out), stderrSha256=fixture.digest(err))
        need(ok is None or code in ok, f"{role} exited {code}")
        need(out.stat().st_size <= 16 * 1024 ** 2, "Output exceeds inspection limit")
        return code, out.read_bytes()

    def invoke(self, *args, seconds=90):
        code, raw = self.run("cli", [LAUNCH, "--state-dir", self.workspace, "--json", *args],
                             self.env, seconds=seconds, ok=None)
        return code, public._terminal_json_envelope(raw)

    def ok(self, *args, seconds=90):
        rc, doc = self.invoke(*args, seconds=seconds)
        need(rc == 0 and doc["code"] == "OK" and doc["ok"] is True and doc["final"] is True,
             "Failed installed command " + args[0])
        return doc

    def package(self, index):
        build = self.receipt["builds"][index]
        asset, = [a for a in build["assets"] if a["packageType"] == "rpm"]
        return self.stage / "fixture/packages" / build["label"] / asset["fileName"]

    def verify(self, index):
        from rpm_public_update import rpm_identity
        package = self.package(index)
        build = self.receipt["builds"][index]
        need(LAUNCH.resolve(strict=True) == LAUNCH and LAUNCH.stat().st_uid == 0, "Launcher path")
        self.run("installed", ["rpm", "-q", "--qf", "%{NEVRA} %{SHA256HEADER} %{INSTALLTIME}", "vpn-control"])
        need(rpm_identity(sp.run, "vpn-control") == rpm_identity(sp.run, str(package)), "RPM header mismatch")
        need(self.run("owner", ["rpm", "-qf", "--qf", "%{NAME}", LAUNCH])[1] == b"vpn-control", "Wrong owner")
        need(not self.run("verify", ["rpm", "-V", "vpn-control"])[1].strip(), "RPM file drift")
        tree = self.run("files", ["rpm", "-ql", "vpn-control"])[1].decode().splitlines()
        found = []
        for jar in (Path(n) for n in tree if n.endswith(".jar")):
            with zipfile.ZipFile(jar) as archive:
                key = "bin/linux-amd64/sing-box"
                if key in archive.namelist():
                    found.append(hashlib.sha256(archive.read(key)).hexdigest())
        need(found == [self.request["runtimeSha256"]], "Embedded runtime differs")
        need(self.run("version", [LAUNCH, "--version"])[1].decode().strip() == build["version"], "Launcher version")
        self.event("image", launcher=fixture.digest(LAUNCH), runtime=found[0], version=build["version"],
                   package=fixture.digest(package))
        self.run("dnf-check", ["sudo", "-n", "dnf", "check"])

    def check_private(self, downloaded=False):
        private(self.workspace)
        self.run("workspace", ["find", self.workspace, "-printf", "%m %U %G %s %P\\n"])
        for path in self.workspace.rglob("*"):
            info = path.lstat()
            need(info.st_uid == os.getuid() and not info.st_mode & 0o077
                 and (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)), "Unsafe workspace file")
        if downloaded:
            asset = self.package(1)
            targets = [p for p in self.workspace.rglob("*." + self.request["family"]) if p.stat().st_size == asset.stat().st_size
                       and fixture.digest(p) == self.request["targetSha256"]]
            need(len(targets) == 1, "Missing or duplicated staged package")
            for mode in ("-r", "-w"):
                self.run("other-user", ["sudo", "-n", "-u", "nobody", "test", mode, targets[0]], ok=(1,))

    def new_owner(self, gui=False):
        args = [LAUNCH, "--state-dir", self.workspace]
        if not gui:
            args.append("serve")
        owner, _, _ = self.spawn("frontend" if gui else "owner", args, self.env, start_new_session=True)
        wait_for(lambda: (self.workspace / "activation.port").is_file(), "Owner activation timeout")
        baseline = self.ok("status")
        need(owner.poll() is None and baseline["data"]["runtimeRunning"] is False, "Expected OFF owner")
        return owner, baseline["controllerId"]

    def configure(self, controller):
        location = self.root / "location.txt"
        location.write_text("socks://127.0.0.1:28081#A\n")
        for args in (("source", "set", "current-locations"), ("locations", "add", "--input", location),
                     ("locations", "select", "1"), ("settings", "set", "mode", "proxy-only"),
                     ("routing", "set", "ignore-rules", "true"),
                     ("settings", "set", "validation.test-url", traffic.URL)):
            self.ok("--controller-id", controller, *args)
        self.check_settings()

    def check_settings(self, mode="proxy-only"):
        row, = self.ok("locations", "list")["data"]["locations"]
        status = self.ok("status")["data"]
        need(row["name"] == "A" and row["id"] == status["selectedLocationId"], "Saved location missing")
        for key, value in (("mode", mode), ("validation.test-url", traffic.URL)):
            need(self.ok("settings", "show", key)["data"][key] == value, "Saved setting changed")

    def download(self, owner, controller):
        self.ok("--controller-id", controller, "updates", "check", seconds=180)
        checked = self.ok("updates", "status")["data"]
        need(checked["available"] and checked["compatible"]
             and checked["availableVersion"] == self.receipt["builds"][1]["version"], "Wrong available update")
        if self.case in ("I09", "I02"):
            public.recover_download_after_wait_client_loss(
                LAUNCH, self.workspace, self.root, self.env, owner, self.invoke, self.ok,
                self.package(1).stat().st_size, self.request["targetSha256"])
            self.observations.update(waiterLoss=True, singleDownload=True)
        else:
            self.ok("--controller-id", controller, *public.timed_update_command("download", 600), seconds=630)
        need(self.ok("updates", "status")["data"]["phase"] == "ready", "Download not ready")
        self.check_private(downloaded=True)

    def start_traffic(self):
        self.traffic.mkdir(mode=0o700)
        self.endpoint, _, _ = self.spawn("traffic", [sys.executable, "-IB", traffic.__file__,
                                                     "--directory", self.traffic, "serve"])
        ready = self.traffic / "ready.json"
        wait_for(ready.exists, "Traffic server not ready")
        record = json.loads(ready.read_bytes())
        need(record["boot"] == self.request["bootId"] and record["pid"] == self.endpoint.pid
             and int(record["start"]) == proc(self.endpoint.pid)["ticks"], "Unexpected traffic fixture")
        self.probe("self")
        trust = self.traffic / "trust.jks"
        self.run("traffic-trust", ["keytool", "-importcert", "-noprompt", "-alias", "traffic",
                                  "-file", self.traffic / "traffic.crt", "-keystore", trust,
                                  "-storetype", "JKS", "-storepass", "changeit"])
        self.env["JAVA_TOOL_OPTIONS"] = (f"-Djavax.net.ssl.trustStore={trust} "
                                         "-Djavax.net.ssl.trustStorePassword=changeit")

    def probe(self, mode):
        traffic.probe(self.traffic, mode, "A", self.workspace)
        row = json.loads((self.traffic / "probes.jsonl").read_bytes().splitlines()[-1])
        hits = [json.loads(line) for line in (self.traffic / "traffic.jsonl").read_bytes().splitlines()]
        need(row["success"] is True and row["mode"] == mode and any(
            h["via"] == "A" and h.get("path") == "/traffic/" + row["token"] for h in hits), "Missing egress")

    def stop_traffic(self):
        (self.traffic / "stop").touch(exist_ok=False)
        need(self.endpoint.wait(timeout=10) == 0, "Traffic server failed")
        (self.traffic / "traffic.key").unlink()

    def smoke(self):
        self.run("help", [LAUNCH, "--help"])
        self.ok("settings", "set", "mode", "proxy-only")
        self.check_settings()
        self.quit()
        self.start_traffic()
        desktop = gui.Desktop(self)
        frontend, controller = self.new_owner(gui=True)
        desktop.window(frontend)
        self.check_settings()
        self.ok("on")
        self.probe("proxy")
        self.off()
        self.ok("settings", "set", "mode", "vpn")
        binary = self.workspace / "runtime/tools/sing-box"
        need(binary.resolve() == binary and binary.stat().st_nlink == 1
             and binary.stat().st_uid == os.getuid() and stat.S_ISREG(binary.stat().st_mode)
             and fixture.digest(binary) == self.request["runtimeSha256"], "Runtime binary mismatch")
        if not self.run("caps", ["getcap", binary])[1]:
            _, rejected = self.invoke("on")
            need(rejected["final"] and rejected["code"] == "RUNTIME_FAILED"
                 and not self.ok("status")["data"]["runtimeRunning"], "Unexpected unprivileged TUN outcome")
            self.run("grant", ["sudo", "-n", "setcap", "cap_net_admin,cap_net_raw+ep", binary])
        need(b"cap_net_admin" in self.run("caps", ["getcap", binary])[1], "Missing TUN capability")
        self.ok("on")
        self.run("tun", ["ip", "-o", "link", "show", "type", "tun"])
        self.probe("vpn")
        self.off()
        self.run("ungrant", ["sudo", "-n", "setcap", "-r", binary])
        self.quit()
        frontend.wait(timeout=15)
        desktop.close()
        self.stop_traffic()
        self.observations.update(headless=True, gui=True, proxyTraffic=True, tunTraffic=True)

    def off(self):
        self.ok("off")
        need(not self.ok("status")["data"]["runtimeRunning"], "OFF failed")
        self.run("no-runtime", ["pgrep", "-x", "sing-box"], ok=(1,))
        need(not self.run("no-tun", ["ip", "-o", "link", "show", "type", "tun"])[1], "TUN survived")

    def quit(self):
        status = self.ok("status")
        need(status["data"]["runtimeRunning"] is False, "Refusing to quit connected owner")
        self.ok("--controller-id", status["controllerId"], "quit")
        wait_for(lambda: not (self.workspace / "activation.port").exists(), "Owner survived quit")

    def terminal_install(self, controller, credential):
        directory, correlation, account, purpose = credential
        master, slave = public.retained_terminal_master()
        args = [str(LAUNCH), "--state-dir", str(self.workspace), "--json", "--controller-id", controller,
                *public.timed_update_command("install", 240)]
        self.event("submit-once", argv=args, correlation=correlation)
        with (self.root / "install.stdout").open("xb") as out:
            client = public.launch_with_controlling_tty(args, slave, env=self.env, stdout=out)
        os.close(slave)
        self.event("install-client", identity=proc(client.pid))
        output = bytearray()
        selected = answered = False

        def receive(chunk):
            output.extend(chunk)
            del output[:-65536]

        # Keep the sole master for the entire operation. Never persist a raw
        # terminal buffer or write credentials until the prompt has disabled echo.
        while True:
            result = public.observe_terminal_process(client, master, receive, timeout_seconds=0)
            if result["exit"] is not None:
                break
            if not selected and not answered:
                choice = public.terminal_authorized_identity_choice(bytes(output), account)
                if choice is not None:
                    need(os.write(master, choice + b"\n") == len(choice) + 1, "Partial identity delivery")
                    selected = True
            if not answered and public.terminal_password_input_ready(bytes(output), master):
                self.event("prompt", recognized=True, noEcho=True, identitySelected=selected)
                if self.case == "I07":
                    need(os.write(master, b"\x04") == 1, "Cancellation undelivered")
                else:
                    secret = auth.read_credential_after_prompt(credential_dir=directory, correlation=correlation,
                                                               purpose=purpose, prompt_confirmed=True)
                    try:
                        public.write_password_to_original_master(master, secret.encode())
                    finally:
                        del secret
                answered = True
                output.clear()
            time.sleep(.05)
        os.close(master)
        self.event("install-exit", result=result, answered=answered)
        response = public._terminal_json_envelope((self.root / "install.stdout").read_bytes())
        need(answered and response["controllerId"] == controller, "Unverified or unexpected native challenge")
        if self.case != "I07":
            public.terminal_install_handoff({"childExit": client.returncode, "envelope": response})
        return response

    def cancelled(self, response, initial_jobs):
        operation = policy.uuid4(response["operationId"])
        controller = response["controllerId"]

        def terminal():
            _, result = self.invoke("--controller-id", controller, "operations", "status", operation)
            return result if result["final"] else None

        result = wait_for(terminal, "No cancellation result")
        row, = self.ok("updates", "status")["data"]["installations"]
        job = policy.uuid4(row["jobId"])
        need(result["operationId"] == row["operationId"] == operation
             and result["controllerId"] == row["originControllerId"] == controller
             and row["originRequestId"] == response["requestId"]
             and row["final"] and row["installed"] is False and result["code"] == row["code"] == "CANCELLED",
             "Cancellation did not settle")
        need(self.jobs() == initial_jobs and not (JOBS / job).exists()
             and len(list(self.workspace.glob(".install-not-started-*.json"))) == 1, "Unexpected package dispatch")
        self.run("no-prompt", ["pgrep", "-x", "pkexec|pkttyagent"], ok=(1,))
        self.observations.update(controllerId=controller, operationId=operation, jobId=job,
                                 cancelled=True, noTransaction=True)
        return result

    def jobs(self):
        return sorted(path.name for path in JOBS.iterdir() if path.is_dir()) if JOBS.exists() else []

    def dispatched(self, owner, response):
        job = policy.uuid4(response["data"]["jobId"])
        operation = policy.uuid4(response["operationId"])
        self.event("dispatched", response=response)
        if self.case == "I08":
            monitor, out, _ = self.spawn("manager", ["sudo", "-n", "/usr/bin/python3", "-IB",
                                                    Path(__file__).with_name("linux_acceptance_rpm_manager.py"), job])
            wait_for(lambda: out.stat().st_size, "Manager observation unavailable", seconds=5)
        if self.case == "I10":
            pending = public.protected_receipt(job)
            need(pending["phase"] == "WAITING_FOR_EXIT", "Missing pre-install handoff")
            fixture.save(self.root / "handoff.json", dict(jobId=job, operationId=operation, state=pending["phase"]))
            # The guest continues independently of the observer. A lost host
            # connection never signals any client, owner or installer.
        # I05 exercises an owner that exited while its parent has not yet
        # collected the exit status. A live PID alone cannot settle the job.
        if self.case == "I05":
            before = proc(owner.pid)
            self.event("owner-generation", process=before)
        else:
            owner.wait(timeout=45)
        last = None
        deadline = time.monotonic() + 600
        while time.monotonic() < deadline:
            try:
                row = public.protected_receipt(job)
            except FileNotFoundError:
                time.sleep(.1)
                continue
            if row != last:
                self.event("protected", receipt=row)
                last = row
            if row["phase"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
                break
            time.sleep(.05)
        else:
            raise TimeoutError("Protected job not settled")
        if self.case == "I05":
            exited = proc(owner.pid)
            self.event("unreaped", process=exited, receipt=row)
            need(exited["ticks"] == before["ticks"] and exited["ppid"] == before["ppid"] == os.getpid()
                 and exited["state"] == "Z", "Installer did not settle over the exited owner")
            owner.wait(timeout=5)
            self.observations.update(unreapedOwner=True)
        self.run("job-files", ["sudo", "-n", "find", JOBS / job, "-printf", "%m %U %G %s %p\\n"])
        if self.case == "I08":
            need(monitor.wait(timeout=20) == 0, "Missing actual RPM exit")
            first, start, end = map(json.loads, out.read_bytes().splitlines())
            need(first["jobId"] == start["jobId"] == end["jobId"] == job
                 and start["pid"] == end["pid"] and start["start"] < end["ended"]
                 and end["exit"] == 1 and row["phase"] == "FAILED" and row["code"] == "RUNTIME_FAILED",
                 "Missing real package manager conflict")
            self.observations.update(managerFailure=True)
        if self.case == "I10":
            reconnect = self.root.parent / "observer-reconnected"
            wait_for(reconnect.is_dir, "Missing observation transport reconnection", 120)
            need(not reconnect.is_symlink() and public.protected_receipt(job) == row,
                 "Different installer result after observation loss")
            self.observations.update(reconnected=True)
        return row

    def recover(self, response, protected):
        operation = response["operationId"]
        origin = response["controllerId"]
        if self.case == "I08":
            self.spawn("recover", [LAUNCH, "--state-dir", self.workspace, "serve"], self.env, start_new_session=True)

        def replacement():
            endpoint = self.workspace / "activation.port"
            try:
                return json.loads(endpoint.read_bytes())["controllerId"] != origin
            except (FileNotFoundError, ValueError):
                return False

        wait_for(replacement, "No replacement owner")
        _, recovery = self.invoke("operations", "status", operation)
        if self.case == "I08":
            need(recovery["final"] and recovery["code"] == protected["code"]
                 and recovery["operationId"] == operation and recovery["controllerId"] != origin
                 and recovery["data"]["originControllerId"] == origin
                 and recovery["data"]["originRequestId"] == response["requestId"]
                 and recovery["data"]["jobId"] == protected["jobId"], "Protected failure recovery")
        else:
            public.verify_recovered_install(response, protected, recovery)
        need(b"END-FEDORA" not in json.dumps(recovery).encode(), "Private transaction marker leaked")
        self.observations.update(controllerId=recovery["controllerId"], jobId=protected["jobId"],
                                 originControllerId=origin, operationId=operation, recovered=True)

    def retire(self):
        # Protected success, expected failure and pre-dispatch cancellation all
        # reach here only after a terminal result and correlated credential restore.
        self.check_private()
        parent, workspace = public._owned_synthetic_workspace(self.workspace, self.root)
        try:
            try:
                public._no_process_uses_workspace(self.workspace, owned_cleanup_fd=workspace)
            except RuntimeError as error:
                if not isinstance(error.__cause__, PermissionError) or error.__cause__.errno not in (
                        errno.EACCES, errno.EPERM):
                    raise
                public._privileged_no_process_uses_workspace(self.workspace, workspace)
            public._remove_owned_workspace_tree(workspace)
            os.rmdir("workspace", dir_fd=parent)
        finally:
            os.close(workspace)
            os.close(parent)
        need(not os.path.lexists(self.workspace), "Synthetic workspace survived cleanup")

    def quiet(self):
        self.run("idle", ["pgrep", "-x", "vpn-control|sing-box|pkexec|pkttyagent|rpm|dnf|dnf5"], ok=(1,))
        self.run("locks", ["sudo", "-n", "lslocks"])
        for job in self.jobs():
            receipt = public.protected_receipt(job)
            need(receipt["phase"] in ("SUCCEEDED", "FAILED", "CANCELLED"), "Existing job unresolved")
            for name in ("package", "package.deb"):
                need(not os.path.lexists(JOBS / job / name), "Protected installer retained a package")
        need(not (self.root / "private-fixture-auth").exists(), "Unrestored authorization fixture")
        # Fedora SELinux denies passwd_t writing directly to user_home_t
        # files, even when passwd exits zero. Capture first, then journal.
        account = sp.run(["passwd", "--status", "vpnfixture"], stdin=sp.DEVNULL,
                         capture_output=True, text=True, timeout=15)
        self.event("account", exit=account.returncode, stdout=account.stdout, stderr=account.stderr)
        need(account.returncode == 0 and account.stdout.split()[:2] == ["vpnfixture", "L"],
             "Expected locked account")

    def execute(self):
        if self.case == "O17":
            from linux_acceptance_rpm_scheduled import scheduled
            return scheduled(self, gui, traffic, fixture, proc)
        self.quiet()
        if self.case == "I05":
            self.run("fresh", ["rpm", "-q", "vpn-control"], ok=(1,))
            self.uncertain = True
            self.run("base", ["sudo", "-n", "dnf", "-y", "install", str(self.package(0))], seconds=900)
            self.uncertain = False
        self.verify(0)
        connected = self.case == "I12"
        cancel = self.case in ("I06", "I07")
        graphical = self.case in ("I06", "I12")
        if connected:
            self.start_traffic()
        server, env = fixture.prepare_update(self.root, self.stage, self.request, paced=self.case == "I09",
                                             traffic_cert=(self.traffic / "traffic.crt") if connected else None)
        self.env = env
        public.verify_rpm_bundle_base(LAUNCH, self.root / "update-fixture")
        desktop = gui.Desktop(self) if graphical else None
        self.uncertain = True
        owner, controller = self.new_owner(gui=graphical)
        self.configure(controller)
        if connected:
            self.ok("on")
            self.probe("proxy")
        if not graphical:
            self.download(owner, controller)
        variant = variants.admit(self) if self.case in ("I08", "I11") else None
        jobs = self.jobs()
        self.event("authorized-intent", controller=controller, jobs=jobs, owner=proc(owner.pid))
        credential = None
        if self.case != "I06":
            credential = public.prepare_retained_fixture_auth(self.root, self.request["correlationId"])
        if graphical:
            response = desktop.install(owner, controller, credential)
        else:
            response = self.terminal_install(controller, credential)
        if cancel:
            terminal = self.cancelled(response, jobs)
        else:
            terminal = self.dispatched(owner, response)
        if credential:
            directory, correlation, _, _ = credential

            def correlated(row, expected):
                if expected != correlation:
                    return False
                if cancel:
                    return row["operationId"] == response["operationId"] and row["final"] and row["code"] == "CANCELLED"
                return row["jobId"] == response["data"]["jobId"] and row["phase"] in ("SUCCEEDED", "FAILED", "CANCELLED")

            restored = auth.restore(credential_dir=directory, correlation=correlation,
                                    terminal_receipt=terminal, terminal_validator=correlated)
            self.event("credential-restored", receipt=restored)
        if not cancel:
            self.recover(response, terminal)
        if variant:
            variants.close(self, variant)
        self.check_settings()
        index = int(not cancel and self.case != "I08")
        self.verify(index)
        status = self.ok("status")
        need(status["controllerId"] == self.observations["controllerId"]
             and status["data"]["runtimeRunning"] is connected, "Wrong terminal connection state")
        if connected:
            need(status["data"]["activeMode"] == "proxy-only"
                 and status["data"]["activeLocationId"] == status["data"]["selectedLocationId"], "Restore mismatch")
            self.probe("proxy")
            desktop.capture()
            self.observations.update(proxyTraffic=True)
            self.off()
        fixture.close_update(self.root, server)
        if self.case == "I05":
            self.smoke()
        else:
            self.quit()
        owner.wait(timeout=15)
        if graphical:
            desktop.close()
        if connected:
            self.stop_traffic()
        for rpm in (self.root / "update-fixture/packages").glob("*/*.rpm"):
            need(fixture.digest(rpm) == self.request[rpm.parent.name + "Sha256"], "Published package changed")
            rpm.unlink()
        self.retire()
        self.quiet()
        self.observations.update(privateState=True, quiet=True, ready=True, savedState=True, verified=True)
        self.uncertain = False


def main(deb_class=None):
    global policy, gui, public, fixture, variants, auth, traffic
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--phase", required=True, choices=("run",))
    args = parser.parse_args()
    os.umask(0o077)
    need(str(uuid.UUID(args.run_id, version=4)) == args.run_id, "Invalid run ID")
    stage = Path("/var/lib/vpn-control-test") / args.run_id
    tools, scripts = stage / "source/agent_tools", stage / "source/scripts"
    integration = scripts / "integration"
    need(sys.flags.isolated and sys.dont_write_bytecode
         and Path(__file__).resolve() == integration / "linux_acceptance_rpm.py", "Expected sealed python3 -IB driver")
    for folder in (integration, scripts, tools, stage / "source", stage, *stage.parents):
        info = folder.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022, "Unsafe stage")
    if deb_class:
        module = (tools / "linux_acceptance_deb_update.py").lstat()
        need(stat.S_ISREG(module.st_mode) and module.st_uid == 0 and not module.st_mode & 0o022, "Unsafe policy")
    module = (tools / "linux_acceptance_rpm.py").lstat()
    need(stat.S_ISREG(module.st_mode) and module.st_uid == 0 and not module.st_mode & 0o022, "Unsafe policy")
    sys.path[:0] = list(map(str, (tools, scripts, integration)))
    if deb_class:
        import linux_acceptance_deb_update as policy
    else:
        import linux_acceptance_rpm as policy
    request, receipt = policy.verify_stage(stage, args.phase)
    import linux_acceptance_common as common
    import linux_acceptance_rpm_gui as gui
    import linux_acceptance_rpm_variant as variants
    import linux_acceptance_rpm_fixture as fixture
    import linux_acceptance_traffic as traffic
    import test_linux_public_install as public
    import linux_fixture_auth as auth

    user = pwd.getpwuid(os.getuid())
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    release = Path("/etc/os-release").read_text().splitlines()
    distro = ("ID=ubuntu", 'VERSION_ID="24.04"') if deb_class else ("ID=fedora", "VERSION_ID=44")
    need(os.getuid() == os.geteuid() != 0 and user.pw_name == "vpnfixture" and Path.home() == Path(user.pw_dir)
         and os.uname().machine == "x86_64" and all(line in release for line in distro)
         and sp.check_output(["/usr/bin/systemd-detect-virt", "--vm"], text=True).strip() == "kvm"
         and boot == request["bootId"], "Disposable Linux guest identity differs")
    os.environ.clear()
    os.environ.update(HOME=user.pw_dir, USER=user.pw_name, LOGNAME=user.pw_name, LC_ALL="C.UTF-8",
                      PATH="/usr/local/bin:/usr/bin:/bin:/usr/sbin", XDG_RUNTIME_DIR=f"/run/user/{user.pw_uid}",
                      DBUS_SESSION_BUS_ADDRESS=f"unix:path=/run/user/{user.pw_uid}/bus")
    root = claim(args.run_id)
    fixture.save(root / "intent.json", dict(request, phase=args.phase, process=proc(os.getpid()),
                                            stageSha256=fixture.digest(stage / "stage-manifest.json")))
    guest = (deb_class(Guest) if deb_class else Guest)(root, stage, request, receipt)
    try:
        guest.execute()
        policy.validate_result(dict(request, phase=args.phase, status="passed", observations=guest.observations,
                                    observedBootId=boot, evidenceSha256=common.evidence_digest(root)), request, args.phase)
    except Exception:
        if not guest.uncertain:
            (root / "failure.log").write_text(traceback.format_exc())
            common.write_result(root, request, args.phase, "failed", {})
        raise
    common.write_result(root, request, args.phase, "passed", guest.observations)


if __name__ == "__main__":
    main()
