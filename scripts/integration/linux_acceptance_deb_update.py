#!/usr/bin/env python3
"""Ubuntu 24.04 updates on the provisioned Openbox seat or via a retained terminal.

Run once with python3 -IB as vpnfixture. The account has a locked password
and passwordless fixture sudo (tested UID/GID 1000, sudo group). Keep the
stock nobody account and a user D-Bus session. Install the adapter's PACKAGES,
Python 3, sudo, passwd, polkitd, pkttyagent, and the exact immutable base
DEB with all its dependencies. I02 uses a retained PTY without a display.
C15, I03 and I04 use LightDM Openbox on :0 with ~/.Xauthority, xdotool and
ImageMagick. Keep the seat free of other authorization agents. I03 starts
the GNOME agent after establishing the synthetic TUN on /dev/net/tun.

The package manager must be idle, with no live application, runtime,
installer or unresolved protected job and free ports 28081–28083 and
28443–28444. Each case owns its own private TLS trust fixture.
"""
from pathlib import Path
import hashlib
import importlib.util
import json
import os
import tempfile
import time


LAUNCH = Path("/opt/vpn-control/bin/vpn-control")
AGENT = "/usr/lib/policykit-1-gnome/polkit-gnome-authentication-agent-1"


def need(value, message):
    if not value:
        raise ValueError(message)


def authorize_gui(g, desktop, owner, controller, credential, receipt):
    """Answer only the actual update prompt. Leave the DNS prompt pending."""
    before = g.ok("status")
    need(before["controllerId"] == controller and before["data"]["activeMode"] == "vpn"
         and before["data"]["runtimeRunning"], "Graphical authorization requires an active TUN")
    desktop.agent = desktop.start("agent", AGENT)
    time.sleep(2)
    need(desktop.agent.poll() is None, "Unexpected polkit agent exit")
    response = desktop.install(owner, controller, credential)
    job = response["data"]["jobId"]
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        try:
            protected = receipt(job)
        except FileNotFoundError:
            protected = None
        if protected and protected["jobId"] == job and protected["phase"] in (
                "AUTHORIZED", "WAITING_FOR_EXIT", "INSTALLING", "SUCCEEDED"):
            g.event("authorized", receipt=protected)
            try:
                g.observe_resolver()
            finally:
                desktop.agent.terminate()
                g.event("agent-exit", pid=desktop.agent.pid, exit=desktop.agent.wait(timeout=10))
            g.observations.update(authorized=True, delayedResolver=True)
            return response
        time.sleep(.04)
    raise TimeoutError("No correlated protected authorization")


def owned(g, controller, *command, **options):
    response = g.ok("--controller-id", controller, *command, **options)
    need(response["controllerId"] == controller, "Update owner changed")
    return response


def cancelled(g, controller, operation, jobs):
    _, result = g.invoke("--controller-id", controller, "operations", "wait", operation)
    need(result["controllerId"] == controller and result["operationId"] == operation
         and result["final"] is True and result["ok"] is False and result["code"] == "CANCELLED",
         "Wrong cancellation result")
    state = owned(g, controller, "updates", "status")["data"]
    need(state["phase"] == "idle" and not state["installations"] and g.jobs() == jobs
         and not any((g.workspace / "updates").glob("*")), "Partial download or job survived")
    owned(g, controller, "updates", "dismiss")
    need(owned(g, controller, "updates", "status")["data"]["phase"] == "idle", "Dismiss did not settle")


def gui_download(g, desktop, owner, controller):
    desktop.window(owner)
    desktop.wait_update(owner, "Home")
    desktop.click(781, 115)
    started = time.monotonic()
    desktop.click(565, 544)
    for _ in range(30):
        row = owned(g, controller, "updates", "status")["data"]
        if row["phase"] == "downloading" and 0 < row["downloadedBytes"] < row["totalBytes"]:
            break
        time.sleep(.2)
    else:
        raise TimeoutError("No in-flight GUI download")
    need(row["totalBytes"] == g.package(1).stat().st_size and row["compatible"] is True
         and row["availableVersion"] == g.receipt["builds"][1]["version"]
         and row["installations"] == [], "Wrong update in progress")
    active, = [r for r in ledger(g, controller) if not r["final"]]
    need(active["operation"] == "updates.download" and active["phase"] == "running"
         and active["cancellable"] is True, "Wrong cancellable operation")
    desktop.wait_update(owner, "Download")
    # Cancel overlaps Install. On this paced fixture even the fastest
    # transfer sleeps 12 ms between 64 KiB blocks. Stay in the first half.
    minimum = ((row["totalBytes"] - 1) // 65536) * .012
    need(time.monotonic() - started < minimum / 2, "Unsafe download action window")
    return active["id"]


def ledger(g, controller):
    rows = owned(g, controller, "operations", "list")["data"]["operations"]
    need(all(r["controllerId"] == controller for r in rows)
         and len({r["id"] for r in rows}) == len(rows), "Ambiguous operation history")
    return rows


def close_ready(g, desktop, owner, controller, fresh, jobs):
    before = ledger(g, controller)
    need(all(r["final"] for r in before) and any(
        r["id"] == fresh and r["operation"] == "updates.download" and r["code"] == "OK"
        for r in before), "Missing settled download")
    desktop.wait_update(owner, "Install")
    desktop.click(438, 455)
    desktop.wait_update(owner, "Home")
    # Main closes the presentation locally and submits updates.cancel.
    # Require that exact new mutation before the separate CLI dismissal.
    seen = {r["id"] for r in before}
    for _ in range(10):
        after = ledger(g, controller)
        new = [r for r in after if r["id"] not in seen]
        need(len(after) == len(before) + len(new) and len(new) <= 1
             and (not new or new[0]["operation"] == "updates.cancel"), "Unexpected update mutation")
        if new and new[0]["final"]:
            need(new[0]["code"] == "OK" and new[0]["phase"] == "succeeded", "GUI close failed")
            break
        time.sleep(.2)
    else:
        raise TimeoutError("GUI close missing from operation history")
    row = owned(g, controller, "updates", "status")["data"]
    need(row["phase"] == "idle" and row["downloadedBytes"] == 0 and row["installations"] == []
         and g.jobs() == jobs, "GUI close did not settle")
    desktop.wait_update(owner, "Home")


def verify_transport(g, controller, jobs):
    """Correlate one installed CLI request with this guest's HTTPS server."""
    correlation = g.request["correlationId"]
    events = g.root / "update-fixture/probe-events"
    claim, event = (events / (correlation + ext) for ext in (".claim", ".json"))
    need(not os.path.lexists(claim) and not os.path.lexists(event), "Reused transport probe")
    trust = json.loads((g.root / "trust.json").read_bytes())
    ready = json.loads((g.root / "ready.json").read_bytes())
    # package_pair serves only the staged DEB from the multi-format Linux receipt.
    target = g.receipt["builds"][1]
    asset, = [a for a in target["assets"] if a["packageType"] == "deb"]
    manifest = dict(g.receipt["manifest"], assets=[asset])
    body = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    need(ready["manifest"] == manifest
         and ready["manifestSha256"] == trust["manifest"] == hashlib.sha256(body).hexdigest()
         and ready["peerCertificateSha256"] == trust["peer"], "Transport fixture changed")
    history = ledger(g, controller)
    before = owned(g, controller, "updates", "status")
    need(before["data"]["phase"] == "idle" and not before["data"]["installations"],
         "Expected idle update owner")
    result = owned(g, controller, "updates", "transport-probe", correlation)
    after = owned(g, controller, "updates", "status")
    need(result["operationId"] is None and result["data"] == dict(
        correlationId=correlation, manifestSha256=trust["manifest"], peerCertificateSha256=trust["peer"],
        manifestBuildNumber=target["buildNumber"], availableVersion=target["version"],
        assetSha256=g.request["targetSha256"], assetSizeBytes=g.package(1).stat().st_size),
         "Wrong transport probe result")
    need(before["configurationRevision"] == result["configurationRevision"] == after["configurationRevision"]
         and before["data"] == after["data"] and ledger(g, controller) == history and g.jobs() == jobs,
         "Transport probe changed owner state")

    # The server publishes its event after sending the manifest. Never resend.
    for _ in range(50):
        if event.exists():
            break
        time.sleep(.1)
    need(claim.is_file() and not claim.is_symlink() and claim.stat().st_size == 0
         and event.is_file() and not event.is_symlink() and json.loads(event.read_bytes()) == dict(
             schemaVersion=1, correlationId=correlation, serverInstanceId=ready["serverInstanceId"],
             connectAccepted=True, tlsSucceeded=True, exactManifestGet=True,
             manifestSha256=trust["manifest"], peerCertificateSha256=trust["peer"],
             servedBytes=len(body)),
         "Missing or mismatched transport probe event")


def observe_cancellation(g, desktop, owner, controller, public):
    jobs = g.jobs()
    if g.case == "C15":
        verify_transport(g, controller, jobs)
        owned(g, controller, "updates", "check")
        need(owned(g, controller, "updates", "status")["data"]["available"], "CLI check unavailable")
        owned(g, controller, "updates", "dismiss")
        need(owned(g, controller, "updates", "status")["data"]["phase"] == "idle", "CLI dismissal failed")
        owned(g, controller, "updates", "check")
        cid, operation, birth, pid, ticks, code = public.lose_download_wait_client(
            LAUNCH, g.workspace, g.root, g.env, owner, g.invoke, g.ok,
            g.package(1).stat().st_size, g.request["targetSha256"])
        g.event("waiter-exit", pid=pid, ticks=ticks, exit=code)
        need(cid == controller and owner.poll() is None and public._process_birth(owner.pid) == birth,
             "Owner changed after wait client exit")
        owned(g, controller, "updates", "cancel")
        cancelled(g, controller, operation, jobs)
        g.observations.update(cliOperationId=operation, cliCancelled=True, waiterLoss=True)
    operation = gui_download(g, desktop, owner, controller)
    desktop.click(586, 455)
    desktop.wait_update(owner, "Home")
    cancelled(g, controller, operation, jobs)
    if g.case == "I04":
        owned(g, controller, "updates", "check")
        need(owned(g, controller, "updates", "status")["data"]["available"], "No update after cancellation")
    else:
        fresh = gui_download(g, desktop, owner, controller)
        need(len({operation, fresh, g.observations["cliOperationId"]}) == 3, "Reused operation")
        result = owned(g, controller, "operations", "wait", fresh, seconds=180)
        need(result["operationId"] == fresh, "Wrong download")
        row = owned(g, controller, "updates", "status")["data"]
        need(row["phase"] == "ready" and row["compatible"] is True and row["installations"] == []
             and row["downloadedBytes"] == row["totalBytes"] == g.package(1).stat().st_size
             and row["availableVersion"] == g.receipt["builds"][1]["version"], "Next download missing")
        g.check_private(downloaded=True)
        close_ready(g, desktop, owner, controller, fresh, jobs)
        g.observations.update(readyOperationId=fresh, ready=True)
    owned(g, controller, "updates", "dismiss")
    need(owned(g, controller, "updates", "status")["data"]["phase"] == "idle" and g.jobs() == jobs, "Unexpected job")
    g.observations.update(controllerId=controller, operationId=operation, gui=True, cancelled=True,
                          noTransaction=True, dismissed=True)


def case_class(base):
    import linux_acceptance_rpm_gui as gui
    import linux_acceptance_rpm_fixture as fixture
    import linux_fixture_auth as auth
    import test_linux_public_install as public
    from prepare_desktop_update_fixture import image_identity

    class Seat(gui.Desktop):
        def __init__(self, guest):
            self.guest = guest
            self.actors = []
            self.env = guest.env
            self.env.update(DISPLAY=":0", XAUTHORITY=str(Path.home() / ".Xauthority"),
                            XDG_SESSION_TYPE="x11", LANG="C.UTF-8", SKIKO_RENDER_API="SOFTWARE")
            guest.run("display", ["xdpyinfo"], self.env)

        def capture(self):
            return self.guest.run("screenshot", ["import", "-window", "root", "png:-"], self.env)[1]

        def prompt(self):
            super().prompt()
            row, = self.guest.ok("updates", "status")["data"]["installations"]
            pid = int(self.guest.run("pkexec", ["pgrep", "-x", "pkexec"])[1])
            process = Path("/proc") / str(pid)
            parent = (process / "stat").read_text().split()[3]
            args = (process / "cmdline").read_bytes().rstrip(b"\0").split(b"\0")
            need(not row["final"] and args[-2:] == [row["jobId"].encode(), parent.encode()]
                 and (Path("/proc") / parent / "exe").resolve() == LAUNCH,
                 "Unrelated authentication request")
            super().prompt()

    class DebGuest(base):
        def package(self, index):
            build = self.receipt["builds"][index]
            asset, = [a for a in build["assets"] if a["packageType"] == "deb"]
            package = self.stage / "fixture/packages" / build["label"] / asset["fileName"]
            need(fixture.digest(package) == self.request[build["label"] + "Sha256"], "Changed DEB")
            return package

        def verify(self, index):
            package = self.package(index)
            build = self.receipt["builds"][index]
            version = self.run("package-version", ["dpkg-deb", "-f", package, "Version"])[1].strip()
            installed = self.run("installed", ["dpkg-query", "-W", "-f=${Version} ${db:Status-Status}",
                                               "vpn-control"])[1].strip()
            need(installed == version + b" installed", "Wrong installed DEB version")
            owner = self.run("owner", ["dpkg-query", "-S", LAUNCH])[1].strip()
            need(owner == b"vpn-control: " + bytes(LAUNCH), "Wrong DEB ownership")
            for cmd in (["dpkg", "--verify", "vpn-control"], ["dpkg", "--audit"]):
                need(not self.run("audit", cmd)[1].strip(), "Unclean package database")
            with tempfile.TemporaryDirectory() as temp:
                self.run("extract", ["dpkg-deb", "-x", package, temp])
                fresh = Path(temp) / str(LAUNCH).lstrip("/")
                need(LAUNCH.resolve() == LAUNCH and LAUNCH.stat().st_uid == 0
                     and fixture.digest(LAUNCH) == fixture.digest(fresh), "Launcher differs from package")
                self.event("launcher", sha256=fixture.digest(fresh), version=build["version"])
            image = image_identity(LAUNCH.parent.parent, build["version"])
            need(image == {k: build[k] for k in ("codeFingerprint", "mainJar", "mainJarSha256")},
                 "Installed DEB image differs")
            need(self.run("version", [LAUNCH, "--version"])[1].decode().strip() == build["version"],
                 "Version mismatch")

        def quiet(self):
            super().quiet()
            self.run("no-manager", ["pgrep", "-x", "dpkg|apt|apt-get|resolvectl"], ok=(1,))

        def binary(self):
            binary = self.workspace / "runtime/tools/sing-box"
            info = binary.lstat()
            need(binary.resolve() == binary and info.st_nlink == 1 and info.st_uid == os.getuid()
                 and info.st_mode == 0o100700 and fixture.digest(binary) == self.request["runtimeSha256"],
                 "Unverified runtime")
            return binary

        def tunnel(self):
            status = self.ok("status")["data"]
            need(status["runtimeRunning"] and status["activeMode"] == "vpn"
                 and status["activeLocationId"] == status["selectedLocationId"], "TUN connection failed")
            tun, = self.run("tun", ["ip", "-o", "link", "show", "type", "tun"])[1].splitlines()
            need(b": vpn-control: " in tun and b"UP" in tun, "Active TUN missing")
            self.probe("vpn")
            return int(tun.split(b":")[0])

        def connect(self):
            self.ok("settings", "set", "mode", "vpn")
            _, failed = self.invoke("on")
            need(failed["final"] and failed["code"] == "RUNTIME_FAILED"
                 and not self.ok("status")["data"]["runtimeRunning"], "Unexpected preflight outcome")
            binary = self.binary()
            need(not self.run("caps", ["getcap", binary])[1], "Unexpected original capability")
            self.run("grant", ["sudo", "-n", "setcap", "cap_net_admin,cap_net_raw+ep", binary])
            self.ok("on")
            return self.tunnel()

        def observe_resolver(self):
            # The delayed DNS revert used to outlive sing-box, holding the
            # old TUN while the updated owner attempted to reconnect.
            deadline = time.monotonic() + 12
            while time.monotonic() < deadline:
                rows = self.run("resolver", ["pgrep", "-x", "resolvectl"], ok=(0, 1))[1].splitlines()
                if rows:
                    break
                time.sleep(.08)
            need(len(rows) == 1, "Expected one pending DNS helper")
            path = Path("/proc") / str(int(rows[0]))
            fields = (path / "stat").read_text().rsplit(")", 1)[1].split()
            args = (path / "cmdline").read_bytes().rstrip(b"\0").split(b"\0")
            need(path.stat().st_uid == os.getuid() and len(args) == 3
                 and Path(os.fsdecode(args[0])).name == "resolvectl"
                 and args[1:] == [b"revert", b"vpn-control"], "Unexpected DNS helper")
            self.event("resolver-before", pid=int(path.name), ticks=int(fields[19]), parent=int(fields[1]))
            time.sleep(4)
            later = (path / "stat").read_text().rsplit(")", 1)[1].split()
            need(later[19] == fields[19] and later[0] not in ("Z", "X") and later[1] == "1",
                 "Delayed DNS revert did not outlive the runtime")
            self.event("resolver-delayed", pid=int(path.name), ticks=int(later[19]), parent=int(later[1]))
            need(b"vpn-control: tun" in self.run("held", ["ip", "tuntap", "show"])[1],
                 "Expected original TUN to be retained by the DNS helper")

        def install(self, owner, controller, seat):
            if seat:
                original = self.connect()
            else:
                self.download(owner, controller)
            credential = public.prepare_retained_fixture_auth(self.root, self.request["correlationId"])
            if seat:
                response = authorize_gui(self, seat, owner, controller, credential, public.protected_receipt)
                for _ in range(100):
                    if not self.run("handoff", ["ip", "tuntap", "show"])[1]:
                        self.observations.update(controlledStop=True)
                        break
                    time.sleep(.05)
            else:
                response = self.terminal_install(controller, credential)
            terminal = self.dispatched(owner, response)
            restored = auth.restore(credential_dir=credential[0], correlation=credential[1],
                                    terminal_receipt=terminal,
                                    terminal_validator=lambda r, c: c == credential[1] and
                                    r["jobId"] == response["data"]["jobId"] and
                                    r["phase"] in ("SUCCEEDED", "FAILED", "CANCELLED"))
            self.event("restored", receipt=restored)
            self.recover(response, terminal)
            self.verify(1)
            if seat:
                self.check_settings("vpn")
                need(self.tunnel() != original and self.observations.get("controlledStop"),
                     "TUN replacement unconfirmed")
                seat.capture()
                self.off()
                self.run("ungrant", ["sudo", "-n", "setcap", "-r", self.binary()])
                self.observations.update(tunTraffic=True, gui=True)
            else:
                self.check_settings()
            self.observations.update(ready=True)

        def execute(self):
            self.quiet()
            self.verify(0)
            connected = self.case == "I03"
            if connected:
                self.start_traffic()
            server, self.env = fixture.prepare_update(
                self.root, self.stage, self.request, paced=not connected,
                traffic_cert=(self.traffic / "traffic.crt") if connected else None)
            seat = Seat(self) if self.case != "I02" else None
            self.uncertain = True
            owner, controller = self.new_owner(gui=bool(seat))
            self.configure(controller)
            if self.case in ("I02", "I03"):
                self.install(owner, controller, seat)
            else:
                observe_cancellation(self, seat, owner, controller, public)
                self.check_settings()
                self.verify(0)
            need(self.ok("status")["controllerId"] == self.observations["controllerId"], "Wrong final owner")
            self.quit()
            owner.wait(timeout=15)
            fixture.close_update(self.root, server)
            if connected:
                self.stop_traffic()
            for package in (self.root / "update-fixture/packages").glob("*/*.deb"):
                need(fixture.digest(package) == self.request[package.parent.name + "Sha256"], "Changed package")
                package.unlink()
            self.retire()
            self.quiet()
            self.observations.update(verified=True, privateState=True, quiet=True, savedState=True)
            self.uncertain = False

    return DebGuest


if __name__ == "__main__":
    path = Path(__file__).with_name("linux_acceptance_rpm.py")
    spec = importlib.util.spec_from_file_location("installed_driver", path)
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    runner.main(case_class)
