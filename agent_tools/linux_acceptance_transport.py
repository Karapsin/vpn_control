"""Host transport for the fixed Linux guest procedures.

The SSH prefix comes only from the live local QEMU identity. All command
streams are kept privately, including errors and partial archives.
"""
from __future__ import annotations

from contextlib import ExitStack
import os
from pathlib import Path
import selectors
import shlex
import subprocess
import time

from . import linux_acceptance_cases as cases
from . import linux_acceptance_evidence as evidence
from . import linux_acceptance_guest as guest
from . import linux_acceptance_stage as stage
from .linux_acceptance_stage import require
from scripts.integration.linux_acceptance_common import canonical

HELPER = str(cases.STAGE / "transfer.py")
SERVER = "scripts/integration/linux_acceptance_transfer.py"
PROBE = ["/usr/bin/cat", "/proc/sys/kernel/random/boot_id"]
PROBES = {
    "boot": PROBE, "volume": ["/usr/bin/findmnt", "-n", "-o", "UUID", "/"],
    "user": ["/usr/bin/id", "-un"], "machine": ["/usr/bin/cat", "/proc/sys/kernel/hostname"],
    "virtual": ["/usr/bin/systemd-detect-virt", "--vm"], "stable": PROBE,
}
SUDO = ["/usr/bin/sudo", "-n", "--"]
PYTHON = ["/usr/bin/python3", "-IB"]
MAX_RAW = 576 * 1024 ** 2


def private(path: Path):
    path.mkdir(mode=0o700)
    return path


def journal(path: Path, value) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(canonical(value) + b"\n")
        out.flush()
        os.fsync(fd)
    folder = os.open(path.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(folder)
    finally:
        os.close(folder)


def _stop_local(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(5)


def _drain(process, directory, timeout, maximum, *, disconnect=False):
    deadline = time.monotonic() + timeout
    handoff = bytearray()
    with selectors.DefaultSelector() as monitor, ExitStack() as stack:
        for stream, name, limit in ((process.stdout, "stdout", maximum), (process.stderr, "stderr", 4 << 20)):
            stack.callback(stream.close)
            target = stack.enter_context((directory / name).open("xb"))
            os.fchmod(target.fileno(), 0o600)
            monitor.register(stream, selectors.EVENT_READ, (target, limit))
        while monitor.get_map():
            remaining = deadline - time.monotonic()
            require(remaining > 0, "Guest observation window expired")
            for key, _ in monitor.select(remaining):
                chunk = os.read(key.fd, 65536)
                if not chunk:
                    monitor.unregister(key.fileobj)
                    continue
                target, limit = key.data
                left = limit - target.tell()
                target.write(chunk[:left])
                require(len(chunk) <= left, "Guest output exceeded capture bound")
                if disconnect and key.fileobj is process.stdout:
                    # The guest writes a single JSON object without a newline.
                    # A pipe read may stop in the middle of the handoff.
                    handoff.extend(chunk)
                    if not handoff.rstrip().endswith(b"}"):
                        continue
                    stage.decode(bytes(handoff))
                    target.flush()
                    require(process.poll() is None, "Observer terminated before forced transport loss")
                    _stop_local(process)
                    disconnect = False
        require(not disconnect, "No live observer to disconnect")
        return process.wait(timeout=max(1, deadline - time.monotonic()))


def transport_arguments(action, run_id, value):
    cases.uuid4(run_id)
    privileged = action in ("stage", "retire")
    if privileged:
        require(cases.desktop.digest(value), "Invalid manifest digest")
    else:
        require(action in ("status", "collect") and value in ("run", "before-reboot", "after-reboot"),
                "Unknown guest evidence operation")
    return [*(SUDO if privileged else []), *PYTHON, HELPER, action, run_id, value]


class Transport:
    def __init__(self, repo, identity, root):
        self.repo = repo
        self.identity = identity
        self.root = root
        self.calls = private(root / "transport")
        self.counter = 0

    def _open(self, label, args, source=subprocess.DEVNULL):
        require(label.isascii() and label.replace("-", "").isalnum(), "Unexpected transport label")
        directory = private(self.calls / f"{self.counter:04d}-{label}")
        self.counter += 1
        prefix = guest.ssh(self.repo, self.identity)
        command = [*prefix, shlex.join(args)]
        journal(directory / "intent.json", dict(command=args, start=time.time_ns(), deployment=self.identity["deploymentId"]))
        process = subprocess.Popen(command, stdin=source, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   start_new_session=True, umask=0o077)
        return process, directory

    @staticmethod
    def _finish(process, directory, timeout, maximum=4 << 20, *, disconnect=False):
        try:
            code = _drain(process, directory, timeout, maximum, disconnect=disconnect)
        finally:
            _stop_local(process)
        journal(directory / "terminal.json", dict(exit=code, ended=time.time_ns(),
                stdoutSha256=stage.inspect_file(directory / "stdout", maximum)[0],
                stderrSha256=stage.inspect_file(directory / "stderr", 4 << 20)[0]))
        return code, directory / "stdout"

    def _command(self, label, args, *, source=subprocess.DEVNULL, timeout=40, allowed=(0,)):
        code, output = self._finish(*self._open(label, args, source), timeout, 16 << 20)
        require(code in allowed, f"Linux guest {label} exited {code}")
        return code, output

    def _text(self, label, args, **opts):
        return self._command(label, args, **opts)[1].read_text().strip()

    def observe(self):
        values = {label: self._text(label, args) for label, args in PROBES.items()}
        boot = cases.uuid4(values["boot"])
        volume = values["volume"]
        require(volume and len(volume) <= 64 and volume.replace("-", "").isalnum(), "Missing root disk identity")
        require(values["user"] == "vpnfixture" and values["machine"] == "vpn-install-x86"
                and values["virtual"] == "kvm",
                "Unexpected guest identity")
        require(boot == values["stable"], "Boot changed during observation")
        return dict(bootId=boot, disk=volume, deploymentId=self.identity["deploymentId"])

    def bootstrap(self, digest):
        source = self.repo / SERVER
        require(stage.inspect_file(source, 1 << 20)[0] == digest, "Unexpected transfer helper")
        found, _ = self._command("helper-exists", ["/usr/bin/test", "-e", HELPER], allowed=(0, 1))
        if found == 1:
            self._command("directory", [*SUDO, "/usr/bin/install", "-d", "-o", "root", "-g", "root",
                                         "-m", "0755", str(cases.STAGE)])
            with source.open("rb") as stream:
                self._command("helper", [*SUDO, "/usr/bin/install", "-m", "0444", "-o", "root",
                                          "-g", "root", "/dev/stdin", HELPER], source=stream)
        require(self._text("verify-helper", ["/usr/bin/sha256sum", HELPER]) == digest + "  " + HELPER,
                "Wrong Linux guest helper")
        require(self._text("helper-mode", ["/usr/bin/stat", "-c", "%u:%g:%a:%h", HELPER]) == "0:0:444:1",
                "Unprotected transfer helper")

    def stage(self, request, selected):
        bundle = self.root / "payload.tar"
        with bundle.open("xb") as output:
            os.fchmod(output.fileno(), 0o600)
            seal = stage.write_archive(output, selected, request)
        size = bundle.stat().st_size
        journal(self.root / "staging.json", dict(manifestSha256=seal, bytes=size,
                archiveSha256=stage.inspect_file(bundle, 3 << 30)[0]))
        with bundle.open("rb") as stream:
            reply = self._text("stage", transport_arguments("stage", request["correlationId"], seal),
                               source=stream, timeout=360)
        require(stage.decode(reply.encode()) == {"status": "staged"}, "Guest staging not confirmed")
        # The verified immutable inputs and exact inventory remain available.
        bundle.unlink()
        return seal

    def _observe_loss(self, request):
        run_id = cases.uuid4(request["correlationId"])
        folder = "/home/vpnfixture/acceptance/" + run_id
        path = folder + "/run/handoff.json"
        observer = ["/usr/bin/timeout", "900", "/usr/bin/tail", "--sleep-interval=.2",
                    "--retry", "--follow=name", "-n", "+1", path]
        code, raw = self._finish(*self._open("observer", observer), 910, 4096, disconnect=True)
        require(code != 0, "Observation did not lose its transport")
        handoff = stage.decode(raw.read_bytes())
        require(handoff.keys() == {"jobId", "operationId", "state"} and handoff["state"] == "WAITING_FOR_EXIT"
                and cases.uuid4(handoff["jobId"]) != cases.uuid4(handoff["operationId"]), "Invalid handoff")
        recovered = self._text("reconnect", ["/usr/bin/cat", path])
        require(stage.decode(recovered.encode()) == handoff, "Lost installer identity after reconnect")
        journal(self.root / "handoff.json", handoff)
        self._command("observed", ["/usr/bin/mkdir", "-m", "0700", folder + "/observer-reconnected"])

    def execute(self, request, phase):
        driver = cases.resolve(request["caseId"])
        args = driver.argv(request, phase)
        handle = self._open("execute-" + phase, args)
        issue = None
        if request["caseId"] == "I10":
            try:
                self._observe_loss(request)
            except (ValueError, OSError, subprocess.SubprocessError) as exc:
                issue = exc
        code, _ = self._finish(*handle, 2400, 32 << 20)
        run_id = request["correlationId"]
        info = self._text("status", transport_arguments("status", run_id, phase))
        state = stage.decode(info.encode())
        require(state in ({"status": "ready"}, {"status": "available"}), "Missing guest result")
        status, archive = self._finish(
            *self._open("collect", transport_arguments("collect", run_id, phase)), 600, MAX_RAW)
        require(status == 0, "Incomplete raw observation")
        result = evidence.capture(archive, self.root / phase, request, phase, driver.contract.validate_result)
        require(state["status"] == "ready" and code in (0, 1), "Unsettled guest transport")
        require((result["status"] == "failed") == (code != 0), "Conflicting guest exit and result")
        if issue is not None:
            raise ValueError("Lost observer evidence") from issue
        if request["caseId"] == "I10" and result["status"] == "passed":
            handoff = stage.decode((self.root / "handoff.json").read_bytes())
            require(all(handoff[k] == result["observations"][k] for k in ("operationId", "jobId")),
                    "Observer and recovery identity differ")
        return result

    def reboot(self, original):
        require(original == self.observe(), "Changed pre-reboot identity")
        journal(self.root / "reboot-intent.json", original)
        self._command("reboot", [*SUDO, "/usr/bin/systemctl", "--no-block", "reboot"], allowed=(0, 255))
        deadline = time.monotonic() + 240
        while time.monotonic() < deadline:
            time.sleep(3)
            code, file = self._command("wait-login", PROBE, allowed=(0, 255), timeout=15)
            if code == 0 and cases.uuid4(file.read_text().strip()) != original["bootId"]:
                break
        else:
            raise ValueError("Reboot not observed")
        current = self.observe()
        require(current["bootId"] != original["bootId"] and current["disk"] == original["disk"]
                and current["deploymentId"] == original["deploymentId"], "Reboot continuity failed")
        journal(self.root / "reboot-receipt.json", current)
        return current

    def retire(self, request, seal):
        response = self._text("retire", transport_arguments("retire", request["correlationId"], seal), timeout=180)
        require(stage.decode(response.encode()) == {"status": "retired"}, "Guest stage removal not confirmed")
