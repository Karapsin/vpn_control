"""Private observations of the installed launcher and a single owned epoch.

One process runs exactly one case. Commands have separate evidence directories.
A transport loss does not authorize a retry or a replacement controller.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import stat
import subprocess as sp
import tarfile
import threading
import time
import uuid
import zipfile
from pathlib import Path

import windows_document_client as wire


class Unknown(RuntimeError):
    """Leave the original operation and owner intact for reconciliation."""


def need(value, reason):
    if not value:
        raise AssertionError(reason)


def uid():
    return str(uuid.uuid4())


def dump(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def ticks(pid):
    return int(Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()[19])


def private_directory(path):
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    need(
        stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077,
        "private-directory",
    )
    return path


def package_identity(source, launcher, application):
    """Compare deployed binaries to the package, even on same-version rebuilds."""
    expected = {str(p).lstrip("/"): p for p in (launcher, application)}
    measured = {}
    with tarfile.open(fileobj=source, mode="r|") as archive:
        for member in archive:
            key = member.name.removeprefix("./")
            if key not in expected:
                continue
            need(member.isreg() and key not in measured, "ambiguous package binary")
            with archive.extractfile(member) as item, expected[key].open("rb") as installed:
                measured[key] = hashlib.file_digest(item, "sha256").hexdigest()
                need(
                    measured[key] == hashlib.file_digest(installed, "sha256").hexdigest(), "package mismatch"
                )
    need(measured.keys() == expected.keys(), "missing package binary")
    return measured


class DesktopSession:
    exe = Path("/opt/vpn-control/bin/vpn-control")

    def __init__(self, root, request, source):
        self.root, self.request, self.source = root, request, source
        self.scratch = root.parent / ".desktop-state"
        self.scratch.mkdir(mode=0o700)
        self.owner_env = os.environ.copy()
        self.lock = threading.Lock()
        self.epochs = set()
        self.owner = None
        self.frontend = None
        self.counter = 0
        self.active = {}
        self.stop_fixtures = []
        self.choose("main")

    def put(self, name, content):
        path = self.root / name
        with path.open("xb") as f:
            f.write(content if isinstance(content, bytes) else content.encode())
        return str(path)

    def event(self, name, info):
        with self.lock, (self.root / "journal.jsonl").open("a") as f:
            print(
                dump(dict(time=time.time_ns(), mono=time.monotonic_ns(), event=name, info=info)),
                file=f,
                flush=True,
            )
            os.fsync(f.fileno())

    def start(self, args, inp="", env=None, mask=0o077, cwd=None):
        args = list(map(str, args))
        folder = self.root / f"op-{self.counter:04d}"
        self.counter += 1
        folder.mkdir()
        self.put(folder / "stdin", inp)
        self.event(
            "submit",
            dict(args=args, dir=folder.name, mask=oct(mask), stdin=sha((folder / "stdin").read_bytes())),
        )
        with (
            (folder / "stdout").open("xb") as out,
            (folder / "stderr").open("xb") as err,
            (folder / "stdin").open("rb") as src,
        ):
            p = sp.Popen(
                args,
                cwd=cwd or self.root,
                stdin=src,
                stdout=out,
                stderr=err,
                env=env,
                start_new_session=True,
                umask=mask,
            )
        p.folder = folder
        self.active[p.pid] = p
        self.event("started", dict(dir=folder.name, pid=p.pid, ticks=ticks(p.pid)))
        return p

    def finish(self, p, timeout=120):
        try:
            rc = p.wait(timeout)
        except sp.TimeoutExpired as error:
            raise Unknown(p.folder.name) from error
        self.active.pop(p.pid)
        out, err = [(p.folder / k).read_bytes() for k in ("stdout", "stderr")]
        self.event("exit", dict(dir=p.folder.name, rc=rc, stdout=sha(out), stderr=sha(err)))
        return rc, out, err

    def util(self, *args):
        rc, out, _ = self.finish(self.start(args))
        need(rc == 0, "fixture setup " + str(args[0]))
        return out

    def admit(self):
        info = platform.freedesktop_os_release()
        need(
            info["ID"] == "ubuntu" and info["VERSION_ID"] == "24.04" and platform.machine() == "x86_64",
            "guest",
        )
        need(
            self.exe.is_file() and self.exe.resolve() == self.exe and self.exe.stat().st_uid == 0, "launcher"
        )
        need(
            self.util("dpkg-query", "-S", self.exe).decode().strip() == f"vpn-control: {self.exe}", "package"
        )
        need(not self.util("dpkg", "-V", "vpn-control").strip(), "modified installation")
        from linux_acceptance_desktop_contract import staged_package

        package = staged_package(self.source.parent, "target")
        installed = self.util("dpkg-query", "-W", "--showformat=${Version}", "vpn-control").decode().strip()
        need(
            self.util("dpkg-deb", "-f", package, "Version").decode().strip() == installed, "installed version"
        )
        (application,) = self.exe.parents[1].joinpath("lib/app").glob("desktopApp-*.jar")
        need(application.resolve() == application and application.stat().st_uid == 0, "application")
        command = ["dpkg-deb", "--fsys-tarfile", str(package)]
        self.event("inspect", dict(argv=command))
        with sp.Popen(command, stdout=sp.PIPE) as producer:
            with producer.stdout as source:
                measured = package_identity(source, self.exe, application)
                while source.read(65536):
                    pass
            need(producer.wait(timeout=90) == 0, "package payload")
        with zipfile.ZipFile(application) as jar, jar.open("bin/linux-amd64/sing-box") as runtime:
            need(
                hashlib.file_digest(runtime, "sha256").hexdigest() == self.request["runtimeSha256"],
                "packaged runtime mismatch",
            )
        self.launcher = measured[str(self.exe).lstrip("/")]
        self.event(
            "admitted",
            dict(uid=os.getuid(), executable=self.launcher, package=measured, request=self.request),
        )

    def guard(self):
        if self.owner.poll() is not None or not self.endpoint.exists():
            raise Unknown("owner lost")
        info = self.endpoint.lstat()
        if not (
            stat.S_ISREG(info.st_mode)
            and info.st_uid == os.getuid()
            and not info.st_mode & 0o077
            and json.loads(self.endpoint.read_bytes()) == self.ep
        ):
            raise Unknown("endpoint replaced")

    def cli(self, *args, inp="", human=False, pin=True, mask=0o077):
        if pin:
            self.guard()
        options = [] if human else ["--json"]
        if pin:
            options += ["--controller-id", self.ep["controllerId"]]
        return self.start([*self.command, *options, *args], inp, mask=mask)

    def read(self, p, rc=0, human=False, code=None):
        status, out, err = self.finish(p)
        if not human:
            try:
                result = json.loads(out)
            except ValueError as error:
                raise Unknown("malformed reply") from error
            self.event(
                "reply",
                {
                    k: result.get(k)
                    for k in (
                        "controllerId",
                        "code",
                        "operationId",
                        "requestId",
                        "configurationRevision",
                        "final",
                    )
                },
            )
            if result.get("code") in ("TIMEOUT", "OUTCOME_UNKNOWN"):
                raise Unknown("unresolved")
            need(not err and result["schemaVersion"] == 1, "JSON streams")
            if (
                "--controller-id" in p.args
                and status == 0
                and result["controllerId"] != self.ep["controllerId"]
            ):
                raise Unknown("reply from replacement owner")
            if status == 0 and not result.get("final") and result.get("code") != "ACCEPTED":
                raise Unknown("unfinished success")
            if code:
                need(result["code"] == code, "unexpected " + result["code"])
            need((status == 0) == (result["code"] in ("OK", "ACCEPTED")), "success metadata")
        else:
            need((not err if status == 0 else not out and bool(err)), "human streams")
        need(status in (rc if isinstance(rc, tuple) else (rc,)), f"{p.folder.name} exit {status}")
        return out if human else result

    def call(self, *args, rc=0, human=False, code=None, **opts):
        return self.read(self.cli(*args, human=human, **opts), rc, human, code)

    def data(self, *args, **opts):
        return self.call(*args, **opts)["data"]

    def rev(self):
        return self.call("status")["configurationRevision"]

    def choose(self, name):
        need(self.owner is None, "unclosed owner")
        default = self.request["caseId"] == "I01"
        self.work = (
            Path.home() / ".vpn-control-desktop" if default else self.scratch / ("State 東京 🌍 " + name)
        )
        self.command = [self.exe] if default else [self.exe, "--state-dir", self.work]
        self.workspace = self.work / "workspace.json"
        self.endpoint = self.work / "activation.port"

    def boot(self, graphical=False):
        need(self.owner is None and not self.endpoint.exists(), "orphan")
        need(self.launcher == sha(self.exe.read_bytes()), "launcher changed")
        self.owner = self.start(self.command + ([] if graphical else ["serve"]), env=self.owner_env)
        for _ in range(400):
            if self.owner.poll() is not None:
                raise Unknown("early exit")
            if self.endpoint.is_file():
                self.ep = json.loads(self.endpoint.read_bytes())
                break
            time.sleep(0.1)
        else:
            raise Unknown("startup timeout")
        self.guard()
        epoch = self.ep["controllerId"]
        need(epoch not in self.epochs, "reused epoch")
        self.epochs.add(epoch)
        self.client = wire.Client(
            {k: self.ep[k] for k in ["port", "controllerId", "token", "documentTransfers"]},
            self.guard,
            self.event,
        )
        need(self.call("status")["controllerId"] == epoch, "identity")

    def close(self):
        if self.data("status")["runtimeRunning"]:
            raise Unknown("live connection")
        self.call("quit")
        rc, _, _ = self.finish(self.owner, 40)
        if self.frontend is not None:
            need(self.finish(self.frontend, 40)[0] == 0, "frontend exit")
            self.frontend = None
        for _ in range(100):
            if not self.endpoint.exists() and not (self.work / "frontend.port").exists():
                break
            time.sleep(0.1)
        else:
            raise Unknown("stale endpoint")
        self.owner = None
        need(rc == 0, "owner exit")
        if self.workspace.exists():
            self.put("closed-" + self.ep["controllerId"], self.workspace.read_bytes())

    def cold(self):
        self.close()
        self.boot()

    def reader(self, *args):
        p = self.cli(*args)
        for _ in range(200):
            if b"\n" in (p.folder / "stdout").read_bytes():
                break
            need(p.poll() is None, "watch died")
            time.sleep(0.1)
        else:
            raise Unknown("watch timeout")
        p.terminate()
        _, out, err = self.finish(p)
        need(
            out
            and not err
            and all(
                json.loads(line)["controllerId"] == self.ep["controllerId"] and not json.loads(line)["final"]
                for line in out.splitlines()
            ),
            "watch output",
        )
        self.guard()

    def record_runtime(self):
        tool = self.work / "runtime/tools/sing-box"
        need(sha(tool.read_bytes()) == self.request["runtimeSha256"], "unexpected runtime")
        matches = []
        for cmdline in Path("/proc").glob("[0-9]*/cmdline"):
            try:
                args = cmdline.read_bytes().split(b"\0")
                if args[:3] == [bytes(tool), b"run", b"-c"] and Path(os.fsdecode(args[3])).is_relative_to(
                    self.work / "runtime"
                ):
                    pid = int(cmdline.parent.name)
                    matches.append(dict(pid=pid, ticks=ticks(pid), config=os.fsdecode(args[3])))
            except (FileNotFoundError, PermissionError, ProcessLookupError):
                continue
        need(len(matches) == 1, "runtime identity")
        self.event("runtime", matches[0])

    def second_user(self):
        self.guard()
        need(self.util("id", "-u", "vpendpoint").strip() == b"1001" and os.getuid() != 1001, "second user")
        other = ["sudo", "-n", "runuser", "-u", "vpendpoint", "--"]
        self.util(
            *other,
            "/usr/bin/python3",
            "-IB",
            "-c",
            'import os,sys\nif os.getuid()!=1001:raise SystemExit(2)\ntry:os.open(sys.argv[1],os.O_RDONLY|os.O_NOFOLLOW)\nexcept PermissionError:print("EACCES")\nelse:raise SystemExit(3)',
            self.endpoint,
        )
        p = self.start(
            [
                *other,
                self.exe,
                "--state-dir",
                self.work,
                "--controller-id",
                self.ep["controllerId"],
                "--json",
                "status",
            ]
        )
        reply = self.read(p, rc=2)
        need(
            reply["controllerId"] is None
            and not reply["data"]
            and reply["code"] in ("PERMISSION_DENIED", "INCOMPATIBLE_PROTOCOL", "UNAVAILABLE"),
            "disclosure",
        )
        self.guard()
