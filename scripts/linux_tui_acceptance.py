#!/usr/bin/env python3
"""Black-box Linux package acceptance through the public vpn-control launcher.

The default smoke tier and the extended full tier never connect, update,
change login settings or use an existing workspace. --terminal xterm
allocates its own authenticated Xvfb and sends native XTEST events.
The installed full tier consists of this script, linux_tui_input.py,
linux_tui_scenarios.py, linux_tui_terminal.py and linux_tui_xterm.py.
It needs Python 3.11+, stty and ssh-keygen, plus Xvfb, xterm, the fixed
font, xdotool and util-linux script for the xterm backend. The following
command runs the installed package in a private PTY.

    python3 -EBs scripts/linux_tui_acceptance.py --launcher /opt/vpn-control/bin/vpn-control \\
      --tier full --method all --terminal pty --evidence NEW_PRIVATE_DIRECTORY

Repeat with --terminal xterm and another fresh path. Use the same public
command with --tier smoke for the non-disruptive CI check. See
linux_tui_guest.py and linux_tui_install.py for reserved guest workflows.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import traceback

from linux_tui_input import Pilot
from linux_tui_terminal import Pty, Terminal, need

METHODS = ("keyboard", "mixed", "mouse")


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def isolated_environment(root):
    """Use a positive environment list, including Java's separate notion of home."""
    home = root / "home"
    runtime = root / "xdg"
    for folder in (home, runtime):
        folder.mkdir(mode=0o700)
    return {
        "PATH": os.environ["PATH"], "HOME": str(home), "TERM": "xterm-256color",
        "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "SHELL": "/bin/sh",
        "XDG_RUNTIME_DIR": str(runtime), "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_CACHE_HOME": str(home / ".cache"), "XDG_DATA_HOME": str(home / ".local/share"),
        "JAVA_TOOL_OPTIONS": f'-Duser.home="{home}" -Duser.language=en -Duser.country=US',
    }


def owner_present(owner):
    """Include unreaped exits, which still appear in the guest process census."""
    if owner is None:
        return False
    try:
        row = Path(f"/proc/{owner['pid']}/stat").read_text().rsplit(")", 1)[1].split()
    except (FileNotFoundError, ProcessLookupError):
        return False
    return int(row[19]) == owner["startTicks"]


class Workspace:
    """One new workspace, private home and epoch-pinned public CLI per case."""

    def __init__(self, root, launcher, method):
        root.mkdir(mode=0o700)
        self.root, self.method = root, method
        self.env = isolated_environment(root)
        self.files = root / "Files 東京"
        self.files.mkdir(mode=0o700)
        self.state = root / "TUI Москва"
        self.endpoint = self.state / "activation.port"
        self.command = [str(launcher), "--state-dir", str(self.state)]
        self.epoch = None
        self.closing = False
        self.native_prompt = False
        self.installed_guest = False
        self.backend = Pty
        self.clients = 0

    def record(self, event, **values):
        with (self.root / "events.jsonl").open("a", encoding="utf-8") as log:
            print(json.dumps(dict(time=time.time_ns(), event=event, **values)), file=log, flush=True)

    def invoke(self, *args):
        result = subprocess.run([*self.command, *args], cwd=self.files, env=self.env,
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=45)
        # HotSpot announces this exact fixture setting on stderr.
        banner = ("Picked up JAVA_TOOL_OPTIONS: " + self.env["JAVA_TOOL_OPTIONS"] + "\n").encode()
        result.stderr = result.stderr.removeprefix(banner)
        self.record("cli", command=args, status=result.returncode,
                    stdoutSha256=hashlib.sha256(result.stdout).hexdigest(),
                    stderrSha256=hashlib.sha256(result.stderr).hexdigest())
        return result

    def preflight(self):
        result = self.invoke("tui", "--help")
        need(result.returncode == 0 and not result.stderr and b"tui [--help]" in result.stdout
             and b"Ctrl+P" in result.stdout and b"Ctrl+C" in result.stdout, "Invalid non-interactive TUI help")
        failure = self.invoke("tui")
        need(failure.returncode == 2 and not failure.stdout and b"interactive Linux terminal" in failure.stderr,
             "Redirected TUI did not refuse non-terminal input")
        need(not self.endpoint.exists() and not (self.state / "workspace.json").exists(),
             "Help or redirected input started a controller")

    def descriptor(self):
        info = self.endpoint.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077,
             "Expected a private controller endpoint")
        value = json.loads(self.endpoint.read_bytes())
        need(self.epoch and value["controllerId"] == self.epoch, "Controller identity changed unexpectedly")
        return value

    def guard(self):
        return self.descriptor()["controllerId"]

    def retiring_owner(self):
        if not self.installed_guest:
            return None
        descriptor = self.descriptor()
        if "linuxAuthorizationOwner" not in descriptor:
            # Older endpoints have no process identity. Never guess a PID
            # or relax the next pass's independent guest admission.
            return None
        owner = descriptor["linuxAuthorizationOwner"]
        need(type(owner) is dict and all(type(owner.get(k)) is int for k in ("pid", "uid", "startTicks"))
             and owner["pid"] > 1 and owner["uid"] == os.getuid() and owner["startTicks"] > 0,
             "Invalid controller process identity")
        proc = Path("/proc") / str(owner["pid"])
        need(proc.stat().st_uid == owner["uid"] and (proc / "exe").samefile(self.command[0])
             and b"\0--state-dir\0" + os.fsencode(self.state) + b"\0" in (proc / "cmdline").read_bytes()
             and owner_present(owner), "Wrong controller process generation or workspace")
        self.record("retiring", controller=self.epoch, pid=owner["pid"], startTicks=owner["startTicks"])
        return owner

    def cli(self, *args, code="OK", rc=0):
        identity = self.guard()
        result = self.invoke("--json", "--controller-id", identity, *args)
        value = json.loads(result.stdout)
        self.record("reply", **{name: value.get(name) for name in (
            "controllerId", "requestId", "operationId", "configurationRevision", "code", "final")})
        need(result.returncode == rc and not result.stderr and value.get("ok") == (rc == 0)
             and value.get("schemaVersion") == 1 and value.get("code") == code
             and value.get("controllerId") == identity and value.get("requestId")
             and value.get("final") == (code != "ACCEPTED") and type(value.get("configurationRevision")) is int,
             f"Bad pinned CLI result for {args[0]} ({value.get('code')})")
        return value

    def data(self, *args):
        return self.cli(*args)["data"]

    def disconnected(self):
        status = self.cli("status")
        need(status["data"]["runtimeRunning"] is False, "Unexpectedly connected runtime")
        return status["configurationRevision"]

    def gone(self, owner=None):
        deadline = time.monotonic() + 20
        while self.endpoint.exists() or (self.state / "frontend.port").exists() or owner_present(owner):
            need(time.monotonic() < deadline, "Unresolved controller shutdown")
            time.sleep(0.1)
        self.record("closed", controller=self.epoch)
        self.epoch = None
        self.closing = False

    def shutdown(self, *, failed_proxy=None):
        if not self.epoch:
            need(not self.endpoint.exists(), "Unclaimed owner in a fresh workspace")
            return
        # Never dispatch a second quit if the first request's outcome is unknown.
        need(not self.closing, "Original shutdown requires reconciliation")
        if failed_proxy is None:
            revision = self.disconnected()
            owner = self.retiring_owner()
        else:
            need(self.installed_guest, "Proxy cleanup requires a reserved guest")
            owner = self.retiring_owner()
            need(owner is not None, "Unconfirmed guest owner")
            status = self.cli("status")
            current = status["data"]
            need(current["runtimeRunning"] is True and failed_proxy["runtimeRunning"] is True
                 and current["activeMode"] == failed_proxy["activeMode"] == "proxy-only"
                 and all(current[k] and current[k] == failed_proxy[k] for k in ("runtimeId", "activeLocationId")),
                 "Guest proxy changed before failed GUI cleanup")
            revision = status["configurationRevision"]
        self.closing = True
        self.cli("--if-revision", str(revision), "quit")
        self.gone(owner)

    @contextmanager
    def client(self):
        self.clients += 1
        folder = self.root / f"tty-{self.clients}"
        with Terminal(self.backend, [*self.command, "tui"], self.files, self.env, folder) as tty:
            self.record("open", client=folder.name, pid=tty.driver.process.pid)
            try:
                tty.start(lambda f: f.has("VPN Control") and f.find("1 Main"))
                if self.epoch is None:
                    self.epoch = json.loads(self.endpoint.read_bytes())["controllerId"]
                self.record("attached", controller=self.guard(), client=folder.name)
                yield Pilot(tty, self.method, self.record)
                need(tty.driver.process.poll() is not None, "Client exited without a shell check")
            except BaseException:
                # A bounded private beforeimage is retained without printing
                # diagnostics, documents or endpoint credentials to CI logs.
                if not self.native_prompt:
                    (folder / "tail.ansi").write_bytes(tty.screen.tail)
                    (folder / "frame.json").write_text(json.dumps([vars(s) for s in tty.frame.spans]))
                raise
            self.record("restored", client=folder.name)

    def run(self, terminal, scenario):
        @contextmanager
        def graphical():
            if terminal == "xterm":
                from linux_tui_xterm import Xterm, display
                with display(self.root, self.env) as env:
                    self.env, self.backend = env, Xterm
                    yield
            else:
                yield

        with graphical():
            try:
                scenario(self)
            finally:
                if not self.closing:
                    self.shutdown()


def main():
    from linux_tui_scenarios import extended, smoke

    tier = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    tier.add_argument("--tier", choices=("smoke", "full", "guest"), default="smoke")
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False, parents=[tier],
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--launcher", required=True, type=Path)
    parser.add_argument("--terminal", choices=("pty", "xterm"), default="pty")
    parser.add_argument("--method", choices=(*METHODS, "all"), default="all")
    parser.add_argument("--case", dest="cases", action="append", choices=[s.__name__ for s in (smoke, *extended)],
                        help="Run one named case for focused diagnosis (repeatable)")
    parser.add_argument("--evidence", type=Path, help="Fresh private evidence directory")
    if tier.parse_known_args()[0].tier == "guest":
        from linux_tui_guest import arguments
        arguments(parser)
    args = parser.parse_args()
    if args.tier == "guest":
        from linux_tui_guest import scenario, validate_options
        validate_options(args)
    os.umask(0o077)
    need(sys.platform == "linux", "Linux only")
    launcher = args.launcher.absolute()
    need(launcher.name == "vpn-control" and launcher.is_file() and os.access(launcher, os.X_OK),
         "Supply the executable public vpn-control launcher")
    if args.evidence:
        evidence = args.evidence.absolute()
        evidence.mkdir(mode=0o700, parents=True)
    else:
        evidence = Path(tempfile.mkdtemp(prefix="vpn-tui-"))
    product = [launcher, *sorted((launcher.resolve().parents[1] / "lib/app").glob("desktopApp-*.jar"))]
    scripts = sorted(Path(__file__).resolve().parent.glob("linux_tui_*.py"))
    inputs = [*product, *scripts]
    manifest = {str(p): digest(p) for p in inputs}
    (evidence / "inputs.json").write_text(json.dumps(manifest, indent=2))
    methods = METHODS if args.method == "all" else (args.method,)
    scenarios = [smoke, *(extended if args.tier == "full" else ())]
    if args.cases:
        scenarios = [s for s in (smoke, *extended) if s.__name__ in args.cases]
    if args.tier == "guest":
        scenarios = [scenario(args)]
    failures = []
    for method in methods:
        for scenario in scenarios:
            name = f"{args.terminal}-{method}-{scenario.__name__}"
            print(f"[linux-tui] {name}", flush=True)
            ws = Workspace(evidence / name, launcher, method)
            try:
                ws.run(args.terminal, scenario)
                ws.record("passed")
            except Exception as exc:
                failures.append(name)
                (ws.root / "failure.txt").write_text(traceback.format_exc())
                ws.record("failed", reason=type(exc).__name__)
                print(f"[linux-tui] {name} failed ({type(exc).__name__})", file=sys.stderr, flush=True)
    # A successful one-shot installation verifies the replacement against
    # its own same-source package receipt, not the old installed files.
    stable = scripts if args.tier == "guest" and args.guest_case == "install" else inputs
    need(all(manifest[str(p)] == digest(p) for p in stable), "Launcher, application or driver changed during the pass")
    if failures:
        print(f"[linux-tui] {len(failures)} failures. Private evidence at {evidence}", file=sys.stderr)
        return 1
    if not args.evidence:
        shutil.rmtree(evidence)
    print(f"[linux-tui] {len(methods) * len(scenarios)} cases passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
