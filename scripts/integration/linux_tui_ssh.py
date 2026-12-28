"""One sealed Ubuntu DEB TUI SSH task in the coordinator's dedicated guest."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import pwd
import re
import shlex
import shutil
import stat
import subprocess as sp
import sys
import tarfile
import time
import traceback
import uuid
import zipfile

HOME = Path("/home/vpnfixture")
PUBLIC = Path("/opt/vpn-control/bin/vpn-control")
INPUT = Path("/opt/tui-input")
BOOT = Path("/proc/sys/kernel/random/boot_id")
ACTIVE = HOME / ".tui-ssh-active"
SCRIPT = Path(__file__)
PYTHON = "/usr/bin/python3"
SSHD = "/usr/sbin/sshd"
PORT = 28723
TERM = ("pty", "xterm")
METHOD = ("keyboard", "mixed", "mouse")
PROTOCOL = "linux-tui-ssh-v1"
CASES = {"ssh": "C20", "ssh-drop": "TUI-SSH-DROP"}
PLAN_LIMIT = 32 << 10
FILE_LIMIT = 1 << 20
TOTAL_LIMIT = 4 << 20
PACKAGED = {f"scripts/linux_tui_{m}.py" for m in "acceptance input scenarios terminal xterm".split()}
HARNESS = PACKAGED | {"scripts/linux_tui_guest.py", "scripts/linux_tui_install.py"}
DRIVERS = HARNESS | {
    "agent_tools/windows_document_client.py", "scripts/integration/socks_http_fixture.py",
    "scripts/integration/linux_acceptance_ubuntu_seat.sh",
    *(f"scripts/{m}.py" for m in ("arch_public_update fixture_environment linux_fixture_auth "
                                 "macos_packaging_jdk_preflight prepare_desktop_update_fixture "
                                 "rpm_public_update test_linux_public_install").split()),
    *(f"scripts/integration/linux_acceptance_{m}.py" for m in (
        "common desktop desktop_cases desktop_contract desktop_dns desktop_gui desktop_session "
        "sni ssh ssh_peer suite_bundle terminal terminal_contract traffic tray ubuntu_install").split()),
}
ENV = dict(HOME=str(HOME), USER="vpnfixture", LOGNAME="vpnfixture", LANG="C.UTF-8", LC_ALL="C.UTF-8",
           SHELL="/bin/bash", PATH="/usr/sbin:/usr/bin:/sbin:/bin")


def need(value, reason):
    if not value:
        raise RuntimeError(reason)


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def save(path, data):
    tmp = path.with_name(path.name + ".pending")
    with tmp.open("x") as f:
        print(json.dumps(data, sort_keys=True), file=f)
        f.flush()
        os.fsync(f.fileno())
    # Publish only once, including when a previous observer disappeared.
    os.link(tmp, path, follow_symlinks=False)
    tmp.unlink()
    fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read(path):
    with path.open("rb") as stream:
        raw = stream.read(FILE_LIMIT + 1)
    need(len(raw) <= FILE_LIMIT, "Oversized observation")
    return json.loads(raw)


def trusted(path, directory=False, uid=0):
    s = path.lstat()
    if uid == 1000 and not directory and s.st_nlink == 2:
        # A writer may have just linked the new receipt but not yet
        # removed its private pending name. Never accept two links.
        for _ in range(10):
            time.sleep(.01)
            s = path.lstat()
            if s.st_nlink == 1:
                break
    need(path.resolve(strict=True) == path and s.st_uid == uid and
         (stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode) and s.st_nlink == 1) and
         not s.st_mode & (0o077 if uid else 0o022), "Unsafe directory or file identity")
    return path


def private(path, directory=False):
    return trusted(path, directory, 1000)


def mkdir(path):
    path.mkdir(mode=0o700)
    return private(path, True)


def until(fn, reason, seconds=20):
    end = time.monotonic() + seconds
    while True:
        value = fn()
        if value:
            return value
        need(time.monotonic() < end, reason)
        time.sleep(0.12)


def process(pid):
    need(type(pid) is int and 1 < pid < 2**23, "Invalid process identity")
    parts = (Path("/proc") / str(pid) / "stat").read_text().rsplit(")", 1)[1].split()
    need(parts[0] not in ("X", "Z"), "Original actor exited")
    return dict(pid=pid, ticks=int(parts[19]))


def alive(identity):
    try:
        return process(identity["pid"]) == identity
    except (FileNotFoundError, ProcessLookupError, RuntimeError):
        return False


def query(*args):
    return sp.check_output(args, stdin=sp.DEVNULL, env=ENV, timeout=15)


def verified_stage(root, expected):
    trusted(root, True)
    need(not root.stat().st_mode & 0o222, "Writable staging directory")
    actual = {}
    for path in root.rglob("*"):
        directory = path.is_dir()
        trusted(path, directory)
        need(not path.lstat().st_mode & 0o222, "Writable source file")
        if not directory:
            actual[path.relative_to(root).as_posix()] = sha(path)
    need(actual == expected, "Source or package differs from the original upload")


def rows(plan):
    need(plan["terminal"] == "both" and plan["method"] == "all" and plan["case"] in CASES,
         "Only complete dedicated tasks are supported")
    for terminal in TERM:
        for method in METHOD:
            yield terminal, method, f"{terminal}-{method}-{plan['case']}"


def canonical(plan):
    return (json.dumps(plan, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def fixed_plan(raw, pin):
    """Validate the entire immutable envelope before any guest action or import."""
    need(type(raw) is bytes and 0 < len(raw) <= PLAN_LIMIT and hashlib.sha256(raw).hexdigest() == pin,
         "Wrong task seal")
    p = json.loads(raw)
    fields = {"protocol", "source", "driver", "boot", "token", "tag", "supervisor", "case", "terminal",
              "method", "packages", "installed", "scripts", "tree", "runtimeSha256"}
    need(p.keys() == fields and canonical(p) == raw and p["protocol"] == PROTOCOL and len(list(rows(p))) == 6
         and all(str(uuid.UUID(p[k], version=4)) == p[k] for k in ("boot", "token")) and p["boot"] != p["token"]
         and re.fullmatch("[a-z0-9][a-z0-9-]{0,31}", p["tag"]) and re.fullmatch("[a-f0-9]{40}", p["source"])
         and p["source"] == p["driver"] and p["installed"] in (["target"], ["base", "target"]),
         "Invalid fixed task")
    packs, scripts, tree = p["packages"], p["scripts"], p["tree"]
    jar, = (name for name in tree if re.fullmatch(r"/opt/vpn-control/lib/app/desktopApp-[0-9a-f]+\.jar", name))
    target, = (name for name in packs if re.fullmatch(r"target/vpn-control[-_][a-zA-Z0-9_.+-]+\.deb", name))
    base, = (name for name in packs if re.fullmatch(r"base/vpn-control[-_][a-zA-Z0-9_.+-]+\.deb", name))
    need(packs.keys() == PACKAGED | {base, target, "manifest.json", "base/SHA256SUMS.txt",
                                     "base/update-manifest.json", "scripts/integration/linux_tui_package.py"}
         and scripts.keys() == DRIVERS and all(scripts[k] == packs[k] for k in PACKAGED)
         and tree.keys() == {str(PUBLIC), jar}
         and all(re.fullmatch("[a-f0-9]{64}", digest) for digest in (
             p["supervisor"], p["runtimeSha256"], *packs.values(), *scripts.values(), *tree.values())),
         "Unpinned package, harness or installed application")
    return p


def request_for(plan):
    target, = (v for k, v in plan["packages"].items() if k.startswith("target/"))
    return dict(caseId=CASES[plan["case"]], route="direct", correlationId=plan["token"], bootId=plan["boot"],
                sourceSha=plan["source"], targetSha256=target, runtimeSha256=plan["runtimeSha256"])


def case_root(work, row):
    return work / "cases" / row / row


def workspace(work, row):
    return case_root(work, row) / "TUI Москва"


def restricted_command(work, row):
    return [str(PUBLIC), "--state-dir", str(workspace(work, row)), "tui"]


def selected_row(plan, work, command):
    matches = [row for _, _, row in rows(plan) if shlex.join(restricted_command(work, row)) == command]
    need(plan["case"] == "ssh-drop" and len(matches) == 1, "Only the selected guest TUI is authorized")
    return matches[0]


def verify_plan(pin, action):
    need(sys.flags.isolated and sys.dont_write_bytecode and sys.platform == "linux" and
         re.fullmatch("[0-9a-f]{64}", pin), "Use isolated, pinned Linux Python")
    trusted(Path("/opt"), True)
    trusted(SCRIPT.parent, True)
    trusted(SCRIPT)
    file = trusted(SCRIPT.with_name("plan.json"))
    need(0 < file.stat().st_size <= PLAN_LIMIT and set(SCRIPT.parent.iterdir()) == {file, SCRIPT}
         and not any(p.stat().st_mode & 0o222 for p in (file, SCRIPT, SCRIPT.parent)),
         "Wrong or writable supervisor plan")
    plan = fixed_plan(file.read_bytes(), pin)
    token = plan["token"]
    need(SCRIPT == Path("/opt/tui-ssh-" + token) / "supervisor.py" and plan["supervisor"] == sha(SCRIPT),
         "Unrecognized supervisor")
    user = pwd.getpwnam("vpnfixture")
    uid = 0 if action == "serve" else 1000
    need(os.getuid() == os.geteuid() == uid and os.getgid() == os.getegid() == uid and
         (user.pw_uid, user.pw_gid, user.pw_dir) == (1000, 1000, str(HOME)) and
         HOME.resolve() == HOME and HOME.stat().st_uid == 1000 and not HOME.stat().st_mode & 0o022,
         "Wrong guest user")
    if uid == 0:
        need(plan["case"] == "ssh-drop" and os.getenv("SUDO_UID") == "1000" and os.getenv("SUDO_USER") == "vpnfixture",
             "No root access except the dedicated guest listener")
    release = platform.freedesktop_os_release()
    pci = Path("/sys/bus/pci/devices/0000:00:01.0")
    need(BOOT.read_text().strip() == plan["boot"] == str(uuid.UUID(plan["boot"], version=4)) and
         (release["ID"], release["VERSION_ID"], platform.machine(), platform.node()) ==
         ("ubuntu", "24.04", "x86_64", "vpn-install-x86") and
         (pci / "vendor").read_text().strip() == "0x1234" and (pci / "device").read_text().strip() == "0x1111"
         and query("/usr/bin/systemd-detect-virt", "--vm").strip() == b"kvm", "Wrong boot or test VM")
    work = HOME / ("tui-ssh-" + token)
    return plan, work


def role_marker(case, boot):
    need(case in CASES and str(uuid.UUID(boot, version=4)) == boot, "Invalid role")
    return HOME / f".tui-ssh-once-{boot}-{case}.json"


def fresh(plan, work):
    need(not any(os.path.lexists(p) for p in (work, ACTIVE, role_marker(plan["case"], plan["boot"]))),
         "Existing attempt. Observe the original only.")


def bound(work, pin):
    private(work, True)
    claim = read(private(work / "intent.json"))
    role = role_marker(claim["case"], claim["boot"])
    need(claim == dict(work=str(work), pin=pin, case=claim["case"], boot=BOOT.read_text().strip())
         and read(private(role)) == claim, "Wrong original attempt")
    return claim


def held(work, pin):
    claim = bound(work, pin)
    private(ACTIVE, True)
    need(read(private(ACTIVE / "owner.json")) == claim and not (work / "result.json").exists(), "Reservation lost")
    return claim


def original_worker(work, pin):
    held(work, pin)
    owner = read(private(work / "worker.json"))
    need(alive(owner) and (Path("/proc") / str(owner["pid"])).stat().st_uid == 1000, "Worker changed")


def qualify(plan):
    drivers = Path("/opt/tui-drivers-" + plan["tag"])
    verified_stage(drivers, plan["scripts"])
    verified_stage(INPUT, plan["packages"])
    integration = drivers / "scripts/integration"
    sys.path[:0] = [str(INPUT / "scripts/integration"), str(integration), str(drivers / "agent_tools")]
    import linux_tui_package as package
    from linux_acceptance_tray import census

    need(Path(package.__file__) == INPUT / package.DRIVER, "Wrong installer module")
    package.idle()
    need(not census(), "Busy guest")
    pkg = package.inventory(INPUT, "deb", plan["source"], locked=True)
    checkpoint = HOME / "tui"
    private(checkpoint, True)
    identity = dict(boot=plan["boot"], evidence=str(checkpoint), manifestSha256=plan["packages"]["manifest.json"])
    target = trusted(INPUT / pkg["packages"]["target"])
    record = read(private(checkpoint / "installed.json"))
    snapshot = record["installations"]["target"]
    tree = package.installed("deb")
    need(read(INPUT / "manifest.json") == pkg and read(private(HOME / ".tui-package-claim.json")) == identity
         and all(record[k] == v for k, v in identity.items()) and snapshot["tree"] == tree
         and sorted(record["installations"]) == plan["installed"]
         and snapshot["version"] == pkg["targetVersion"] and snapshot["packageSha256"] == sha(target),
         "Wrong installed application or package checkpoint")
    jar, = PUBLIC.parents[1].joinpath("lib/app").glob("desktopApp-*.jar")
    with zipfile.ZipFile(jar) as archive, archive.open("bin/linux-amd64/sing-box") as stream:
        runtime = hashlib.file_digest(stream, "sha256").hexdigest()
    request = request_for(plan)
    need(tree == plan["tree"] and sha(target) == request["targetSha256"] and runtime == request["runtimeSha256"],
         "Installed application differs from the frozen package")
    tools = ["sshd", "ssh-keygen", "ssh", "ip", "ss", "sudo", "openssl", "curl", "keytool", "stty",
             "dpkg", "dpkg-query", "dpkg-deb", "runuser"]
    tools.extend(["Xvfb", "xterm", "xdotool", "script"])
    missing = [command for command in tools if not shutil.which(command, path=ENV["PATH"])]
    need(not missing, "Missing guest prerequisites " + ", ".join(missing))
    trusted(Path(SSHD))
    need(Path("/run/sshd").is_dir() and not query("ip", "-o", "link", "show", "type", "tun"),
         "Missing SSH service directory or occupied tunnel")
    need(not query("sudo", "-n", "true"), "No unattended guest sudo")
    if plan["case"] == "ssh":
        ns = "vc-" + plan["token"][:8]
        need(not query("ip", "-o", "route", "show", "192.0.2.0/30") and
             not os.path.lexists(Path("/run/netns") / ns), "Existing SSH namespace or route")
    for port in (PORT, 28081, 28082, 28083, 28444):
        need(not listener_rows(port), "Test listener port occupied")
    return drivers, target, request, identity, tree


def admit(plan, work):
    drivers, target, request, identity, tree = qualify(plan)
    from linux_acceptance_desktop_session import DesktopSession
    # DesktopSession.admit resolves an immutable package under its own
    # fixture tree. Supply an exact private copy, retaining original inputs.
    admission = mkdir(work / "admission")
    destination = mkdir(mkdir(mkdir(admission / "fixture") / "packages") / "target") / target.name
    shutil.copyfile(target, destination)
    destination.chmod(0o400)
    need(sha(private(destination)) == request["targetSha256"], "DEB copy differs")
    session = DesktopSession(mkdir(work / "journal"), request, mkdir(admission / "source"))
    session.admit()
    need(sha(destination) == request["targetSha256"] and not session.active, "Admission incomplete")
    save(work / "admitted.json", dict(request=request, driverSource=plan["driver"], boot=plan["boot"],
                                     manifest=identity["manifestSha256"], tree=tree))
    return session, drivers, tree


def listener_rows(port, pid=False):
    return query("ss", "-H", "-lntp" if pid else "-lnt", "sport", "=", ":" + str(port)).splitlines()


def listener_matches(lines, pid):
    return (len(lines) == 1 and len(lines[0].split()) >= 5 and
            lines[0].split()[3] == f"127.0.0.1:{PORT}".encode() and
            re.findall(rb"pid=([0-9]+),", lines[0]) == [str(pid).encode()])


def files(work):
    return private(private(work / ".desktop-state", True) / "drop", True)


def server_arguments(directory, pin):
    forced = shlex.join([PYTHON, "-IB", str(SCRIPT), "session", pin])
    options = [
        f"Port {PORT}", "AddressFamily inet", "ListenAddress 127.0.0.1", "PidFile none",
        "UsePAM yes", "StrictModes yes", "AllowUsers vpnfixture@127.0.0.1",
        "AuthenticationMethods publickey", "PasswordAuthentication no", "KbdInteractiveAuthentication no",
        "PubkeyAuthentication yes", "PermitEmptyPasswords no", "PermitRootLogin no",
        "DisableForwarding yes", "PermitTTY yes", "PermitUserRC no", "PermitUserEnvironment no",
        "MaxSessions 1", "LoginGraceTime 20", "PrintMotd no", "PrintLastLog no", "LogLevel VERBOSE",
        "AuthorizedKeysFile " + str(directory / "authorized"), "ForceCommand " + forced,
    ]
    args = [SSHD, "-D", "-e", "-f", "/dev/null", "-h", str(directory / "host")]
    for option in options:
        args += ["-o", option]
    return args


def serve(work, pin):
    """The sole privileged process supervises its own dedicated listener."""
    original_worker(work, pin)
    directory = files(work)
    trusted(Path(SSHD))
    for name in ("authorized", "host", "host.pub", "client.pub"):
        private(directory / name)
    need(not listener_rows(PORT), "Loopback port occupied")
    args = server_arguments(directory, pin)
    sp.run([*args, "-t"], stdin=sp.DEVNULL, check=True, timeout=15)
    child = sp.Popen(args, stdin=sp.DEVNULL)
    identity = process(child.pid)

    def listening():
        need(child.poll() is None and alive(identity), "Dedicated listener exited")
        return listener_matches(listener_rows(PORT, True), child.pid)

    until(listening, "Wrong loopback listener")
    print(json.dumps(dict(server=identity, port=PORT)), flush=True)
    while not (directory / "stop-ssh").exists():
        need(child.poll() is None, "Original dedicated listener exited early")
        time.sleep(0.15)
    original_worker(work, pin)
    need(read(private(directory / "stop-ssh")) == identity and listening(), "Wrong listener cleanup identity")
    child.terminate()  # The exact still-owned Popen, never the system service.
    need(child.wait(timeout=15) in (0, -15) and not listener_rows(PORT), "Dedicated listener did not retire")


def session(plan, work, pin):
    """Allow one TTY-only command per active workspace. No arbitrary shell."""
    original_worker(work, pin)
    host, source_port, destination, port = os.environ.get("SSH_CONNECTION", "").split()
    need(host == destination == "127.0.0.1" and port == str(PORT) and source_port.isdecimal()
         and 0 < int(source_port) <= 65535
         and all(os.isatty(fd) for fd in (0, 1, 2)) and os.getenv("SSH_TTY") == os.ttyname(0),
         "Wrong session transport")
    row = selected_row(plan, work, os.environ.get("SSH_ORIGINAL_COMMAND", ""))
    current = read(private(work / "current.json"))
    need(current["row"] == row and alive(current["driver"]), "Inactive workspace")
    base = private(case_root(work, row), True)
    ep = read(private(private(workspace(work, row), True) / "activation.port"))
    owner = ep["linuxAuthorizationOwner"]
    need(owner["uid"] == 1000 and alive(dict(pid=owner["pid"], ticks=owner["startTicks"]))
         and (Path("/proc") / str(owner["pid"])).stat().st_uid == 1000,
         "Original controller missing")
    admitted = read(private(work / "admitted.json"))
    need(admitted["tree"] == plan["tree"] and all(sha(trusted(Path(path))) == digest
         for path, digest in plan["tree"].items()), "Changed launcher or application")
    save(files(work) / (row + ".session.json"), dict(process=process(os.getpid()), controller=ep["controllerId"],
                                                   opened=time.time_ns()))
    home = private(base / "home", True)
    env = dict(ENV, HOME=str(home), TERM="xterm-256color", XDG_RUNTIME_DIR=str(private(base / "xdg", True)),
               XDG_CONFIG_HOME=str(home / ".config"), XDG_CACHE_HOME=str(home / ".cache"),
               XDG_DATA_HOME=str(home / ".local/share"),
               JAVA_TOOL_OPTIONS=f'-Duser.home="{home}" -Duser.language=en -Duser.country=US')
    os.chdir(private(base / "Files 東京", True))
    os.execve(PUBLIC, restricted_command(work, row), env)


def ready_traffic(root, plan, pid=None):
    ready = read(private(root / "ready.json"))
    live = process(ready["pid"])
    need((pid is None or pid == live["pid"]) and (Path("/proc") / str(live["pid"])).stat().st_uid == 1000
         and int(ready["start"]) == live["ticks"] and ready["boot"] == plan["boot"]
         and ready["url"] == "https://198.51.100.42:28443/traffic"
         and ready["subscription"] == "https://127.0.0.1:28444/sub"
         and ready["socks"] == {"A": 28081, "B": 28082, "slow": 28083}
         and not (root / "stop").exists(), "Wrong closed traffic generation")
    return live


class Drop:
    def __init__(self, desktop, drivers, plan, work, pin):
        self.s = desktop
        self.plan = plan
        self.directory = d = mkdir(desktop.scratch / "drop")
        self.root = mkdir(desktop.scratch / "traffic")
        for port in (PORT, 28081, 28082, 28083, 28444):
            need(not listener_rows(port), "Test listener port occupied")
        for name in ("host", "client"):
            desktop.util("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "tui-fixture", "-f", d / name)
            private(d / name)
            # ssh-keygen may deliberately make only the public half 0644.
            (d / (name + ".pub")).chmod(0o600)
        client, host = [" ".join((d / (key + ".pub")).read_text().split()[:2]) for key in ("client", "host")]
        need(client.startswith("ssh-ed25519 ") and host.startswith("ssh-ed25519 ") and host != client, "Key generation")
        self.fingerprint = desktop.util("ssh-keygen", "-lf", d / "client.pub").split()[1]
        with (d / "authorized").open("x") as f:
            print('from="127.0.0.1",restrict,pty ' + client, file=f)
        with (d / "known_hosts").open("x") as f:
            print(f"[127.0.0.1]:{PORT} " + host, file=f)
        traffic = drivers / "scripts/integration/linux_acceptance_traffic.py"
        self.service = desktop.start([PYTHON, "-IB", traffic, "--directory", self.root, "serve"])
        until(lambda: (self.root / "ready.json").is_file(), "Closed traffic did not start")
        self.source = ready_traffic(self.root, plan, self.service.pid)
        self.job = desktop.start(["sudo", "-n", "--", PYTHON, "-IB", SCRIPT, "serve", pin])
        self.log = self.job.folder / "stderr"
        line = until(lambda: (self.job.folder / "stdout").read_bytes().partition(b"\n")[0]
                     if b"\n" in (self.job.folder / "stdout").read_bytes() else None, "SSH listener did not start")
        receipt = json.loads(line)
        self.server = receipt["server"]
        need(receipt["port"] == PORT, "Wrong SSH listener")
        self.guard()
        self.options = ["--traffic-dir", self.root, "--session-port", PORT, "--session-key", d / "client",
                        "--session-known-hosts", d / "known_hosts"]
        save(work / "ready.json", dict(traffic=self.source, ssh=self.server, port=PORT))

    def guard(self):
        need(self.job.poll() is None and self.service.poll() is None and alive(self.server)
             and ready_traffic(self.root, self.plan, self.service.pid) == self.source and len(listener_rows(PORT)) == 1,
             "Loopback fixtures lost")

    def evidence(self, row, events):
        receipt = read(private(self.directory / (row + ".session.json")))
        attached, = [e for e in events if e["event"] == "attached"]
        hangup, = [e for e in events if e["event"] == "ssh-disconnect"]
        traffic, = [e for e in events if e["event"] == "traffic"]
        samples = traffic["witnesses"]
        need(traffic["mode"] == "proxy" and len(samples) >= 3 and
             samples[0][0] <= receipt["opened"] < hangup["time"] < samples[-1][1]
             and receipt["controller"] == attached["controller"], "SSH was not detached during measured traffic")
        until(lambda: not alive(receipt["process"]), "Remote TUI still attached")
        return len(samples)

    def close(self):
        self.guard()
        save(self.directory / "stop-ssh", self.server)
        need(self.s.finish(self.job, 30)[0] == 0 and not listener_rows(PORT), "SSH fixture not retired")
        need(self.service.poll() is None and ready_traffic(self.root, self.plan, self.service.pid) == self.source,
             "Traffic fixture changed")
        (self.root / "stop").touch(exist_ok=False)
        need(self.s.finish(self.service, 30)[0] == 0 and
             all(not listener_rows(port) for port in (28081, 28082, 28083, 28444)), "Traffic fixture not retired")
        # No permanent account keys or login authorizations were created.
        for path in (self.directory / "authorized", self.directory / "client", self.directory / "host",
                     self.root / "traffic.key"):
            private(path).unlink()


class Route:
    def __init__(self, desktop, drivers, plan, work, pin):
        from linux_acceptance_ssh import Peer
        self.plan = plan
        self.peer = peer = Peer(desktop)
        peer.start()
        self.root = peer.root
        self.source = ready_traffic(peer.root, plan)
        self.fingerprint = peer.fingerprint
        self.log = peer.jobs[0].folder / "stderr"
        self.guard()
        self.options = ["--traffic-dir", peer.root, "--ssh-key", peer.root / "profile",
                        "--ssh-host", "192.0.2.2", "--ssh-port", 28722, "--ssh-user", "vpnfixture",
                        "--ssh-host-key-file", peer.root / "host.pub", "--ssh-relay-port", 28888,
                        "--trust-store", peer.root / "trust.p12"]
        save(work / "ready.json", dict(traffic=self.source, namespace=peer.ns, inode=peer.inode,
                                      jobs=[process(job.pid) for job in peer.jobs]))

    def guard(self):
        self.peer.guard()
        need(self.peer.listening(28722) and self.peer.listening(28888)
             and not self.peer.ip("-n", self.peer.ns, "route", "show", "default")
             and ready_traffic(self.root, self.plan) == self.source, "C20 namespace changed")

    def close(self):
        self.guard()
        self.peer.close()
        for name in (*self.peer.keys, "authorized", "traffic.key"):
            private(self.root / name).unlink()


def idle(plan, tree):
    import linux_tui_package as package
    from linux_acceptance_tray import census
    need(BOOT.read_text().strip() == plan["boot"], "Guest boot changed")
    until(lambda: not census(), "Runtime, controller, TUI or tray remains")
    package.idle()
    need(package.installed("deb") == tree, "Installed image changed")


def after(path, offset):
    with path.open("rb") as stream:
        stream.seek(offset)
        data = stream.read(FILE_LIMIT + 1)
        need(len(data) <= FILE_LIMIT, "Oversized observation")
        return data


def position(path):
    return path.stat().st_size if path.exists() else 0


def traffic_evidence(log, arrivals):
    probes = [json.loads(line) for line in log.splitlines()]
    egress = [json.loads(line) for line in arrivals.splitlines()]
    proxy = [p for p in probes if p.get("mode") == "proxy"]
    need(proxy and all(p["mode"] in ("self", "proxy") and p["success"] is True and p["rc"] == 0
                       and p["via"] == "A" for p in probes), "No successful closed proxy egress")
    need(len({p["token"] for p in proxy}) == len(proxy), "Duplicate probe")
    for p in proxy:
        path = "/traffic/" + p["token"]
        match, = [e for e in egress if e.get("path") == path]
        need(match["method"] == "GET" and match["port"] == 28443 and match["host"] == "198.51.100.42"
             and match["via"] == "A" and p["started"] <= match["t"] <= p["t"]
             and match["sha256"] == hashlib.sha256(f"vpn-control-A {path}\n".encode()).hexdigest(),
             "Egress witness missing or changed")
    return len(proxy)


def finished(events):
    attached = [e["controller"] for e in events if e["event"] == "attached"]
    closed = [e["controller"] for e in events if e["event"] == "closed"]
    need(len(attached) == 1 and attached == closed and attached[0] and
         [e["event"] for e in events if e["event"] in ("attached", "closed")] == ["attached", "closed"],
         "Controller shutdown unconfirmed")
    return closed[0]


def terminal_receipt(root, xterm):
    """Keep process identity and shell modes, never a screen or typed content."""
    private(root, True)

    def small(name):
        path = private(root / name)
        need(0 < path.stat().st_size <= 512, "Invalid terminal observation")
        return path.read_bytes()

    def pid(name):
        value = small(name)
        need(re.fullmatch(rb"[1-9][0-9]{0,7}\n", value), "Invalid terminal actor")
        return int(value)

    before = small("before")
    need(small("size") == b"38 120\n" and small("after") == before and re.fullmatch(
         (b"4500" if xterm else b"500") + rb":5:bf:8a3b(:[0-9a-f]+){32}\n", before),
         "Shell modes or geometry changed")
    return dict(app=pid("app"), recorder=pid("recorder") if xterm else None,
                modeSha256=hashlib.sha256(before).hexdigest(), size=[38, 120])


def run_row(desktop, drivers, plan, work, pin, fixture, tree, terminal, method, row):
    held(work, pin)
    idle(plan, tree)
    verified_stage(drivers, plan["scripts"])
    fixture.guard()
    probes = fixture.root / "probes.jsonl"
    traffic = fixture.root / "traffic.jsonl"
    marker = position(fixture.log), position(probes), position(traffic)
    destination = work / "cases" / row
    command = [PYTHON, "-EBs", drivers / "scripts/linux_tui_acceptance.py",
               "--launcher", PUBLIC, "--tier", "guest", "--guest-case", plan["case"], "--guest-boot-id", plan["boot"],
               "--method", method, "--terminal", terminal, "--evidence", destination, *fixture.options]
    child = desktop.start(command)
    save(work / "current.json", dict(row=row, driver=process(child.pid), submission=child.folder.name))
    # A timeout never authorizes terminating a TUI, runtime or original SSH job.
    rc, _, _ = desktop.finish(child, 600)
    save(work / (row + ".exit.json"), dict(exit=rc, submission=child.folder.name))
    events_file = case_root(work, row) / "events.jsonl"
    raw = after(private(events_file), 0)
    need(raw.endswith(b"\n"), "Incomplete event log")
    events = [json.loads(line) for line in raw.splitlines()]
    controller = finished(events)
    need(not any(os.path.lexists(workspace(work, row) / name) for name in ("activation.port", "frontend.port")),
         "Owner metadata remains")
    idle(plan, tree)
    held(work, pin)
    fixture.guard()
    (work / "current.json").rename(work / (row + ".settled.json"))
    need(rc == 0 and events[-1]["event"] == "passed" and any(e["event"] == "restored" for e in events),
         "Guest driver failed")
    counts, = [e for e in events if e["event"] == "input-counts"]
    need((counts.get("keys", 0) > 0) == (method != "mouse") and
         (counts.get("mouse", 0) > 0) == (method != "keyboard"), "Input method mismatch")
    accepted = [line for line in after(fixture.log, marker[0]).splitlines() if b"Accepted publickey for vpnfixture" in line]
    need(len(accepted) == 1 and fixture.fingerprint in accepted[0], "Wrong SSH identity")
    observed = traffic_evidence(after(probes, marker[1]), after(traffic, marker[2]))
    base = case_root(work, row)
    clients = {"tty-1": terminal_receipt(base / "tty-1", terminal == "xterm")}
    if plan["case"] == "ssh-drop":
        need(fixture.evidence(row, events) == observed, "Traffic evidence count mismatch")
        clients["ssh-client"] = terminal_receipt(base / "ssh-client", False)
        hangup, = [e for e in events if e["event"] == "ssh-disconnect"]
        need(clients["ssh-client"]["app"] == hangup["pid"], "Wrong disconnected client")
    else:
        need(observed == 1, "Expected exactly one routed response")
    owner, = [e for e in events if e["event"] == "retiring"]
    need(after(private(workspace(work, row) / "vpn-control.lock"), 0) == str(owner["pid"]).encode(),
         "Wrong retired controller")
    auth_sha = hashlib.sha256(b"\n".join(accepted)).hexdigest()
    save(work / (row + ".proof.json"), dict(controller=controller, eventsSha256=hashlib.sha256(raw).hexdigest(),
                                             traffic=observed, clients=clients, owner=owner["pid"],
                                             terminal=terminal, method=method, authentications=len(accepted),
                                             acceptedSha256=auth_sha))
    return dict(case=row, traffic=observed, proofSha256=sha(work / (row + ".proof.json")))


def worker(plan, work, pin):
    held(work, pin)
    identity = process(os.getpid())
    until(lambda: (work / "worker.json").exists(), "Missing durable worker identity")
    need(read(private(work / "worker.json")) == identity, "Wrong original worker")
    completed = []
    state = "unknown"
    cleanup = False
    try:
        desktop, drivers, tree = admit(plan, work)
        mkdir(work / "cases")
        factory = Route if plan["case"] == "ssh" else Drop
        fixture = factory(desktop, drivers, plan, work, pin)
        try:
            for terminal, method, row in rows(plan):
                completed.append(run_row(desktop, drivers, plan, work, pin, fixture, tree, terminal, method, row))
            need(len(completed) == len(list(rows(plan))), "Incomplete matrix")
        finally:
            # Release fixtures only after positive evidence that every
            # launched owner has closed. Never issue a second quit here.
            held(work, pin)
            if not (work / "current.json").exists() and len(desktop.active) == (3 if plan["case"] == "ssh" else 2):
                idle(plan, tree)
                fixture.close()
                idle(plan, tree)
                need(not desktop.active, "Supervised children remain")
                cleanup = True
        need(cleanup, "Unsettled fixture")
        state = "passed"
    except Exception:
        (work / "failure.txt").write_text(traceback.format_exc())
        if cleanup:
            state = "failed"
    held(work, pin)
    receipts = {}
    if state == "passed":
        receipts = {name: hashlib.sha256(raw).hexdigest() for name, raw in receipt_files(plan, work, final=False)}
    data = dict(state=state, case=plan["case"], token=plan["token"], boot=plan["boot"], pin=pin,
                source=plan["source"], driver=plan["driver"], cleanup=cleanup, completed=completed,
                protocol=PROTOCOL, receipts=receipts)
    if cleanup:
        (ACTIVE / "owner.json").unlink()
        ACTIVE.rmdir()
    save(work / "result.json", data)
    return 0 if state == "passed" else 1


def start(plan, work, pin):
    fresh(plan, work)
    mkdir(work)
    mkdir(ACTIVE)
    claim = dict(work=str(work), pin=pin, case=plan["case"], boot=plan["boot"])
    # This durable one-use claim survives ordinary cleanup, including failed attempts.
    save(role_marker(plan["case"], plan["boot"]), claim)
    save(work / "intent.json", claim)
    save(ACTIVE / "owner.json", claim)
    with (work / "worker.out").open("xb") as out, (work / "worker.err").open("xb") as err:
        child = sp.Popen([PYTHON, "-IB", SCRIPT, "worker", pin], stdin=sp.DEVNULL, stdout=out, stderr=err,
                         cwd=work, env=ENV, start_new_session=True, umask=0o077)
        identity = process(child.pid)
        save(work / "worker.json", identity)
    print(json.dumps(dict(state="submitted", token=plan["token"], pin=pin, worker=identity)))


def result(plan, work, pin):
    data = read(private(work / "result.json"))
    need(data.keys() == {"protocol", "pin", "token", "boot", "source", "driver", "case", "state",
                         "cleanup", "completed", "receipts"}
         and data["protocol"] == PROTOCOL and data["pin"] == pin and data["token"] == plan["token"]
         and data["boot"] == plan["boot"]
         and data["source"] == plan["source"] and data["driver"] == plan["driver"]
         and data["case"] == plan["case"], "Result identity changed")
    names = [name for _, _, name in rows(plan)]
    passed = data["state"] == "passed"
    completed = data["completed"]
    need(data["state"] in ("passed", "failed", "unknown") and data["cleanup"] is (data["state"] != "unknown")
         and type(completed) is list and len(completed) <= len(names) and (not passed or len(completed) == len(names))
         and data["receipts"].keys() == (set(receipt_names(plan)) - {"result.json"} if passed else set())
         and all(re.fullmatch("[0-9a-f]{64}", digest) for digest in data["receipts"].values()),
         "Invalid outcome")
    for row, name in zip(completed, names):
        need(row.keys() == {"case", "traffic", "proofSha256"} and row["case"] == name
             and type(row["traffic"]) is int and 0 < row["traffic"] <= 10000
             and re.fullmatch("[0-9a-f]{64}", row["proofSha256"]), "Invalid row summary")
    return data


def receipt_names(plan):
    # Only ordinary synthetic receipts. Whole workspaces and journals
    # include private state and must never cross this boundary.
    yield from ("admitted.json", "intent.json", "worker.json", "ready.json", "result.json")
    base = ".desktop-state/" + ("ssh" if plan["case"] == "ssh" else "traffic")
    for name in ("ready.json", "probes.jsonl", "traffic.jsonl"):
        yield base + "/" + name
    for _, _, row in rows(plan):
        yield row + ".exit.json"
        yield row + ".proof.json"
        yield row + ".settled.json"
        yield f"cases/{row}/inputs.json"
        yield f"cases/{row}/{row}/events.jsonl"
        if plan["case"] == "ssh-drop":
            yield ".desktop-state/drop/" + row + ".session.json"


def receipt_files(plan, work, *, final, partial=False):
    total = 0
    for name in receipt_names(plan):
        if name == "result.json" and not final:
            continue
        path = work / name
        if partial and not os.path.lexists(path):
            continue
        payload = after(private(path), 0)
        total += len(payload)
        need(payload and total <= TOTAL_LIMIT and not any(word in payload for word in (
             b"PRIVATE KEY", b"storepass", b"trustStorePassword", b"ssh-ed25519 ", b"authToken",
             b"controllerSecret")), "Unsafe receipt")
        if name.endswith(".jsonl"):
            need(payload.endswith(b"\n"), "Incomplete record")
        for line in payload.splitlines() if name.endswith(".jsonl") else [payload]:
            need(type(json.loads(line)) is dict, "Invalid JSON record")
        yield name, payload


def collect(plan, work, pin):
    bound(work, pin)
    data = result(plan, work, pin)
    need(data["cleanup"] and data["state"] in ("passed", "failed"), "Unsettled attempt")
    for completed in data["completed"]:
        row = completed["case"]
        proof = private(work / (row + ".proof.json"))
        need(sha(proof) == completed["proofSha256"] and
             sha(private(case_root(work, row) / "events.jsonl")) == read(proof)["eventsSha256"],
             "Original proof changed")
    blob = io.BytesIO()
    with tarfile.open(fileobj=blob, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, payload in receipt_files(plan, work, final=True, partial=data["state"] == "failed"):
            if name != "result.json" and data["state"] == "passed":
                need(data["receipts"][name] == hashlib.sha256(payload).hexdigest(), "Receipt changed")
            info = tarfile.TarInfo(name)
            info.mode, info.size = 0o600, len(payload)
            archive.addfile(info, io.BytesIO(payload))
    sys.stdout.buffer.write(gzip.compress(blob.getvalue(), mtime=0))


def status(plan, work, pin):
    bound(work, pin)

    def published():
        try:
            os.lstat(work / "result.json")
        except FileNotFoundError:
            return False
        return True

    if not published():
        identity = read(private(work / "worker.json"))
        try:
            current = read(private(work / "current.json"))
        except FileNotFoundError:
            current = {}
        ready = (work / "ready.json").is_file()
        completed = sorted(p.name for p in work.glob("*.proof.json"))
        running = alive(identity)
        # The worker publishes before exiting. Prefer that receipt even if it appeared mid-poll.
        if not published():
            print(json.dumps(dict(state="running" if running else "unknown", token=plan["token"],
                                  worker=identity, ready=ready, row=current.get("row"), completed=completed)))
            return 0 if running else 2
    data = result(plan, work, pin)
    print(json.dumps(data))
    return 0 if data["state"] == "passed" else 2


def main():
    os.umask(0o077)
    _, action, pin = sys.argv
    need(action in ("preflight", "start", "status", "collect", "worker", "session", "serve"), "Invalid action")
    plan, work = verify_plan(pin, action)
    if action == "session":
        session(plan, work, pin)
    os.environ.clear()
    os.environ.update(ENV)
    if action == "preflight":
        fresh(plan, work)
        _, _, request, identity, tree = qualify(plan)
        print(json.dumps(dict(preflight=True, protocol=PROTOCOL, pin=pin, request=request, installed=identity,
                              tree=tree, driver=plan["driver"], rows=list(rows(plan)))))
    elif action == "start":
        start(plan, work, pin)
    elif action == "serve":
        serve(work, pin)
    elif action == "worker":
        return worker(plan, work, pin)
    elif action == "status":
        return status(plan, work, pin)
    elif action == "collect":
        collect(plan, work, pin)


if __name__ == "__main__":
    sys.exit(main())
