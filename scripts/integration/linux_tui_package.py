#!/usr/bin/env python3
"""Exercise installed Linux packages in a fresh prepare_linux_install_vm.py guest.

Host: stage the two packages under base/ and target/, the published base
SHA256SUMS.txt and update-manifest.json under base/, and this driver and the
linux_tui_*.py drivers under their repository paths. For Arch also stage each
revision's arch_install.sh and install_arch_desktop_update.sh beside its bundle.
Run 'manifest' from the checkout, save stdout as manifest.json, and retain its
SHA-256 outside the guest. Transfer the tree into a root-owned read-only stage.

Guest: use /usr/bin/python3 -IB on this staged file as vpnfixture. Run 'install'
once, provision display tools separately, then 'preflight' and 'exercise' with
the same stage, boot, digest and evidence path. The upgrade is a native package
replacement. The separate interactive updater test owns authorization.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess as sp
import sys
import tarfile
import tempfile
import time
import uuid

BASE = "2.3.19"
TARGET = "2.4.0"
BASE_SHA = "bca4fc4e0ef905e324ff711d0fb1f365fcc2fb1a"
FAMILIES = {"deb": ("ubuntu", "24.04"), "rpm": ("fedora", "44"), "arch": ("arch", None)}
DRIVER = "scripts/integration/linux_tui_package.py"
HARNESS = "scripts/linux_tui_acceptance.py"
HOME = Path("/home/vpnfixture")
IMAGE = Path("/opt/vpn-control")
BIN = IMAGE / "bin/vpn-control"
WRAPPER = Path("/usr/local/bin/vpn-control")
BOOT = Path("/proc/sys/kernel/random/boot_id")
SETTING = "validation.batch-size"


def need(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def package_name(family, version):
    if family == "arch":
        return f"vpn-control-arch-x86_64-v{version}.tar.gz"
    return f"vpn-control-linux-x86_64-v{version}.{family}"


def inventory(stage, family, target_sha, *, locked=False):
    need(family in FAMILIES and re.fullmatch("[0-9a-f]{40}", target_sha)
         and target_sha != BASE_SHA, "Invalid candidate identity")
    files = {}
    for path in [stage, *stage.rglob("*")]:
        info = path.lstat()
        need(stat.S_ISDIR(info.st_mode) or (stat.S_ISREG(info.st_mode) and info.st_nlink == 1),
             "Only directories and regular files are allowed in the package stage")
        if locked:
            need(info.st_uid == 0 and not info.st_mode & 0o222, "Stage must be root-owned and read-only")
        if stat.S_ISREG(info.st_mode) and path != stage / "manifest.json":
            files[path.relative_to(stage).as_posix()] = dict(size=info.st_size, sha256=digest(path))
    scripts = {DRIVER, HARNESS, *(f"scripts/linux_tui_{name}.py"
                                for name in ("input", "scenarios", "terminal", "xterm"))}
    expected = scripts | {"base/SHA256SUMS.txt", "base/update-manifest.json"}
    packages = {}
    suffix = ".tar.gz" if family == "arch" else "." + family
    for label, version in (("base", BASE), ("target", TARGET)):
        names = [name for name in files if name.startswith(label + "/") and name.endswith(suffix)]
        need(len(names) == 1 and re.fullmatch(r"vpn-control[-_][a-zA-Z0-9_.+-]+", names[0].split("/", 1)[1])
             and re.search(r"(?<![0-9])" + re.escape(version) + r"(?![0-9])", names[0]),
             f"Expected exactly one {label} package for {version}")
        packages[label] = names[0]
        expected.add(names[0])
        if family == "arch":
            expected.update(f"{label}/{name}.sh" for name in ("arch_install", "install_arch_desktop_update"))
    need(files.keys() == expected and all(f["size"] for f in files.values()), "Wrong stage contents")
    verify_release(stage, family, packages["base"], files)
    return dict(family=family, baseVersion=BASE, targetVersion=TARGET, baseSha=BASE_SHA,
                targetSha=target_sha, files=files, packages=packages)


def verify_release(stage, family, relative, files):
    manifest = json.loads((stage / "base/update-manifest.json").read_bytes())
    kind = "arch-bundle" if family == "arch" else family
    asset, = [a for a in manifest["assets"] if a["packageType"] == kind]
    name = Path(relative).name
    need(name == package_name(family, BASE) and manifest["releaseTag"] == "v" + BASE
         and asset["displayVersion"] == BASE
         and asset["platform"] == "linux" and asset["architecture"] == "x86_64"
         and asset["fileName"] == name and asset["sizeBytes"] == files[relative]["size"]
         and asset["sha256"] == files[relative]["sha256"], "Published base asset mismatch")
    checksums = (stage / "base/SHA256SUMS.txt").read_text().splitlines()
    for key in (relative, "base/update-manifest.json"):
        need(checksums.count(files[key]["sha256"] + "  " + Path(key).name) == 1,
             "Published base checksum mismatch")


def manifest(args):
    data = inventory(args.stage, args.family, args.target_sha)
    need(data["files"][data["packages"]["target"]]["sha256"] == args.target_sha256,
         "Candidate package does not match the build")
    if args.family == "arch":
        for label, commit in (("base", BASE_SHA), ("target", args.target_sha)):
            for script in ("arch_install.sh", "install_arch_desktop_update.sh"):
                expected = sp.check_output(["git", "show", commit + ":scripts/" + script])
                need((args.stage / label / script).read_bytes() == expected,
                     f"Wrong {label} script for {commit}")
    print(json.dumps(data, sort_keys=True, indent=2))


def check_guest(family, boot, observed, release, identity, platform_id):
    distro, version = FAMILIES[family]
    need(release.get("ID") == distro and (version is None or release.get("VERSION_ID") == version)
         and (family != "rpm" or release.get("VARIANT_ID") == "cloud"), "Wrong installer distribution")
    need(boot == observed == str(uuid.UUID(boot, version=4)), "Unexpected guest boot")
    need(identity == (1000, 1000, 1000, 1000, "vpnfixture", str(HOME)), "Unexpected guest account")
    need(platform_id == ("vpn-install-x86", "x86_64", "kvm", "0x1234", "0x1111"),
         "Expected disposable Q35 KVM installer guest")


def admit(args):
    need(sys.platform == "linux" and sys.flags.isolated and sys.dont_write_bytecode
         and args.confirm_owned_disposable_guest, "Use /usr/bin/python3 -IB in an owned disposable guest")
    import pwd
    user = pwd.getpwuid(os.getuid())
    identity = (os.getuid(), os.geteuid(), os.getgid(), os.getegid(), user.pw_name, user.pw_dir)
    os.environ.clear()
    os.environ.update(HOME=str(HOME), USER="vpnfixture", LOGNAME="vpnfixture", LANG="C.UTF-8",
                      LC_ALL="C.UTF-8", PATH="/usr/sbin:/usr/bin:/sbin:/bin", DEBIAN_FRONTEND="noninteractive")
    stage = args.stage
    need(stage.is_absolute() and stage.resolve(strict=True) == stage and
         stage / DRIVER == Path(__file__).resolve() and stage.parent == Path("/opt")
         and stage != IMAGE, "Run the immutable driver staged in its own directory under /opt")
    need(args.evidence.parent == HOME and args.evidence.name not in ("", ".", "..") and
         HOME.resolve(strict=True) == HOME, "Evidence must be a private directory directly under the fixture home")
    path = stage / "manifest.json"
    need(not path.is_symlink() and digest(path) == args.manifest_sha256, "Unpinned manifest")
    data = json.loads(path.read_bytes())
    pci = Path("/sys/bus/pci/devices/0000:00:01.0")
    check_guest(data["family"], args.boot_id, BOOT.read_text().strip(), platform.freedesktop_os_release(),
                identity, (platform.node(), platform.machine(),
                           sp.check_output(["systemd-detect-virt", "--vm"], text=True).strip(),
                           (pci / "vendor").read_text().strip(), (pci / "device").read_text().strip()))
    need(inventory(stage, data["family"], data["targetSha"], locked=True) == data,
         "Stage differs from the pinned manifest")
    return data


def idle(fresh=False):
    occupied = {"vpn-control", "sing-box", "pkexec", "pkttyagent", "apt", "apt-get", "dpkg",
                "dnf", "dnf5", "rpm", "pacman"}
    # A completed apt transaction can wake PackageKit for five more minutes.
    # Wait for its own shutdown. Keep checking for other activity throughout.
    deadline = time.monotonic() + 360
    while True:
        actors = set(sp.check_output(["ps", "-eo", "comm="], text=True).split())
        need(not actors.intersection(occupied) and not sp.check_output(["ip", "-o", "link", "show", "type", "tun"]),
             "Active app, tunnel, package manager or installer")
        if "packagekitd" not in actors:
            break
        need(time.monotonic() < deadline, "PackageKit still active, inspect the original transaction")
        time.sleep(2)
    if fresh:
        need(not any(os.path.lexists(p) for p in (IMAGE, WRAPPER, "/usr/bin/vpn-control", HOME / ".vpn-control-desktop",
                 "/var/lib/vpn-control-install-jobs", "/var/lib/pacman/db.lck")),
             "Expected a fresh VM without an existing installation")


def save(path, data):
    with path.open("x") as output:
        print(json.dumps(data, sort_keys=True), file=output)
        output.flush()
        os.fsync(output.fileno())


class Journal:
    def __init__(self, directory, boot):
        self.directory = directory
        self.boot = boot

    def run(self, name, *args, umask=0o077):
        need(BOOT.read_text().strip() == self.boot, "Boot changed")
        save(self.directory / (name + ".intent"), dict(argv=list(map(str, args)), time=time.time_ns()))
        out = self.directory / (name + ".out")
        with out.open("xb") as stdout, (self.directory / (name + ".err")).open("xb") as stderr:
            child = sp.Popen(args, stdin=sp.DEVNULL, stdout=stdout, stderr=stderr, umask=umask)
            save(self.directory / (name + ".pid"), dict(pid=child.pid, time=time.time_ns()))
            rc = child.wait()  # Never terminate or retry a package transaction.
        save(self.directory / (name + ".exit"), dict(rc=rc, time=time.time_ns()))
        need(rc == 0, f"{name} exited {rc}, inspect private evidence")
        return out.read_text(errors="replace").strip()


def unpack_arch(package, directory, version):
    with tarfile.open(package, "r:gz") as archive:
        seen = set()
        for entry in archive:
            p = Path(entry.name)
            need(p.parts and p.parts[0] == "vpn-control-arch-update" and ".." not in p.parts
                 and p not in seen and (entry.isdir() or entry.isfile() or entry.issym()), "Unexpected Arch member")
            seen.add(p)
        # The data filter creates directories with the caller's umask.
        # arch_install.sh preserves these modes when ownership changes to root.
        # The enclosing evidence and log directories stay private.
        previous = os.umask(0o022)
        try:
            archive.extractall(directory, filter="data")
        finally:
            os.umask(previous)
    bundle = directory / "vpn-control-arch-update"
    need((bundle / "VERSION").read_text().strip() == version
         and digest(bundle / "install.sh") == digest(package.parent / "install_arch_desktop_update.sh"),
         "Arch version or update script mismatch")
    for relative in ("app/bin/vpn-control", "sing-box", "install.sh"):
        path = bundle / relative
        need(path.resolve(strict=True) == path and os.access(path, os.X_OK), "Invalid Arch executable")
    return bundle


def arch_install(log, package, version, replace):
    bundle = unpack_arch(package, log.directory, version)
    launcher_hash = digest(bundle / "app/bin/vpn-control")
    runtime_hash = digest(bundle / "sing-box")
    jar, = (bundle / "app/lib/app").glob("desktopApp-*.jar")
    jar_hash = digest(jar)
    if replace:
        command = ["sudo", "-n", "bash", package.parent / "install_arch_desktop_update.sh", bundle]
    else:
        # The public initial installer creates the wrapper, launcher and desktop entry.
        tree = log.directory / "build-input"
        for item, relative in (("app", "build/compose/binaries/main/app/vpn-control"),
                               ("sing-box", "src/main/resources/bin/linux-amd64/sing-box")):
            dest = tree / "desktopApp" / relative
            dest.parent.mkdir(parents=True)
            (bundle / item).rename(dest)
        installer = tree / "scripts/arch_install.sh"
        installer.parent.mkdir()
        shutil.copyfile(package.parent / installer.name, installer)
        command = ["bash", installer, "--skip-deps", "--skip-build", "--no-start"]
    idle(fresh=not replace)
    log.run("install", *command, umask=0o022)
    tool = IMAGE / "bin/sing-box"
    caps = log.run("capabilities", "getcap", tool)
    need(digest(BIN) == launcher_hash and digest(tool) == runtime_hash
         and digest(IMAGE / "lib/app" / jar.name) == jar_hash
         and "cap_net_admin" in caps and "cap_net_raw" in caps, "Wrong Arch runtime or capabilities")


def native_install(log, family, package, version, replace):
    if family == "arch":
        arch_install(log, package, version, replace)
        return
    if family == "deb":
        fields = log.run("metadata", "dpkg-deb", "-f", package, "Package", "Version", "Architecture")
        need(dict(line.split(": ", 1) for line in fields.splitlines()) ==
             {"Package": "vpn-control", "Version": version + "-1", "Architecture": "amd64"}, "Wrong DEB")
        apt = ["sudo", "-n", "env", "DEBIAN_FRONTEND=noninteractive", "apt-get"]
        args = ["--no-install-recommends", "install", package]
        need(not log.run("audit-before", "dpkg", "--audit"), "Unfinished dpkg transaction")
        plan = log.run("plan", *apt, "-s", *args)
        need(re.search("^Inst vpn-control ", plan, re.M) and not re.search("^Remv ", plan, re.M),
             "Unexpected apt transaction")
        idle(fresh=not replace)
        log.run("install", *apt, "-y", *args, umask=0o022)
        need(log.run("owner", "dpkg-query", "-S", BIN) == "vpn-control: " + str(BIN)
             and log.run("identity", "dpkg-query", "-W", "-f=${Version}", "vpn-control") == version + "-1"
             and not log.run("audit-after", "dpkg", "--audit")
             and not log.run("verify", "dpkg", "--verify", "vpn-control"), "Installed DEB mismatch")
    else:
        fmt = "%{NAME} %{VERSION} %{RELEASE} %{ARCH} %{SHA256HEADER} %{SHA1HEADER}"
        fields = log.run("metadata", "rpm", "-qp", "--qf", fmt, package)
        need(fields.split()[:4] == ["vpn-control", version, "1", "x86_64"]
             and any(re.fullmatch("[0-9a-f]{64}|[0-9a-f]{40}", h) for h in fields.split()[4:]), "Wrong RPM")
        idle(fresh=not replace)
        log.run("install", "sudo", "-n", "dnf", "-y", "install", package, umask=0o022)
        need(log.run("owner", "rpm", "-qf", "--qf", fmt, BIN) == fields
             and not log.run("verify", "rpm", "-V", "vpn-control"), "Installed RPM mismatch")


def installed(family):
    jar, = (IMAGE / "lib/app").glob("desktopApp-*.jar")
    paths = [BIN, jar]
    if family == "arch":
        paths.extend((WRAPPER, IMAGE / "bin/sing-box", Path("/usr/share/applications/vpn-control.desktop")))
    result = {}
    for path in paths:
        need(path.resolve(strict=True) == path and path.is_file()
             and all(p.stat().st_uid == 0 and not p.stat().st_mode & 0o022 for p in [path, *path.parents]),
             "Unexpected installation path or ownership")
        result[str(path)] = digest(path)
    return result


def reply(text, epoch=None):
    data = json.loads(text)
    need(data["schemaVersion"] == 1 and data["ok"] is True and data["code"] == "OK"
         and data["final"] is True and data["requestId"] and data["controllerId"]
         and (epoch is None or epoch == data["controllerId"]), "Unsettled or mismatched owner reply")
    return data


def round_trip(log, launcher, state, version, previous):
    args = [launcher, "--state-dir", state]
    endpoint = state / "activation.port"
    need(not os.path.lexists(endpoint) and log.run("version", *args, "--version") == version,
         "Existing owner or wrong version")
    with (log.directory / "owner.log").open("xb") as stream:
        owner = sp.Popen([*args, "serve"], stdin=sp.DEVNULL, stdout=stream, stderr=stream)
    save(log.directory / "controller.pid", dict(pid=owner.pid, time=time.time_ns()))
    deadline = time.monotonic() + 45
    while not endpoint.is_file():
        need(owner.poll() is None and time.monotonic() < deadline, "Owner did not start")
        time.sleep(.1)
    status = reply(log.run("status", *args, "--json", "status"))
    need(status["data"]["runtimeRunning"] is False and owner.poll() is None, "Expected disconnected owner")
    epoch = status["controllerId"]
    args.extend(("--json", "--controller-id", epoch))

    def request(name, *command):
        return reply(log.run(name, *args, *command), epoch)

    initial = request("read", "settings", "show", SETTING)
    value = initial["data"][SETTING]
    if previous:
        need(value == previous["sentinel"] and epoch != previous["controller"], "Migration sentinel lost")
    else:
        value = 9 if value == 7 else 7
        request("save", "--if-revision", str(initial["configurationRevision"]),
                "settings", "set", SETTING, str(value))
        need(request("reread", "settings", "show", SETTING)["data"][SETTING] == value, "Save did not persist")
    stopped = request("check-off", "status")
    need(stopped["data"]["runtimeRunning"] is False, "Leave any active runtime untouched")
    request("quit", "--if-revision", str(stopped["configurationRevision"]), "quit")
    need(owner.wait(timeout=45) == 0 and not endpoint.exists(), "Shutdown unconfirmed")
    workspace = state / "workspace.json"
    need(workspace.is_file() and not workspace.stat().st_mode & 0o077, "Missing private settings")
    return dict(controller=epoch, sentinel=value, workspaceSha256=digest(workspace))


def install(args, data, launcher, identity):
    idle(fresh=True)
    family = data["family"]
    tools = {"deb": ["dpkg", "dpkg-query", "dpkg-deb", "apt-get"], "rpm": ["rpm", "dnf"],
             "arch": ["bash", "setcap", "getcap", "ps", "install"]}[family]
    missing = [tool for tool in tools if not shutil.which(tool)]
    need(not missing, f"Missing installer dependencies: {missing}")
    sp.run(["sudo", "-n", "true"], check=True)
    root = args.evidence
    root.mkdir(mode=0o700)
    # A stopped observer or a fresh evidence name never permits replay on the same VM.
    save(HOME / ".tui-package-claim.json", identity)
    save(root / "intent.json", dict(identity, mode=args.mode, input=data))
    report = {}
    state = root / "Migration 東京"
    for label in (("base", "target") if args.mode == "upgrade" else ("target",)):
        folder = root / label
        folder.mkdir(mode=0o700)
        log = Journal(folder, args.boot_id)
        package = args.stage / data["packages"][label]
        version = data[label + "Version"]
        previous = report.get("base")
        native_install(log, family, package, version, previous is not None)
        tree = installed(family)
        if previous:
            need(digest(state / "workspace.json") == previous["workspaceSha256"], "Installer changed saved state")
        report[label] = dict(round_trip(log, launcher, state, version, previous),
                             tree=tree, version=version, packageSha256=digest(package))
        idle()
        save(folder / "result.json", report[label])
    return dict(identity, mode=args.mode, installations=report)


def dependencies(terminal, tier):
    tools = ["stty", "sh"]
    if tier == "full":
        tools.append("ssh-keygen")
    if terminal == "xterm":
        tools.extend(("script", "xterm", "xdotool", "Xvfb"))
    return [name for name in tools if not shutil.which(name)]


def exercise(args, data, launcher, identity):
    root = args.evidence
    need(root.resolve(strict=True) == root and root.stat().st_uid == os.getuid()
         and not root.stat().st_mode & 0o077, "Unexpected evidence directory")
    record = json.loads((root / "installed.json").read_bytes())
    need(all(record[key] == value for key, value in identity.items())
         and json.loads((HOME / ".tui-package-claim.json").read_bytes()) == identity,
         "Wrong installed checkpoint")
    family = data["family"]
    tree = record["installations"]["target"]["tree"]
    need(installed(family) == tree, "Installed files changed after installation")
    backends = ("pty", "xterm") if args.terminal == "both" else (args.terminal,)
    missing = {backend: dependencies(backend, args.tier) for backend in backends}
    if args.action == "preflight":
        print(json.dumps(dict(missing=missing, launcher=str(launcher), version=TARGET)))
        need(not any(missing.values()), "Install the missing tools in this disposable guest")
        return
    run = Path(tempfile.mkdtemp(prefix="pass-", dir=root))
    print(f"Private evidence: {run}", flush=True)
    log = Journal(run, args.boot_id)
    results = {}
    for backend in backends:
        try:
            idle()
            need(not missing[backend], f"Missing {backend} dependencies: {missing[backend]}")
            log.run(backend, "/usr/bin/python3", "-EBs", args.stage / HARNESS, "--launcher", launcher,
                    "--tier", args.tier, "--method", args.method, "--terminal", backend,
                    "--evidence", run / backend)
            need(installed(family) == tree, "Harness changed installed files")
            idle()
            results[backend] = "passed"
        except (ValueError, OSError, sp.SubprocessError) as error:
            results[backend] = str(error)
    save(run / "result.json", dict(identity, results=results, method=args.method, tier=args.tier))
    print(json.dumps(results))
    need(all(value == "passed" for value in results.values()), "Installed terminal acceptance incomplete")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("manifest", "install", "preflight", "exercise"):
        sub = commands.add_parser(action, allow_abbrev=False)
        sub.add_argument("--stage", type=Path, required=True)
        if action == "manifest":
            sub.add_argument("--family", choices=tuple(FAMILIES), required=True)
            sub.add_argument("--target-sha", required=True)
            sub.add_argument("--target-sha256", required=True)
            continue
        sub.add_argument("--manifest-sha256", required=True)
        sub.add_argument("--boot-id", required=True)
        sub.add_argument("--evidence", type=Path, required=True)
        sub.add_argument("--confirm-owned-disposable-guest", action="store_true", required=True)
        if action == "install":
            sub.add_argument("--mode", choices=("fresh", "upgrade"), required=True)
        else:
            sub.add_argument("--terminal", choices=("both", "xterm", "pty"), default="both")
            sub.add_argument("--tier", choices=("smoke", "full"), default="full")
            sub.add_argument("--method", choices=("keyboard", "mixed", "mouse", "all"), default="all")
    args = parser.parse_args()
    if args.action == "manifest":
        return manifest(args)
    os.umask(0o077)
    data = admit(args)
    identity = dict(boot=args.boot_id, manifestSha256=args.manifest_sha256, evidence=str(args.evidence))
    launcher = WRAPPER if data["family"] == "arch" else BIN
    if args.action == "install":
        result = install(args, data, launcher, identity)
        save(args.evidence / "installed.json", result)
        print(json.dumps(dict(identity, installed=list(result["installations"]))))
    else:
        exercise(args, data, launcher, identity)


if __name__ == "__main__":
    main()
