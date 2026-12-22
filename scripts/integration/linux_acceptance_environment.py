#!/usr/bin/python3
"""One-shot prerequisite setup for an admitted fresh Arch or Fedora KVM guest.

Run as the locked vpnfixture account in an empty private child directory of
its home. The controller supplies the pinned boot UUID. Keep this directory
and inspect the original command journal if provisioning does not settle.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import pwd
import shutil
import stat
import subprocess as sp
import sys
import time
import traceback
import uuid

ARCH_PACKAGES = (
    "libcap", "desktop-file-utils", "hicolor-icon-theme", "e2fsprogs", "polkit",
    "python", "python-xlib", "i3-wm", "i3status", "xorg-server", "xorg-xprop",
    "xorg-xwininfo", "xorg-xrandr", "xorg-xauth", "xorg-xset", "xdotool", "imagemagick",
    "lightdm", "lightdm-gtk-greeter", "mesa", "ttf-dejavu", "noto-fonts", "libxtst",
    "libxrender", "libxi", "alsa-lib", "gtk3", "jre17-openjdk-headless", "tar", "gzip",
    "gawk", "procps-ng", "iproute2", "curl", "sudo", "fontconfig", "libxinerama",
    "libxrandr", "xorg-xdpyinfo", "xterm", "openssl",
)
FEDORA_PACKAGES = (
    "java-25-openjdk-devel", "rpm-build", "mate-polkit", "xorg-x11-server-Xvfb", "openbox",
    "xorg-x11-xauth", "xdotool", "xdpyinfo", "xprop", "xwininfo", "ImageMagick",
    "mesa-dri-drivers", "dbus-x11", "openssl", "polkit", "libcap", "procps-ng", "util-linux",
)
USER = "vpnfixture"
HOME = Path("/home/vpnfixture")
BOOT = Path("/proc/sys/kernel/random/boot_id")
LIGHTDM = Path("/etc/lightdm/lightdm.conf.d/60-vpnfixture.conf")
I3 = """# i3 config file (v4)
font pango:DejaVu Sans 10
bindsym Mod4+Return exec xterm
bar {
    tray_output primary
    position bottom
    status_command i3status
}
exec --no-startup-id xset s off
"""
LOGIN = """[Seat:*]
autologin-user=vpnfixture
autologin-user-timeout=0
autologin-session=i3
user-session=i3
greeter-session=lightdm-gtk-greeter
"""
# The Fedora I08 observer requires actual kernel exec and exit notifications.
# Keep only the probe child's pair. The socket disappears with this helper.
CONNECTOR = """
import json, os, socket, struct, subprocess, time
with socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, 11) as sock:
    sock.bind((os.getpid(), 1))
    sock.send(struct.pack("=IHHIIIIIIHHI", 40, 3, 0, 0, os.getpid(), 1, 1, 0, 0, 4, 0, 1))
    child = subprocess.Popen(["/usr/bin/true"])
    deadline = time.monotonic() + 5
    matched = []
    while time.monotonic() < deadline:
        sock.settimeout(max(.001, deadline - time.monotonic()))
        data, sender = sock.recvfrom(4096)
        if sender[0] or len(data) < 60 or struct.unpack_from("=II", data, 16) != (1, 1):
            continue
        event, _, when, pid, tgid = struct.unpack_from("=IIQII", data, 36)
        if pid == tgid == child.pid and event in (2, 0x80000000):
            matched.append([event, when])
            if event == 0x80000000:
                break
    if child.wait(timeout=5) != 0 or [r[0] for r in matched] != [2, 0x80000000]:
        raise RuntimeError("Missing NETLINK_CONNECTOR process event")
    print(json.dumps(dict(pid=child.pid, events=matched)))
"""
BUSY = {"vpn-control", "sing-box", "pacman", "rpm", "rpmdb", "dnf", "dnf5", "pkexec",
        "pkttyagent", "polkit-mate-aut", "packagekitd"}
ABSENT = ("/opt/vpn-control", "/usr/local/bin/vpn-control", "/usr/bin/vpn-control",
          "/usr/local/share/applications/vpn-control.desktop", "/usr/share/applications/vpn-control.desktop",
          "/var/lib/vpn-control-install-jobs", "/var/lib/pacman/db.lck",
          HOME / ".vpn-control-desktop", HOME / ".config/autostart/vpn-control.desktop")


def need(value, reason):
    if not value:
        raise ValueError(reason)


def check_guest(distro, boot, observed, release, identity, virtual):
    need(distro in ("arch", "fedora") and release.get("ID") == distro, "Unexpected guest distribution")
    if distro == "fedora":
        need(release.get("VERSION_ID") == "44" and release.get("VARIANT_ID") == "cloud", "Fedora Cloud 44 required")
    need(str(uuid.UUID(boot, version=4)) == boot == observed, "Unexpected boot generation")
    need(identity == (1000, 1000, 1000, 1000, USER, str(HOME)), "Expected ordinary fixture user")
    need(virtual == ("x86_64", "kvm", "0x1234", "0x1111"), "Expected Q35 acceptance guest")


def admit(distro, boot):
    need(sys.flags.isolated and sys.dont_write_bytecode, "Invoke with /usr/bin/python3 -IB")
    need(platform.node() == "vpn-install-x86", "Not a disposable installer guest")
    user = pwd.getpwuid(os.getuid())
    pci = Path("/sys/bus/pci/devices/0000:00:01.0")
    virtual = (platform.machine(),
               sp.check_output(["/usr/bin/systemd-detect-virt", "--vm"], text=True, timeout=10).strip(),
               (pci / "vendor").read_text().strip(), (pci / "device").read_text().strip())
    check_guest(distro, boot, BOOT.read_text().strip(), platform.freedesktop_os_release(),
                (os.getuid(), os.geteuid(), os.getgid(), os.getegid(), user.pw_name, user.pw_dir), virtual)
    need(Path.home() == HOME and HOME.resolve() == HOME and HOME.stat().st_uid == user.pw_uid, "Invalid home")
    root = fresh_directory(Path.cwd(), user.pw_uid)
    os.environ.clear()
    os.environ.update(HOME=str(HOME), USER=USER, LOGNAME=USER, LANG="C.UTF-8", LC_ALL="C.UTF-8",
                      PATH="/usr/sbin:/usr/bin:/sbin:/bin", XDG_RUNTIME_DIR="/run/user/1000",
                      DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/1000/bus")
    return root


def fresh_directory(root, uid):
    meta = root.lstat()
    need(root.parent == HOME and stat.S_ISDIR(meta.st_mode) and meta.st_uid == uid and stat.S_IMODE(meta.st_mode) == 0o700,
         "Use a fresh mode-0700 directory under the fixture home")
    script = Path(__file__).resolve()
    need(all(p == script and not p.is_symlink() for p in root.iterdir()), "Used directory; do not resubmit")
    return root


def publish(path, value):
    with path.open("x") as f:
        json.dump(value, f, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())


def check_quiet(processes, locks):
    need(not BUSY.intersection(processes), "Active package, runtime or authorization process")
    for path in locks.splitlines():
        need(not any(part in path for part in ("/rpm/", "/rpmdb/", "/dnf/", "/pacman/", "/libdnf5/")),
             "Active package lock")


def check_session(properties, outputs):
    fields = dict(r.split("=", 1) for r in properties.splitlines())
    expected = dict(User="1000", Type="x11", Active="yes", Display=":0", Service="lightdm-autologin",
                    Seat="seat0", Desktop="i3", Remote="no")
    need(all(fields.get(k) == v for k, v in expected.items()), "Unexpected LightDM session")
    active, = [row for row in outputs if row["active"]]
    need(active["primary"] and active["rect"] == dict(x=0, y=0, width=1280, height=800), "Unexpected i3 output")


class Setup:
    def __init__(self, root, distro, boot):
        self.root, self.distro, self.boot = root, distro, boot
        self.index = 0
        self.pending = False

    def event(self, event, **fields):
        with (self.root / "journal.jsonl").open("a") as stream:
            print(json.dumps(dict(event=event, utc=time.time_ns(), mono=time.monotonic_ns(), **fields)), file=stream)
            stream.flush()
            os.fsync(stream.fileno())

    def run(self, *args, accepted=(0,), seconds=60, env=None):
        need(not self.pending, "Previous operation unresolved")
        need(BOOT.read_text().strip() == self.boot, "Guest rebooted during setup")
        self.index += 1
        args = list(map(str, args))
        number = f"{self.index:03d}"
        self.event("intent", command=number, args=args)
        self.pending = True
        child = sp.Popen(args, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE, env=env)
        birth = Path(f"/proc/{child.pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
        self.event("start", command=number, pid=child.pid, ticks=int(birth))
        # On timeout retain the original handle. Never signal a package manager.
        out, err = child.communicate(timeout=seconds)
        for kind, data in (("stdout", out), ("stderr", err)):
            with (self.root / (number + "." + kind)).open("xb") as f:
                f.write(data)
        self.event("exit", command=number, code=child.returncode,
                   out=hashlib.sha256(out).hexdigest(), err=hashlib.sha256(err).hexdigest())
        self.pending = False
        need(child.returncode in accepted, f"Unexpected exit for command {number}")
        return out.decode(errors="replace").strip()

    def quiet(self):
        need(not any(os.path.lexists(p) for p in ABSENT) and not list(Path("/opt").glob(".vpn-control-arch-*")),
             "Existing application, installer or package lock")
        names = []
        for path in Path("/proc").glob("[0-9]*/comm"):
            try:
                names.append(path.read_text().strip())
                need(b"/opt/vpn-control/bin/" not in (path.parent / "cmdline").read_bytes(), "Active application")
            except (FileNotFoundError, ProcessLookupError):
                pass
        locks = self.run("sudo", "-n", "lslocks", "--noheadings", "--raw", "--output", "PATH")
        check_quiet(names, locks)
        need(self.run("passwd", "-S", USER).split()[:2] == [USER, "L"], "Account is not locked")
        need("wheel" in self.run("id", "-nG").split(), "Expected wheel membership")
        need(self.run("sudo", "-n", "id", "-u") == "0", "Guest sudo -n unavailable")
        need(not self.run("ip", "-o", "link", "show", "type", "tun"), "Existing tunnel")
        need(Path("/dev/net/tun").is_char_device(), "TUN device unavailable")
        need(not self.run("ss", "-H", "-ltn", "sport", "=", ":28081", "or", "sport", "=", ":28082",
                          "or", "sport", "=", ":28083", "or", "sport", "=", ":28443", "or", "sport", "=", ":28444"),
             "Existing traffic fixture")
        if self.distro == "arch":
            self.run("pacman", "-Q", "vpn-control", accepted=(1,))
        else:
            self.run("rpm", "-q", "vpn-control", accepted=(1,))
            need(self.run("getenforce") == "Enforcing", "Fedora SELinux must remain enforcing")

    def inventory(self, phase):
        text = (self.run("pacman", "-Q") if self.distro == "arch" else
                self.run("rpm", "-qa", "--qf", "%{NAME} %{EVR}.%{ARCH}\\n"))
        need(text and all(line.split()[0] != "vpn-control" for line in text.splitlines()), "Installed application")
        with (self.root / (phase + ".packages")).open("x") as f:
            f.write("\n".join(sorted(text.splitlines())) + "\n")

    def user_bus(self):
        bus = Path("/run/user/1000/bus")
        need(bus.is_socket() and bus.stat().st_uid == 1000, "Invalid fixture D-Bus")
        self.run("busctl", "--user", "--no-pager", "list")
        self.run("loginctl", "list-sessions", "--no-pager")

    def install_arch(self):
        # Synchronize once, preserve the full plan, then use the same database
        # for the ordinary rolling upgrade and the explicit desktop packages.
        plan = self.run("sudo", "-n", "pacman", "-Syu", "--needed", "--noconfirm",
                        "--print", "--print-format", "%n %v", *ARCH_PACKAGES, seconds=None)
        need(not any(row.startswith("vpn-control ") for row in plan.splitlines()), "Unexpected app in plan")
        self.run("sudo", "-n", "pacman", "-Su", "--needed", "--noconfirm", *ARCH_PACKAGES, seconds=None)
        self.run("pacman", "-Q", *ARCH_PACKAGES)
        self.run("sudo", "-n", "pacman", "-Dk")

    def arch(self):
        config = HOME / ".config/i3/config"
        need(not any(os.path.lexists(p) for p in (config, LIGHTDM, "/tmp/.X11-unix/X0")),
             "Existing Arch session configuration")
        if not Path("/dev/dri/card0").is_char_device():
            self.run("sudo", "-n", "modprobe", "bochs")
        need(Path("/dev/dri/card0").is_char_device(), "Missing virtual graphics adapter")
        self.install_arch()
        self.run("sudo", "-n", "sshd", "-t")
        self.run("sudo", "-n", "systemctl", "enable", "sshd.service")
        need(self.run("systemctl", "is-enabled", "sshd.service") == "enabled", "SSH not persistent")
        self.run("systemctl", "is-active", "sshd.service")
        if not self.run("getent", "group", "autologin", accepted=(0, 2)):
            self.run("sudo", "-n", "groupadd", "--system", "autologin")
        self.run("sudo", "-n", "usermod", "-aG", "autologin", USER)
        need("autologin" in self.run("id", "-nG", USER).split(), "Autologin group")
        need(not any(p.is_symlink() for p in config.parents), "Unsafe i3 path")
        config.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with config.open("x") as f:
            f.write(I3)
        with (self.root / "seat.conf").open("x") as f:
            f.write(LOGIN)
        self.run("sudo", "-n", "install", "-Dm644", self.root / "seat.conf", LIGHTDM)
        need(LIGHTDM.read_text() == LOGIN and LIGHTDM.stat().st_uid == 0, "LightDM registration")
        self.run("sudo", "-n", "systemctl", "enable", "lightdm.service")
        if self.run("systemctl", "get-default") != "graphical.target":
            self.run("sudo", "-n", "systemctl", "set-default", "graphical.target")
        self.run("sudo", "-n", "systemctl", "start", "lightdm.service")
        need(self.run("systemctl", "is-enabled", "lightdm.service") == "enabled"
             and self.run("systemctl", "get-default") == "graphical.target", "Desktop not persistent")
        self.arch_login()
        self.run("sudo", "-n", "systemctl", "start", "polkit.service")
        self.run("systemctl", "is-active", "polkit.service")
        for name in ("magick", "chattr", "pkttyagent"):
            need(shutil.which(name), "Missing Arch utility " + name)

    def arch_login(self):
        authority = HOME / ".Xauthority"
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            try:
                if authority.exists() and any(
                        p.read_text().strip() == "i3bar" for p in Path("/proc").glob("[0-9]*/comm")):
                    break
            except (FileNotFoundError, ProcessLookupError):
                pass
            time.sleep(.25)
        else:
            raise TimeoutError("No Arch tray session")
        info = authority.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_uid == 1000 and not info.st_mode & 0o077,
             "Graphical session authority")
        env = dict(os.environ, DISPLAY=":0", XAUTHORITY=str(authority))
        seat = self.run("loginctl", "show-seat", "seat0", "-p", "ActiveSession", "--value")
        need(seat.isalnum(), "Missing seat identity")
        props = self.run("loginctl", "show-session", seat, "--no-pager")
        self.run("i3", "-C", "-c", HOME / ".config/i3/config", env=env)
        self.run("xdpyinfo", env=env)
        self.run("xrandr", "--query", env=env)
        for name in ("i3", "i3bar"):
            need(self.run("pgrep", "-x", "-u", USER, name).isdigit(), "Duplicate session: " + name)
        outputs = json.loads(self.run("i3-msg", "-t", "get_outputs", env=env))
        check_session(props, outputs)
        self.run("/usr/bin/python3", "-IB", "-c", """
import time
from Xlib import display
d = display.Display()
atom = d.intern_atom("_NET_SYSTEM_TRAY_S0")
for _ in range(60):
    owner = d.get_selection_owner(atom)
    if owner:
        print(owner.id)
        break
    time.sleep(.2)
else:
    raise SystemExit("i3bar did not claim the tray")
""", env=env)

    def fedora(self):
        need(not os.path.lexists("/tmp/.X11-unix/X0"), "Expected a headless Fedora guest")
        self.user_bus()
        self.run("id", "nobody")
        self.run("sudo", "-n", "/usr/bin/python3", "-IB", "-c", CONNECTOR, seconds=15)
        self.run("sudo", "-n", "dnf", "-y", "install", "--setopt=install_weak_deps=False",
                 *FEDORA_PACKAGES, seconds=None)
        self.run("sudo", "-n", "dnf", "check", seconds=180)
        self.run("rpm", "-q", *FEDORA_PACKAGES)
        self.run("java", "-version")
        self.run("javac", "-version")
        need(os.access("/usr/libexec/polkit-mate-authentication-agent-1", os.X_OK),
             "Missing per-test authorization agent")
        need(not os.path.lexists("/tmp/.X11-unix/X0"), "Unexpected Fedora desktop")
        for name in ("Xvfb", "openbox", "xauth", "rpmbuild", "pkttyagent", "runuser"):
            need(shutil.which(name), "Missing Fedora fixture utility " + name)

    def prepare(self):
        self.quiet()
        self.inventory("before")
        if self.distro == "arch":
            self.arch()
        else:
            self.fedora()
        for name in ("curl", "openssl", "keytool", "xprop", "xwininfo", "xdpyinfo", "xdotool",
                     "getcap", "setcap", "pkexec"):
            need(shutil.which(name), "Missing tool " + name)
        self.user_bus()
        self.inventory("after")
        self.quiet()


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("distro", choices=("arch", "fedora"))
    parser.add_argument("boot")
    args = parser.parse_args()
    os.umask(0o077)
    root = admit(args.distro, args.boot)
    process = Setup(root, args.distro, args.boot)
    intent = dict(boot=args.boot, distro=args.distro, pid=os.getpid(), started=time.time_ns(),
                  script=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    publish(root / "intent.json", intent)
    try:
        process.prepare()
    except Exception:
        with (root / "failure.log").open("x") as f:
            traceback.print_exc(file=f)
        process.event("halted", unresolved=process.pending, replay=False)
        raise
    publish(root / "result.json", dict(**intent, commands=process.index, complete=True, ended=time.time_ns()))


if __name__ == "__main__":
    main()
