"""Fixed guest observations for Linux terminal discovery.

The same program checks the original boot, cloud readiness and post-run idle
condition. Only the separately authorized terminal mode can power off the
disposable guest.
"""
import hashlib
import json
import os
from pathlib import Path
import platform
import pwd
import re
import stat
import subprocess as sp
import sys
import time


def require(ok):
    if not ok:
        raise ValueError("unqualified guest")


def line(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True, allow_nan=False)


def checked(*argv):
    return sp.check_output(argv, stderr=sp.DEVNULL, text=True, stdin=sp.DEVNULL).strip()


def identity():
    user = pwd.getpwuid(os.getuid())
    distro = platform.freedesktop_os_release()
    pci = Path("/sys/bus/pci/devices/0000:00:01.0")
    return dict(guestBootId=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                uid=os.getuid(), gid=os.getgid(), euid=os.geteuid(), egid=os.getegid(),
                user=user.pw_name, home=user.pw_dir, hostname=platform.node(), architecture=platform.machine(),
                virtualization=checked("/usr/bin/systemd-detect-virt", "--vm"),
                distribution=distro["ID"], release=distro.get("VERSION_ID") if distro["ID"] != "arch" else None,
                variant=distro.get("VARIANT_ID") if distro["ID"] == "fedora" else None,
                pciVendor=(pci/"vendor").read_text().strip(), pciDevice=(pci/"device").read_text().strip())


# A fixed observer for the root-owned 0600 readiness record and installer reservation.
# It has no installation, cleanup, process-control or externally selected read path.
_UPDATE_READY = r'''
import fcntl, hashlib, json, os, platform, stat, sys, uuid
from pathlib import Path
def ok(v):
    if not v: raise ValueError("unreconciled installer")
def trusted(p, directory=False):
    s=p.lstat()
    ok(p.resolve(strict=True)==p and s.st_uid==0 and not s.st_mode&0o022 and
       (stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode) and s.st_nlink==1))
    return s
def opened(p, limit):
    s=trusted(p)
    ok(s.st_size<=limit)
    fd=os.open(p,os.O_NOFOLLOW|os.O_RDONLY|os.O_NONBLOCK)
    ok(os.path.samestat(s,os.fstat(fd)))
    return fd
def read(p,limit=4096):
    fd=opened(p,limit)
    data=os.read(fd,limit+1)
    ok(len(data)==os.fstat(fd).st_size<=limit and os.path.samestat(os.fstat(fd),trusted(p)))
    os.close(fd)
    return data
def parse(raw):
    def unique(pairs):
        obj=dict(pairs)
        ok(len(pairs)==len(obj))
        return obj
    return json.loads(raw,object_pairs_hook=unique)
target=json.loads(sys.argv[1])
d=platform.freedesktop_os_release()["ID"]
boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip()
ok(os.geteuid()==0 and d in ("arch","fedora","ubuntu") and boot==target["boot"])
stage=Path("/var/lib/vpn-control-parity")/(d+"-update")
base=stage/"server-state"
for p in (*reversed(base.parents),base): trusted(p,True)
ready=base/"ready.json"
raw=read(ready,65536)
ok(hashlib.sha256(raw).hexdigest()==target["readySha256"] and stat.S_IMODE(trusted(ready).st_mode)==0o600)
info=parse(raw)
pid=info["serverPid"]
ok(type(pid) is int and pid==target["pid"] and pid>1)
proc=Path("/proc")/str(pid)
def live():
    fields=(proc/"stat").read_bytes().rsplit(b") ",1)[1].split()
    ok(proc.stat().st_uid==0 and fields[0] not in (b"X",b"x",b"Z") and int(fields[19])==target["ticks"])
live()
args=(proc/"cmdline").read_bytes().split(b"\0")
ok(os.fsencode(stage/"scripts/prepare_desktop_update_fixture.py") in args and b"serve" in args
   and os.fsencode(ready) in args and b"--confirm-owned-disposable-guest" in args
   and info["serverProcessStartIdentity"]=="linux:"+boot+":"+str(target["ticks"])
   and info["sourceFingerprint"]==target["fingerprint"])
'''

# A cancellation must leave no installer job. Reuse the same process, readiness
# record and boot checks before every exercise, including the one installation.
UPDATE_BEFORE = _UPDATE_READY + '\nok(not os.path.lexists("/var/lib/vpn-control-install-jobs"))\nlive()'

# Closure requires the one admitted installation and an unlocked reservation.
UPDATE = _UPDATE_READY + r'''jobs=Path("/var/lib/vpn-control-install-jobs")
trusted(jobs,True)
lease=opened(jobs/"reservation-linux",0)
fcntl.flock(lease,fcntl.LOCK_SH|fcntl.LOCK_NB)
job=target["jobId"]
ok(str(uuid.UUID(job,version=4))==job)
def check():
    ok({p.name for p in jobs.iterdir()}=={"reservation-linux","gate-linux",job})
    ok(os.path.samestat(os.fstat(lease),trusted(jobs/"reservation-linux")))
    ok(read(jobs/"gate-linux",17)==bytes(17))
    trusted(jobs/job,True)
    receipt=read(jobs/job/"status.json")
    r=parse(receipt)
    ok(set(r)=={"jobId","version","sequence","phase","code"} and r["jobId"]==job and
       type(r["version"]) is int and r["version"]==1 and type(r["sequence"]) is int and r["sequence"]>0
       and r["phase"]=="SUCCEEDED" and r["code"]=="OK")
    return hashlib.sha256(receipt).hexdigest()
digest=check()
live()
ok(read(ready,65536)==raw and check()==digest)
print(digest)
'''


def user_file(path, limit):
    info = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
            and info.st_nlink == 1 and not info.st_mode & 0o022 and info.st_size <= limit)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as f:
        require(os.path.samestat(info, os.fstat(f.fileno())))
        data = f.read(limit + 1)
        require(len(data) == info.st_size and os.path.samestat(info, path.lstat()))
        return data


def traffic(root, expected):
    require(root.resolve(strict=True) == root and root.stat().st_uid == os.getuid())
    raw = user_file(root/"ready.json", 4096)
    require(hashlib.sha256(raw).hexdigest() == expected["readySha256"])
    row = json.loads(raw)
    require(row["boot"] == expected["boot"] and row["pid"] == expected["pid"]
            and row["start"] == str(expected["ticks"]) and not os.path.lexists("/proc/" + str(row["pid"])))
    stop = user_file(root/"stop", 4096)
    ports = {28081,28082,28083,28443,28444}
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        listeners = [line.split() for line in Path(path).read_text().splitlines()[1:]]
        require(not any(row[3] == "0A" and int(row[1].split(":")[1],16) in ports for row in listeners))
    return hashlib.sha256(stop).hexdigest()


def quiet(wait=False):
    occupied = {"vpn-control","sing-box","pkexec","pkttyagent","apt","apt-get","dpkg","dnf","dnf5",
                "rpm","rpmdb","pacman","packagekitd","polkit-mate-aut","trayer","xterm","Xvfb"}
    deadline = time.monotonic()+360
    while True:
        actors = set(checked("ps","-eo","comm=").split())
        require(actors and not actors & (occupied - {"packagekitd"})
                and not checked("ip","-o","link","show","type","tun")
                and not os.path.lexists("/var/lib/pacman/db.lck"))
        require(checked("passwd","-S","vpnfixture").split()[:2] == ["vpnfixture","L"])
        if "packagekitd" not in actors:
            return
        require(wait and time.monotonic() < deadline)
        time.sleep(2)


def idle(expected, fixture, wait):
    quiet(wait)
    root = Path("/home/vpnfixture")
    require(root.resolve(strict=True) == root and root.stat().st_uid == 1000)
    def failed(error):
        raise error
    require(not os.path.lexists(root/"tui/Migration 東京/activation.port"))
    for child in root.iterdir():
        if child.name in ("tui",".vpn-control-desktop") or child.name.startswith("case-"):
            require(child.is_dir() and not child.is_symlink())
            for _, dirs, names in os.walk(child, onerror=failed):
                require(not {"activation.port","private-fixture-auth"}.intersection(dirs + names))
    job = stopped = None
    if fixture.get("jobId"):
        job = checked("/usr/bin/sudo","-n","/usr/bin/python3","-IBS","-c",UPDATE,line(fixture))
        require(len(job) == 64 and int(job,16) >= 0)
    else:
        require(not os.path.lexists("/var/lib/vpn-control-install-jobs"))
    if fixture.get("stopReceiptSha256"):
        stopped = traffic(root/"traffic",fixture)
    else:
        require(not os.path.lexists(root/"traffic"))
    quiet()
    require(line(identity()) == line(expected))
    return dict(guestBootId=expected["guestBootId"], statusSha256=job, stopSha256=stopped, idle=True)


def fedora_warning(raw):
    """Match only the qualified Fedora 44 cloud image's completed NoCloud report."""
    from datetime import datetime

    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs))
        return obj

    message = "Failed to set the hostname to vpn-install-x86 (vpn-install-x86)"
    report = json.loads(raw.decode("utf8"), object_pairs_hook=unique)
    datetime.strptime(report.pop("last_update"), "%a, %d %b %Y %H:%M:%S +0000")
    previous = 0
    for name in ("init-local", "init", "modules-config", "modules-final"):
        stage = report.pop(name)
        start, finish = stage.pop("start"), stage.pop("finished")
        require(type(start) in (int, float) and type(finish) in (int, float)
                and previous <= start <= finish < float("inf")
                and stage == dict(errors=[], recoverable_errors={"WARNING": [message]}))
        previous = finish
    require(report == dict(boot_status_code="enabled-by-generator", datasource="nocloud",
                           detail="DataSourceNoCloud [seed=/dev/sr0]", errors=[], stage=None,
                           status="done", extended_status="degraded done",
                           recoverable_errors={"WARNING": [message] * 4}))


def cloud_ready(observed):
    ready = dict(guestBootId=observed["guestBootId"], cloudInit="done")
    if observed["distribution"] != "fedora":
        status = checked("/usr/bin/cloud-init", "status", "--wait")
        require(re.fullmatch(r"[.\s]*status: done", status))
        return ready
    command = ("/usr/bin/sudo", "-n", "/usr/bin/cloud-init", "status")
    wait = sp.run((*command, "--wait"), stdin=sp.DEVNULL, capture_output=True, timeout=1800)
    require(not wait.stderr and 0 < len(wait.stdout) <= 65536)
    if wait.returncode == 0:
        require(re.fullmatch(rb"[.\s]*status: done", wait.stdout.strip()))
        return ready
    require(wait.returncode == 2 and re.fullmatch(rb"\.*status: done\n", wait.stdout)
            and line(identity()) == line(observed))
    detail = sp.run((*command, "--long", "--format=json"), stdin=sp.DEVNULL, capture_output=True, timeout=30)
    require(detail.returncode == 2 and not detail.stderr and 0 < len(detail.stdout) <= 65536)
    fedora_warning(detail.stdout)
    require(Path("/etc/hostname").read_text().strip() == observed["hostname"]
            and checked("/usr/bin/hostnamectl", "hostname") == observed["hostname"])
    return dict(ready, hostnameWarning="fedora44-nocloud",
                cloudStatusSha256=hashlib.sha256(detail.stdout).hexdigest())


def main(mode, text):
    require(sys.argv[0] == "-c" and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
            and sys.flags.optimize == 0 and sys.executable == "/usr/bin/python3")
    os.umask(0o077)
    os.environ.clear()
    os.environ.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL="C.UTF-8", HOME="/home/vpnfixture")
    data = json.loads(text)
    observed = identity()
    require(observed["uid"] == observed["euid"] == observed["gid"] == observed["egid"] == 1000
            and observed["user"] == "vpnfixture" and observed["home"] == "/home/vpnfixture"
            and observed["hostname"] == "vpn-install-x86" and observed["architecture"] == "x86_64"
            and observed["virtualization"] == "kvm" and observed["pciVendor"] == "0x1234"
            and observed["pciDevice"] == "0x1111"
            and (observed["distribution"],observed["release"],observed["variant"])
                in (("ubuntu","24.04",None),("fedora","44","cloud"),("arch",None,None)))
    if mode == "probe":
        require(not data)
        print(line(observed))
        return
    require(line(observed) == line(data["expected"]))
    if mode == "check":
        return
    if mode == "ready":
        ready = cloud_ready(observed)
        require(line(identity()) == line(observed))
        print(line(ready))
        return
    require(mode in ("idle","terminal"))
    report = idle(observed, data["fixture"], mode=="idle")
    if mode == "idle":
        print(line(report))
        return
    require(line(report) == line(data["idle"]))
    marker = b"idle, shutting down disposable guest\n"
    require(os.write(1,marker) == len(marker))
    os.execv("/usr/bin/sudo",["/usr/bin/sudo","-n","/usr/bin/systemctl","poweroff"])


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except BaseException:
        raise SystemExit(90) from None
