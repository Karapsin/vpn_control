"""Read-only observation of the single admitted disposable Linux guest."""
from __future__ import annotations

import os
from pathlib import Path
import re
import stat

from scripts.integration.linux_tui_recipe import sha

GIB, MIB = 1 << 30, 1 << 20
MEMORY = 6 * GIB


def need(test, reason):
    if not test:
        raise ValueError(reason)


PROC = Path("/proc")
NAMES = ("qemu-system", "qemu-kvm", "emulator", "crosvm", "VirtualBoxVM", "VBoxHeadless",
         "vmware-vmx", "firecracker", "cloud-hyperviso", "kvm")
VIEW = "visible-comm-and-owned-executable-fds-bounded-services-v2"
PROTECTED = frozenset(("systemd", "(sd-pam)", "ssh-agent", "gpg-agent", "scdaemon", "sshd-session", "sing-box"))


def visible(proc=PROC):
    """The ordinary-account scope is deliberately distinct from a root executable census."""
    need((proc / "1/comm").read_text().strip() == "systemd" and
         os.readlink(proc / "self") == str(os.getpid()), "wrong_proc_view")
    nspid, = [line.split()[1:] for line in (proc / "self/status").read_text().splitlines()
              if line.startswith("NSpid:")]
    need(nspid == [str(os.getpid())], "nested_pid_namespace")
    mounts = []
    for line in (proc / "self/mountinfo").read_text().splitlines():
        first, last = line.split(" - ", 1)
        fields, kind = first.split(), last.split()
        if fields[4] == "/proc":
            mounts.append((fields, kind))
    (fields, kind), = mounts
    options = set((fields[5] + "," + kind[2]).split(","))
    need(kind[0] == "proc" and fields[3] == "/" and "subset=pid" not in options
         and not any(opt.startswith("hidepid=") and opt != "hidepid=0" for opt in options), "hidden_proc")


def actor(proc, text=None):
    if text is None:
        text = (proc / "stat").read_bytes()
    fields = text.rsplit(b")", 1)[1].split()
    need(text.startswith(proc.name.encode() + b" (") and len(fields) >= 20, "actor_identity")
    return int(fields[19]), fields[0], int(fields[6]), int(fields[3])


def _protected(path, uid, name, first, wanted):
    """Only for repeated exe denial. Keep names and kernel records inside this observer."""
    pid = int(path.name)
    need(uid == os.getuid() != 0 and pid > 1 and name in PROTECTED and not name.startswith(NAMES)
         and (wanted is None or pid != wanted["qemuPid"]), "unreadable_owned_executable")
    owner = uid if name == "systemd" else 0
    limit = (4 * GIB if name == "sing-box" else 512 * MIB) // 1024
    prefix = f"{pid} ({name}) ".encode()

    def identity(text):
        need(text.startswith(prefix), "protected_stat_name")
        fields = text[len(prefix):].split()
        need(len(fields) >= 21 and fields[0] in (b"R", b"S") and int(fields[19]) > 0, "protected_stat")
        return tuple(fields[i] for i in (0, 1, 2, 3, 6, 17, 19, 20))

    original = identity(first)
    def snapshot():
        directory, link, cmd = path.lstat(), (path/"exe").lstat(), (path/"cmdline").lstat()
        need(stat.S_ISDIR(directory.st_mode) and directory.st_uid == uid and not directory.st_mode & 0o022 and
             stat.S_ISLNK(link.st_mode) and stat.S_ISREG(cmd.st_mode) and not cmd.st_mode & 0o222 and
             path.parent.stat().st_dev == directory.st_dev == link.st_dev == cmd.st_dev and
             link.st_uid == cmd.st_uid == owner and link.st_nlink == cmd.st_nlink == 1 and
             link.st_size == cmd.st_size == 0, "protected_metadata")
        need((path/"comm").read_bytes() == name.encode()+b"\n" and
             identity((path/"stat").read_bytes()) == original, "protected_generation")
        lines = (path/"status").read_bytes().splitlines()
        def field(key):
            value, = [line.partition(b":")[2].strip() for line in lines if line.startswith(key+b":")]
            return value
        need(b"Name:\t"+name.encode() in lines and field(b"Name") == name.encode() and field(b"Kthread") == b"0"
             and field(b"State").split()[:1] == [original[0]] and field(b"Threads") == original[5]
             and int(original[5]) > 0 and field(b"Uid").split() == [str(uid).encode()]*4 and
             field(b"Pid") == field(b"Tgid") == field(b"NSpid") == str(pid).encode(), "protected_identity")
        peak, size = field(b"VmPeak"), field(b"VmSize")
        need(all(re.fullmatch(rb"[1-9][0-9]{0,6} kB", x) for x in (peak, size))
             and int(original[7]) == int(size[:-3])*1024
             and 0 < int(size[:-3]) <= int(peak[:-3]) < limit, "protected_address_space")
        return tuple((s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid) for s in (directory,link,cmd)), peak

    before = snapshot()
    try:
        os.readlink(path/"exe")
    except PermissionError:
        need(before == snapshot(), "protected_changed")
        return name, original, before
    raise ValueError("protected_visibility_changed")


def actors(tree, wanted=None, proc=PROC, *, services=None):
    """Refuse peers. Read cmdline and writable descriptors only for this exact QEMU."""
    from scripts import fixture_storage_host as disks
    from agent_tools import linux_acceptance_guest as guest
    visible(proc)
    listing = list(proc.iterdir())
    need(len(listing) <= 8192, "census_overflow")
    matched = []
    for path in listing:
        if not path.name.isdecimal():
            continue
        pid = int(path.name)
        denied = False
        try:
            first = (path/"stat").read_bytes()
            ticks, state, flags, session = actor(path, first)
            if flags & 0x00200000 or state == b"Z":
                after = actor(path)
                need(after[0] == ticks and ((flags & after[2] & 0x00200000) or state == after[1] == b"Z"),
                     "kernel_or_zombie_changed")
                continue
            uid = path.stat().st_uid
            comm = (path / "comm").read_bytes()
            name = comm.strip().decode("utf8", "replace")
            need(name, "empty_comm")
            exe = ""
            if uid == os.getuid():
                try:
                    exe = os.path.basename(os.readlink(path / "exe"))
                except PermissionError:
                    denied = True
                    need(comm == name.encode()+b"\n", "unreadable_owned_executable")
                    observed = _protected(path,uid,name,first,wanted)
                    if services is not None:
                        services[pid] = observed
                else:
                    need(exe and os.path.basename(os.readlink(path / "exe")) == exe,
                         "changed_owned_executable")
            after = actor(path)
            need(after[0] == ticks and path.stat().st_uid == uid and
                 (not denied or after == (ticks,state,flags,session)), "actor_generation_changed")
            possible = name.startswith(NAMES) or exe.startswith(NAMES)
            if not possible:
                continue
            need(wanted is not None and uid == os.getuid() and pid == wanted["qemuPid"]
                 and ticks == wanted["startTicks"] and session == pid and exe == guest.QEMU.name
                 and state not in (b"X", b"x", b"Z"), "foreign_or_ambiguous_vm")
            need(actor(path)[0] == ticks and path.stat().st_uid == uid and
                 (path / "exe").samefile(guest.QEMU), "changed_vm")
            matched.append(pid)
        except (FileNotFoundError, ProcessLookupError):
            need(not denied and not path.exists() and (wanted is None or pid != wanted["qemuPid"]), "process_visibility_unknown")
    guests = disks.qemu_actors(str(proc))
    need(set(guests) == set(matched) == (set() if wanted is None else {wanted["qemuPid"]}),
         "unmapped_qemu")
    if not matched:
        return []
    pid, = matched
    need(guests[pid][0] == wanted["startTicks"], "replaced_qemu")
    writable = disks.writable_disks(pid, str(proc))
    required = {str(tree / "task.qcow2")}
    if (tree / "uefi-vars.fd").exists():
        required.add(str(tree / "uefi-vars.fd"))
    need(set(writable) == required and actor(proc / str(pid))[0] == wanted["startTicks"], "unexpected_disk_writer")
    raw = (proc / str(pid) / "cmdline").read_bytes()
    need(0 < len(raw) <= 16384 and raw.endswith(b"\0"), "truncated_qemu_command")
    command = raw[:-1].split(b"\0")
    need(command.count(b"-m") == 1 and command[command.index(b"-m") + 1] == b"6144", "wrong_vm_memory")
    return [dict(pid=pid, startTicks=wanted["startTicks"], configuredMemoryBytes=MEMORY,
                 commandSha256=sha(raw), writable=sorted(writable))]
