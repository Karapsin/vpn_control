#!/usr/bin/env python3
"""Fixed-path guest transport for the sealed Linux acceptance stage and private evidence.

No entry point here executes a staged program. Stage and retire require root.
Status and collect run as the unprivileged owner of the synthetic evidence.
"""
from contextlib import ExitStack, contextmanager
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tarfile
import uuid


BASE = Path("/var/lib/vpn-control-test")
ROOT = 0
PHASES = ("run", "before-reboot", "after-reboot")
MANIFEST = "stage-manifest.json"
METADATA = 1 << 20
FILE_LIMIT = 1 << 30
STAGE_LIMIT = 3 << 30
RAW_LIMIT = 512 << 20
MAX_ENTRIES = 16384
DIRECTORY = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
CREATE = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW


def check(value):
    if not value:
        raise ValueError("Refused Linux transfer")


def valid_id(value):
    check(str(uuid.UUID(value, version=4)) == value)


def relative(name):
    check(isinstance(name, str) and 0 < len(name.encode()) <= 512 and "\\" not in name
          and all(ord(c) > 31 and ord(c) != 127 for c in name))
    parts = name.split("/")
    check(len(parts) <= 32 and all(x not in ("", ".", "..", ".git", ".runtime", ".rag_index")
                                   and len(x.encode()) <= 255 for x in parts))
    return parts


def generation(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink,
            s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def mount(fd):
    # Bind mounts can have the same st_dev as their parent.
    values = Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines()
    value, = [v.split()[1] for v in values if v.startswith("mnt_id:")]
    return int(value)


def metadata(parent, name):
    return os.stat(name, dir_fd=parent, follow_symlinks=False)


def missing(parent, name):
    try:
        metadata(parent, name)
    except FileNotFoundError:
        return True
    return False


@contextmanager
def held(parent, name, directory, uid, *, mutable=False, boundary=False, mode=None):
    before = metadata(parent, name)
    check(before.st_uid == uid and not before.st_mode & 0o022)
    check(stat.S_ISDIR(before.st_mode) if directory else stat.S_ISREG(before.st_mode) and before.st_nlink == 1)
    if mode is not None:
        check(stat.S_IMODE(before.st_mode) == mode)
    fd = os.open(name, DIRECTORY if directory else READ, dir_fd=parent)
    try:
        check(generation(before) == generation(os.fstat(fd)))
        if not boundary:
            check(mount(fd) == mount(parent))
        yield fd
        after = generation(os.fstat(fd))
        check(after == generation(metadata(parent, name)))
        check(after[:5] == generation(before)[:5] if mutable else after == generation(before))
    finally:
        os.close(fd)


@contextmanager
def anchor(path, uid):
    """No environment-dependent paths or symlinks, including in privileged parents."""
    check(path.is_absolute() and ".." not in path.parts)
    with ExitStack() as stack:
        fd = os.open("/", DIRECTORY)
        stack.callback(os.close, fd)
        for index, name in enumerate(path.parts[1:], 2):
            owner = uid if index == len(path.parts) else ROOT
            fd = stack.enter_context(held(fd, name, True, owner, mutable=True, boundary=True))
        yield fd


def read_exact(stream, size):
    data = stream.read(size)
    check(len(data) == size)
    return data


def zeroes(stream, size):
    check(read_exact(stream, size) == bytes(size))


def header(name, size, mode):
    item = tarfile.TarInfo(name)
    item.mode, item.size = mode, size
    return item.tobuf(tarfile.GNU_FORMAT, encoding="utf-8", errors="strict")


def ending(length):
    return 1024 + (-(length + 1024) % tarfile.RECORDSIZE)


def member(stream, name, limit):
    # The host emits exactly one canonical GNU encoding, including long names.
    # Compare that encoding rather than accepting tar extensions, PAX overrides,
    # duplicate members, sparse files, links or compression.
    raw = read_exact(stream, len(header(name, 0, 0o444)))
    field = raw[-512 + 124:-512 + 136]
    check(re.fullmatch(b"[0-7]{11}\\x00", field))
    size = int(field[:11], 8)
    check(size <= limit and raw == header(name, size, 0o444))
    return size, len(raw) + size + (-size % 512)


def decode(data):
    def unique(pairs):
        result = dict(pairs)
        check(len(result) == len(pairs))
        return result

    value = json.loads(data.decode("utf-8"), object_pairs_hook=unique, parse_constant=lambda _: check(False))
    check(type(value) is dict)
    return value


def manifest(data, expected):
    check(hashlib.sha256(data).hexdigest() == expected)
    doc = decode(data)
    check(doc.keys() == {"schemaVersion", "files"} and type(doc["schemaVersion"]) is int
          and doc["schemaVersion"] == 1)
    files = doc["files"]
    check(type(files) is dict and 1 < len(files) <= 4096 and "request.json" in files)
    for name, value in files.items():
        parts = relative(name)
        check(name == "request.json" or len(parts) > 1 and parts[0] in ("source", "fixture"))
        check(isinstance(value, str) and re.fullmatch("[a-f0-9]{64}", value))
    return files


def transfer(source, count, target=None):
    digest = hashlib.sha256()
    while count:
        chunk = read_exact(source, min(count, 1 << 20))
        count -= len(chunk)
        digest.update(chunk)
        if target is not None:
            check(target.write(chunk) == len(chunk))
    return digest.hexdigest()


def make_readable(parent, name):
    old = metadata(parent, name)
    check(old.st_uid == ROOT and stat.S_ISDIR(old.st_mode) and stat.S_IMODE(old.st_mode) == 0o700)
    fd = os.open(name, DIRECTORY, dir_fd=parent)
    try:
        check(generation(os.fstat(fd)) == generation(old) and mount(fd) == mount(parent))
        os.fchmod(fd, 0o755)
        os.fsync(fd)
        check(generation(os.fstat(fd)) == generation(metadata(parent, name)))
    finally:
        os.close(fd)


def write_member(root, name, stream, size, expected):
    *parents, leaf = relative(name)
    with ExitStack() as stack:
        parent = root
        for part in parents:
            if missing(parent, part):
                os.mkdir(part, 0o700, dir_fd=parent)
                make_readable(parent, part)
            parent = stack.enter_context(held(parent, part, True, ROOT, mutable=True, mode=0o755))
        with os.fdopen(os.open(leaf, CREATE, 0o400, dir_fd=parent), "wb") as out:
            check(transfer(stream, size, out) == expected)
            out.flush()
            os.fchmod(out.fileno(), 0o444)
            os.fsync(out.fileno())
        os.fsync(parent)


def unpack(root, stream, expected):
    import io
    size, length = member(stream, MANIFEST, METADATA)
    data = read_exact(stream, size)
    files = manifest(data, expected)
    zeroes(stream, -size % 512)
    write_member(root, MANIFEST, io.BytesIO(data), size, expected)
    remaining = STAGE_LIMIT - size
    for name in sorted(files):
        limit = METADATA if name == "request.json" else FILE_LIMIT
        size, padded = member(stream, name, min(limit, remaining))
        remaining -= size
        length += padded
        write_member(root, name, stream, size, files[name])
        zeroes(stream, -size % 512)
    zeroes(stream, ending(length))
    check(stream.read(1) == b"")


def read_metadata(root, name, mode):
    with held(root, name, False, ROOT, mode=mode) as fd:
        size = os.fstat(fd).st_size
        check(0 < size <= METADATA)
        with os.fdopen(fd, "rb", closefd=False) as inp:
            data = read_exact(inp, size)
            check(not inp.read(1))
            return data


def entries(directory):
    result = []
    # Btrfs may retain the end index from when a directory was opened.
    # Open "." relative to the pinned descriptor to see later insertions.
    info = os.fstat(directory)
    with held(directory, ".", True, info.st_uid) as fresh, os.scandir(fresh) as scan:
        check(generation(info) == generation(os.fstat(fresh)))
        for entry in scan:
            relative(entry.name)
            check(len(result) < MAX_ENTRIES)
            result.append(entry.name)
    return sorted(result)


def inventory(root, uid, *, staged=False, export=None, expected=None):
    """Measure all objects by descriptor. Preserve paths and bytes, never archive directories."""
    records = {}
    remaining = STAGE_LIMIT if staged else RAW_LIMIT
    length = 0

    def walk(parent, prefix):
        nonlocal remaining, length
        for name in entries(parent):
            path = prefix + name
            relative(path)
            check(len(records) < MAX_ENTRIES)
            info = metadata(parent, name)
            folder = stat.S_ISDIR(info.st_mode)
            if staged:
                check(stat.S_IMODE(info.st_mode) == (0o755 if folder else 0o444))
            else:
                check(not info.st_mode & 0o7077)
                check(name not in ("private-fixture-auth", "fixture-key.pem", "traffic.key", "xauth"))
            with held(parent, name, folder, uid) as fd:
                meta = generation(info)
                check(meta == generation(os.fstat(fd)))
                if expected is not None:
                    check(path in expected and expected[path][0] == meta)
                records[path] = (meta, None)
                if folder:
                    walk(fd, path + "/")
                    continue
                size = info.st_size
                check(size <= min(FILE_LIMIT, remaining))
                remaining -= size
                if export is not None:
                    block = header(path, size, 0o600)
                    check(export.write(block) == len(block))
                    length += len(block) + size + (-size % 512)
                with os.fdopen(fd, "rb", closefd=False) as inp:
                    digest = transfer(inp, size, export)
                    check(not inp.read(1))
                if export is not None:
                    pad = -size % 512
                    check(export.write(bytes(pad)) == pad)
                records[path] = (meta, digest)

    initial = generation(os.fstat(root))
    walk(root, "")
    check(initial == generation(os.fstat(root)))
    return records, length


def verify(root, run_id, expected, boot=None):
    files = manifest(read_metadata(root, MANIFEST, 0o444), expected)
    files[MANIFEST] = expected
    request = decode(read_metadata(root, "request.json", 0o444))
    check(request["correlationId"] == run_id and (boot is None or request["bootId"] == boot))
    records, _ = inventory(root, ROOT, staged=True)
    check({p: digest for p, (_, digest) in records.items() if digest is not None} == files)
    parents = {str(parent) for name in files for parent in Path(name).parents if parent.parts}
    check(records.keys() == parents | files.keys())
    return records


def publish(parent, old, new):
    # RENAME_NOREPLACE also refuses a concurrently created empty directory.
    rename = ctypes.CDLL(None, use_errno=True).renameat2
    check(rename(parent, old.encode(), parent, new.encode(), 1) == 0)
    os.fsync(parent)


def seal(root, records, expected):
    encoded = json.dumps([expected, generation(os.fstat(root)), records], sort_keys=True).encode()
    return hashlib.sha256(encoded).hexdigest().encode() + b"\n"


def stage(parent, run_id, expected, stream, boot):
    pending = "." + run_id + ".incoming"
    check(missing(parent, run_id))
    # A failed stream remains quarantined. The exclusive seal also prevents an
    # invocation with a retired or interrupted correlation from being replayed.
    with os.fdopen(os.open("." + run_id + ".seal", CREATE, 0o400, dir_fd=parent), "wb") as receipt:
        os.fsync(parent)
        os.mkdir(pending, 0o700, dir_fd=parent)
        with held(parent, pending, True, ROOT, mutable=True, mode=0o700) as root:
            unpack(root, stream, expected)
            records = verify(root, run_id, expected, boot)
            root_id = generation(os.fstat(root))
        make_readable(parent, pending)
        publish(parent, pending, run_id)
        with held(parent, run_id, True, ROOT, mode=0o755) as root:
            check(generation(os.fstat(root))[:2] == root_id[:2])
            os.fsync(root)
            receipt.write(seal(root, records, expected))
            receipt.flush()
            os.fsync(receipt.fileno())


def remove_members(parent, records, prefix=""):
    for name in entries(parent):
        path = prefix + name
        meta, digest = records[path]
        check(generation(metadata(parent, name)) == meta)
        if digest is None:
            with held(parent, name, True, ROOT, mutable=True, mode=0o755) as child:
                remove_members(child, records, path + "/")
            os.rmdir(name, dir_fd=parent)
        else:
            os.unlink(name, dir_fd=parent)
    check(not entries(parent))
    os.fsync(parent)


def retire(parent, run_id, expected):
    proof = read_metadata(parent, "." + run_id + ".seal", 0o400)
    with held(parent, run_id, True, ROOT, mode=0o755) as root:
        records = verify(root, run_id, expected)
        check(seal(root, records, expected) == proof)
        identity = generation(os.fstat(root))
    retiring = "." + run_id + ".retiring"
    publish(parent, run_id, retiring)
    with held(parent, retiring, True, ROOT, mutable=True, mode=0o755) as root:
        # Rename changes ctime, but must retain the exact verified inode and contents.
        check(generation(os.fstat(root))[:-1] == identity[:-1])
        check(verify(root, run_id, expected) == records)
        remove_members(root, records)
    os.rmdir(retiring, dir_fd=parent)
    os.fsync(parent)


def evidence(home, uid, run_id, phase, output=None):
    with anchor(home, uid) as folder, ExitStack() as stack:
        for name in ("acceptance", run_id, phase):
            if missing(folder, name):
                check(output is None)
                return "absent"
            folder = stack.enter_context(held(folder, name, True, uid, mutable=output is None or name != phase, mode=0o700))
        if output is None:
            if missing(folder, "result.json"):
                return "available"
            with held(folder, "result.json", False, uid, mode=0o600):
                return "ready"
        before, _ = inventory(folder, uid)
        after, length = inventory(folder, uid, export=output, expected=before)
        check(after == before)
    count = ending(length)
    check(output.write(bytes(count)) == count)
    output.flush()


def main(args):
    import pwd
    action, run_id, value = args
    valid_id(run_id)
    check(sys.flags.isolated and sys.dont_write_bytecode and os.getuid() == os.geteuid())
    os.umask(0o077)
    check(Path(__file__) == BASE / "transfer.py")
    with anchor(BASE, ROOT) as base, held(base, "transfer.py", False, ROOT, mode=0o444):
        pass
    if action in ("stage", "retire"):
        check(os.getuid() == ROOT and re.fullmatch("[0-9a-f]{64}", value))
        with anchor(BASE, ROOT) as parent:
            if action == "stage":
                boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
                stage(parent, run_id, value, sys.stdin.buffer, boot)
                status = "staged"
            else:
                retire(parent, run_id, value)
                status = "retired"
    else:
        check(action in ("status", "collect") and value in PHASES)
        account = pwd.getpwuid(os.getuid())
        check(account.pw_name == "vpnfixture" and account.pw_uid != ROOT)
        status = evidence(Path(account.pw_dir), account.pw_uid, run_id, value,
                          sys.stdout.buffer if action == "collect" else None)
    if status:
        print(json.dumps({"status": status}, separators=(",", ":")))


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Exception:
        print("Linux transfer refused", file=sys.stderr)
        raise SystemExit(1)
