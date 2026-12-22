"""Bind Linux guest inputs to the verified checkout, package pair and runtime.

No transport or job execution here. The coordinator supplies the immutable
record from qualification, the closed case adapter selects the source files.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tarfile
from typing import BinaryIO

from agent_tools import linux_package_fixture_build as build
from scripts.integration.linux_acceptance_common import canonical


def require(test, why):
    if not test:
        raise ValueError(why)


def path_name(name: str) -> str:
    require(isinstance(name, str) and name and len(name.encode()) <= 512, "Missing or long path")
    relative = PurePosixPath(name)
    require(relative.parts and not relative.is_absolute() and relative.as_posix() == name
            and not any(part in (".", "..", ".git", ".runtime", ".rag_index") for part in relative.parts)
            and all(ord(c) > 31 and c != "\\" for c in name), "Unexpected Linux stage path")
    return name


def generation(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mode, info.st_uid, info.st_nlink,
            info.st_mtime_ns, info.st_ctime_ns)


def inspect_file(path: Path, maximum: int = 1024 ** 3, *, retain: bool = False):
    """Reject aliases, replaced entries and special files before using any data."""
    meta = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(meta.st_mode)
            and meta.st_nlink == 1 and meta.st_size <= maximum, "Unsafe Linux input")
    digest, blocks = hashlib.sha256(), []
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as inp:
        require(generation(os.fstat(inp.fileno())) == generation(meta), "Linux input replaced")
        size = 0
        for chunk in iter(lambda: inp.read(1024 ** 2), b""):
            size += len(chunk)
            require(size <= meta.st_size, "Linux input grew")
            digest.update(chunk)
            if retain:
                blocks.append(chunk)
        require(size == meta.st_size
                and generation(os.fstat(inp.fileno())) == generation(meta) == generation(path.lstat()),
                "Linux input changed")
    return digest.hexdigest(), b"".join(blocks)


def _unique(items):
    result = dict(items)
    require(len(result) == len(items), "Repeated field")
    return result


def decode(data: bytes):
    def bad(_):
        raise ValueError("Non-finite input")
    value = json.loads(data.decode(), object_pairs_hook=_unique, parse_constant=bad)
    require(type(value) is dict, "Expected Linux metadata object")
    return value


def _read(path, limit=1024 ** 2):
    return decode(inspect_file(path, limit, retain=True)[1])


def verify_copy(source: Path, staged: Path, files: dict[str, str]) -> None:
    """Compare the copies to the *intended* inputs, even for local rehearsals."""
    require(files, "Empty Linux input manifest")
    for name, expected in files.items():
        path_name(name)
        require(inspect_file(source / name)[0] == expected == inspect_file(staged / name)[0],
                "Staged source mismatch: " + name)


def source_table(snapshot, source_sha):
    require(snapshot.keys() == {"schemaVersion", "sourceHead", "sourceFingerprint", "files", "canonicalVersion"}
            and type(snapshot["schemaVersion"]) is int and snapshot["schemaVersion"] == 1
            and snapshot["sourceHead"] == source_sha and type(snapshot["files"]) is list
            and snapshot["files"], "Invalid Linux source snapshot")
    entries = snapshot["files"]
    digest = hashlib.sha256(json.dumps(entries, sort_keys=True, separators=(",", ":"),
                                      ensure_ascii=False, allow_nan=False).encode()).hexdigest()
    require(digest == snapshot["sourceFingerprint"], "Inconsistent source fingerprint")
    table = {path_name(row["path"]): row for row in entries}
    require(len(table) == len(entries) and list(table) == sorted(table), "Repeated or unsorted source")
    return table


def verify_git_tree(repo: Path, revision: str, entries: dict) -> dict[str, str]:
    """Check all Git objects, including LFS pointer bytes, independently of a build receipt."""
    require(re.fullmatch("[a-f0-9]{40}", revision), "Expected exact source commit")
    command = ["git", "-C", str(repo)]
    tree = subprocess.check_output([*command, "ls-tree", "-rz", revision], timeout=45)
    objects = {}
    for line in tree.rstrip(b"\0").split(b"\0"):
        metadata, name = line.decode().split("\t", 1)
        mode, kind, oid = metadata.split()
        objects[path_name(name)] = (mode, kind, oid)
    require(objects.keys() == entries.keys(), "Build source differs from Git inventory")
    files = {}
    with subprocess.Popen([*command, "cat-file", "--batch"], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE) as git:
        try:
            for name, (mode, kind, oid) in objects.items():
                entry = entries[name]
                if kind == "commit":
                    require(mode == "160000" and entry.get("excludedFromBuild") is True
                            and entry["gitlink"]["indexCommit"] == oid, "Unexpected submodule")
                    continue
                require(kind == "blob" and mode in ("100644", "100755"), "Unexpected Git input")
                git.stdin.write((oid + "\n").encode("ascii"))
                git.stdin.flush()
                actual, kind, length = git.stdout.readline(128).decode().split()
                require((actual, kind) == (oid, "blob") and int(length) == entry["sizeBytes"]
                        and int(mode, 8) & 0o777 == entry["mode"], "Git input metadata changed: " + name)
                remaining, sha = int(length), hashlib.sha256()
                while remaining:
                    chunk = git.stdout.read(min(remaining, 1024 ** 2))
                    require(chunk, "Truncated Git blob")
                    sha.update(chunk)
                    remaining -= len(chunk)
                require(git.stdout.read(1) == b"\n" and sha.hexdigest() == entry["sha256"],
                        "Build input differs from Git: " + name)
                files[name] = sha.hexdigest()
        finally:
            git.stdin.close()
            git.stdout.close()
        require(git.wait(timeout=15) == 0, "Git source inspection failed")
    return files


def qualify(repo: Path, job: Path, source_sha: str) -> dict:
    """Run full source and package qualification once before accepting a frozen set."""
    request = build._request(_read(job / "request.json"))
    require(request["sourceSha"] == source_sha, "Wrong Linux build")
    require(inspect_file(job / "worker.exit", 8, retain=True)[1].strip() == b"0", "Unfinished Linux build")
    files = build._verify_built(job, request)
    fingerprints, runtimes, families = set(), set(), {}
    source_files = None
    for variant in ("default", "arch"):
        root = job / variant
        snapshot = _read(root / "snapshot.json", build.MAX_SNAPSHOT_BYTES)
        entries = source_table(snapshot, source_sha)
        if source_files is None:
            source_files = verify_git_tree(repo, source_sha, entries)
        fingerprints.add(snapshot["sourceFingerprint"])
        verify_copy(job / "source", root / "source", source_files)
        plan = _read(root / "build-plan.json")
        runtime = plan["runtime"]
        require(runtime["file"] == "sing-box" and plan["platform"] == "linux"
                and plan["architecture"] == "x86_64" and plan["testOnly"] is True
                and plan["productionTrustChanged"] is False and snapshot["canonicalVersion"] == request["targetVersion"]
                and build._digest(root / "sing-box") == (runtime["sizeBytes"], runtime["sha256"]),
                "Linux runtime or build policy mismatch")
        runtimes.add(runtime["sha256"])
        receipt = _read(root / "fixture-receipt.json")
        for family, package in ({"arch": "arch-bundle"} if variant == "arch"
                                else {"deb": "deb", "rpm": "rpm"}).items():
            selected = {}
            for item in receipt["builds"]:
                asset, = [a for a in item["assets"] if a["packageType"] == package]
                selected[item["label"]] = dict(name=asset["fileName"], sha256=asset["sha256"])
            require(selected["base"]["sha256"] != selected["target"]["sha256"], "Identical package pair")
            families[family] = selected
    require(len(fingerprints) == len(runtimes) == 1, "Build variants differ")
    return dict(schemaVersion=1, build=request, fingerprint=fingerprints.pop(), runtimeSha256=runtimes.pop(),
                families=families, files={p.relative_to(job).as_posix(): inspect_file(p)[0] for p in files})


def stage_files(repo: Path, job: Path, frozen: dict, request: dict, payload: tuple[str, ...]) -> dict:
    """Create a checked file selection. No file names or commands come from the guest."""
    family = request["family"]
    variant = "arch" if family == "arch" else "default"
    require(family in ("deb", "rpm", "arch") and request["sourceSha"] == frozen["build"]["sourceSha"]
            and request["runtimeSha256"] == frozen["runtimeSha256"], "Stale Linux package inputs")
    selected = {}

    def include(path):
        relative = path_name(variant + "/" + path)
        digest = frozen["files"][relative]
        require(inspect_file(job / relative)[0] == digest, "Changed Linux fixture")
        selected["fixture/" + path] = (job / relative, digest)
        return digest

    include("snapshot.json")
    include("fixture-receipt.json")
    snapshot = _read(job / variant / "snapshot.json", build.MAX_SNAPSHOT_BYTES)
    entries = source_table(snapshot, request["sourceSha"])
    require(frozen["fingerprint"] == snapshot["sourceFingerprint"], "Wrong Linux fingerprint")
    for label in ("base", "target"):
        asset = frozen["families"][family][label]
        require(include(f"packages/{label}/" + asset["name"]) == asset["sha256"] == request[label + "Sha256"],
                "Incorrect package identity")
    require(payload and len(payload) == len(set(payload)), "Missing or duplicate guest inputs")
    hashes = {name: entries[path_name(name)]["sha256"] for name in payload}
    verify_copy(repo, job / variant / "source", hashes)
    for name, digest in hashes.items():
        selected["source/" + name] = (job / variant / "source" / name, digest)
    return selected


def write_archive(target: BinaryIO, selected: dict, request: dict) -> str:
    """Stream only regular files and a closed manifest. Rehash the exact bytes sent."""
    import io
    contents = canonical(request) + b"\n"
    selected = dict(selected)
    require(not {"request.json", "stage-manifest.json"}.intersection(selected), "Duplicate stage metadata")
    selected["request.json"] = (contents, hashlib.sha256(contents).hexdigest())
    manifest = canonical(dict(schemaVersion=1, files={p: d for p, (_, d) in selected.items()})) + b"\n"
    digest = hashlib.sha256(manifest).hexdigest()
    with tarfile.open(fileobj=target, mode="w|", format=tarfile.GNU_FORMAT) as archive:
        for name, (source, expected) in [("stage-manifest.json", (manifest, digest)), *sorted(selected.items())]:
            info = tarfile.TarInfo(path_name(name))
            info.mode = 0o444
            if isinstance(source, bytes):
                stream = io.BytesIO(source)
                info.size = len(source)
            else:
                require(source.resolve(strict=True) == source, "Linux source alias")
                stream = os.fdopen(os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb")
            with stream:
                if isinstance(source, Path):
                    meta = os.fstat(stream.fileno())
                    require(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1, "Linux stage source changed")
                    info.size = meta.st_size
                measured = _Measured(stream)
                archive.addfile(info, measured)
                require(measured.digest.hexdigest() == expected and not stream.read(1),
                        "Linux stage source changed during transfer")
    return digest


class _Measured:
    def __init__(self, stream):
        self.stream = stream
        self.digest = hashlib.sha256()

    def read(self, size):
        block = self.stream.read(size)
        self.digest.update(block)
        return block
