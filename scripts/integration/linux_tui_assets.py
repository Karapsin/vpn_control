"""Freeze a separately certified Linux build and the published upgrade base.

The caller authenticates the clean checkout, build provenance and frozen
inventory before reuse. Only the six ordinary package profiles use this data.
The protected same-source updater has a separate fixture.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess

from scripts.integration import linux_tui_live_recipe as live
from scripts.integration import linux_tui_package as installer
from scripts.integration import linux_tui_package_recipe as package
from scripts.integration import linux_tui_package_stage as stage
from scripts.integration import linux_tui_profiles as profiles
from scripts.integration.linux_tui_recipe import ARCHIVE, DRIVER, document, need, same, sha
from scripts.integration.linux_tui_upload import hashes

_RELEASE = "e7a78e32e3c57626d9089c0f2a3880fa8af75dd341cf620e6d77e8de79df5e5a"
_BASE = installer.BASE_SHA
_PREVIOUS = {family: installer.package_name(family, installer.BASE) for family in package._TARGETS}
_SUMS, _MANIFEST = "SHA256SUMS.txt", "update-manifest.json"
_METADATA = ("previous.json", "build.json", "index")
_RUNTIME_BYTES = 57667840
_MAX_PACKAGE = 384 << 20
_ARCH = ("scripts/arch_install.sh", "scripts/install_arch_desktop_update.sh")
_CONTINUATION = ("scripts/integration/linux_tui_traffic_owner.py", "scripts/integration/linux_tui_ssh.py",
                 "scripts/integration/linux_tui_ssh_retirement.py")
_SCRIPTS = frozenset({ARCHIVE, DRIVER, *package._DRIVERS, *_ARCH, *_CONTINUATION})
# The build excludes agent_tools. This one uploaded driver still needs independent verification.
_EXTRA = "agent_tools/windows_document_client.py"
_BUILD = ("gradle", "gradle.properties", "build.gradle.kts", "gradlew", "settings.gradle.kts",
          "shared", "desktopApp", "app", "scripts", "visual-tests/scenes.json")
_GIT_ENV = dict(LC_ALL="C", GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="",
                GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null", GIT_TERMINAL_PROMPT="0")


def _root(root, source):
    need(type(source) is str and re.fullmatch("[0-9a-f]{40}", source) and source != _BASE
         and root.is_absolute() and root.resolve(strict=True) == root and root.is_dir(), "Wrong package source")


def _private(path):
    info = path.lstat()
    need(path.is_absolute() and path.resolve(strict=True) == path and info.st_uid == os.geteuid()
         and info.st_mode == stat.S_IFDIR | 0o700, "Unexpected package directory")
    return info.st_dev, info.st_ino


def _layout(directory):
    need(directory.name == "packages")
    expected = {*_METADATA, *("previous/" + n for n in (*_PREVIOUS.values(), _SUMS, _MANIFEST)),
                *("current/" + n for n in package._TARGETS.values())}
    folders = {directory: set()}
    for name in expected:
        path = directory / name
        while path != directory:
            folders.setdefault(path.parent, set()).add(path.name)
            path = path.parent
    for folder, children in sorted(folders.items()):
        _private(folder)
        need({p.name for p in folder.iterdir()} == children, "Unexpected package input inventory")


def _read(root, name, *, checkout=False, binary=False, keep=True):
    """Use only internally fixed paths. Large files need not be materialized during freeze."""
    path = root / name

    def check(info):
        need(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= (_MAX_PACKAGE if binary else 4 << 20))
        if not checkout:
            need(info.st_uid == os.geteuid() and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o400,
                 "Package data must be private, read-only and unaliased")
        return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns

    def binding():
        need(path.resolve(strict=True) == path, "Indirect package input")
        if not checkout:
            need(root.name == "packages")
            return tuple(_private(p) for p in path.parents[:len(path.parts) - len(root.parts)])

    folders, pin = binding(), check(path.lstat())
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as stream:
        need(check(os.fstat(stream.fileno())) == pin)
        if keep:
            result = stream.read(pin[2])
            need(len(result) == pin[2] and not stream.read(1))
        else:
            result = dict(bytes=pin[2], sha256=hashlib.file_digest(stream, "sha256").hexdigest())
        need(check(os.fstat(stream.fileno())) == check(path.lstat()) == pin and binding() == folders)
    return result


def _objects(root, revision):
    """Reconstruct the original source-digests stream in ls-tree order without checkout filters."""
    previous = revision == _BASE
    wanted = set(_ARCH) if previous else _SCRIPTS
    paths = _ARCH if previous else (*_BUILD, _EXTRA)
    options = dict(cwd=root, env=_GIT_ENV, stderr=subprocess.DEVNULL)
    git = ("/usr/bin/git", "--no-replace-objects")
    commit = subprocess.check_output((*git, "rev-parse", "--verify", revision + "^{commit}"), **options)
    need(commit == revision.encode() + b"\n", "Wrong Git commit")
    tree = subprocess.check_output((*git, "ls-tree", "-r", "-z", revision, "--", *paths), **options)
    need(tree.endswith(b"\0"))
    scripts, seen, digest = {}, set(), hashlib.sha256()
    with subprocess.Popen((*git, "cat-file", "--batch"), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          **options) as batch:
        for record in tree[:-1].split(b"\0"):
            header, raw = record.split(b"\t", 1)
            mode, kind, oid = header.split()
            name = raw.decode("utf-8")
            need(mode in (b"100644", b"100755") and kind == b"blob" and re.fullmatch(b"[0-9a-f]{40}", oid)
                 and name and name not in seen and not set(b"\n\\").intersection(raw), "Wrong Git entry")
            seen.add(name)
            batch.stdin.write(oid + b"\n")
            batch.stdin.flush()
            key, kind, count = batch.stdout.readline(128).split()
            need((key, kind) == (oid, b"blob") and count.isdigit())
            size = int(count)
            need(size <= 4 << 20 if name in wanted else size <= 512 << 20)
            # Verify the repository's Git object identity as well as the build's SHA-256 digest.
            object_id = hashlib.sha1(f"blob {size}\0".encode())
            h = hashlib.sha256()
            remaining, parts = size, []
            while remaining:
                chunk = batch.stdout.read(min(remaining, 1 << 20))
                need(chunk, "Truncated Git object")
                object_id.update(chunk)
                h.update(chunk)
                if name in wanted:
                    parts.append(chunk)
                remaining -= len(chunk)
            need(batch.stdout.read(1) == b"\n" and object_id.hexdigest().encode() == oid,
                 "Git blob does not match the committed object")
            if name in wanted:
                need(size > 0)
                scripts[name] = b"".join(parts)
            if name != _EXTRA:
                digest.update(h.hexdigest().encode() + b"  " + raw + b"\n")
        batch.stdin.close()
        need(batch.wait() == 0 and not batch.stdout.read(1))
    need(scripts.keys() == wanted, "Missing committed package scripts")
    return len(seen - {_EXTRA}), digest.hexdigest(), scripts


def _release(raw):
    need(sha(raw) == _RELEASE, "Unrecognized published release metadata")
    row = document(raw)
    need(row["targetCommitish"] == _BASE and row["tagName"] == "v2.3.19"
         and row["isDraft"] is False and row["isPrerelease"] is False)
    result = {}
    for name in (*_PREVIOUS.values(), _SUMS, _MANIFEST):
        asset, = (x for x in row["assets"] if x["name"] == name)
        need(asset["state"] == "uploaded" and type(asset["size"]) is int and 0 < asset["size"] <= _MAX_PACKAGE
             and re.fullmatch("sha256:[0-9a-f]{64}", asset["digest"]))
        result[name] = dict(bytes=asset["size"], sha256=asset["digest"][7:])
    return result


def _metadata(directory, source):
    raw = {name: _read(directory, name) for name in _METADATA}
    previous = _release(raw["previous.json"])
    build = document(raw["build.json"])
    need(raw["build.json"] == (json.dumps(build, indent=2, sort_keys=True) + "\n").encode()
         and build.keys() == {"assets", "source", "runtime", "inventory", "pack", "sourceDigests", "files"}
         and build["source"] == source and type(build["pack"]) is str and re.fullmatch("pack[0-9]+", build["pack"])
         and build["runtime"] == live._RUNTIME and build["inventory"] == sha(raw["index"])
         and type(build["assets"]) is dict and build["assets"].keys() == package._TARGETS.keys(),
         "Wrong package build record")
    lines = []
    for family, path in package._TARGETS.items():
        asset = build["assets"][family]
        need(type(asset) is dict and asset.keys() == {"bytes", "sha256"} and type(asset["bytes"]) is int
             and 0 < asset["bytes"] <= _MAX_PACKAGE and type(asset["sha256"]) is str
             and re.fullmatch("[0-9a-f]{64}", asset["sha256"]))
        lines.append(f"{asset['sha256']}  {path}\n")
    lines.append(f"{live._RUNTIME}  {package._RUNTIME}\n")
    need(raw["index"] == "".join(lines).encode(), "Noncanonical or unrelated build index")
    return raw, build, previous


def freeze(root: Path, directory: Path, source: str) -> dict:
    """Check all six inputs once, streaming the packages and source tree."""
    _root(root, source)
    _layout(directory)
    raw, build, previous = _metadata(directory, source)
    count, digest, scripts = _objects(root, source)
    need(type(build["files"]) is int and build["files"] == count and build["sourceDigests"] == digest,
         "Build source differs from the committed input tree")
    need(all(_read(root, name, checkout=True) == value for name, value in scripts.items()),
         "Checkout differs from package scripts")
    base = {"base/" + n: _read(directory, "previous/" + n) for n in (_SUMS, _MANIFEST)}
    for name, data in base.items():
        need(previous[Path(name).name] == dict(bytes=len(data), sha256=sha(data)))
    for family, name in _PREVIOUS.items():
        facts = _read(directory, "previous/" + name, binary=True, keep=False)
        need(facts == previous[name], "Wrong published package")
        package._release(base, family, name, dict(size=facts["bytes"], sha256=facts["sha256"]))
        fresh = _read(directory, "current/" + package._TARGETS[family], binary=True, keep=False)
        need(fresh == build["assets"][family], "Wrong built package")
    return dict(source=source, assets=build["assets"], previous=previous, files=hashes(raw), scripts=hashes(scripts),
                historical=hashes(_objects(root, _BASE)[2]), runtime=dict(bytes=_RUNTIME_BYTES, sha256=live._RUNTIME))


def _script(root, inventory, name):
    data = _read(root, name, checkout=True)
    need(sha(data) == inventory["scripts"][name], "Certified script changed")
    return data


def package_inputs(root: Path, directory: Path, source: str, inventory: dict, case: profiles.Case,
                   drivers: dict) -> package.Inputs:
    """Re-read only the selected pair and its supporting evidence, bound to the authenticated inventory."""
    _root(root, source)
    need(type(case) is profiles.Case and profiles.CASES.get(case.case_id) == case and not case.update
         and inventory["source"] == source, "Not a frozen package case")
    raw, build, previous = _metadata(directory, source)
    need(hashes(raw) == inventory["files"] and same(previous, inventory["previous"])
         and same(build["assets"], inventory["assets"]), "Package records changed")
    need(type(drivers) is dict and drivers.keys() == package._DRIVERS
         and hashes(drivers) == {n: inventory["scripts"][n] for n in package._DRIVERS},
         "Package driver bundle changed")
    driver = _script(root, inventory, DRIVER)
    scripts = None
    if case.family == "arch":
        old = _objects(root, _BASE)[2]
        need(hashes(old) == inventory["historical"], "Historical Arch installers changed")
        scripts = {}
        for name in _ARCH:
            scripts["base/" + Path(name).name] = old[name]
            scripts["target/" + Path(name).name] = _script(root, inventory, name)

    def published(name):
        data = _read(directory, "previous/" + name, binary=name not in (_SUMS, _MANIFEST))
        need(previous[name] == dict(bytes=len(data), sha256=sha(data)), "Published bytes changed")
        return data

    family = case.family
    target = _read(directory, "current/" + package._TARGETS[family], binary=True)
    need(len(target) == build["assets"][family]["bytes"])
    # The stage constructor checks the actual target digest against the exact index.
    return stage.build(family=family, mode=case.mode, source=source, base=published(_PREVIOUS[family]),
                       release_manifest=published(_MANIFEST), release_checksums=published(_SUMS),
                       target=target, artifact_index=raw["index"], package_driver=driver, drivers=drivers,
                       arch_scripts=scripts)


def continuation(root: Path, inventory: dict) -> profiles.Continuation:
    """Return only the three fixed Ubuntu fresh support scripts and certified runtime pins."""
    _root(root, inventory["source"])
    need(same(inventory["runtime"], dict(bytes=_RUNTIME_BYTES, sha256=live._RUNTIME)), "Runtime pin changed")
    return profiles.Continuation(_RUNTIME_BYTES, live._RUNTIME, *(_script(root, inventory, n) for n in _CONTINUATION))
