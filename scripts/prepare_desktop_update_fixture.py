#!/usr/bin/env python3
"""Prepare and build immutable desktop update inputs from one source snapshot.

This never installs a package, changes system trust, or starts a VPN. Build only
inside the coordinator's identified disposable native guest. Both builds use the
existing vpnControlVersion Gradle property; canonical source metadata is intact.
"""
import argparse
import ast
import base64
import ctypes
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import signal
import shutil
import socketserver
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import uuid
import zipfile

from fixture_environment import extract_readonly_archive, require_jdk17
from macos_packaging_jdk_preflight import preflight as require_macos_packaging_jdk


MANIFEST_PATH = "/Karapsin/vpn_control/releases/latest/download/update-manifest.json"
RELEASE = "disposable-desktop-fixture"
VERSION_RESOURCE = "vpn-control-version.properties"
MAIN_CLASS = "com/kardinal/vpncontrol/desktop/MainKt.class"
PLATFORMS = {
    "linux": {"os": "Linux", "tasks": ["packageDeb", "packageRpm"], "extension": ("deb", "rpm")},
    "windows": {"os": "Windows", "tasks": ["packageMsi"], "extension": ("msi",)},
    "macos": {"os": "Darwin", "tasks": ["packageDmg"], "extension": ("dmg",)},
}
FIXTURE_ENTRYPOINT_MODULES = (
    "prepare_desktop_update_fixture.py",
    "fixture_environment.py",
    "macos_packaging_jdk_preflight.py",
)


class PhaseRecorder:
    """Emit only private, immutable timing metadata when a build opts in."""

    _TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
    _PHASES = frozenset(("gradle", "runtime-prep", "packaging", "upload", "guest-staging"))

    def __init__(self, directory, source_sha, pipeline_id, run_id, host_alias):
        if not isinstance(source_sha, str) or not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", source_sha):
            raise ValueError("Exact source SHA required for build timing")
        for value in (pipeline_id, host_alias):
            if not isinstance(value, str) or not self._TOKEN.fullmatch(value):
                raise ValueError("Invalid build timing identity")
        try:
            if str(uuid.UUID(run_id)) != run_id:
                raise ValueError()
        except (TypeError, ValueError, AttributeError) as error:
            raise ValueError("Canonical build timing run UUID required") from error
        self.directory = Path(directory)
        self.source_sha = source_sha
        self.pipeline_id = pipeline_id
        self.run_id = run_id
        self.host_alias = host_alias
        self.references = []

    def start(self):
        return time.monotonic_ns()

    def finish(self, phase, sample, started_ns):
        finished_ns = time.monotonic_ns()
        if (phase not in self._PHASES or not isinstance(sample, str) or not self._TOKEN.fullmatch(sample)
                or type(started_ns) is not int or not 0 <= started_ns <= finished_ns
                or finished_ns - started_ns > 24 * 60 * 60 * 1_000_000_000):
            raise ValueError("Invalid monotonic build phase")
        # Short fixture phases can fit inside one Windows monotonic clock tick.
        # The receipt schema requires a positive duration; record its 1 ns floor.
        if finished_ns == started_ns:
            finished_ns += 1
        self._directory()
        name = f"{self.pipeline_id}-{self.run_id}-{phase}-{sample}.json"
        if len(name) > 132:
            raise ValueError("Build timing receipt name too long")
        record = {"schemaVersion": 1, "sourceSha": self.source_sha,
                  "pipelineId": self.pipeline_id, "runId": self.run_id,
                  "hostAlias": self.host_alias, "phase": phase,
                  "startedMonotonicNs": started_ns,
                  "finishedMonotonicNs": finished_ns}
        raw = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode()
        if len(raw) > 4096:
            raise ValueError("Build timing receipt too large")
        path = self.directory / name
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                     getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        if platform.system() == "Windows":
            require_windows_private_acl(path, private=True, directory=False)
        else:
            parent = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
        reference = {"path": ".rag_index/build-timings/" + name,
                     "sha256": hashlib.sha256(raw).hexdigest()}
        self.references.append(reference)
        return reference

    def _directory(self):
        parent = self.directory.parent
        if self.directory.name != "build-timings" or parent.name != ".rag_index":
            raise ValueError("Build timing receipts require the private index")
        windows = platform.system() == "Windows"
        owner = os.getuid() if not windows else None
        for path in (parent, self.directory):
            try:
                path.mkdir(mode=0o700)
            except FileExistsError:
                pass
            info = path.lstat()
            if not stat.S_ISDIR(info.st_mode) or path.is_symlink():
                raise ValueError("Build timing directory unsafe")
            if windows:
                require_windows_private_acl(path, private=True, directory=True)
            elif info.st_uid != owner or stat.S_IMODE(info.st_mode) != 0o700:
                raise ValueError("Build timing directory unsafe")


def fixture_entrypoint_modules(source_directory):
    """Return the declared entrypoint inventory after checking direct local imports.

    This intentionally checks only imports made by the entrypoint.  It does not
    recursively resolve dependencies: each additional sibling module is an
    explicit update to ``FIXTURE_ENTRYPOINT_MODULES``.
    """
    source_directory = Path(source_directory).resolve(strict=True)
    require(source_directory.is_dir(), "Fixture entrypoint source directory is invalid")
    entrypoint = source_directory / FIXTURE_ENTRYPOINT_MODULES[0]
    require(entrypoint.is_file() and not entrypoint.is_symlink(),
            "Fixture entrypoint is missing or unsafe")
    try:
        tree = ast.parse(entrypoint.read_text(encoding="utf-8"), filename=str(entrypoint))
    except UnicodeDecodeError as error:
        raise ValueError("Fixture entrypoint must be UTF-8 Python") from error
    imports = {
        node.module.split(".", 1)[0]
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module
    }
    imports.update(
        alias.name.split(".", 1)[0]
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
    )
    declared = {Path(name).stem for name in FIXTURE_ENTRYPOINT_MODULES[1:]}
    missing = declared - imports
    local = {name for name in imports if (source_directory / f"{name}.py").is_file()}
    undeclared = local - declared
    if missing or undeclared:
        details = []
        if missing:
            details.append("missing declared imports: " + ", ".join(sorted(missing)))
        if undeclared:
            details.append("undeclared local imports: " + ", ".join(sorted(undeclared)))
        raise ValueError("Fixture entrypoint import inventory is stale: " + "; ".join(details))
    for name in FIXTURE_ENTRYPOINT_MODULES:
        path = source_directory / name
        require(path.is_file() and not path.is_symlink(),
                "Fixture entrypoint module is missing or unsafe: " + name)
    return FIXTURE_ENTRYPOINT_MODULES


def validate_staged_fixture_entrypoint(directory):
    """Import the staged command from a foreign working directory only."""
    directory = Path(directory).resolve(strict=True)
    entrypoint = directory / FIXTURE_ENTRYPOINT_MODULES[0]
    require(entrypoint.is_file() and not entrypoint.is_symlink(),
            "Staged fixture entrypoint is missing or unsafe")
    # This matches Python's script import path while ensuring neither the source
    # checkout nor the caller's working directory can satisfy local imports.
    command = (
        "import importlib.util, pathlib, sys; "
        "entrypoint = pathlib.Path(sys.argv[1]); "
        "sys.path.insert(0, str(entrypoint.parent)); "
        "spec = importlib.util.spec_from_file_location('staged_fixture_entrypoint', entrypoint); "
        "module = importlib.util.module_from_spec(spec); "
        "spec.loader.exec_module(module)"
    )
    with tempfile.TemporaryDirectory(prefix="fixture-entrypoint-import-") as foreign_cwd:
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-c", command, str(entrypoint)], cwd=foreign_cwd,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": ""},
            capture_output=True, text=True, check=False, timeout=30,
        )
    if result.returncode != 0:
        diagnostic = result.stderr.strip().splitlines()[-1] if result.stderr.strip() else "no diagnostic"
        raise ValueError("Staged fixture entrypoint import failed: " + diagnostic)


def stage_fixture_entrypoint(source_directory, destination):
    """Copy the fixture entrypoint and its direct local imports, then import-check it."""
    source_directory = Path(source_directory).resolve(strict=True)
    destination = Path(destination).absolute()
    require(source_directory.is_dir(), "Fixture entrypoint source directory is invalid")
    require(not destination.exists(), "Fixture entrypoint destination must not already exist")
    modules = fixture_entrypoint_modules(source_directory)
    destination.mkdir(mode=0o700)
    for name in modules:
        source = source_directory / name
        target = destination / name
        require(source.is_file() and not source.is_symlink(), "Fixture entrypoint module is missing or unsafe: " + name)
        shutil.copy2(source, target)
    validate_staged_fixture_entrypoint(destination)
    return {"directory": str(destination), "modules": list(modules)}


def require_install_ready(status, target_version):
    """Admit an explicit fixture install only after public status confirms readiness."""
    data = status.get("data", {})
    require(status.get("ok") is True and status.get("final") is True
            and data.get("phase") == "ready"
            and data.get("availableVersion") == target_version,
            "Public update status is not ready for the expected fixture version")


def fixture_proxy_arguments(ready_file):
    """Derive the owner JVM proxy properties from one verified fixture server receipt."""
    try:
        ready = json.loads(Path(ready_file).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError("Fixture server ready manifest is unavailable") from error
    port = ready.get("port") if isinstance(ready, dict) else None
    manifest = ready.get("manifestSha256") if isinstance(ready, dict) else None
    require(type(port) is int and 1 <= port <= 65535,
            "Fixture server ready manifest has an invalid port")
    require(isinstance(manifest, str) and re.fullmatch(r"[0-9a-f]{64}", manifest) is not None,
            "Fixture server ready manifest has an invalid manifest digest")
    return [
        "-Dhttps.proxyHost=127.0.0.1", f"-Dhttps.proxyPort={port}",
        "-Dhttp.proxyHost=127.0.0.1", f"-Dhttp.proxyPort={port}",
    ]


def require_selected_location(status, expected_location_id):
    """Require the public OFF-or-ON selection committed by fixture setup."""
    require(isinstance(expected_location_id, str) and bool(expected_location_id.strip()),
            "Fixture selected location identity is missing")
    data = status.get("data", {}) if isinstance(status, dict) else {}
    require(status.get("ok") is True and status.get("final") is True and
            status.get("code", "OK") == "OK" and isinstance(data, dict) and
            data.get("selectedLocationId") == expected_location_id,
            "Public status does not confirm the expected selected fixture location")


def require_active_runtime(status, expected_location_id):
    """Require that the selected fixture profile became the active runtime."""
    require_selected_location(status, expected_location_id)
    data = status["data"]
    require(data.get("runtimeRunning") is True and
            data.get("activeLocationId") == expected_location_id,
            "Public status does not confirm the expected active fixture runtime")


def desktop_install_arguments(status, target_version, *, asynchronous=False):
    """Build one guarded fixture request from the final public ready snapshot."""
    require_install_ready(status, target_version)
    controller, revision = status.get("controllerId"), status.get("configurationRevision")
    require(isinstance(controller, str) and bool(controller.strip()) and
            type(revision) is int and revision >= 0, "Public installer controller/revision missing")
    require(type(asynchronous) is bool, "Fixture asynchronous option must be boolean")
    # Android's --interactive opts into its separate interaction Activity. Desktop
    # installation already uses the native authorization path for this request.
    return ["--json", "--controller-id", controller, "--if-revision", str(revision),
            *(["--async"] if asynchronous else []), "updates", "install"]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def version_build(version):
    require(re.fullmatch(r"[1-9][0-9]?\.(?:0|[1-9][0-9]?)\.(?:0|[1-9][0-9]?)", version) is not None,
            "Use a canonical three-component product version")
    components = [int(value) for value in version.split(".")]
    require(all(value <= 19 for value in components), "Product version components must be below 20")
    value = 0
    for component in (*components, 0):
        value = value * 20 + component
    return value


def file_hash(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def json_hash(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


def write_json(path, value):
    with path.open("x", encoding="utf-8") as destination:
        json.dump(value, destination, sort_keys=True, indent=2, ensure_ascii=False)
        destination.write("\n")


def gitlink_identity(path, index_commit):
    # Native sources are provenance, not inputs to these desktop builds: the
    # separately captured executable remains the only bundled runtime input.
    require(not path.is_symlink(), "Gitlink checkout must not be a symlink")
    identity = {"indexCommit": index_commit, "initialized": False, "headCommit": None,
                "dirty": None, "workingTreeFingerprint": None, "statusSha256": None}
    if not path.exists():
        return identity
    require(path.is_dir(), "Gitlink checkout must be a directory")
    if not (path / ".git").exists():
        require(not any(path.iterdir()), "Uninitialized gitlink contains unaccounted files")
        return identity
    top = subprocess.run(["git", "-C", str(path), "rev-parse", "--show-toplevel"],
                         check=True, capture_output=True, text=True).stdout.strip()
    require(Path(top).resolve() == path.resolve(), "Gitlink does not identify its own checkout")
    head = subprocess.run(["git", "-C", str(path), "rev-parse", "HEAD"],
                          check=True, capture_output=True, text=True).stdout.strip()
    status_output = subprocess.run(["git", "-C", str(path), "status", "--porcelain=v1", "-z",
                                    "--untracked-files=all"], check=True, capture_output=True).stdout
    identity.update(initialized=True, headCommit=head, dirty=bool(status_output),
                    workingTreeFingerprint=json_hash(source_entries(path)),
                    statusSha256=hashlib.sha256(status_output).hexdigest())
    return identity


def require_git_source_repository(repository):
    require(shutil.which("git") is not None,
            "Fixture source admission requires git on PATH")
    admission = subprocess.run(
        ["git", "-C", str(repository), "rev-parse", "--is-inside-work-tree"],
        check=False, capture_output=True, text=True,
    )
    require(admission.returncode == 0 and admission.stdout.strip() == "true",
            "Fixture source admission requires a Git working tree; source archives are not admitted")
    top = subprocess.run(["git", "-C", str(repository), "rev-parse", "--show-toplevel"],
                         check=True, capture_output=True, text=True).stdout.strip()
    require(Path(top).resolve() == Path(repository).resolve(),
            "Fixture source admission requires the Git working tree root")


def source_entries(repository):
    require_git_source_repository(repository)
    listed = subprocess.run(["git", "-C", str(repository), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                            check=True, capture_output=True).stdout
    indexed = subprocess.run(["git", "-C", str(repository), "ls-files", "--stage", "-z"],
                             check=True, capture_output=True).stdout
    gitlinks = {}
    for record in indexed.decode("utf-8").rstrip("\0").split("\0"):
        if not record:
            continue
        attributes, name = record.split("\t", 1)
        mode, commit, stage = attributes.split()
        require(stage == "0", "Resolve source index conflicts before freezing")
        if mode == "160000":
            gitlinks[name] = commit
    entries = []
    for name in sorted(set(listed.decode("utf-8").rstrip("\0").split("\0")) - {""}):
        relative = Path(name)
        require(not relative.is_absolute() and all(part not in (".", "..") for part in relative.parts), "Noncanonical source path")
        require(not any(part in (".git", ".gradle", ".cxx", "build", "dist", ".runtime", ".agent_venv", ".rag_index")
                        for part in relative.parts), "Generated files must not be source inputs: " + name)
        require(not name.startswith("desktopApp/src/main/resources/bin/"), "Generated runtime is a separate frozen input")
        path = repository / relative
        if name in gitlinks:
            entries.append({"path": name, "gitlink": gitlink_identity(path, gitlinks[name]), "excludedFromBuild": True})
            continue
        if not path.exists() and not path.is_symlink():
            continue  # A tracked deletion is part of this working source snapshot.
        before = path.lstat()
        require(stat.S_ISREG(before.st_mode) or stat.S_ISLNK(before.st_mode), "Unsupported source object: " + name)
        entry = {"path": name, "mode": stat.S_IMODE(before.st_mode)}
        if path.is_symlink():
            target = os.readlink(path)
            require(not Path(target).is_absolute() and path.resolve(strict=True).is_relative_to(repository),
                    "Source symlink escapes the snapshot: " + name)
            entry["symlink"] = target
        else:
            entry["sha256"] = file_hash(path)
            entry["sizeBytes"] = before.st_size
        after = path.lstat()
        unchanged = lambda value: (value.st_dev, value.st_ino, value.st_mode, value.st_size,
                                   value.st_mtime_ns, value.st_ctime_ns)
        require(unchanged(before) == unchanged(after), "Source changed while being frozen: " + name)
        entries.append(entry)
    require(entries, "Source snapshot is empty")
    return entries


def copy_sources(repository, destination, entries):
    destination.mkdir(mode=0o700)
    # Create regular files before symlinks so no input can redirect a later copy.
    for entry in sorted(entries, key=lambda value: "symlink" in value):
        if "gitlink" in entry:
            require(entry.get("excludedFromBuild") is True, "Gitlink build inputs are unsupported")
            continue
        source, target = repository / entry["path"], destination / entry["path"]
        target.parent.mkdir(parents=True, exist_ok=True)
        if "symlink" in entry:
            target.symlink_to(entry["symlink"])
        else:
            with source.open("rb") as input_file, target.open("xb") as output_file:
                shutil.copyfileobj(input_file, output_file, 1024 * 1024)
            require(file_hash(target) == entry["sha256"], "Source changed while being copied")
            target.chmod(entry["mode"])


def verify_sources(repository, entries):
    for entry in entries:
        path = repository / entry["path"]
        if "gitlink" in entry:
            require(entry.get("excludedFromBuild") is True and not path.exists() and not path.is_symlink(),
                    "Excluded gitlink appeared in build inputs")
            continue
        if "symlink" in entry:
            require(path.is_symlink() and os.readlink(path) == entry["symlink"], "Snapshot symlink changed")
        else:
            require(path.is_file() and not path.is_symlink() and file_hash(path) == entry["sha256"],
                    "Snapshot source changed: " + entry["path"])


def runtime_identity(runtime, platform, architecture):
    require(architecture in ("x86_64", "arm64"), "Unsupported fixture architecture")
    require(runtime.is_file() and not runtime.is_symlink(), "Use a captured regular runtime file")
    with runtime.open("rb") as source:
        header = source.read(64)
    if platform == "linux":
        require(header[:6] == b"\x7fELF\x02\x01", "Linux fixture requires a 64-bit little-endian ELF runtime")
        require(int.from_bytes(header[18:20], "little") == {"x86_64": 62, "arm64": 183}[architecture],
                "Runtime executable architecture disagrees with fixture architecture")
    elif platform == "windows":
        require(header[:2] == b"MZ", "Windows fixture requires a native PE runtime")
        with runtime.open("rb") as source:
            source.seek(int.from_bytes(header[60:64], "little"))
            pe = source.read(6)
        require(pe[:4] == b"PE\0\0" and int.from_bytes(pe[4:6], "little") == {"x86_64": 0x8664, "arm64": 0xAA64}[architecture],
                "Runtime executable architecture disagrees with fixture architecture")
    else:
        require(header[:4] == b"\xcf\xfa\xed\xfe" and int.from_bytes(header[4:8], "little") ==
                {"x86_64": 0x1000007, "arm64": 0x100000C}[architecture], "Use an actual-architecture Mach-O runtime")
    return {"sha256": file_hash(runtime), "sizeBytes": runtime.stat().st_size}


def prepare(repository, output, base_version, target_version, runtime, platform, architecture, package_family="default"):
    repository = repository.resolve(strict=True)
    output = output.absolute()
    require(platform in PLATFORMS, "Unsupported desktop platform")
    require(package_family in ("default", "arch"), "Unsupported fixture package family")
    require(package_family != "arch" or platform == "linux", "Arch family requires Linux platform")
    require(version_build(target_version) > version_build(base_version), "Target must be newer than the base")
    require(not output.exists() and not output.is_symlink() and output.parent.is_dir(), "Use a new output directory")
    require(not output.is_relative_to(repository), "Keep generated fixture output outside the source repository")
    captured_runtime = runtime_identity(runtime, platform, architecture)
    entries = source_entries(repository)
    properties = (repository / "gradle.properties").read_text()
    canonical = re.search(r"(?m)^vpnControlVersion=(\S+)$", properties)
    require(canonical is not None, "Missing canonical product version")
    version_build(canonical.group(1))
    output.mkdir(mode=0o700)
    head = subprocess.run(["git", "-C", str(repository), "rev-parse", "--verify", "HEAD"],
                          check=False, capture_output=True, text=True)
    snapshot = {"schemaVersion": 1, "sourceFingerprint": json_hash(entries), "canonicalVersion": canonical.group(1),
                "sourceHead": head.stdout.strip() if head.returncode == 0 else None, "files": entries}
    source = output / "source"
    copy_sources(repository, source, entries)
    require(source_entries(repository) == entries, "Source changed during snapshot; do not build this fixture")
    saved_runtime = output / ("sing-box.exe" if platform == "windows" else "sing-box")
    shutil.copyfile(runtime, saved_runtime)
    require(file_hash(saved_runtime) == captured_runtime["sha256"], "Runtime changed during snapshot")
    saved_runtime.chmod(0o500)
    write_json(output / "snapshot.json", snapshot)
    stages = []
    for label, version in (("base", base_version), ("target", target_version)):
        stages.append({"label": label, "version": version, "buildNumber": version_build(version),
                       "directory": "build-" + label,
                       "preparation": [["bash", "./scripts/prepare_macos_install_worker.sh"]] if platform == "macos" else [],
                       "command": [("gradlew.bat" if platform == "windows" else "./gradlew"), "--no-daemon",
                                   "-PvpnControlVersion=" + version, ":desktopApp:createDistributable",
                                   *[":desktopApp:" + task for task in ([] if package_family == "arch" else PLATFORMS[platform]["tasks"])]]})
    plan = {"schemaVersion": 1, "testOnly": True, "productionTrustChanged": False,
            "sourceFingerprint": snapshot["sourceFingerprint"], "platform": platform, "packageFamily": package_family, "architecture": architecture,
            "runtime": {"file": saved_runtime.name, **captured_runtime}, "stages": stages}
    write_json(output / "build-plan.json", plan)
    # The source copy is a content-addressed input; builders make writable copies.
    for path in source.rglob("*"):
        if not path.is_symlink():
            path.chmod(0o500 if path.is_dir() or path.stat().st_mode & 0o111 else 0o400)
    source.chmod(0o500)
    return plan


def image_identity(image, expected_version):
    app = image / ("Contents/app" if image.suffix == ".app" else "app" if (image / "app").is_dir() else "lib/app")
    jars = sorted(app.glob("*.jar"))
    require(jars, "Packaged application JARs missing")
    main_jars = []
    contents = {}
    for path in jars:
        with zipfile.ZipFile(path) as jar:
            names = jar.namelist()
            require(len(names) == len(set(names)), "Duplicate packaged JAR entries")
            main = MAIN_CLASS in names
            if main:
                main_jars.append(path)
                metadata = dict(line.split("=", 1) for line in jar.read(VERSION_RESOURCE).decode().splitlines() if "=" in line)
                require(metadata.get("displayVersion") == expected_version and
                        metadata.get("buildNumber") == str(version_build(expected_version)), "Packaged version resource disagrees with build")
            entries = []
            for name in sorted(names):
                if not (main and name == VERSION_RESOURCE):
                    with jar.open(name) as entry:
                        digest = hashlib.sha256()
                        for chunk in iter(lambda: entry.read(1024 * 1024), b""):
                            digest.update(chunk)
                    entries.append([name, digest.hexdigest()])
            contents[path.name] = entries
    require(len(main_jars) == 1, "Resolve exactly one packaged main JAR")
    # jpackage can repack native JARs after Compose assigns digest filenames.
    # Compare logical JAR bytes in each public launcher's actual classpath order;
    # ZIP timestamps, comments and names cannot hide changed code or precedence.
    configs = sorted(app.glob("*.cfg"))
    require(configs, "Packaged launcher classpath configuration missing")
    code = []
    for config in configs:
        classpath = []
        main_classes = []
        section = None
        for line in config.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line.startswith("["):
                section = line
            if section != "[Application]":
                continue
            if line.startswith("app.mainclass="):
                main_classes.append(line.removeprefix("app.mainclass="))
            if line.startswith("app.classpath="):
                value = line.removeprefix("app.classpath=")
                prefix = "$APPDIR/" if value.startswith("$APPDIR/") else "$APPDIR\\"
                require(value.startswith(prefix), "Nonlocal packaged classpath entry")
                name = value[len(prefix):]
                require(name in contents and "/" not in name and "\\" not in name,
                        "Missing or escaped packaged classpath entry")
                classpath.append(name)
        require(len(classpath) == len(set(classpath)) and set(classpath) == set(contents),
                "Packaged classpath must reference every JAR exactly once")
        require(main_classes == ["com.kardinal.vpncontrol.desktop.MainKt"], "Packaged main class disagrees with public launcher")
        code.append([config.name, main_classes[0], [contents[name] for name in classpath]])
    main = main_jars[0]
    return {"codeFingerprint": json_hash(code), "mainJar": str(main.relative_to(image)), "mainJarSha256": file_hash(main)}


def package_asset(path, platform, architecture, version):
    extension = "arch-bundle" if path.name.endswith(".tar.gz") else path.suffix.lstrip(".")
    require(extension in PLATFORMS[platform]["extension"] or platform == "linux" and extension == "arch-bundle",
            "Wrong package type for native build")
    require(path.is_file() and not path.is_symlink() and path.stat().st_size > 0, "Missing regular package")
    require(re.fullmatch(r"[A-Za-z0-9_.+-]+", path.name) is not None, "Unsafe package filename")
    return {"platform": platform, "architecture": architecture, "packageType": extension,
            "displayVersion": version, "fileName": path.name,
            "downloadUrl": "https://github.com/Karapsin/vpn_control/releases/download/" + RELEASE + "/" + path.name,
            "sha256": file_hash(path), "sizeBytes": path.stat().st_size}


def arch_fixture_package(checkout, image, runtime, output, version, architecture):
    # Match the production bundle layout, using the already property-built image
    # and its matching version. No mutation of canonical gradle.properties.
    staging = checkout / "desktopApp/build/compose/arch-fixture/vpn-control-arch-update"
    staging.mkdir(parents=True)
    shutil.copytree(image, staging / "app", symlinks=True)
    shutil.copyfile(runtime, staging / "sing-box")
    (staging / "sing-box").chmod(0o755)
    shutil.copyfile(checkout / "scripts/install_arch_desktop_update.sh", staging / "install.sh")
    (staging / "install.sh").chmod(0o755)
    (staging / "VERSION").write_text(version + "\n")
    require((staging / "app/bin/vpn-control").is_file(), "Arch fixture is missing the public launcher")
    target = output / ("vpn-control-arch-" + architecture + "-" + version + ".tar.gz")
    with tarfile.open(target, "x:gz", format=tarfile.GNU_FORMAT) as archive:
        archive.add(staging, arcname=staging.name)
    target.chmod(0o400)
    return package_asset(target, "linux", architecture, version)


STAGE_DIRECTORIES = {"base": "build-base", "target": "build-target"}


def generated_stage_directory(directory, stage, require_existing=False):
    """Return only the fixed, fixture-root-generated checkout for a stage."""
    label = stage.get("label")
    expected = STAGE_DIRECTORIES.get(label)
    require(expected is not None and stage.get("directory") == expected,
            "Unexpected generated stage directory")
    path = directory / expected
    require(path.parent == directory and not path.is_symlink(),
            "Generated stage directory must be a direct non-symlink fixture child")
    if require_existing:
        require(path.is_dir() and path.resolve(strict=True).parent == directory,
                "Generated stage directory escaped the fixture")
    return path


def completion_evidence_path(directory, stage):
    label = stage.get("label")
    require(label in STAGE_DIRECTORIES, "Unknown completed fixture stage")
    path = directory / ("completed-" + label + ".json")
    require(path.parent == directory and not path.is_symlink() and not path.exists(),
            "Completion evidence already exists or is unsafe")
    return path


def write_durable_completion_evidence(path, record):
    """Persist and reread evidence before a completed checkout can be discarded."""
    encoded = (json.dumps({"schemaVersion": 1, "record": record}, sort_keys=True,
                          indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        offset = 0
        while offset < len(encoded):
            written = os.write(descriptor, encoded[offset:])
            require(written > 0, "Completion evidence write made no progress")
            offset += written
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    # Directory fsync makes the new entry durable on POSIX fixtures. Windows
    # does not permit opening directory descriptors this way.
    if os.name == "posix":
        descriptor = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    require(json.loads(path.read_text(encoding="utf-8")) == {"schemaVersion": 1, "record": record},
            "Completion evidence could not be reread")


def verify_captured_stage(directory, plan, record):
    """Recheck exported immutable inputs; this is the cleanup admission gate."""
    stage = {key: record[key] for key in ("label", "directory", "version", "buildNumber")}
    generated_stage_directory(directory, stage)
    packages = directory / "packages"
    require(packages.parent == directory and packages.is_dir() and not packages.is_symlink() and
            packages.resolve(strict=True).parent == directory, "Fixture packages root escaped the fixture")
    output = packages / stage["label"]
    require(output.parent == packages and output.is_dir() and not output.is_symlink() and
            output.resolve(strict=True).parent == packages.resolve(strict=True),
            "Captured stage output escaped the fixture")
    image = directory / record["image"]
    require(image.parent == output and image.is_dir() and not image.is_symlink() and
            image.resolve(strict=True).parent == output.resolve(strict=True), "Captured image escaped the fixture")
    identity = image_identity(image, stage["version"])
    require(all(record[key] == identity[key] for key in identity), "Captured image identity changed")
    for asset in record["assets"]:
        package = output / asset["fileName"]
        require(package.parent == output and package_asset(package, asset["platform"], asset["architecture"],
                                                           asset["displayVersion"]) == asset,
                "Captured fixture package changed")
        require(not package.stat().st_mode & 0o222, "Captured fixture package must remain read-only")
    marker = (image if plan["platform"] == "linux" else output) / "TEST-ONLY-INSTALL-FIXTURE.json"
    marker_data = json.loads(marker.read_text(encoding="utf-8"))
    require(marker_data == {"testOnly": True, "productionTrustChanged": False, "sameSourceBuild": True,
                            "version": stage["version"], **identity,
                            "sourceFingerprint": record["sourceFingerprint"]},
            "Captured fixture marker changed")


def discard_completed_stage_directory(directory, stage):
    """Remove only a verified fixed-name generated checkout, never fixture inputs."""
    checkout = generated_stage_directory(directory, stage, require_existing=True)
    shutil.rmtree(checkout)
    require(not checkout.exists() and not checkout.is_symlink(), "Completed generated checkout was not removed")


def completed_stage_record(directory, stage):
    """Read one durable completion record without permitting a replacement."""
    path = directory / ("completed-" + stage["label"] + ".json")
    require(path.parent == directory and path.is_file() and not path.is_symlink(),
            "Completed stage evidence is missing or unsafe")
    data = json.loads(path.read_text(encoding="utf-8"))
    require(data.get("schemaVersion") == 1 and isinstance(data.get("record"), dict),
            "Completed stage evidence is malformed")
    record = data["record"]
    require(all(record.get(key) == stage[key] for key in ("label", "directory", "version", "buildNumber")),
            "Completed stage evidence disagrees with the build plan")
    return record


def base_offload_evidence_path(directory):
    path = directory / "base-offload.json"
    require(path.parent == directory and not path.is_symlink() and not path.exists(),
            "Base offload evidence already exists or is unsafe")
    return path


def authorize_macos_base_offload(directory, confirmed, host_backup_manifest):
    """Durably bind a verified guest base to an immutable, operator-verified backup."""
    require(confirmed, "Explicit owned-disposable-guest confirmation required")
    directory = directory.resolve(strict=True)
    plan = json.loads((directory / "build-plan.json").read_text())
    require(plan.get("platform") == "macos" and plan.get("testOnly") is True and
            plan.get("productionTrustChanged") is False, "Not a recoverable macOS fixture build plan")
    base = plan.get("stages", [{}])[0]
    require(base.get("label") == "base", "Fixture must contain a base stage")
    record = completed_stage_record(directory, base)
    verify_captured_stage(directory, plan, record)
    manifest = json.loads(Path(host_backup_manifest).read_text(encoding="utf-8"))
    require(manifest.get("schemaVersion") == 1 and manifest.get("baseRecord") == record and
            isinstance(manifest.get("hostBackupSha256"), str) and
            re.fullmatch(r"[0-9a-f]{64}", manifest["hostBackupSha256"]) is not None,
            "Host backup manifest does not bind the verified base")
    evidence = {"schemaVersion": 1, "baseRecord": record,
                "hostBackupSha256": manifest["hostBackupSha256"]}
    write_durable_completion_evidence(base_offload_evidence_path(directory), evidence)
    return evidence


def verified_offloaded_base_record(directory, plan):
    """Admit an absent guest base only after the durable, verified offload record."""
    base = plan["stages"][0]
    record = completed_stage_record(directory, base)
    packages = directory / "packages/base"
    if packages.exists():
        verify_captured_stage(directory, plan, record)
        return record
    path = directory / "base-offload.json"
    require(path.is_file() and not path.is_symlink(), "Verified base artifacts are unavailable")
    data = json.loads(path.read_text(encoding="utf-8")).get("record", {})
    require(data.get("schemaVersion") == 1 and data.get("baseRecord") == record and
            isinstance(data.get("hostBackupSha256"), str) and
            re.fullmatch(r"[0-9a-f]{64}", data["hostBackupSha256"]) is not None,
            "Base offload evidence does not match durable completion")
    return record


def macos_package_command(stage):
    """Keep recovery on the Compose packageDmg task and its signing policy."""
    command = stage["command"]
    expected = ["./gradlew", "--no-daemon", "-PvpnControlVersion=" + stage["version"],
                ":desktopApp:createDistributable", ":desktopApp:packageDmg"]
    require(command == expected, "Unexpected macOS fixture package command")
    return ["bash", "-e", "-c", 'source ./scripts/setup_macos_signing.sh; exec "$@"',
            "fixture-macos", *command[:3], ":desktopApp:packageDmg"]


def recover_macos_target_package(directory, confirmed, run_command=None, package_only=False):
    """Finish only a failed macOS target package after verified base capture.

    This deliberately never rebuilds a stage or resumes an installer fixture. It
    admits one existing target app image, invokes Compose's original packageDmg
    task, then writes the normal immutable target capture and fixture receipt.
    """
    import platform as host_platform
    require(confirmed, "Explicit owned-disposable-guest confirmation required")
    directory = directory.resolve(strict=True)
    plan = json.loads((directory / "build-plan.json").read_text())
    snapshot = json.loads((directory / "snapshot.json").read_text())
    require(plan["platform"] == "macos" and plan["packageFamily"] == "default" and
            plan["testOnly"] is True and plan["productionTrustChanged"] is False,
            "Not a recoverable macOS fixture build plan")
    require(snapshot["sourceFingerprint"] == plan["sourceFingerprint"] == json_hash(snapshot["files"]),
            "Source fingerprint mismatch")
    require(host_platform.system() == "Darwin", "Build only on the native target OS")
    host_arch = {"aarch64": "arm64", "arm64": "arm64", "x86_64": "x86_64"}.get(host_platform.machine())
    require(host_arch == plan["architecture"], "Native build architecture mismatch; do not spoof os.arch")
    runtime = directory / plan["runtime"]["file"]
    require(runtime_identity(runtime, "macos", plan["architecture"]) ==
            {key: plan["runtime"][key] for key in ("sha256", "sizeBytes")}, "Frozen runtime mismatch")
    require([stage.get("label") for stage in plan["stages"]] == ["base", "target"],
            "Fixture must contain exactly the base and target stages")
    base, target = plan["stages"]
    base_record = verified_offloaded_base_record(directory, plan)
    require(not (directory / "fixture-receipt.json").exists() and not (directory / "completed-target.json").exists(),
            "Fixture already has a terminal target result")
    verify_sources(directory / "source", snapshot["files"])
    checkout = generated_stage_directory(directory, target, require_existing=True)
    verify_sources(checkout, snapshot["files"])
    image = checkout / "desktopApp/build/compose/binaries/main/app/vpn-control.app"
    before = image_identity(image, target["version"])
    require(before["codeFingerprint"] == base_record["codeFingerprint"],
            "Target app executable content differs from verified base")
    root = checkout / "desktopApp/build/compose/binaries/main"
    require(not list(root.glob("**/*.dmg")), "Recovered target has a stale native dmg")
    java_home = os.environ.get("JAVA_HOME")
    if not java_home:
        selected_java = shutil.which("java")
        require(selected_java is not None, "Select a macOS packaging JDK with JAVA_HOME or PATH")
        java_home = Path(selected_java).resolve().parent.parent
    require_macos_packaging_jdk(Path(java_home), plan["architecture"])
    run_command = run_command or subprocess.run
    with (directory / "target-recovery-package.log").open("xb") as log:
        result = run_command(macos_package_command(target), cwd=checkout, stdout=log,
                             stderr=subprocess.STDOUT, check=False)
    require(result.returncode == 0, "Native target package recovery failed; retain log and inputs")
    verify_sources(directory / "source", snapshot["files"])
    after = image_identity(image, target["version"])
    require(after == before, "packageDmg changed the admitted target app image")
    candidates = list(root.glob("**/*.dmg"))
    require(len(candidates) == 1, "Expected exactly one native dmg package")
    if package_only:
        package = candidates[0]
        evidence = {"schemaVersion": 1, "baseRecord": base_record, "targetIdentity": after,
                    "package": {"path": str(package.relative_to(directory)),
                                "asset": package_asset(package, "macos", plan["architecture"], target["version"])},
                    "sourceFingerprint": snapshot["sourceFingerprint"]}
        write_durable_completion_evidence(directory / "target-recovery-package.json", evidence)
        return evidence
    product = directory / "packages"
    require(product.is_dir() and not product.is_symlink() and product.resolve(strict=True).parent == directory,
            "Fixture packages root escaped the fixture")
    output = product / "target"
    require(not output.exists() and not output.is_symlink(), "Target package output already exists")
    output.mkdir(mode=0o700)
    exported_image = output / image.name
    shutil.copytree(image, exported_image, symlinks=True)
    package = candidates[0]
    exported_package = output / package.name
    shutil.copyfile(package, exported_package)
    require(file_hash(exported_package) == file_hash(package), "Package changed during fixture capture")
    exported_package.chmod(0o400)
    assets = [package_asset(exported_package, "macos", plan["architecture"], target["version"])]
    record = {**target, **after, "image": str(exported_image.relative_to(directory)), "assets": assets,
              "sourceFingerprint": snapshot["sourceFingerprint"]}
    write_json(output / "TEST-ONLY-INSTALL-FIXTURE.json", {"testOnly": True, "productionTrustChanged": False,
               "sameSourceBuild": True, "version": target["version"], **after,
               "sourceFingerprint": snapshot["sourceFingerprint"]})
    verify_captured_stage(directory, plan, record)
    write_durable_completion_evidence(completion_evidence_path(directory, target), record)
    manifest = {"schemaVersion": 1, "buildNumber": target["buildNumber"], "releaseTag": RELEASE,
                "releaseNotesUrl": "https://github.com/Karapsin/vpn_control/releases/tag/" + RELEASE,
                "assets": assets}
    receipt = {"schemaVersion": 1, "testOnly": True, "productionTrustChanged": False,
               "sourceFingerprint": snapshot["sourceFingerprint"], "nativeOs": host_platform.platform(),
               "architecture": host_arch, "builds": [base_record, record], "manifest": manifest}
    write_json(directory / "fixture-receipt.json", receipt)
    return receipt


def finalize_macos_target_package_recovery(directory, confirmed):
    """Capture a package-only recovery after the original verified base is restored."""
    require(confirmed, "Explicit owned-disposable-guest confirmation required")
    directory = directory.resolve(strict=True)
    plan = json.loads((directory / "build-plan.json").read_text())
    snapshot = json.loads((directory / "snapshot.json").read_text())
    require(plan.get("platform") == "macos" and plan.get("testOnly") is True and
            plan.get("productionTrustChanged") is False and
            snapshot.get("sourceFingerprint") == plan.get("sourceFingerprint") == json_hash(snapshot["files"]),
            "Not a recoverable macOS fixture build plan")
    base, target = plan["stages"]
    base_record = verified_offloaded_base_record(directory, plan)
    path = directory / "target-recovery-package.json"
    require(path.is_file() and not path.is_symlink(), "Target package recovery evidence is missing")
    evidence = json.loads(path.read_text(encoding="utf-8")).get("record", {})
    require(evidence.get("schemaVersion") == 1 and evidence.get("baseRecord") == base_record and
            evidence.get("sourceFingerprint") == snapshot["sourceFingerprint"],
            "Target package recovery evidence is invalid")
    checkout = generated_stage_directory(directory, target, require_existing=True)
    verify_sources(directory / "source", snapshot["files"])
    verify_sources(checkout, snapshot["files"])
    image = checkout / "desktopApp/build/compose/binaries/main/app/vpn-control.app"
    identity = image_identity(image, target["version"])
    require(identity == evidence.get("targetIdentity") and identity["codeFingerprint"] == base_record["codeFingerprint"],
            "Recovered target app identity changed")
    package = directory / evidence.get("package", {}).get("path", "")
    asset = evidence.get("package", {}).get("asset")
    require(package.parent.is_relative_to(directory) and package_asset(package, "macos", plan["architecture"], target["version"]) == asset,
            "Recovered target package changed")
    product, output = directory / "packages", directory / "packages/target"
    require(product.is_dir() and not product.is_symlink() and not output.exists() and not output.is_symlink(),
            "Target package output already exists or is unsafe")
    output.mkdir(mode=0o700)
    exported_image = output / image.name
    shutil.copytree(image, exported_image, symlinks=True)
    exported_package = output / package.name
    shutil.copyfile(package, exported_package)
    require(file_hash(exported_package) == file_hash(package), "Package changed during fixture capture")
    exported_package.chmod(0o400)
    record = {**target, **identity, "image": str(exported_image.relative_to(directory)), "assets": [asset],
              "sourceFingerprint": snapshot["sourceFingerprint"]}
    write_json(output / "TEST-ONLY-INSTALL-FIXTURE.json", {"testOnly": True, "productionTrustChanged": False,
               "sameSourceBuild": True, "version": target["version"], **identity,
               "sourceFingerprint": snapshot["sourceFingerprint"]})
    verify_captured_stage(directory, plan, record)
    write_durable_completion_evidence(completion_evidence_path(directory, target), record)
    manifest = {"schemaVersion": 1, "buildNumber": target["buildNumber"], "releaseTag": RELEASE,
                "releaseNotesUrl": "https://github.com/Karapsin/vpn_control/releases/tag/" + RELEASE,
                "assets": [asset]}
    receipt = {"schemaVersion": 1, "testOnly": True, "productionTrustChanged": False,
               "sourceFingerprint": snapshot["sourceFingerprint"], "nativeOs": "recovered-macos-package",
               "architecture": plan["architecture"], "builds": [base_record, record], "manifest": manifest}
    write_json(directory / "fixture-receipt.json", receipt)
    return receipt


def require_linux_build_tools(package_family=None):
    # JDK jlink invokes objcopy while stripping the packaged runtime. Check before
    # creating immutable stages, rather than failing after Gradle compilation.
    require(shutil.which("objcopy") is not None,
            "Linux fixture packaging requires objcopy on PATH; install binutils in the build guest")
    if package_family != "arch":
        for executable, package in (("dpkg-deb", "dpkg"), ("fakeroot", "fakeroot"),
                                    ("rpmbuild", "rpm-build")):
            require(shutil.which(executable) is not None,
                    f"Linux fixture packaging requires {executable} on PATH; "
                    f"install {package} in the build guest")


def native_build(directory, confirmed, run_command=None, discard_completed_builds=False,
                 timing_recorder=None):
    import platform as host_platform
    # This path only creates and inspects test-only package artifacts. Serving,
    # recovery, and installer/trust actions have separate guest-only gates.
    require(confirmed, "Explicit owned build confirmation required")
    directory = directory.resolve(strict=True)
    plan = json.loads((directory / "build-plan.json").read_text())
    snapshot = json.loads((directory / "snapshot.json").read_text())
    require(plan["testOnly"] is True and plan["productionTrustChanged"] is False, "Not a fixture build plan")
    require(snapshot["sourceFingerprint"] == plan["sourceFingerprint"] == json_hash(snapshot["files"]), "Source fingerprint mismatch")
    if timing_recorder is not None:
        require(plan["platform"] == "linux" and snapshot.get("sourceHead") == timing_recorder.source_sha,
                "Linux timing source must match the frozen fixture source")
    require(host_platform.system() == PLATFORMS[plan["platform"]]["os"], "Build only on the native target OS")
    host_arch = {"AMD64": "x86_64", "aarch64": "arm64", "arm64": "arm64", "x86_64": "x86_64"}.get(host_platform.machine())
    require(host_arch == plan["architecture"], "Native build architecture mismatch; do not spoof os.arch")
    runtime = directory / plan["runtime"]["file"]
    require(runtime_identity(runtime, plan["platform"], plan["architecture"]) ==
            {key: plan["runtime"][key] for key in ("sha256", "sizeBytes")}, "Frozen runtime mismatch")
    require([stage.get("label") for stage in plan["stages"]] == ["base", "target"],
            "Fixture must contain exactly the base and target stages")
    for stage in plan["stages"]:
        checkout = generated_stage_directory(directory, stage)
        require(not checkout.exists() and not checkout.is_symlink(), "Fixture generated stage already exists")
    run_command = run_command or subprocess.run
    if plan["platform"] == "linux":
        require_jdk17()
        require_linux_build_tools(plan.get("packageFamily"))
    elif plan["platform"] == "macos":
        java_home = os.environ.get("JAVA_HOME")
        if not java_home:
            selected_java = shutil.which("java")
            require(selected_java is not None, "Select a macOS packaging JDK with JAVA_HOME or PATH")
            java_home = Path(selected_java).resolve().parent.parent
        require_macos_packaging_jdk(Path(java_home), plan["architecture"])
    product = directory / "packages"
    product.mkdir(mode=0o700)  # Never resume by rebuilding a partially used fixture.
    built = []
    for stage in plan["stages"]:
        verify_sources(directory / "source", snapshot["files"])
        checkout = generated_stage_directory(directory, stage)
        copy_sources(directory / "source", checkout, snapshot["files"])
        os_tag = {"linux": "linux", "windows": "windows", "macos": "darwin"}[plan["platform"]]
        arch_tag = {"x86_64": "amd64", "arm64": "arm64"}[plan["architecture"]]
        bundled = checkout / "desktopApp/src/main/resources/bin" / (os_tag + "-" + arch_tag) / runtime.name
        runtime_started = timing_recorder.start() if timing_recorder is not None else None
        bundled.parent.mkdir(parents=True)
        shutil.copyfile(runtime, bundled)
        bundled.chmod(0o755)
        if timing_recorder is not None:
            timing_recorder.finish("runtime-prep", stage["label"], runtime_started)
        with (directory / (stage["label"] + "-build.log")).open("xb") as log:
            preparation_started = (timing_recorder.start()
                                   if timing_recorder is not None and stage["preparation"] else None)
            for command in stage["preparation"]:
                prepared = run_command(command, cwd=checkout, stdout=log, stderr=subprocess.STDOUT, check=False)
                require(prepared.returncode == 0, "Native helper preparation failed; retain log and inputs")
            if preparation_started is not None:
                timing_recorder.finish("runtime-prep", stage["label"] + "-preparation",
                                       preparation_started)
            command = stage["command"]
            if plan["platform"] == "windows":
                # Windows CreateProcess does not resolve the executable against cwd.
                require(command[0] == "gradlew.bat", "Unexpected Windows fixture wrapper")
                command = [str(checkout / "gradlew.bat"), *command[1:]]
            if plan["platform"] == "macos":
                command = ["bash", "-e", "-c", 'source ./scripts/setup_macos_signing.sh; exec "$@"', "fixture-macos", *command]
            gradle_started = timing_recorder.start() if timing_recorder is not None else None
            result = run_command(command, cwd=checkout, stdout=log, stderr=subprocess.STDOUT, check=False)
        require(result.returncode == 0, "Native build failed; retain log and inputs")
        if timing_recorder is not None:
            timing_recorder.finish("gradle", stage["label"], gradle_started)
        packaging_started = timing_recorder.start() if timing_recorder is not None else None
        verify_sources(checkout, snapshot["files"])
        root = checkout / "desktopApp/build/compose/binaries/main"
        image = root / "app" / ("vpn-control.app" if plan["platform"] == "macos" else "vpn-control")
        identity = image_identity(image, stage["version"])
        stage_output = product / stage["label"]
        stage_output.mkdir(mode=0o700)
        exported_image = stage_output / image.name
        shutil.copytree(image, exported_image, symlinks=True)
        assets = []
        for extension in (() if plan.get("packageFamily") == "arch" else PLATFORMS[plan["platform"]]["extension"]):
            candidates = list(root.glob("**/*." + extension))
            require(len(candidates) == 1, "Expected exactly one native " + extension + " package")
            source = candidates[0]
            target = stage_output / source.name
            shutil.copyfile(source, target)
            require(file_hash(target) == file_hash(source), "Package changed during fixture capture")
            target.chmod(0o400)
            assets.append(package_asset(target, plan["platform"], plan["architecture"], stage["version"]))
        if plan["platform"] == "linux":
            assets.append(arch_fixture_package(checkout, image, runtime, stage_output, stage["version"], plan["architecture"]))
        record = {**stage, **identity, "image": str(exported_image.relative_to(directory)), "assets": assets,
                  "sourceFingerprint": snapshot["sourceFingerprint"]}
        # Linux's public fixture driver reads its extra data-only marker. Keep
        # signed macOS bundles and other platform images byte-for-byte intact.
        marker = (exported_image if plan["platform"] == "linux" else stage_output) / "TEST-ONLY-INSTALL-FIXTURE.json"
        write_json(marker, {"testOnly": True, "productionTrustChanged": False,
                   "sameSourceBuild": True, "version": stage["version"], **identity,
                   "sourceFingerprint": snapshot["sourceFingerprint"]})
        built.append(record)
        if discard_completed_builds:
            verify_captured_stage(directory, plan, record)
            write_durable_completion_evidence(completion_evidence_path(directory, stage), record)
            # The base build is now recoverable from its verified exported image,
            # packages, and durable evidence. Keep target until the same-source
            # code-fingerprint comparison below has succeeded.
            if stage["label"] == "base":
                discard_completed_stage_directory(directory, stage)
        if timing_recorder is not None:
            timing_recorder.finish("packaging", stage["label"], packaging_started)
    require(built[0]["codeFingerprint"] == built[1]["codeFingerprint"], "Base and target executable content differ beyond version metadata")
    if discard_completed_builds:
        discard_completed_stage_directory(directory, plan["stages"][1])
    manifest = {"schemaVersion": 1, "buildNumber": built[1]["buildNumber"], "releaseTag": RELEASE,
                "releaseNotesUrl": "https://github.com/Karapsin/vpn_control/releases/tag/" + RELEASE,
                "assets": built[1]["assets"]}
    receipt = {"schemaVersion": 1, "testOnly": True, "productionTrustChanged": False,
               "sourceFingerprint": snapshot["sourceFingerprint"], "nativeOs": host_platform.platform(),
               "architecture": host_arch, "builds": built, "manifest": manifest}
    write_json(directory / "fixture-receipt.json", receipt)
    return receipt


def select_resource(method, target, host, manifest):
    if method != "GET" or host.lower() not in ("github.com", "github.com:443"):
        return None
    if target == MANIFEST_PATH:
        return "manifest"
    for asset in manifest["assets"]:
        if target == asset["downloadUrl"].removeprefix("https://github.com"):
            return asset["fileName"]
    return None


def load_resources(directory, *, receipt_bytes=None):
    receipt = json.loads(receipt_bytes if receipt_bytes is not None else
                         (directory / "fixture-receipt.json").read_bytes())
    require(receipt["testOnly"] is True and receipt["productionTrustChanged"] is False, "Not a verified fixture")
    base, target = receipt["builds"]
    require(base["sourceFingerprint"] == target["sourceFingerprint"] == receipt["sourceFingerprint"] and
            base["codeFingerprint"] == target["codeFingerprint"], "Fixture source/code identity mismatch")
    manifest = receipt["manifest"]
    require(manifest["assets"] == target["assets"] and manifest["buildNumber"] == version_build(target["version"]),
            "Fixture manifest disagrees with captured target")
    resources = {}
    for asset in manifest["assets"]:
        file = directory / "packages/target" / asset["fileName"]
        require(file.parent == directory / "packages/target", "Package escaped the fixture directory")
        require(package_asset(file, asset["platform"], asset["architecture"], asset["displayVersion"]) == asset,
                "Captured fixture package changed")
        require(not file.stat().st_mode & 0o222, "Fixture package must remain read-only")
        resources[asset["fileName"]] = file
    return manifest, resources


def read_request_header(request, *, include_probe=False):
    data = bytearray()
    while not data.endswith(b"\r\n\r\n"):
        value = request.recv(1)
        if not value:
            raise EOFError
        data.extend(value)
        require(len(data) <= 16384, "Oversized fixture request header")
    lines = data.decode("ascii").split("\r\n")
    method, target, protocol = lines[0].split(" ")
    require(protocol == "HTTP/1.1", "Unsupported fixture HTTP version")
    hosts = [line.split(":", 1)[1].strip() for line in lines[1:] if line.lower().startswith("host:")]
    require(len(hosts) == 1, "Expected one Host header")
    if include_probe:
        probes = [line.split(":", 1)[1].strip() for line in lines[1:]
                  if line.lower().startswith("x-vpn-control-probe-id:")]
        return method, target, hosts[0], probes
    return method, target, hosts[0]


def write_resource_response(request, resource, manifest, resources, manifest_body, *, linux_update_wait_loss=False):
    if resource == "manifest":
        length = len(manifest_body)
        request.sendall(("HTTP/1.1 200 OK\r\nContent-Length: " + str(length) +
                         "\r\nConnection: close\r\n\r\n").encode() + manifest_body)
        return length
    # Recheck immutable inputs before each request, then stream from the same
    # open file. Production length/hash verification stays active.
    asset = next(value for value in manifest["assets"] if value["fileName"] == resource)
    path = resources[resource]
    require(not linux_update_wait_loss or (asset.get("platform") == "linux"
            and asset.get("packageType") in {"deb", "rpm", "arch-bundle"}),
            "Wait loss pacing requires a Linux update package asset")
    require(file_hash(path) == asset["sha256"], "Frozen package changed")
    with path.open("rb") as source:
        length = os.fstat(source.fileno()).st_size
        require(length == asset["sizeBytes"], "Frozen package length changed")
        request.sendall(("HTTP/1.1 200 OK\r\nContent-Length: " + str(length) +
                         "\r\nConnection: close\r\n\r\n").encode())
        for chunk in iter(lambda: source.read(65536), b""):
            request.sendall(chunk)
            if linux_update_wait_loss:
                time.sleep(0.012)
    return length


def fixture_failure_diagnostic(stage, error):
    """Return the sole permitted failure record for a fixture connection."""
    return {"request": "closed-or-rejected", "stage": stage,
            "exceptionType": type(error).__name__}


def require_fixture_certificate_current(certificate, now=None):
    """Reject a fixture TLS certificate outside its public validity window."""
    decoder = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    require(callable(decoder),
            "Fixture TLS certificate validity inspection is unavailable in this Python runtime")
    try:
        certificate_info = decoder(str(certificate))
        valid_from = ssl.cert_time_to_seconds(certificate_info["notBefore"])
        valid_until = ssl.cert_time_to_seconds(certificate_info["notAfter"])
    except (OSError, KeyError, TypeError, ValueError, ssl.SSLError) as error:
        raise ValueError("Fixture TLS certificate validity cannot be read") from error
    current_time = time.time() if now is None else now
    require(type(current_time) in (int, float), "Fixture TLS certificate admission time is invalid")
    require(valid_from <= valid_until, "Fixture TLS certificate validity window is invalid")
    require(current_time >= valid_from, "Fixture TLS certificate is not yet valid")
    require(current_time <= valid_until, "Fixture TLS certificate is expired")


def probe_certificate_sha256(certificate):
    """Hash only the first public DER certificate loaded by the TLS context."""
    pem = Path(certificate).read_text(encoding="ascii")
    match = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pem, re.S)
    require(match is not None, "Fixture TLS leaf certificate is missing")
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(match.group())).hexdigest()


def probe_events_path(directory):
    """Keep probe evidence in a private fixture-owned directory."""
    events = Path(directory) / "probe-events"
    try:
        # Windows Python maps 0700 to an OWNER RIGHTS ACE. Inherit the already
        # private state root, then establish and verify the exact user DACL.
        events.mkdir(mode=0o777 if os.name == "nt" else 0o700)
    except FileExistsError:
        pass
    require(events.is_dir() and not events.is_symlink(), "Fixture probe event directory is unsafe")
    if os.name == "posix":
        require(events.stat().st_uid == os.getuid() and events.stat().st_mode & 0o777 == 0o700,
                "Fixture probe event directory is not private")
    if platform.system() == "Windows":
        require_windows_private_acl(events, private=True, directory=True)
    return events


def fsync_probe_directory(directory):
    if os.name == "posix":
        descriptor = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def windows_acl_receipt(path, *, private, establish=True):
    """Ask the OS to verify the protected fixture stage or secure one child."""
    require(platform.system() == "Windows", "Windows fixture ACL check is unavailable")
    system32 = ctypes.create_unicode_buffer(32768)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetSystemDirectoryW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]
    kernel32.GetSystemDirectoryW.restype = ctypes.c_uint32
    length = kernel32.GetSystemDirectoryW(system32, len(system32))
    require(0 < length < len(system32), "Windows system directory is unavailable")
    powershell = Path(system32.value) / "WindowsPowerShell/v1.0/powershell.exe"
    require(powershell.is_file(), "Windows PowerShell ACL verifier is unavailable")
    encoded_path = base64.b64encode(str(path).encode("utf-16le")).decode("ascii")
    action = "private" if private and establish else ("private-check" if private else "stage")
    script = f'''$ErrorActionPreference = 'Stop'
$path = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('{encoded_path}'))
$item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
for ($ancestor = $item; $null -ne $ancestor; $ancestor = $ancestor.Parent) {{
  if (($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {{ throw 'fixture ACL path contains a reparse point' }}
}}
$system = 'S-1-5-18'
$administrators = 'S-1-5-32-544'
$current = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$acl = Get-Acl -LiteralPath $path -ErrorAction Stop
if ('{action}' -eq 'private') {{
  $ownerGroupSections = [Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group
  $ownerGroupBefore = $acl.GetSecurityDescriptorSddlForm($ownerGroupSections)
  $acl.SetAccessRuleProtection($true, $false)
  foreach ($entry in @($acl.Access)) {{ [void]$acl.RemoveAccessRuleSpecific($entry) }}
  $inheritance = if ($item.PSIsContainer) {{
    [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
  }} else {{ [Security.AccessControl.InheritanceFlags]::None }}
  $principals = @($system, $administrators, $current) | Select-Object -Unique
  foreach ($sid in $principals) {{
    $rule = [Security.AccessControl.FileSystemAccessRule]::new(
      [Security.Principal.SecurityIdentifier]::new($sid),
      [Security.AccessControl.FileSystemRights]::FullControl,
      $inheritance, [Security.AccessControl.PropagationFlags]::None,
      [Security.AccessControl.AccessControlType]::Allow)
    [void]$acl.AddAccessRule($rule)
  }}
  # Persist only the modified DACL. Set-Acl on the whole Get-Acl object can
  # request SACL persistence and SeSecurityPrivilege from an ordinary user.
  $sections = [Security.AccessControl.AccessControlSections]::Access
  $accessOnly = if ($item.PSIsContainer) {{
    [Security.AccessControl.DirectorySecurity]::new()
  }} else {{ [Security.AccessControl.FileSecurity]::new() }}
  $accessOnly.SetSecurityDescriptorSddlForm($acl.GetSecurityDescriptorSddlForm($sections), $sections)
  if ($item.PSIsContainer) {{ [IO.Directory]::SetAccessControl($path, $accessOnly) }}
  else {{ [IO.File]::SetAccessControl($path, $accessOnly) }}
  $acl = Get-Acl -LiteralPath $path -ErrorAction Stop
  if ($acl.GetSecurityDescriptorSddlForm($ownerGroupSections) -cne $ownerGroupBefore) {{ throw 'fixture ACL owner or group changed' }}
}}
$records = @($acl.Access | ForEach-Object {{
  [ordered]@{{sid=$_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value;
             rights=[int]$_.FileSystemRights; type=$_.AccessControlType.ToString();
             inherited=$_.IsInherited; inheritance=[int]$_.InheritanceFlags;
             propagation=[int]$_.PropagationFlags}}
}})
[ordered]@{{protected=$acl.AreAccessRulesProtected; currentSid=$current;
            isDirectory=[bool]$item.PSIsContainer; acl=$records}} | ConvertTo-Json -Compress -Depth 4
'''
    result = subprocess.run(
        [str(powershell), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
         "-EncodedCommand", base64.b64encode(script.encode("utf-16le")).decode("ascii")],
        capture_output=True, text=True, timeout=30, check=False,
    )
    require(result.returncode == 0 and len(result.stdout) <= 16384,
            "Windows fixture ACL verification failed")
    try:
        observed = json.loads(result.stdout.strip())
    except json.JSONDecodeError as error:
        raise ValueError("Windows fixture ACL receipt is invalid") from error
    return observed


def require_windows_private_acl(path, *, private, directory, establish=True):
    """Require the live stage DACL or set/check a private ready/probe child."""
    observed = windows_acl_receipt(path, private=private, establish=establish)
    require(isinstance(observed, dict) and observed.get("protected") is True and
            observed.get("isDirectory") is directory and isinstance(observed.get("acl"), list),
            "Windows fixture ACL protection is invalid")
    current = observed.get("currentSid")
    require(isinstance(current, str) and re.fullmatch(r"S-1-(?:[0-9]+-)*[0-9]+", current) is not None,
            "Windows fixture ACL current SID is invalid")
    entries = {}
    for entry in observed["acl"]:
        require(isinstance(entry, dict) and entry.get("type") == "Allow" and
                entry.get("inherited") is False and entry.get("propagation") == 0 and
                isinstance(entry.get("sid"), str) and type(entry.get("rights")) is int and
                type(entry.get("inheritance")) is int and entry["sid"] not in entries,
                "Windows fixture ACL entry is unsafe")
        entries[entry["sid"]] = (entry["rights"], entry["inheritance"])
    full = 0x1F01FF
    if private:
        expected = {sid: (full, 3 if directory else 0)
                    for sid in ("S-1-5-18", "S-1-5-32-544", current)}
    else:
        recipient = [sid for sid in entries if sid not in {"S-1-5-18", "S-1-5-32-544"}]
        require(len(recipient) == 1 and
                re.fullmatch(r"S-1-5-21-(?:[0-9]+-){3}[0-9]+", recipient[0]) is not None,
                "Windows fixture stage recipient is invalid")
        expected = {"S-1-5-18": (full, 3), "S-1-5-32-544": (full, 3),
                    recipient[0]: (0x1200A9, 3)}
    require(entries == expected, "Windows fixture ACL principals or rights are unsafe")
    return current if private else recipient[0]


def write_private_ready_json(path, value):
    """Publish one 0600 ready receipt atomically, with durable file and parent."""
    path = Path(path)
    temporary = path.with_name("." + path.name + "." + uuid.uuid4().hex + ".tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                         getattr(os, "O_NOFOLLOW", 0), 0o600)
    linked = False
    try:
        if platform.system() == "Windows":
            require_windows_private_acl(temporary, private=True, directory=False)
        destination = os.fdopen(descriptor, "w", encoding="utf-8")
        descriptor = None
        with destination:
            json.dump(value, destination, sort_keys=True, separators=(",", ":"))
            destination.write("\n")
            destination.flush()
            os.fsync(destination.fileno())
        os.link(temporary, path)
        linked = True
        if platform.system() == "Windows":
            require_windows_private_acl(path, private=True, directory=False)
        fsync_probe_directory(path.parent)
    except Exception:
        if linked:
            path.unlink(missing_ok=True)
        raise
    finally:
        if descriptor is not None:
            os.close(descriptor)
        temporary.unlink(missing_ok=True)


def _macos_stop_intent(ready_file, ready_bytes):
    """Read one private, exact-generation stop intent without following links."""
    ready_file = Path(ready_file)
    ready = json.loads(ready_bytes)
    parent = ready_file.parent
    require(ready_file.name == "server-ready.json" and parent.parent.name == "acceptance-evidence",
            "Mac fixture stop path is not fixed")
    try:
        correlation = str(uuid.UUID(parent.name))
    except (TypeError, ValueError) as error:
        raise ValueError("Mac fixture stop correlation is invalid") from error
    require(correlation == parent.name, "Mac fixture stop correlation is not canonical")
    directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and
                stat.S_IMODE(info.st_mode) == 0o700, "Mac fixture stop directory is unsafe")
        try:
            descriptor = os.open("server-stop-intent.json", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
        except (FileNotFoundError, OSError) as error:
            raise ValueError("Mac fixture stop intent is unavailable") from error
        try:
            before = os.fstat(descriptor)
            require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid() and
                    stat.S_IMODE(before.st_mode) == 0o600 and before.st_nlink == 1 and
                    0 < before.st_size <= 8192, "Mac fixture stop intent is unsafe")
            raw = os.read(descriptor, 8193)
            after = os.fstat(descriptor)
            current = os.stat("server-stop-intent.json", dir_fd=directory, follow_symlinks=False)
            identity = lambda value: (value.st_dev, value.st_ino, value.st_size,
                                      value.st_mtime_ns, value.st_uid, value.st_mode, value.st_nlink)
            require(len(raw) == before.st_size and identity(before) == identity(after) == identity(current),
                    "Mac fixture stop intent changed during read")
        finally:
            os.close(descriptor)
    finally:
        os.close(directory)
    intent = json.loads(raw)
    fields = {"schemaVersion", "sourceSha", "correlationId", "scenario", "jobId",
              "operationId", "bootSessionUuid", "reservationId", "fixtureReceiptArtifactId",
              "serverInstanceId", "serverPid", "serverProcessStartIdentity", "readySha256",
              "stopRequestCount", "port"}
    require(isinstance(intent, dict) and set(intent) == fields and
            type(intent["schemaVersion"]) is int and intent["schemaVersion"] == 1 and
            intent["correlationId"] == correlation and
            isinstance(intent["sourceSha"], str) and
            re.fullmatch(r"[0-9a-f]{40}", intent["sourceSha"]) is not None and
            parent.parent.parent.parent.name == "macos-parity" + intent["sourceSha"][:7] and
            intent["scenario"] in ("install", "rollback") and
            isinstance(intent["reservationId"], str) and
            re.fullmatch(r"env-[A-Za-z0-9]+", intent["reservationId"]) is not None and
            isinstance(intent["fixtureReceiptArtifactId"], str) and
            re.fullmatch(r"sha256-[0-9a-f]{64}", intent["fixtureReceiptArtifactId"]) is not None and
            intent["fixtureReceiptArtifactId"] == "sha256-" + str(ready.get("fixtureReceiptSha256")) and
            type(intent["serverPid"]) is int and intent["serverPid"] == os.getpid() and
            intent["serverPid"] == ready.get("serverPid") and
            type(intent["stopRequestCount"]) is int and intent["stopRequestCount"] == 1 and
            type(intent["port"]) is int and intent["port"] == ready.get("port") and
            intent["serverInstanceId"] == ready.get("serverInstanceId") and
            intent["serverProcessStartIdentity"] == ready.get("serverProcessStartIdentity") and
            intent["readySha256"] == hashlib.sha256(ready_bytes).hexdigest(),
            "Mac fixture stop intent does not bind the serving generation")
    for name in ("jobId", "operationId", "bootSessionUuid", "serverInstanceId"):
        try:
            require(str(uuid.UUID(intent[name].lower() if name == "bootSessionUuid" else intent[name])) ==
                    (intent[name].lower() if name == "bootSessionUuid" else intent[name]),
                    "Mac fixture stop UUID is invalid")
        except (TypeError, ValueError, AttributeError) as error:
            raise ValueError("Mac fixture stop UUID is invalid") from error
    return intent


def write_macos_graceful_exit(ready_file, ready_bytes):
    """Publish zero exit only after the current server's graceful loop returns."""
    intent = _macos_stop_intent(ready_file, ready_bytes)
    receipt = {key: intent[key] for key in (
        "schemaVersion", "sourceSha", "correlationId", "scenario", "jobId",
        "operationId", "bootSessionUuid", "reservationId", "fixtureReceiptArtifactId",
        "serverInstanceId", "serverPid", "serverProcessStartIdentity", "readySha256",
        "stopRequestCount")}
    receipt.update(kind="server-stop", serverExitCode=0, stopReceiptFinal=True)
    write_private_ready_json(Path(ready_file).parent / "server-stop.json", receipt)
    return receipt


def server_process_identity():
    """Use the native kernel creation identity for this serving process."""
    pid = os.getpid()
    system = platform.system()
    if system == "Linux":
        stat_text = Path("/proc/self/stat").read_text(encoding="ascii")
        remainder = stat_text.rsplit(") ", 1)
        require(len(remainder) == 2 and int(remainder[0].split("(", 1)[0]) == pid,
                "Fixture server Linux process identity is invalid")
        fields = remainder[1].split()
        require(len(fields) > 19 and fields[19].isdigit() and int(fields[19]) > 0,
                "Fixture server Linux start ticks are unavailable")
        boot_id = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
        require(str(uuid.UUID(boot_id)) == boot_id,
                "Fixture server Linux boot ID is invalid")
        start = f"linux:{boot_id}:{fields[19]}"
    elif system == "Darwin":
        class ProcBsdInfo(ctypes.Structure):
            _fields_ = [
                ("pbi_flags", ctypes.c_uint32), ("pbi_status", ctypes.c_uint32),
                ("pbi_xstatus", ctypes.c_uint32), ("pbi_pid", ctypes.c_uint32),
                ("pbi_ppid", ctypes.c_uint32), ("pbi_uid", ctypes.c_uint32),
                ("pbi_gid", ctypes.c_uint32), ("pbi_ruid", ctypes.c_uint32),
                ("pbi_rgid", ctypes.c_uint32), ("pbi_svuid", ctypes.c_uint32),
                ("pbi_svgid", ctypes.c_uint32), ("rfu_1", ctypes.c_uint32),
                ("pbi_comm", ctypes.c_char * 16), ("pbi_name", ctypes.c_char * 32),
                ("pbi_nfiles", ctypes.c_uint32), ("pbi_pgid", ctypes.c_uint32),
                ("pbi_pjobc", ctypes.c_uint32), ("e_tdev", ctypes.c_uint32),
                ("e_tpgid", ctypes.c_uint32), ("pbi_nice", ctypes.c_int32),
                ("pbi_start_tvsec", ctypes.c_uint64),
                ("pbi_start_tvusec", ctypes.c_uint64),
            ]
        proc_pidinfo = ctypes.CDLL("/usr/lib/libproc.dylib").proc_pidinfo
        proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64,
                                 ctypes.c_void_p, ctypes.c_int]
        proc_pidinfo.restype = ctypes.c_int
        info = ProcBsdInfo()
        size = proc_pidinfo(pid, 3, 0, ctypes.byref(info), ctypes.sizeof(info))
        require(size == ctypes.sizeof(info) and info.pbi_pid == pid and
                info.pbi_start_tvsec > 0 and info.pbi_start_tvusec < 1_000_000,
                "Fixture server Darwin start time is unavailable")
        start = f"darwin:{info.pbi_start_tvsec}:{info.pbi_start_tvusec}"
    elif system == "Windows":
        class FileTime(ctypes.Structure):
            _fields_ = [("low", ctypes.c_uint32), ("high", ctypes.c_uint32)]
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetCurrentProcess.restype = ctypes.c_void_p
        kernel32.GetProcessTimes.argtypes = [ctypes.c_void_p] + [ctypes.POINTER(FileTime)] * 4
        kernel32.GetProcessTimes.restype = ctypes.c_int
        created, exited, kernel, user = (FileTime() for _ in range(4))
        success = kernel32.GetProcessTimes(kernel32.GetCurrentProcess(),
                                           ctypes.byref(created), ctypes.byref(exited),
                                           ctypes.byref(kernel), ctypes.byref(user))
        ticks = (created.high << 32) | created.low
        require(success != 0 and ticks > 0,
                "Fixture server Windows creation time is unavailable")
        start = f"windows:{ticks}"
    else:
        raise ValueError("Fixture server process identity is unsupported on this host")
    return {"serverPid": pid, "serverProcessStartIdentity": start}


def claim_probe_event(directory, correlation_id):
    """Reserve one canonical probe ID, including uncertain interrupted attempts."""
    try:
        canonical = str(uuid.UUID(correlation_id))
    except (TypeError, ValueError) as error:
        raise ValueError("Fixture probe ID is invalid") from error
    require(canonical == correlation_id, "Fixture probe ID is not canonical")
    events = probe_events_path(directory)
    claim = events / (correlation_id + ".claim")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(claim, flags, 0o600)
    except FileExistsError as error:
        raise ValueError("Fixture probe ID was already used") from error
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    if platform.system() == "Windows":
        require_windows_private_acl(claim, private=True, directory=False)
    fsync_probe_directory(events)
    return events


def write_probe_event(events, correlation_id, manifest_body, certificate_sha256,
                      server_instance_id):
    """Atomically publish bounded private evidence after the manifest is sent."""
    require(isinstance(certificate_sha256, str) and
            re.fullmatch(r"[0-9a-f]{64}", certificate_sha256) is not None,
            "Fixture probe certificate digest is invalid")
    try:
        canonical_instance = str(uuid.UUID(server_instance_id))
    except (TypeError, ValueError) as error:
        raise ValueError("Fixture server instance ID is invalid") from error
    require(canonical_instance == server_instance_id,
            "Fixture server instance ID is invalid")
    event = {"schemaVersion": 1, "correlationId": correlation_id,
             "serverInstanceId": server_instance_id,
             "connectAccepted": True, "tlsSucceeded": True, "exactManifestGet": True,
             "manifestSha256": hashlib.sha256(manifest_body).hexdigest(),
             "peerCertificateSha256": certificate_sha256, "servedBytes": len(manifest_body)}
    temporary = events / ("." + correlation_id + "." + uuid.uuid4().hex + ".tmp")
    final = events / (correlation_id + ".json")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                         getattr(os, "O_NOFOLLOW", 0), 0o600)
    linked = False
    try:
        if platform.system() == "Windows":
            require_windows_private_acl(temporary, private=True, directory=False)
        destination = os.fdopen(descriptor, "w", encoding="utf-8")
        descriptor = None
        with destination:
            json.dump(event, destination, sort_keys=True, separators=(",", ":"))
            destination.write("\n")
            destination.flush()
            os.fsync(destination.fileno())
        os.link(temporary, final)
        linked = True
        if platform.system() == "Windows":
            require_windows_private_acl(final, private=True, directory=False)
        fsync_probe_directory(events)
    except Exception:
        if linked:
            final.unlink(missing_ok=True)
        raise
    finally:
        if descriptor is not None:
            os.close(descriptor)
        temporary.unlink(missing_ok=True)
    return event


def serve_connection(request, tls, manifest, resources, manifest_body, emit, *,
                     probe_events_directory=None, certificate_sha256=None,
                     server_instance_id=None, linux_update_wait_loss=False):
    """Serve one canonical HTTPS-proxy connection with bounded failure evidence."""
    stage = "connect-admission"
    tunneled = None
    try:
        method, target, host = read_request_header(request)
        if method != "CONNECT" or target.lower() != "github.com:443" or host.lower() not in ("github.com", "github.com:443"):
            request.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            raise ValueError("Rejected fixture CONNECT admission")
        request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        stage = "tls-handshake"
        tunneled = tls.wrap_socket(request, server_side=True)
        stage = "tunneled-get"
        method, target, host, probe_ids = read_request_header(tunneled, include_probe=True)
        resource = select_resource(method, target, host, manifest)
        if probe_ids:
            require(len(probe_ids) == 1 and resource == "manifest" and target == MANIFEST_PATH,
                    "Fixture probe does not target the exact manifest")
            require(probe_events_directory is not None,
                    "Fixture probe evidence directory is unavailable")
            events = claim_probe_event(probe_events_directory, probe_ids[0])
        if resource is None:
            tunneled.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        length = write_resource_response(tunneled, resource, manifest, resources, manifest_body,
                                         linux_update_wait_loss=linux_update_wait_loss)
        if probe_ids:
            write_probe_event(events, probe_ids[0], manifest_body, certificate_sha256,
                              server_instance_id)
        print(json.dumps({"served": resource, "bytes": length}), flush=True)
    except (OSError, EOFError, ValueError) as error:
        # Deliberately retain only the stage and type: exception text can contain
        # client requests, certificate paths, or other owner-private values.
        emit(fixture_failure_diagnostic(stage, error))
    finally:
        if tunneled is not None:
            try:
                tunneled.close()
            except OSError:
                pass


def serve(directory, certificate, private_key, ready_file, confirmed, *, linux_update_wait_loss=False):
    require(not linux_update_wait_loss or platform.system() == "Linux",
            "Wait loss pacing requires the Linux package-update fixture")
    require(confirmed, "Explicit owned-disposable-guest confirmation required")
    require_fixture_certificate_current(certificate)
    windows = platform.system() == "Windows"
    if windows:
        stage = Path(directory).absolute()
        root_name = stage.parent.name.removeprefix("mcp-update-fixture-")
        try:
            canonical_root = str(uuid.UUID(root_name))
        except (TypeError, ValueError) as error:
            raise ValueError("Windows fixture stage identity is invalid") from error
        require(stage.name == "content" and stage.parent.name ==
                "mcp-update-fixture-" + canonical_root,
                "Windows fixture stage identity is invalid")
        state = stage.parent / "server-state"
        require(Path(ready_file).absolute() == state / "ready.json" and
                state.is_dir() and not state.is_symlink(),
                "Windows fixture ready file requires the protected sibling state root")
        stage_recipient = require_windows_private_acl(stage, private=False, directory=True)
        state_owner = require_windows_private_acl(state, private=True, directory=True,
                                                 establish=False)
        require(state_owner == stage_recipient,
                "Windows fixture server process is not the stage recipient")
        require(not any(state.iterdir()),
                "Windows fixture server state root is not fresh")
    directory = directory.resolve(strict=True)
    event_root = state if windows else directory
    receipt_path = directory / "fixture-receipt.json"
    require(receipt_path.is_file() and not receipt_path.is_symlink(),
            "Fixture source/artifact receipt path is unsafe")
    receipt_bytes = receipt_path.read_bytes()
    manifest, resources = load_resources(directory, receipt_bytes=receipt_bytes)
    body = json.dumps(manifest, separators=(",", ":")).encode()
    certificate_digest = probe_certificate_sha256(certificate)
    probe_events_path(event_root)
    receipt = json.loads(receipt_bytes)
    source_fingerprint = receipt.get("sourceFingerprint")
    require(receipt.get("manifest") == manifest and isinstance(source_fingerprint, str) and
            re.fullmatch(r"[0-9a-f]{64}", source_fingerprint) is not None,
            "Fixture source/artifact receipt changed after resource admission")
    instance_id = str(uuid.uuid4())
    process_identity = server_process_identity()
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(certificate, private_key)
    require(probe_certificate_sha256(certificate) == certificate_digest,
            "Fixture TLS certificate changed during chain load")

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(30)
            serve_connection(self.request, tls, manifest, resources, body,
                             lambda value: print(json.dumps(value, separators=(",", ":")), flush=True),
                             probe_events_directory=event_root, certificate_sha256=certificate_digest,
                             server_instance_id=instance_id,
                             linux_update_wait_loss=linux_update_wait_loss)

    class Server(socketserver.ThreadingTCPServer):
        daemon_threads = True
        allow_reuse_address = False

    require(receipt_path.read_bytes() == receipt_bytes,
            "Fixture source/artifact receipt changed during resource admission")
    with Server(("127.0.0.1", 0), Handler) as server:
        require(receipt_path.read_bytes() == receipt_bytes,
                "Fixture source/artifact receipt changed during resource admission")
        write_private_ready_json(ready_file, {"port": server.server_address[1],
                                 "serverInstanceId": instance_id,
                                 "serverPid": process_identity["serverPid"],
                                 "serverProcessStartIdentity": process_identity["serverProcessStartIdentity"],
                                 "sourceFingerprint": source_fingerprint,
                                 "fixtureReceiptSha256": hashlib.sha256(receipt_bytes).hexdigest(),
                                 "manifestSha256": hashlib.sha256(body).hexdigest(),
                                 "peerCertificateSha256": certificate_digest,
                                 "manifest": manifest})
        if platform.system() == "Darwin" and Path(ready_file).name == "server-ready.json":
            # A same-thread call to shutdown() deadlocks serve_forever(). The
            # signal handler verifies the private one-shot intent first, then
            # wakes the serving loop through another thread.
            ready_bytes = Path(ready_file).read_bytes()
            stopping = False
            shutdown_thread = None
            previous = signal.getsignal(signal.SIGTERM)

            def graceful_stop(_signum, _frame):
                nonlocal stopping, shutdown_thread
                if stopping:
                    return
                _macos_stop_intent(ready_file, ready_bytes)
                stopping = True
                shutdown_thread = threading.Thread(target=server.shutdown, daemon=True)
                shutdown_thread.start()

            signal.signal(signal.SIGTERM, graceful_stop)
            try:
                server.serve_forever()
                if stopping:
                    shutdown_thread.join(timeout=30)
                    require(not shutdown_thread.is_alive(), "Mac fixture server shutdown is incomplete")
                    write_macos_graceful_exit(ready_file, ready_bytes)
            finally:
                signal.signal(signal.SIGTERM, previous)
        else:
            server.serve_forever()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    prepare_parser = commands.add_parser("prepare")
    prepare_parser.add_argument("--repository", type=Path, required=True)
    prepare_parser.add_argument("--output", type=Path, required=True)
    prepare_parser.add_argument("--base-version", required=True)
    prepare_parser.add_argument("--target-version", required=True)
    prepare_parser.add_argument("--runtime", type=Path, required=True)
    prepare_parser.add_argument("--platform", choices=PLATFORMS, required=True)
    prepare_parser.add_argument("--architecture", choices=("x86_64", "arm64"), required=True)
    prepare_parser.add_argument("--package-family", choices=("default", "arch"), default="default")
    stage_parser = commands.add_parser("stage-entrypoint")
    stage_parser.add_argument("--source-directory", type=Path, required=True)
    stage_parser.add_argument("--output", type=Path, required=True)
    extract_parser = commands.add_parser("extract")
    extract_parser.add_argument("--archive", type=Path, required=True)
    extract_parser.add_argument("--output", type=Path, required=True)
    build_parser = commands.add_parser("build")
    build_parser.add_argument("--directory", type=Path, required=True)
    build_parser.add_argument("--confirm-owned-disposable-guest", action="store_true")
    build_parser.add_argument("--confirm-owned-native-host-build", action="store_true",
                              help="confirm an owned native host for build-only package capture")
    build_parser.add_argument("--discard-completed-builds", action="store_true",
                              help="discard only verified build-base/build-target trees after capture")
    build_parser.add_argument("--timing-directory", type=Path)
    build_parser.add_argument("--timing-pipeline-id")
    build_parser.add_argument("--timing-run-id")
    build_parser.add_argument("--timing-host-alias")
    recover_parser = commands.add_parser("recover-macos-target-package")
    recover_parser.add_argument("--directory", type=Path, required=True)
    recover_parser.add_argument("--confirm-owned-disposable-guest", action="store_true")
    recover_parser.add_argument("--package-only", action="store_true")
    offload_parser = commands.add_parser("authorize-macos-base-offload")
    offload_parser.add_argument("--directory", type=Path, required=True)
    offload_parser.add_argument("--host-backup-manifest", type=Path, required=True)
    offload_parser.add_argument("--confirm-owned-disposable-guest", action="store_true")
    finalize_parser = commands.add_parser("finalize-macos-target-package-recovery")
    finalize_parser.add_argument("--directory", type=Path, required=True)
    finalize_parser.add_argument("--confirm-owned-disposable-guest", action="store_true")
    serve_parser = commands.add_parser("serve")
    serve_parser.add_argument("--directory", type=Path, required=True)
    serve_parser.add_argument("--certificate", type=Path, required=True)
    serve_parser.add_argument("--private-key", type=Path, required=True)
    serve_parser.add_argument("--ready-file", type=Path, required=True)
    serve_parser.add_argument("--confirm-owned-disposable-guest", action="store_true")
    serve_parser.add_argument("--linux-update-wait-loss", action="store_true")
    args = parser.parse_args()
    if args.action == "stage-entrypoint":
        result = stage_fixture_entrypoint(args.source_directory, args.output)
    elif args.action == "prepare":
        result = prepare(args.repository, args.output, args.base_version, args.target_version,
                         args.runtime, args.platform, args.architecture, args.package_family)
    elif args.action == "extract":
        extract_readonly_archive(args.archive, args.output)
        result = {"extracted": str(args.output)}
    elif args.action == "build":
        timing_fields = (args.timing_directory, args.timing_pipeline_id,
                         args.timing_run_id, args.timing_host_alias)
        require(all(value is None for value in timing_fields) or all(value is not None for value in timing_fields),
                "Specify all Linux build timing fields together")
        timing_recorder = None
        if args.timing_directory is not None:
            snapshot = json.loads((args.directory / "snapshot.json").read_text())
            timing_recorder = PhaseRecorder(args.timing_directory, snapshot.get("sourceHead"),
                                            args.timing_pipeline_id, args.timing_run_id,
                                            args.timing_host_alias)
        confirmed = args.confirm_owned_disposable_guest or args.confirm_owned_native_host_build
        if timing_recorder is None:
            result = native_build(args.directory, confirmed, None, args.discard_completed_builds)
        else:
            result = native_build(args.directory, confirmed, None,
                                  args.discard_completed_builds, timing_recorder)
        if timing_recorder is not None:
            result = {**result, "timingReceipts": timing_recorder.references}
    elif args.action == "recover-macos-target-package":
        result = recover_macos_target_package(args.directory, args.confirm_owned_disposable_guest,
                                              package_only=args.package_only)
    elif args.action == "authorize-macos-base-offload":
        result = authorize_macos_base_offload(args.directory, args.confirm_owned_disposable_guest,
                                              args.host_backup_manifest)
    elif args.action == "finalize-macos-target-package-recovery":
        result = finalize_macos_target_package_recovery(args.directory, args.confirm_owned_disposable_guest)
    else:
        serve(args.directory, args.certificate, args.private_key, args.ready_file, args.confirm_owned_disposable_guest,
              linux_update_wait_loss=args.linux_update_wait_loss)
        return
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
