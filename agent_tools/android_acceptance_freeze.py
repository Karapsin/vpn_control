"""Build and qualify immutable Android acceptance inputs on the published source."""
from __future__ import annotations

from hashlib import sha256
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import uuid
import zipfile

from . import linux_acceptance_freeze as store
from . import linux_acceptance_stage as stage
from . import native_artifact_registry as registry
from .linux_acceptance_stage import require
from scripts.android_parity_build import Builder, runtimes, verify_image, version_from
from scripts.android_parity_installer_fixture import apk, qualify
from scripts.android_parity_inventory import APIS, CASES, GROUPS, OPERATIONS, coverage
from scripts.integration.linux_acceptance_common import canonical


BUILDS = Path(".rag_index/android-acceptance-builds")
INPUTS = ("app", "desktopApp", "shared", "gradle", "gradlew", "gradle.properties", "build.gradle.kts",
          "settings.gradle.kts", "scripts", "agent_tools", "visual-tests/scenes.json",
          "visual-tests/environments.json", ".github/required-workflows.json")
# The local protocol peer is the Linux x86_64 sing-box 1.13.4 binary used by the verified Linux package.
PEER = "fdf44dd63aa9d04668f37629067aa6bd008e04b993dd3825ea829f17919af765"
SLOTS = ("target", "base", "prior", "debug", "test")
DEFINITIONS = ("inputs", "tooling", "definitions", "manifest")
LIMIT = 12 << 20
APK_SOURCE = "assets/vpn-control-acceptance-source.json"


def identifier(value):
    require(type(value) is str and re.fullmatch(r"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}",
                                               value), "Invalid Android acceptance UUID")
    return value


def root(repo, key):
    return store._directory(repo, BUILDS / identifier(key))


def fingerprint(value):
    return sha256(canonical(value)).hexdigest()


def _apk_source(revision, source_fingerprint):
    # A launcher-only fix can leave even a signed instrumentation APK byte-identical.
    # Bind the source before signing so each digest still identifies exactly one origin.
    return canonical(dict(schemaVersion=1, sourceSha=revision, sourceFingerprint=source_fingerprint))


def _asset_files(source_dir):
    for variant in ("nativeFixture", "debug", "androidTest"):
        yield source_dir / "app/src" / variant / APK_SOURCE


def _stage_apk_sources(destination, revision, source_fingerprint):
    data = _apk_source(revision, source_fingerprint)
    for path in _asset_files(destination):
        require(path.resolve() == path, "Indirect APK source path")
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as out:
            out.write(data)
        path.chmod(0o400)


def _verify_apk_sources(job, build):
    expected = _apk_source(build["sourceSha"], build["fingerprint"])
    digest = sha256(expected).hexdigest()
    for path in _asset_files(job / "source"):
        require(stage.inspect_file(path)[0] == digest, "Staged APK source changed")
    for slot in SLOTS:
        with zipfile.ZipFile(job / "apk" / (slot + ".apk")) as package:
            entries = [item for item in package.infolist() if item.filename == APK_SOURCE]
            require(len(entries) == 1 and entries[0].file_size == len(expected)
                    and package.read(entries[0]) == expected, "Wrong APK source in " + slot)
    return digest


def source(repo, revision, destination=None):
    """Verify committed inputs and optionally stage a private copy with derived APK provenance."""
    require(type(revision) is str and re.fullmatch("[0-9a-f]{40}", revision), "Expected exact source commit")
    raw = subprocess.check_output(["git", "-C", repo, "ls-tree", "-rz", revision, "--", *INPUTS], timeout=45)
    files = {}
    for row in raw.rstrip(b"\0").split(b"\0"):
        metadata, name = row.decode().split("\t", 1)
        mode, kind, oid = metadata.split()
        path = Path(name)
        require(not path.is_absolute() and ".." not in path.parts and path.as_posix() == name
                and name not in files and kind == "blob" and mode in ("100644", "100755"), "Unsafe Git input")
        file = repo / name
        digest, data = stage.inspect_file(file, retain=True)
        require(bool(file.stat().st_mode & stat.S_IXUSR) == (mode == "100755"), "Changed executable mode")
        # Check the Git blob against working bytes. The only LFS substitution
        # accepted here must match both fields in the original Git pointer.
        from hashlib import sha1
        obj = sha1(b"blob %d\0" % len(data), usedforsecurity=False)
        obj.update(data)
        if obj.hexdigest() != oid:
            expected = f"version https://git-lfs.github.com/spec/v1\noid sha256:{digest}\nsize {len(data)}\n"
            require(subprocess.check_output(["git", "-C", repo, "cat-file", "blob", oid], timeout=20) ==
                    expected.encode(), "Uncommitted Android input " + name)
        files[name] = dict(sha256=digest, mode=mode)
        if destination is not None:
            target = destination / name
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as out:
                out.write(data)
            target.chmod(0o700 if mode == "100755" else 0o600)
    require({"gradlew", "gradle.properties", "app/libs/libbox.aar", "app/src/debug/jniLibs/x86_64/libsing-box.so",
             "agent_tools/native_acceptance_requirements.json"} <= files.keys(), "Incomplete build source")
    if destination is not None:
        _stage_apk_sources(destination, revision, fingerprint(files))
    return files


def inventory(folder, *, seal=False):
    """The launcher, every classpath member, fixture APK and runtime are independently pinned."""
    require(folder.resolve(strict=True) == folder and folder.is_dir(), "Invalid Android artifact root")
    result = {}
    for path in sorted(folder.rglob("*")):
        require(not path.is_symlink() and path.stat().st_uid == os.getuid(), "Unowned Android fixture")
        if path.is_dir():
            continue
        if seal:
            require(path.is_file() and path.stat().st_nlink == 1, "Aliased Android fixture")
            path.chmod(0o500 if path.stat().st_mode & stat.S_IXUSR else 0o400)
        mode = stat.S_IMODE(path.stat().st_mode)
        require(mode in (0o400, 0o500), "Writable Android input")
        result[path.relative_to(folder).as_posix()] = dict(mode=mode, sha256=stage.inspect_file(path)[0])
    require(result, "Empty Android fixture")
    return result


def definitions():
    mapped = {str(api): {key: dict(groups) for key, groups in coverage(api).items()} for api in APIS}
    return dict(cases={key: dict(group=GROUPS[key[0]], commands=list(OPERATIONS[key])) for key in CASES},
                coverage={api: {key: {k: list(v) for k, v in clauses.items()} for key, clauses in table.items()}
                          for api, table in mapped.items()})


def _sdk(sdk, *, previous=None):
    """Hash both API images at freeze and final review. Workers reuse only unchanged file generations."""
    paths = ("platform-tools/adb", "emulator/emulator", "build-tools/35.0.0/aapt", "build-tools/35.0.0/aapt2",
             "build-tools/35.0.0/d8", "build-tools/35.0.0/lib/d8.jar", "build-tools/35.0.0/zipalign",
             "build-tools/35.0.0/apksigner",
             "build-tools/35.0.0/lib/apksigner.jar", "platforms/android-35/android.jar",
             "emulator/qemu/linux-x86_64/qemu-system-x86_64-headless", "cmdline-tools/latest/bin/avdmanager")
    tools = {name: stage.inspect_file(sdk / name)[0] for name in paths}
    images = {}
    for api in APIS:
        base = sdk / f"system-images/android-{api}/google_apis/x86_64"
        require(base.resolve(strict=True) == base and base.is_dir(), "Unexpected emulator image root")
        required = {"kernel-ranchu", "ramdisk.img", "system.img", "vendor.img",
                    "source.properties", "package.xml", "build.prop"}
        # The API 35 image seeds userdata from data/ without shipping userdata.img.
        if api == 29 or not (base / "data").is_dir():
            required.add("userdata.img")
        for file in sorted(base.rglob("*")):
            info = file.lstat()
            if stat.S_ISDIR(info.st_mode):
                continue
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and file.resolve(strict=True) == file,
                    "Indirect Android image input")
            required.discard(file.relative_to(base).as_posix())
            key = file.relative_to(sdk).as_posix()
            generation = list(stage.generation(info))
            if previous is None:
                digest = stage.inspect_file(file, 8 << 30)[0]
                require(list(stage.generation(file.lstat())) == generation, "Android image changed during freeze")
            else:
                prior = previous["images"].get(key)
                require(prior and prior["generation"] == generation, "Android image generation changed")
                digest = prior["sha256"]
            images[key] = dict(generation=generation, sha256=digest)
        require(not required, "Incomplete Android emulator image")
    require(previous is None or previous["images"] == images, "Android image input removed")
    return dict(tools, images=images)


def _host_tools():
    """Pin worker executables, including the Java runtime used by the SDK wrappers."""
    def executable(name):
        selected = shutil.which(name)
        require(selected, "Missing Android fixture tool " + name)
        path = Path(selected).resolve(strict=True)
        return dict(path=str(path), sha256=stage.inspect_file(path)[0])

    java_tools = ("javac", "java", "keytool")
    fixture = {key: executable(key) for key in (*java_tools, "openssl")}
    home = Path(fixture["javac"]["path"]).parents[1]
    require(all((home / "bin" / name).resolve(strict=True) == Path(fixture[name]["path"])
                for name in java_tools)
            and Path(os.environ.get("JAVA_HOME", home)).resolve(strict=True) == home,
            "Android fixture Java tools do not share JAVA_HOME")
    return dict(fixtureTools=fixture, sshTools={key: executable(key) for key in ("sshd", "ssh-keygen")})


def _artifact(repo, build, slot, file, publish):
    info = store._immutable(file)
    digest = stage.inspect_file(file)[0]
    identity = dict(platform="android", artifactKind="android-parity-" + slot, sha256=digest, size=info.st_size,
                    sourceSha=build["sourceSha"], sourceFingerprint=build["fingerprint"])
    entry = dict(identity, localPath=str(file), evidenceClass="local-verified")
    _, location = registry._normalize_registration(entry)
    key = "sha256-" + digest
    if publish:
        prior = registry.find_artifacts(repo, {"artifactId": key, "limit": 1})["matches"]
        require(all(item == location for row in prior for item in row["locations"]
                    if item["evidenceClass"] == "local-verified"), "Ambiguous Android artifact location")
        registry.register_artifact(repo, entry)
    proof = registry.verify_artifact_readonly(repo, key)
    require(proof["verification"] == "verified" and proof["location"] == location
            and all(proof["artifact"][k] == v for k, v in identity.items())
            and stage.generation(info) == stage.generation(store._immutable(file)), "Changed Android artifact")
    return dict(artifactId=key, locationId=location["locationId"], sha256=digest, size=info.st_size)


def _publish(repo, base, build, name, data):
    path = base / (name + ".json")
    blob = canonical(dict(schemaVersion=1, build=build, **data))
    require(len(blob) <= LIMIT, "Oversized frozen Android input")
    store._publish(path, blob)
    require(stage.inspect_file(path, LIMIT, retain=True)[1] == blob, "Different frozen record already exists")
    return _artifact(repo, build, name, path, True)


def _image(path):
    require(Path(path).parent == Path.home() and re.fullmatch(r"\.v[a-zA-Z0-9_-]{8}", Path(path).name),
            "Invalid private app image")
    return store._directory(Path.home(), Path(path).relative_to(Path.home()))


def _check_packages(job, sdk, expected):
    builder = Builder(job / "source", job, sdk, None)
    family = [apk(builder, job / "apk" / (label + ".apk")) for label in ("prior", "base", "target")]
    for a, b in zip(family, family[1:]):
        qualify(a, b)
    native = runtimes(family[-1].path)
    for slot, item in zip(("prior", "base", "target"), family, strict=True):
        require(expected[slot] == item.identity() and runtimes(item.path) == native,
                "Installed fixture identity or bundled native library changed")
    return native


def build_family(repo, sdk, host_jdk, peer):
    """No caller-selectable source revision, executable recipe or output directory."""
    repo, sdk, host_jdk = (p.resolve(strict=True) for p in (repo, sdk, host_jdk))
    key = str(uuid.uuid4())
    parent = store._directory(repo, BUILDS, True)
    job = parent / key
    job.mkdir(mode=0o700)
    revision = subprocess.check_output(["git", "-C", repo, "rev-parse", "HEAD"], text=True).strip()
    request = dict(correlationId=key, sourceSha=revision, targetVersion=version_from(repo)["target"])
    store.verify_source(repo, request)
    require(stage.inspect_file(peer.resolve(strict=True))[0] == PEER, "Wrong local protocol peer")
    print(f"Preparing Android family {key} at {revision}", flush=True)
    files = source(repo, revision, job / "source")
    build = dict(**request, fingerprint=fingerprint(files))
    host_tools = _host_tools()
    image, packages = Builder(job / "source", job, sdk, host_jdk).build()
    require(source(repo, revision) == files, "Build inputs changed")
    for name, details in files.items():
        require(stage.inspect_file(job / "source" / name)[0] == details["sha256"], "Build wrote to a staged input")
    shutil.copyfile(peer, job / "sing-box")
    (job / "sing-box").chmod(0o500)
    require(stage.inspect_file(job / "sing-box")[0] == PEER, "Peer changed while staging")
    runtime = _check_packages(job, sdk, packages)
    apk_source = _verify_apk_sources(job, build)
    sets = {name: inventory(job / name, seal=True) for name in ("apk", "probes", "storage")}
    sets["launcher"] = inventory(_image(str(image)), seal=True)
    require(_host_tools() == host_tools, "Android fixture executable changed during build")
    tooling = dict(family=str(job), sdk=str(sdk), sdkFiles=_sdk(sdk), hostJdk=str(host_jdk), image=str(image), **host_tools,
                   peerSha256=PEER, files=sets, native=runtime, apkSourceSha256=apk_source)
    store.verify_source(repo, request)
    artifacts = {slot: _artifact(repo, build, slot, job / "apk" / (slot + ".apk"), True) for slot in SLOTS}
    artifacts["inputs"] = _publish(repo, job, build, "inputs", dict(files=files))
    artifacts["tooling"] = _publish(repo, job, build, "tooling", tooling)
    artifacts["definitions"] = _publish(repo, job, build, "definitions", definitions())
    _publish(repo, job, build, "manifest", dict(packages=packages, artifacts=artifacts))
    return load(repo, key, published=True)


def load(repo, key, *, published=False):
    job = root(repo, key)
    frozen = stage._read(job / "manifest.json", LIMIT)
    build = frozen["build"]
    require(build["correlationId"] == key and frozen["schemaVersion"] == 1, "Unexpected campaign")
    if published:
        store.verify_source(repo, build)
    guard = dict(schemaVersion=1, build=build)
    files = stage._read(job / "inputs.json", LIMIT)
    require(files["build"] == build and fingerprint(files["files"]) == build["fingerprint"],
            "Source manifest changed")
    if published:
        require(source(repo, build["sourceSha"]) == files["files"], "Unbound local tool or build input")
        require(stage._read(job / "definitions.json", LIMIT) == {**guard, **definitions()}, "Procedure inventory drift")
    tools = stage._read(job / "tooling.json", LIMIT)
    require(tools["build"] == build and tools["schemaVersion"] == 1 and tools["peerSha256"] == PEER
            and tools["family"] == str(job),
            "Unbound Android tools")
    require(frozen["artifacts"].keys() == (set(SLOTS) | set(DEFINITIONS[:-1])), "Incomplete frozen family")
    for slot in SLOTS + DEFINITIONS:
        path = job / "apk" / (slot + ".apk") if slot in SLOTS else job / (slot + ".json")
        item = _artifact(repo, build, slot, path, False)
        if slot == "manifest":
            frozen["artifacts"][slot] = item
        else:
            require(item == frozen["artifacts"][slot], "Unbound artifact")
    # Existing unstamped records remain readable as history only.
    if published or "apkSourceSha256" in tools:
        require(tools.get("apkSourceSha256") == _verify_apk_sources(job, build), "Wrong APK source digest")
    if published:
        sdk, image = Path(tools["sdk"]), _image(tools["image"])
        require(all(tools[key] == values for key, values in _host_tools().items())
                and tools["sdkFiles"] == _sdk(sdk, previous=tools["sdkFiles"])
                and stage.inspect_file(job / "sing-box")[0] == PEER,
                "Local emulator tool or protocol peer differs")
        require(tools["native"] == _check_packages(job, sdk, frozen["packages"]), "APK runtime drift")
        for name in ("apk", "probes", "storage", "launcher"):
            require(tools["files"][name] == inventory(image if name == "launcher" else job / name),
                    "Android data or executable drift")
        verify_image(image, build["targetVersion"])
    return {**frozen, "tooling": tools, "inputs": files["files"]}


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk", type=Path, required=True)
    parser.add_argument("--jdk", type=Path, required=True)
    parser.add_argument("--peer", type=Path, required=True)
    args = parser.parse_args()
    result = build_family(Path(__file__).resolve().parents[1], args.sdk, args.jdk, args.peer)
    print("Android artifacts and recipes verified for", result["build"]["correlationId"])
