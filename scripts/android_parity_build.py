"""Build release-derived emulator APKs and a packaged public client without publishing."""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import zipfile

from scripts.android_parity import PACKAGE, require, write_once
from scripts.android_parity_installer_fixture import apk, qualify
from scripts import android_parity_runtime_probe as probes, android_parity_storage_fixture as storage


def check_launcher(image: Path, config: str, capacity: int):
    """Linux jpackage passes expanded JVM options through a bounded pipe before starting Java."""
    require("app.mainclass=com.kardinal.vpncontrol.desktop.MainKt" in config and "app.classpath=" in config,
            "Wrong application")
    expanded = config.replace("$APPDIR", str(image / "lib/app")).replace("$ROOTDIR", str(image))
    # A busy Linux user can receive only two pages even if an earlier pipe was larger.
    require(len(os.fsencode(expanded)) < min(capacity, 2 * os.sysconf("SC_PAGE_SIZE")),
            "Expanded jpackage arguments risk a truncated launcher handoff. Use a short private app image path.")


def verify_image(image: Path, version: str):
    import fcntl
    config = (image / "lib/app/vpn-control.cfg").read_text()
    rx, tx = os.pipe()
    try:
        check_launcher(image, config, fcntl.fcntl(tx, fcntl.F_GETPIPE_SZ))
    finally:
        os.close(rx)
        os.close(tx)
    result = subprocess.run([image / "bin/vpn-control", "--version"], capture_output=True, timeout=30,
                            stdin=subprocess.DEVNULL)
    require(result.returncode == 0 and not result.stderr and result.stdout == (version + "\n").encode(),
            "Launcher smoke test failed")


def versions(target):
    require(isinstance(target, str) and re.fullmatch(r"[1-9][0-9]?(?:\.(?:0|[1-9][0-9]?)){2}", target),
            "Invalid target version")
    a, b, c = map(int, target.split("."))
    number = (a*20 + b)*20 + c
    require(max(a, b, c) < 20 and number >= 402, "Cannot prepare three canonical versions")
    return {key: f"{n//400}.{n//20%20}.{n%20}" for key, n in
            (("target", number), ("base", number-1), ("prior", number-2))}


def version_from(source):
    values = re.findall(r"^vpnControlVersion=(.*)$", (source / "gradle.properties").read_text(), re.M)
    require(len(values) == 1, "Missing product version")
    return versions(values[0])


@dataclass
class Builder:
    source: Path
    output: Path
    sdk: Path
    host_jdk: Path

    def command(self, argv):
        return subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=100, check=True)

    def gradle(self, name, *args, desktop=False):
        env = dict(os.environ, ANDROID_HOME=str(self.sdk), ANDROID_SDK_ROOT=str(self.sdk))
        for variable in list(env):
            if variable.startswith("VPN_CONTROL_ANDROID_") or variable in {
                    "ORG_GRADLE_PROJECT_vpnControlVersion", "ANDROID_SERIAL", "ADB_SERVER_SOCKET"}:
                del env[variable]
        if desktop:
            env.update(JAVA_HOME=str(self.host_jdk), PATH=str(self.host_jdk / "bin") + os.pathsep + env["PATH"])
        command = [str(self.source / "gradlew"), "--max-workers=4", "--continue",
                   "-Dorg.gradle.jvmargs=-Xmx3200m -Dfile.encoding=UTF-8", *args]
        write_once(self.output / (name + "-intent.json"), dict(argv=command, jdk=env["JAVA_HOME"]))
        with (self.output / (name + ".log")).open("xb") as stream:
            proc = subprocess.run(command, cwd=self.source, env=env, stdin=subprocess.DEVNULL, stdout=stream,
                                  stderr=subprocess.STDOUT, timeout=2400)
        require(proc.returncode == 0, f"Gradle {name} failed. Inspect the original build log.")

    def fixtures(self):
        scripts = self.source / "scripts"
        storage.build(self.sdk, self.output / "storage", Path.home() / ".android/debug.keystore",
                      source=scripts / "android_parity_storage")
        probes.build(self.sdk, self.output / "probes", source=scripts / "android_parity_probe")

    def build(self):
        from scripts.test_jpackage_launcher import run_preflight
        declared = version_from(self.source)
        run_preflight(self.host_jdk)
        packages = self.output / "apk"
        packages.mkdir(mode=0o700)
        identity = {}
        for label, version in declared.items():
            self.gradle(label, ":app:assembleNativeFixture", *([] if label == "target" else
                                                             [f"-PvpnControlVersion={version}"]))
            path = packages / (label + ".apk")
            shutil.copyfile(self.source / "app/build/outputs/apk/nativeFixture/app-nativeFixture.apk", path)
            path.chmod(0o400)
            artifact = apk(self, path)
            require(artifact.version == version and artifact.package == PACKAGE, "Unbound product APK")
            identity[label] = artifact
        qualify(identity["prior"], identity["base"])
        qualify(identity["base"], identity["target"])
        # Test-only signing is checked independently against all three artifacts.
        self.fixtures()
        self.gradle("instrumentation", ":app:assembleDebug", ":app:assembleDebugAndroidTest",
                    ":app:verifyDebugAndroidTestSignatures")
        for label, file in (("debug", "debug/app-debug.apk"), ("test", "androidTest/debug/app-debug-androidTest.apk")):
            shutil.copyfile(self.source / "app/build/outputs/apk" / file, packages / (label + ".apk"))
        self.gradle("desktop", "--no-daemon", "-Pkotlin.compiler.execution.strategy=in-process",
                    ":desktopApp:createDistributable", desktop=True)
        generated = self.source / "desktopApp/build/compose/binaries/main/app/vpn-control"
        image = Path(tempfile.mkdtemp(prefix=".v", dir=Path.home()))
        write_once(self.output / "launcher.json", dict(directory=str(image), owner=os.getuid()))
        shutil.copytree(generated, image, dirs_exist_ok=True, symlinks=True)
        verify_image(image, declared["target"])
        return image, {k: v.identity() for k, v in identity.items()}


def runtimes(apk_path):
    import hashlib
    with zipfile.ZipFile(apk_path) as archive:
        rows = [info for info in archive.infolist() if info.filename.startswith("lib/")]
        require(rows and all(i.filename.startswith("lib/x86_64/") for i in rows), "Wrong native ABI")
        selected = {i.filename: hashlib.sha256(archive.read(i)).hexdigest() for i in rows}
        require(len(selected) == len(rows) and {"lib/x86_64/libbox.so", "lib/x86_64/libsing-box.so"}
                <= selected.keys(), "Missing or duplicate APK native runtime")
        return selected
