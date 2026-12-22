"""Freeze only the terminal tests, their production classes and JVM dependencies."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import zipfile
from pathlib import Path

PACKAGE = "com/kardinal/vpncontrol/desktop/"
DEPENDENCIES = (
    "annotations",
    "hamcrest-core",
    "junit",
    "kotlin-stdlib",
    "kotlin-test",
    "kotlin-test-junit",
    "kotlinx-coroutines-core-jvm",
    "kotlinx-serialization-core-jvm",
    "kotlinx-serialization-json-jvm",
)
INCLUDE = {
    "main": (
        "DesktopLinuxAuthorizationEndpointKt",
        "DesktopLinuxAuthorizationOwner",
        "DesktopLinuxInstallerKt",
        "DesktopLinuxTerminalAgentProcess",
        "DesktopLinuxTerminalAuthorization",
        "DesktopLinuxTerminalAuthorizationKt",
    ),
    "test": ("DesktopLinuxTerminalAuthorizationNativeTest",),
}


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def freeze(repo, output, cp, run_id, source, route):
    classpath = [Path(line) for line in cp.read_text().splitlines()]
    output.mkdir(mode=0o700)
    for prefix in DEPENDENCIES:
        (jar,) = [p for p in classpath if re.fullmatch(re.escape(prefix) + r"-\d[\d.]+\.jar", p.name)]
        shutil.copyfile(jar, output / jar.name)
    compiled = output.parent / "compiled"
    compiled.mkdir(mode=0o700)
    subprocess.run(
        [
            "javac",
            "-proc:none",
            "--release",
            "17",
            "-cp",
            ":".join(map(str, classpath)),
            "-d",
            compiled,
            repo / "scripts/integration/LinuxTerminalProbe.java",
        ],
        check=True,
    )
    with zipfile.ZipFile(output / "probe.jar", "x", compression=zipfile.ZIP_DEFLATED) as archive:

        def put(name, file):
            archive.writestr(zipfile.ZipInfo(name), file.read_bytes())

        put("LinuxTerminalProbe.class", compiled / "LinuxTerminalProbe.class")
        for kind, classes in INCLUDE.items():
            folder = repo / "desktopApp/build/classes/kotlin" / kind
            if folder not in classpath:
                raise ValueError("Missing test classpath")
            for name in classes:
                put(PACKAGE + name + ".class", folder / PACKAGE / (name + ".class"))
                for nested in sorted((folder / PACKAGE).glob(name + "$*.class")):
                    put(PACKAGE + nested.name, nested)
    manifest = dict(
        schemaVersion=1,
        caseId="S01",
        correlationId=run_id,
        route=route,
        sourceSha=source,
        files={p.name: digest(p) for p in output.glob("*.jar")},
    )
    (output / "classpath.json").write_text(json.dumps(manifest, sort_keys=True) + "\n")
    return digest(output / "classpath.json")
