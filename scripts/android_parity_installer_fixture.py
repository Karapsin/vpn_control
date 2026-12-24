"""Serve a verified update on the existing isolated, non-forwarding HTTPS fixture."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tempfile
import time
from typing import TYPE_CHECKING
import uuid
import zipfile

from scripts import android_no_update_tls_preflight as tls
from scripts.android_parity_installer_proxy import transport
from scripts.android_parity import require
from scripts.android_parity_installer_tls import _write
from scripts.integration import android_update_fixture as fixture

if TYPE_CHECKING:
    from scripts.android_parity import Device


@dataclass(frozen=True)
class Artifact:
    path: Path
    package: str
    version: str
    code: int
    digest: str
    signer: str

    def identity(self):
        return {"package": self.package, "version": self.version, "versionCode": self.code,
                "sha256": self.digest, "signerSha256": self.signer}


def apk(d: Device, path: Path) -> Artifact:
    """Read signed bytes independently of PackageManager and the update manifest."""
    tools = d.sdk / "build-tools/35.0.0"
    badging = d.command([str(tools / "aapt"), "dump", "badging", str(path)]).stdout.decode()
    identity = re.search(r"(?m)^package: name='([^']+)' versionCode='([0-9]+)' versionName='([^']+)'", badging)
    require(identity and "application-debuggable" not in badging, "Expected non-debuggable APK metadata")
    signers = d.command([str(tools / "apksigner"), "verify", "--print-certs", str(path)]).stdout.decode()
    fingerprints = re.findall(r"(?m)^Signer #[0-9]+ certificate SHA-256 digest: ([0-9a-f]{64})$", signers)
    require(len(fingerprints) == 1, "A single valid APK signer is required")
    require(fixture.apk_native_abis(path) == ("x86_64",), "Only the x86_64 native fixture is allowed")
    return Artifact(path, identity[1], identity[3], int(identity[2]),
                    hashlib.sha256(path.read_bytes()).hexdigest(), fingerprints[0])


def qualify(source: Artifact, target: Artifact) -> None:
    def canonical(item):
        parts = item.version.split(".")
        require(len(parts) == 3 and all(re.fullmatch(r"0|[1-9][0-9]?", part) for part in parts),
                "Invalid APK version")
        a, b, c = map(int, parts)
        require(1 <= a <= 19 and b < 20 and c < 20 and ((a * 20 + b) * 20 + c) * 20 == item.code,
                "Noncanonical APK version code")

    canonical(source)
    canonical(target)
    require(source.package == target.package == "com.kardinal.vpncontrol" and
            source.code < target.code and source.signer == target.signer and source.digest != target.digest,
            "APK pair version, signer or package changed")


class _ProxyAdb(tls.Adb):
    """Retain every transport observation through the assigned device."""

    def __init__(self, d):
        self.device = d

    def run(self, *args):
        return self.device.adb_run(*args).stdout.decode().strip()


def _transport(d, folder, host_port, source):
    return transport(d, folder, _ProxyAdb(d), host_port, source)


@dataclass
class Server:
    child: subprocess.Popen
    log: Path
    target: Artifact

    def served(self, kind: str) -> int:
        return sum(json.loads(line).get("served") == kind for line in self.log.read_text().splitlines()
                   if line.startswith("{"))

    @contextmanager
    def hold_download(self):
        """Pause only our HTTPS peer so the product cancellation cannot race EOF."""
        require(self.child.poll() is None, "Update HTTPS peer is unavailable")
        self.child.send_signal(signal.SIGSTOP)
        try:
            deadline = time.monotonic() + 5
            while Path(f"/proc/{self.child.pid}/stat").read_text().rsplit(")", 1)[1].split()[0] != "T":
                require(time.monotonic() < deadline, "Update peer did not pause")
                time.sleep(0.01)
            yield
        finally:
            self.child.send_signal(signal.SIGCONT)


@contextmanager
def serve(d: Device, certs, source: Artifact, target: Artifact, *, payload: Path | None = None,
          corrupt: bool = False):
    """The launcher authorizes exactly two resources. No external proxy is contacted."""
    leaf, key = certs
    folder = d.root / ("https-" + uuid.uuid4().hex)
    folder.mkdir(mode=0o700)
    log, ready, receipt = folder / "requests.log", folder / "ready.json", folder / "launch.json"
    path = payload or target.path
    with tempfile.TemporaryDirectory(prefix="android-update-negative-") as scratch:
        if corrupt:
            path = Path(shutil.copyfile(path, Path(scratch) / "mutable.apk"))
        expected = fixture.make_manifest(path, target.version, target.code)
        if payload is None:
            require(expected["assets"][0]["sha256"] == target.digest, "Update bytes changed")
        process = fixture.launch_supervised_fixture(path, target.version, target.code, leaf, key, ready, log,
                                                   receipt, environment=d.env)
        try:
            port = fixture.read_ready_file(ready, expected)
            require(port != 33651, "A historical fixture port cannot be reused")
            ticks = int(Path(f"/proc/{process.pid}/stat").read_text().rsplit(")", 1)[1].split()[19])
            if corrupt:
                # Serve the original manifest and corrupt only the throwaway copy.
                with path.open("r+b") as stream:
                    byte = stream.read(1)
                    stream.seek(0)
                    stream.write(bytes((byte[0] ^ 1,)))
            identity = {"pid": process.pid, "startTicks": ticks, "port": port,
                        "manifestSha256": expected["assets"][0]["sha256"],
                        "payloadSha256": hashlib.sha256(path.read_bytes()).hexdigest()}
            _write(folder / "listening.json", json.dumps(identity, sort_keys=True).encode())
            with _transport(d, folder, port, source):
                yield Server(process, log, target)
        finally:
            fixture._stop_fixture(process)
            _write(folder / "closed.json", json.dumps({"pid": process.pid, "exit": process.returncode}).encode())


def negative_package(d: Device, target: Artifact, root: Path, *, wrong_package: bool) -> Artifact:
    """A no-code fixture with ordinary signed APK metadata, never installed."""
    package = target.package + (".fixture" if wrong_package else "")
    manifest = root / "AndroidManifest.xml"
    manifest.write_text(
        f'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{package}" '
        f'android:versionCode="{target.code}" android:versionName="{target.version}">'
        '<uses-sdk android:minSdkVersion="29" android:targetSdkVersion="35"/>'
        '<application android:hasCode="false" android:label="Negative fixture"/></manifest>')
    unsigned = root / "unsigned.apk"
    signed = root / "negative.apk"
    tools = d.sdk / "build-tools/35.0.0"
    d.command([str(tools / "aapt2"), "link", "-I", str(d.sdk / "platforms/android-35/android.jar"),
               "--manifest", str(manifest), "-o", str(unsigned)])
    with zipfile.ZipFile(unsigned, "a") as archive:
        archive.writestr("lib/x86_64/libfixture.so", b"uninstallable synthetic package")
    cert, private, key = root / "signer.crt", root / "signer.pem", root / "key.der"
    openssl = os.environ.get("VPN_CONTROL_PARITY_OPENSSL", "openssl")
    d.command([openssl, "req", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1",
               "-subj", "/CN=Android negative fixture", "-out", str(cert), "-keyout", str(private)])
    d.command([openssl, "pkcs8", "-nocrypt", "-topk8", "-in", str(private), "-outform", "DER", "-out", str(key)])
    d.command([str(tools / "apksigner"), "sign", "--key", str(key), "--cert", str(cert),
               "--out", str(signed), str(unsigned)])
    result = apk(d, signed)
    require(result.package == package and result.version == target.version and result.code == target.code and
            result.signer != target.signer, "Unexpected negative APK identity")
    _write(d.root / ("wrong-package.json" if wrong_package else "wrong-signer.json"),
           json.dumps(result.identity(), sort_keys=True).encode())
    return result
