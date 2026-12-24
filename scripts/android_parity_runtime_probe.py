"""Two ordinary, nondebuggable Android apps for permission and ingress checks."""
from __future__ import annotations

import base64
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING
import zipfile

if TYPE_CHECKING:
    from scripts.android_parity import Device

SOURCE = Path(__file__).with_name("android_parity_probe")
PACKAGES = {role: "org.vpncontrol.parity." + role for role in ("included", "excluded")}
PROVIDER_ACTIONS = {
    "create", "status", "interaction", "discard", "document-begin", "document-seal",
    "document-submit", "document-status", "document-result-status", "document-result",
    "document-read", "document-discard", "requests", "results", "document-uploads",
}


def _check(value, reason):
    if not value:
        raise AssertionError(reason)


def _digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def frozen_inputs(frozen):
    return {name: frozen["inputs"]["scripts/android_parity_probe/" + name]["sha256"]
            for name in ("Probe.java", "Launcher.java", "AndroidManifest.xml")}


def build(sdk: Path, output: Path, *, source: Path = SOURCE) -> dict[str, Path]:
    """Build a fresh independently signed pair once and discard its temporary key."""
    tools = sdk / "build-tools/35.0.0"
    platform = sdk / "platforms/android-35/android.jar"
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    pair = {}
    manifest = {"inputs": {}, "packages": {}}
    with TemporaryDirectory(dir=output) as temporary:
        work = Path(temporary)
        java = os.environ.get("JAVA_HOME")
        jdk = Path(java) / "bin" if java else Path("")
        password = secrets.token_hex(24)

        def command(*args, signing=False):
            env = os.environ.copy()
            if signing:
                env["PROBE_KEY_PASSWORD"] = password
            p = subprocess.run(args, capture_output=True, stdin=subprocess.DEVNULL,
                               timeout=60, env=env)
            if p.returncode:
                raise RuntimeError(f"{Path(args[0]).name} exited {p.returncode}: "
                                   + p.stderr.decode(errors="replace")[-1800:])
            return p.stdout.decode("utf-8")

        keystore = work / "probes.p12"
        files = [source / name for name in ("Probe.java", "Launcher.java", "AndroidManifest.xml")]
        manifest["inputs"] = {x.name: _digest(x) for x in files}
        command(jdk / "keytool", "-genkeypair", "-keystore", keystore, "-keyalg", "RSA",
                "-keysize", "2048", "-validity", "10", "-alias", "probe", "-storetype", "PKCS12",
                "-dname", "CN=Android parity probe", "-storepass:env", "PROBE_KEY_PASSWORD",
                "-keypass:env", "PROBE_KEY_PASSWORD", signing=True)
        classes = work / "classes"
        classes.mkdir()
        command(jdk / "javac", "-encoding", "UTF-8", "--release", "8", "-cp", platform,
                "-d", classes, *files[:2])
        command(tools / "d8", "--min-api", "29", "--release", "--lib", platform, "--output",
                work, *sorted(classes.rglob("*.class")))
        template = files[2].read_text(encoding="utf-8")
        for role, package in PACKAGES.items():
            xml = work / "AndroidManifest.xml"
            xml.write_text(template.replace("PROBE_ROLE", role), encoding="utf-8")
            raw, aligned = work / f"{role}-raw.apk", work / f"{role}-aligned.apk"
            apk = output / f"{role}.apk"
            command(tools / "aapt2", "link", "-o", raw, "--manifest", xml, "-I", platform)
            with zipfile.ZipFile(raw, "a") as archive:
                archive.write(work / "classes.dex", "classes.dex")
            command(tools / "zipalign", "-f", "4", raw, aligned)
            command(tools / "apksigner", "sign", "--ks", keystore, "--ks-key-alias", "probe",
                    "--ks-pass", "env:PROBE_KEY_PASSWORD", "--v4-signing-enabled", "false",
                    "--out", apk, aligned, signing=True)
            signer = command(tools / "apksigner", "verify", "--print-certs", apk)
            fingerprint, = re.findall(r"certificate SHA-256 digest: ([0-9a-f]{64})", signer)
            info = command(tools / "aapt", "dump", "badging", apk)
            _check(f"package: name='{package}'" in info and "application-debuggable" not in info,
                   "Unexpected probe package or build flags")
            permissions = set(re.findall(r"uses-permission: name='([^']+)'", info))
            _check(permissions == {"android.permission.INTERNET", "android.permission.ACCESS_NETWORK_STATE"},
                   "Unexpected probe permissions")
            manifest["packages"][role] = dict(package=package, signer=fingerprint, sha256=_digest(apk))
            apk.chmod(0o400)
            pair[role] = apk
        _check(len({p["signer"] for p in manifest["packages"].values()}) == 1,
               "Probe signing mismatch")
    (output / "probes.json").write_text(json.dumps(manifest, sort_keys=True) + "\n", encoding="utf-8")
    return pair


def parse_observation(raw: str, role: str, uid: int, nonce: str, check: str) -> dict:
    """Accept a single complete ordered broadcast, never a stale or partial observation."""
    failure = re.search(r'^Broadcast completed: result=211, data="([a-zA-Z]{1,60})"\s*$', raw, re.MULTILINE)
    if failure:
        raise AssertionError(f"Ordinary app probe failed: {failure.group(1)}")
    matches = re.findall(r'^Broadcast completed: result=210, data="([A-Za-z0-9_-]+)"\s*$',
                         raw, flags=re.MULTILINE)
    _check(len(matches) == 1 and raw.count("Broadcast completed:") == 1, "Probe result missing")
    encoded, = matches
    _check(len(encoded) <= 8192, "Oversized probe result")

    def unique(pairs):
        _check(len(pairs) == len(dict(pairs)), "Duplicate probe response field")
        return dict(pairs)

    value = json.loads(base64.b64decode(encoded + "=" * (-len(encoded) % 4),
                                       altchars=b"-_", validate=True), object_pairs_hook=unique)
    _check(isinstance(value, dict) and type(value.get("uid")) is int and value["uid"] == uid
           and 10000 <= uid < 20000 and value.get("package") == PACKAGES[role]
           and re.fullmatch(r"[a-f0-9]{32}", nonce) and value.get("nonce") == nonce
           and value.get("check") == check and value.get("dump") is False,
           "Probe UID, package, nonce or permission mismatch")
    _check(type(value.get("maxMemoryBytes")) is int and value["maxMemoryBytes"] > 0
           and type(value.get("memoryClassMiB")) is int and value["memoryClassMiB"] > 0,
           "Ordinary ART heap reading missing")
    if check == "denied":
        _check(value.get("outcomes") == dict.fromkeys(PROVIDER_ACTIONS, "denied"),
               "Provider call or descriptor did not reject the ordinary UID")
    elif check != "memory":
        _check(check in {"direct", "proxy", "vpn", "dns", "network", "blocked-vpn", "blocked-proxy"} and
               type(value.get("vpn")) is bool and value.get("interface")
               and str(value.get("networkHandle", "")).isdecimal(), "Unknown active network")
        if check != "network":
            _check(value["vpn"] == (check in {"vpn", "dns", "blocked-vpn"}), "Unexpected VPN transport")
        if check.startswith("blocked-"):
            _check(value.get("blocked") is True and "body" not in value and
                   value.get("stage") in ({"request"} if check == "blocked-vpn" else {"request", "proxy"})
                   and value.get("error") in {"SocketException", "SocketTimeoutException", "IOException"}
                   and type(value.get("elapsedMicros")) is int and value["elapsedMicros"] > 0,
                   "Missing denied socket observation")
        if check in {"direct", "proxy", "vpn"}:
            _check(type(value.get("elapsedMicros")) is int and value["elapsedMicros"] > 0 and
                   re.fullmatch(rf"(direct|A|B|slow|relay|vless|shadowsocks|vmess|trojan|custom) {nonce} [a-f0-9]{{32}}",
                                value.get("body", "")), "Probe response identity missing")
    return value


def _identity(d: Device, role: str, digest: str) -> int:
    package = PACKAGES[role]
    path = d.shell("pm", "path", package)
    _check(re.fullmatch(r"package:/data/app/[A-Za-z0-9_+~=./-]+/base\.apk", path)
           and ".." not in path, "Unverified probe package path")
    filename = path.removeprefix("package:")
    _check(d.shell("sha256sum", filename).split() == [digest, filename], "Installed probe bytes differ")
    listing = d.shell("pm", "list", "packages", "-U", package)
    match = re.fullmatch(r"package:" + re.escape(package) + r" uid:(1[0-9]{4})", listing)
    _check(match, "Missing independent probe UID")
    return int(match.group(1))


@contextmanager
def installed(d: Device):
    """Refuse existing packages and remove only this generation's validated APKs."""
    root = Path(d.env["VPN_CONTROL_PARITY_PROBES"])
    _check(root.is_absolute(), "Absolute frozen probe pair required")
    raw = (root / "probes.json").read_bytes()
    pair = json.loads(raw)
    expected = d.env.get("VPN_CONTROL_PARITY_PROBE_MANIFEST")
    if expected is not None:
        _check(hashlib.sha256(raw).hexdigest() == expected, "Ordinary probes differ from the enrolled pair")
    else:
        _check(pair["inputs"] == {x: _digest(SOURCE / x)
                                  for x in ("Probe.java", "Launcher.java", "AndroidManifest.xml")},
               "Probe sources differ")
    for role, package in PACKAGES.items():
        record = pair["packages"][role]
        apk = root / f"{role}.apk"
        _check(record["package"] == package and _digest(apk) == record["sha256"],
               "Probe pair changed")
        tools = d.sdk / "build-tools/35.0.0"
        signing = d.command([tools / "apksigner", "verify", "--print-certs", apk]).stdout.decode()
        _check(re.findall(r"certificate SHA-256 digest: ([0-9a-f]{64})", signing) == [record["signer"]],
               "Probe signing certificate changed")
        badging = d.command([tools / "aapt", "dump", "badging", apk]).stdout.decode()
        _check(f"package: name='{package}'" in badging and "application-debuggable" not in badging and
               set(re.findall(r"uses-permission: name='([^']+)'", badging)) ==
               {"android.permission.INTERNET", "android.permission.ACCESS_NETWORK_STATE"},
               "Unexpected ordinary probe permissions")
        _check(not d.shell("pm", "list", "packages", package), "Probe package already installed")
    with (d.root / "probe-manifest.json").open("x", encoding="utf-8") as evidence:
        evidence.write(json.dumps(pair, sort_keys=True) + "\n")
        evidence.flush()
        os.fsync(evidence.fileno())
    identities = {}
    with (d.root / "probe-ownership.jsonl").open("x", encoding="utf-8") as log:
        def record(role, phase):
            log.write(json.dumps(dict(role=role, phase=phase, **pair["packages"][role],
                                      uid=identities.get(role))) + "\n")
            log.flush()
            os.fsync(log.fileno())

        for role in PACKAGES:
            record(role, "install")
            result = d.adb_run("install", "--no-streaming", str(root / f"{role}.apk"))
            _check(result.stdout.strip().endswith(b"Success"), "Probe installation not acknowledged")
            identities[role] = _identity(d, role, pair["packages"][role]["sha256"])
            record(role, "verified")
        _check(len(set(identities.values())) == 2, "Probe apps share a UID")

        def query(role, check, port):
            nonce = secrets.token_hex(16)
            raw = d.shell("am", "broadcast", "--include-stopped-packages", "-n",
                          PACKAGES[role] + "/org.vpncontrol.parity.Probe", "--es", "check", check,
                          "--es", "nonce", nonce, "--ei", "port", str(port), timeout=20)
            return parse_observation(raw, role, identities[role], nonce, check)

        ready = set()

        def observe(role, check, port=0):
            if check not in {"memory", "denied"}:
                # A newly installed API 29 app can still have a standby network
                # denial even though the system has a working default network.
                # The launcher immediately finishes. Its exit is not readiness.
                if role not in ready:
                    d.shell("am", "start", "-n", PACKAGES[role] + "/org.vpncontrol.parity.Launcher")

                # API 35 also removes cached receivers' network access until
                # ActivityManager's foreground callback reaches NetworkPolicy.
                # Poll only the observation. Send each traffic nonce once.
                def network():
                    try:
                        current = query(role, "network", 0)
                        # In particular on API 29 the OFF receipt can precede
                        # ConnectivityService publishing the new default network.
                        if check != "network" and current["vpn"] != (check in {"vpn", "dns", "blocked-vpn"}):
                            return None
                        return current
                    except AssertionError as error:
                        if str(error).endswith(("MissingActiveNetwork", "MissingCapabilities",
                                                "MissingLinkProperties")):
                            return None
                        raise

                initial = d.wait(network, timeout=35)
                ready.add(role)
                if check == "network":
                    return initial
            return query(role, check, port)

        # On an incomplete run, keep the probes and journal for original recovery.
        # An uncertain installer or running VPN owns the fixture until reconciled.
        yield observe
        for role, uid in identities.items():
            _check(_identity(d, role, pair["packages"][role]["sha256"]) == uid,
                   "Probe installation changed during the run")
            record(role, "uninstall")
            removed = d.adb_run("uninstall", PACKAGES[role])
            _check(removed.stdout.strip() == b"Success"
                   and not d.shell("pm", "list", "packages", PACKAGES[role]),
                   "Probe uninstall not verified")
            record(role, "removed")
