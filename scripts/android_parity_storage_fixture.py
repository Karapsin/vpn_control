"""Prepare isolated before/after APKs for Android preferences compatibility checks.

A fixed input is written once, before the product is installed. A separate,
read-only APK can verify its digest after the product has exited. Neither runs
alongside the product, and neither exports private preferences.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile

from scripts.android_parity import Device, PACKAGE, digest, require, write_once
from scripts.android_parity_installer_fixture import apk
from scripts.android_parity_reset import quiescent

SOURCE = Path(__file__).with_name("android_parity_storage")
CORRUPT = bytes.fromhex("0a0f0a076578616d706c6512042a02c3")
DOMAINS = ["first.example", "second.example", "xn--bcher-kva.example"]
CODES = {"truncated": 1, "legacy": 1, "witness": 1900000}


def field(number: int, body: bytes):
    """An independent encoder for the length-delimited subset of AndroidX's Preferences proto."""
    size = len(body)
    length = bytearray()
    while size >= 128:
        length.append(128 | (size & 127))
        size >>= 7
    return bytes([number * 8 + 2, *length, size]) + body


def preference(key, value):
    return field(1, field(1, key.encode()) + field(2, field(5, value.encode())))


def legacy():
    return (preference("direct_domain_suffixes", "FIRST.example\nsecond.example\nfirst.example\nxn--bcher-kva.example")
            + preference("app_mode", "PROXY_ONLY") + preference("app_language", "ENGLISH"))


def build(sdk: Path, output: Path, keystore: Path, *, source: Path = SOURCE):
    """Sign with the same developer fixture signer as assembleNativeFixture, never a release key."""
    require(keystore.name == "debug.keystore" and keystore.is_file() and not keystore.is_symlink(), "Missing debug key")
    tools = sdk / "build-tools/35.0.0"
    android = sdk / "platforms/android-35/android.jar"
    output.mkdir(mode=0o700)
    manifest = dict(inputs={f.name:digest(f) for f in sorted(source.iterdir()) if f.is_file()}, files={})
    with tempfile.TemporaryDirectory(dir=output) as temp:
        temp = Path(temp)
        def run(*argv, signing=False):
            env = dict(os.environ)
            if signing:
                env["ANDROID_FIXTURE_KEY_PASSWORD"] = "android"
            p = subprocess.run(argv, env=env, check=False, timeout=90, capture_output=True, stdin=subprocess.DEVNULL)
            if p.returncode:
                raise ValueError(Path(argv[0]).name + " failed: " + p.stderr.decode(errors="replace")[-700:])
            return p.stdout.decode("utf-8")
        classes = temp / "classes"
        classes.mkdir()
        run(Path(os.environ["JAVA_HOME"])/"bin/javac", "--release", "8", "-classpath", android,
            "-d", classes, source/"SettingsFixture.java")
        run(tools/"d8", "--min-api", "29", "--release", "--lib", android,
            "--output", temp, *sorted(classes.rglob("*.class")))
        for name, code in CODES.items():
            xml = temp/"AndroidManifest.xml"
            xml.write_text((source/xml.name).read_text().replace("FIXTURE_CODE",str(code)))
            raw, aligned = temp/(name+"-raw.apk"), temp/(name+"-aligned.apk")
            dest = output/(name+".apk")
            run(tools/"aapt2", "link", "-o", raw, "--manifest", xml, "-I", android)
            with zipfile.ZipFile(raw, "a") as out:
                out.write(temp/"classes.dex", "classes.dex")
                if code == 1:
                    out.writestr("assets/input.pb", CORRUPT if name == "truncated" else legacy())
            run(tools/"zipalign", "-f", "4", raw, aligned)
            run(tools/"apksigner", "sign", "--ks", keystore, "--ks-key-alias", "androiddebugkey",
                "--ks-pass", "env:ANDROID_FIXTURE_KEY_PASSWORD", "--v4-signing-enabled", "false",
                "--out", dest, aligned, signing=True)
            manifest["files"][name] = digest(dest)
    write_once(output/"manifest.json",manifest)


def fixture(d, name):
    directory = Path(d.env["VPN_CONTROL_PARITY_STORAGE"])
    image = directory/(name+".apk")
    raw = (directory/"manifest.json").read_bytes()
    manifest = json.loads(raw)
    expected = d.env.get("VPN_CONTROL_PARITY_STORAGE_MANIFEST")
    if expected is not None:
        require(hashlib.sha256(raw).hexdigest() == expected, "Storage manifest differs from the frozen family")
    else:
        require(manifest["inputs"] == {f.name:digest(f) for f in SOURCE.iterdir() if f.is_file()},
                "Storage fixture source drift")
    require(manifest["files"][name] == digest(image), "Storage fixture drift")
    tools = d.sdk/"build-tools/35.0.0"
    certs = d.command([tools/"apksigner","verify","--print-certs",image]).stdout.decode()
    metadata = d.command([tools/"aapt","dump","badging",image]).stdout.decode()
    require(re.findall(r"(?m)^Signer #[0-9]+ certificate SHA-256 digest: ([0-9a-f]{64})$",certs) == [apk(d,d.apk).signer]
            and f"package: name='{PACKAGE}' versionCode='{CODES[name]}'" in metadata
            and "application-debuggable" not in metadata and "uses-permission:" not in metadata,
            "Wrong offline fixture signature, package or permissions")
    return image


def launch_fixture(d, name, expected):
    image = fixture(d, name)
    d.verify_identity()
    replace = ["-r"] if name == "witness" else []
    require(b"Success" in d.adb_run("install", *replace, image).stdout, "Fixture install unresolved")
    path = d.shell("pm","path",PACKAGE).removeprefix("package:")
    require(path.startswith("/data/app/") and d.shell("sha256sum",path).split() == [digest(image),path],
            "Unexpected installed fixture")
    require("Status: ok" in d.shell("am","start","-W","-n",PACKAGE+"/.SettingsFixture"),"Fixture not started")
    root = d.screen()
    visible = [node.get("text") for node in root.iter("node") if node.get("package") == PACKAGE]
    require(expected in visible, "Preference bytes differ from owned input")
    d.screenshot()
    d.stop_app()


def seed(d, name):
    require(name in {"truncated","legacy"}, "Unknown settings seed")
    image = fixture(d, name)
    data = CORRUPT if name == "truncated" else legacy()
    with zipfile.ZipFile(image) as archive:
        require(archive.read("assets/input.pb") == data,"Seed differs from reference")
    expected = hashlib.sha256(data).hexdigest()
    proof = quiescent(d)
    require(proof["configurationRevision"] == 0 and not proof["operations"] and not proof["receipt"],
            "A clean disposable installation is required")
    write_once(d.root/"seed-intent.json",dict(proof=proof,name=name,expected=expected,fixture=digest(image)))
    require(d.adb_run("uninstall",PACKAGE).stdout.strip() == b"Success"
            and not d.shell("pm","path",PACKAGE,expect=(0,1)), "Opening installation still present")
    launch_fixture(d, name, "Created " + expected)
    require(b"Success" in d.adb_run("install","-r",d.apk).stdout, "Product replacement unresolved")
    result = d.verify_apk(d.apk)
    write_once(d.root/"seed-installed.json",result)
    return expected


def observe_unreadable(d):
    before = d.verify_identity()
    observed = {}
    for label, args in (("capabilities", ("capabilities",)), ("status", ("status",)),
                        ("show", ("settings","show")), ("mutation", ("settings","set","mode","proxy-only"))):
        result = d.public("--json", *args, expect=None)
        require(result.stdout and not result.stderr, "CLI settings error was not delivered")
        reply = json.loads(result.stdout)
        observed[label] = dict(exit=result.returncode, result=reply)
    write_once(d.root/"initial-settings.json", observed)
    response = d.shell("am","start","-W","-n", PACKAGE+"/.MainActivity",expect=None)
    d.screenshot()
    def messages():
        root = d.screen()
        return [n.get("text") for n in root.iter("node") if n.get("package")==PACKAGE and n.get("text")]
    visible = messages()
    d.screenshot()
    write_once(d.root/"initial-ui.json",dict(started="Status: ok" in response,visible=visible))
    d.adb_run("shell","-T","logcat","-d","-b","crash","-t","100",expect=None)
    require(d.verify_identity()==before, "Changed device")
    return observed, visible


def witness(d, expected):
    from scripts.android_parity_installer_session import sessions
    require(d.verify_identity()["uid"]=="2000" and not sessions(d), "Active installation")
    current = d.verify_apk(d.apk)
    require("AndroidVpnService" not in d.shell("dumpsys","activity","services",PACKAGE), "Running service")
    require(not d.shell("pm","list","packages","org.vpncontrol.parity."), "Unexpected ordinary app")
    write_once(d.root/"witness-intent.json",dict(expectedSha256=expected, product=current))
    d.stop_app()
    launch_fixture(d,"witness","Preserved " + expected)
    write_once(d.root/"witness-confirmed.json",dict(sha256=expected))
    require(d.adb_run("uninstall",PACKAGE).stdout.strip()==b"Success"
            and not d.shell("pm","path",PACKAGE,expect=(0,1)), "Witness uninstall not confirmed")
    require(b"Success" in d.adb_run("install",d.apk).stdout,"Product reinstall unresolved")
    after = d.verify_apk(d.apk)
    require(after["installedSha256"] == current["installedSha256"], "APK changed")
    restored = quiescent(d)
    require(restored["configurationRevision"]==0 and not restored["operations"],"Reset not confirmed")
    write_once(d.root/"after-witness.json",restored)


def unreadable_settings(d):
    expected = seed(d,"truncated")
    observed, visible = observe_unreadable(d)
    for name, row in observed.items():
        result = row["result"]
        safe = name == "capabilities"
        require(result["code"] == ("OK" if safe else "PERSISTENCE_FAILED") and row["exit"] == (0 if safe else 1)
                and result["final"] and not result["operationId"] and "SAVED_SETTINGS_UNREADABLE" in result["warnings"]
                and "CONFIGURATION_REVISION_UNAVAILABLE" in result["warnings"]
                and (safe or not result["data"]), "Missing typed read refusal: " + name)
    message = "Couldn’t read your saved settings. They’re unchanged."
    require(message in visible and "Retry" in visible, "No visible settings protection")
    pid = d.shell("pidof",PACKAGE)
    d.tap("Retry")
    d.wait(lambda: any(n.get("text")==message for n in d.screen().iter("node")))
    require(d.shell("pidof",PACKAGE)==pid and pid.isdigit(),"Retry did not retain the app")
    d.screenshot()
    retry = d.json("settings","show",expect=1)
    require(retry["code"] == "PERSISTENCE_FAILED" and "SAVED_SETTINGS_UNREADABLE" in retry["warnings"],
            "Failed retry replaced settings")
    history = d.json("operations","list")
    require(history["ok"] and history["data"]["operations"]==[], "Unexpected settings mutation")
    witness(d,expected)
    return dict(preserved=expected, refused=3, visibleWarning=True, retry=True, controllerId=retry["controllerId"])


def legacy_settings(d):
    from scripts.android_parity_documents import guarded_import, routing, success, stopped
    from scripts.android_routing_evidence import routing_documents_equal, routing_domain_evidence

    seed_hash = seed(d, "legacy")
    before = stopped(d)
    owner = before["controllerId"]
    loaded = success(routing(d), owner)
    original = loaded["data"]["routing"]
    require(original["rules"]["direct_domain_suffixes"] == DOMAINS
            and success(d.json("settings", "show", "mode"), owner)["data"] == {"mode": "proxy-only"},
            "Lost legacy preference values")
    identities = []
    for name in ("first", "third", "first"):
        doc = json.loads(json.dumps(original))
        doc["rules"]["direct_domain_suffixes"][0] = name + ".example"
        if identities:
            saved = guarded_import(d, loaded, json.dumps(doc).encode())
            loaded = success(routing(d), owner)
            require(saved["configurationRevision"] == loaded["configurationRevision"], "Read before commit")
        require(routing_documents_equal(loaded["data"]["routing"], doc), "Stale equal-length preference projection")
        identities.append(routing_domain_evidence(loaded))
    require(identities[0] == identities[2] != identities[1], "Digest did not follow complete domain values")
    pid = d.shell("pidof", PACKAGE)
    require(pid.isdigit(), "Lost process before cold read")
    d.stop_app()
    cold = routing(d)
    require(d.shell("pidof", PACKAGE) != pid and cold["controllerId"] != owner
            and routing_documents_equal(cold["data"]["routing"], original), "Legacy values lost on cold read")
    return dict(seedSha256=seed_hash, originalOwner=owner, newOwner=cold["controllerId"], projections=identities,
                uids=list(retire_legacy_uid(d)))


def retire_legacy_uid(d):
    """An offline seed has no INTERNET grant. Q can retain its socket policy after an in-place update."""
    def uid():
        line = d.shell("pm", "list", "packages", "-U", PACKAGE)
        match = re.fullmatch("package:" + re.escape(PACKAGE) + r" uid:(1[0-9]{4})", line)
        require(match, "Unexpected seeded package set")
        return int(match[1])
    before = quiescent(d)
    require(not before["receipt"], "Unexpected installer in the seeded workspace")
    previous = uid()
    write_once(d.root / "legacy-retire.json", dict(uid=previous, terminal=before))
    require(d.adb_run("uninstall", PACKAGE).stdout.strip() == b"Success"
            and not d.shell("pm", "path", PACKAGE, expect=(0, 1)), "Seeded UID not retired")
    require(b"Success" in d.adb_run("install", d.apk).stdout, "Target reinstall unresolved")
    after = quiescent(d)
    current = uid()
    require(previous != current and after["deployment"] == before["deployment"]
            and after["installed"]["installedSha256"] == before["installed"]["installedSha256"]
            and not after["operations"] and not after["receipt"] and after["configurationRevision"] == 0,
            "Seeded network identity retained or product changed")
    write_once(d.root / "legacy-clean.json", dict(uid=current, observed=after))
    return previous, current
