"""Reconcile raw Android device and APK evidence against the sealed acceptance family."""
from __future__ import annotations

import os
from pathlib import Path
import re
import shlex

from . import linux_acceptance_stage as stage
from .linux_acceptance_stage import require
from scripts.android_parity import PACKAGE
from scripts.android_parity_installer_proxy import PROBE_SOURCE


def artifact(frozen, name):
    return str(Path(frozen["tooling"]["family"]) / "apk" / (name + ".apk"))


def _source(frozen):
    source = Path(frozen["tooling"]["family"]) / "source" / PROBE_SOURCE
    require(stage.inspect_file(source)[0] == frozen["inputs"][PROBE_SOURCE]["sha256"],
            "Unrelated proxy probe source")
    return str(source)


def _uses_proxy(case):
    return case.startswith("I") or case in {"R08", "R09", "R10", "R14"}


def configure(case, frozen):
    if _uses_proxy(case):
        tools = frozen["tooling"]["fixtureTools"]
        os.environ.update(VPN_CONTROL_PARITY_PROXY_SOURCE=_source(frozen),
                          VPN_CONTROL_PARITY_JAVAC=tools["javac"]["path"],
                          VPN_CONTROL_PARITY_OPENSSL=tools["openssl"]["path"])


def _checked(job):
    require(job["returncode"] == 0 and job["input"] is None, "Failed or interactive proof command")
    return job["stdout"].decode()


def _shell(job, *args):
    require(job["argv"][3:] == ["shell", "-T", shlex.join(args)], "Missing or reordered Android shell readback")
    return _checked(job).strip()


def _sequential(rows):
    require(all(a["endedNs"] <= b["startedNs"] for a, b in zip(rows, rows[1:])),
            "Overlapping device or package readback")


def identity(jobs, device):
    """Both boundary directories begin with Device.verify_identity, including the physical AVD name."""
    checks = {("emu", "avd", "name"): [device["avd"], "OK"],
              ("shell", "-T", "cat /proc/sys/kernel/random/boot_id"): [device["bootId"]],
              ("shell", "-T", "id -u"): ["2000"],
              ("shell", "-T", "getprop ro.build.version.sdk"): [str(device["api"])],
              ("shell", "-T", "getprop ro.product.cpu.abi"): ["x86_64"],
              ("shell", "-T", "getprop dalvik.vm.heapgrowthlimit"): [device["heapGrowthLimit"]]}
    first = jobs[:len(checks)]
    require([tuple(job["argv"][3:]) for job in first] == list(checks), "Missing Android identity preflight")
    _sequential(first)
    for job in jobs:
        argv = job["argv"]
        key = tuple(argv[3:])
        if key in checks:
            require(Path(argv[0]).name == "adb" and argv[1:3] == ["-s", device["serial"]]
                    and not job["stderr"] and _checked(job).splitlines() == checks[key],
                    "Changed Android guest, shell, architecture or memory policy")


def _signer(job, digest):
    require(re.findall(r"(?m)^Signer #[0-9]+ certificate SHA-256 digest: ([0-9a-f]{64})$", _checked(job)) == [digest],
            "Missing or mismatched single APK signer")


def _metadata(pair, path, expected):
    require(len(pair) == 2 and [Path(job["argv"][0]).name for job in pair] == ["aapt", "apksigner"]
            and pair[0]["argv"][1:] == ["dump", "badging", path]
            and pair[1]["argv"][1:] == ["verify", "--print-certs", path], "Unpaired or unrelated APK inspections")
    _sequential(pair)
    info = _checked(pair[0])
    header = f"package: name='{PACKAGE}' versionCode='{expected['versionCode']}' versionName='{expected['version']}'"
    require(info.startswith(header) and "application-debuggable" not in info
            and re.findall(r"(?m)^native-code: (.*)$", info) == ["'x86_64'"], "Unexpected APK metadata or ABI")
    _signer(pair[1], expected["signerSha256"])


def signed_products(jobs, frozen):
    """Require every product inspection to use the corresponding sealed pair, in launch order."""
    seen = []
    family = frozen["packages"]
    for i, job in enumerate(jobs):
        argv = job["argv"]
        name = Path(argv[0]).name
        if name not in {"aapt", "apksigner"}:
            continue
        slot = Path(argv[-1]).stem
        if slot not in family:
            continue
        if name == "aapt":
            _metadata(jobs[i:i+2], artifact(frozen, slot), family[slot])
            seen.append(slot)
        else:
            require(i > 0 and jobs[i-1]["argv"][1:] == ["dump", "badging", artifact(frozen, slot)]
                    and Path(jobs[i-1]["argv"][0]).name == "aapt", "Unpaired product signature")
    return seen


def installation(jobs, frozen, slot, installed):
    """Verify the effective path, exact code digest and PackageManager state of each observed installation."""
    p = frozen["packages"][slot]
    path = installed["path"]
    require(re.fullmatch(r"/data/app/[A-Za-z0-9._~=/+-]+/base\.apk", path) and ".." not in path,
            "Invalid PackageManager path")
    dumps = [i for i, j in enumerate(jobs) if j["argv"][3:] == ["shell", "-T", "dumpsys package " + PACKAGE]]
    require(dumps and dumps[0] >= 4, "Missing PackageManager identity")
    for i in dumps:
        reads = jobs[i-4:i+1]
        _sequential(reads)
        _metadata(reads[:2], artifact(frozen, slot), p)
        text = _checked(reads[4])
        require(_shell(reads[2], "pm", "path", PACKAGE) == "package:" + path
                and _shell(reads[3], "sha256sum", path).split() == [p["sha256"], path]
                and re.search(rf"\bversionCode={p['versionCode']}\b", text)
                and f"versionName={p['version']}\n" in text
                and "primaryCpuAbi=x86_64" in text and "DEBUGGABLE" not in text,
                "Invalid installed APK, ABI or package version")


def closing(jobs, frozen, device, slot, installed):
    require(len(jobs) == 11 and all(job["argv"][1:3] == ["-s", device["serial"]]
                                   and Path(job["argv"][0]).name == "adb" for job in jobs[-3:]),
            "Closing inspection is incomplete or used another device")
    _sequential(jobs)
    identity(jobs, device)
    installation(jobs, frozen, slot, installed)


def installer(case, jobs, frozen, ready, closed, measured, slots):
    """Updates must begin on the prepared APK and end on the same path seen by the closing inspection."""
    start, end = slots
    device = closed["device"]
    require(measured["device"] == device and measured["installed"] == closed["installed"],
            "Reported replacement differs from closing inspection")
    first = next((i for i, j in enumerate(jobs) if Path(j["argv"][0]).name == "vpn-control"), None)
    require(first is not None, "Missing installer client")
    before = jobs[:first]
    identity_start = next((i for i, j in enumerate(before) if j["argv"][3:] == ["emu", "avd", "name"]), None)
    require(identity_start is not None, "Missing installer guest identity")
    identity(before[identity_start:], device)
    installation(before, frozen, start, ready["installed"])
    _sequential(jobs[-11:])
    installation(jobs[-11:-6], frozen, end, closed["installed"])
    identity(jobs[-6:], device)
    for job in jobs:
        argv = job["argv"]
        if Path(argv[0]).name != "adb":
            continue
        args = argv[3:]
        if args[:1] in (["install"], ["uninstall"]):
            # Only these cases enroll the separately verified ordinary probe pair.
            require(case in {"I07", "I08"}, "Out-of-band package change during installer exercise")
        if args[:2] == ["shell", "-T"]:
            require(shlex.split(args[2])[:2] not in (["pm", "install"], ["pm", "uninstall"], ["pm", "clear"]),
                    "Unexpected PackageManager mutation")


def _proxy(folder, case, jobs, frozen, device):
    # Both installers and Find Best deny uncontrolled requests with the same
    # ephemeral Android proxy. Bind all five observed transitions to its DEX.
    count = 2 if case in {"I09", "I10", "I11", "I12"} else 1
    source = _source(frozen)
    compilers = [j for j in jobs if Path(j["argv"][0]).name in {"javac", "d8"}]
    pushes = [j for j in jobs if j["argv"][3:4] == ["push"] and j["argv"][-1].endswith("/classes.dex")]
    require(len(compilers) == 2*count and len(pushes) == count, "Missing proxy compiler or installation")
    seen = set()
    for i, push in enumerate(pushes):
        java, dex = compilers[2*i:2*i+2]
        output = Path(push["argv"][4])
        probe, remote = output.parent, push["argv"][-1]
        require(probe.parent.parent == folder and probe.name == "probe" and output.name == "classes.dex"
                and (probe.parent.name.startswith("https-") if case.startswith("I")
                     else probe.parent.name == "country-policy")
                and java["argv"][1:] == ["--release", "8", "-d", str(probe), source]
                and dex["argv"][1:] == ["--min-api", "29", "--output", str(probe), str(probe/"ProxyProbe.class")]
                and re.fullmatch(r"/data/local/tmp/vpn-control-proxy-[0-9a-f]{32}/classes\.dex", remote)
                and remote not in seen and push["argv"][3:] == ["push", str(output), remote],
                "Mismatched Android proxy probe")
        seen.add(remote)
        digest = stage.inspect_file(output)[0]
        commands = [j for j in jobs if remote in j["argv"][-1] and j["argv"][3:5] == ["shell", "-T"]
                    and j["argv"][-1].startswith(("sha256sum ", "env ", "rm "))]
        proof = [java, dex, push, *commands]
        require(len(commands) == 12 and all(j["argv"][1:3] == ["-s", device["serial"]] for j in proof[2:]),
                "Incomplete Android proxy probe")
        _sequential(proof)
        for j in proof:
            _checked(j)
        for j in commands[::2]:
            require(_shell(j, "sha256sum", remote).split() == [digest, remote], "Different proxy probe on guest")
        require(all(j["argv"][-1].startswith(f"env CLASSPATH={remote} app_process /system/bin ProxyProbe ")
                    for j in commands[1:-1:2]) and commands[-1]["argv"][-1] == "rm " + remote,
                "Missing proxy read or cleanup")


def _storage(folder, case, jobs, frozen, device):
    from scripts.android_parity_storage_fixture import CODES

    tooling = frozen["tooling"]
    directory = Path(tooling["family"]) / "storage"
    digest, body = stage.inspect_file(directory / "manifest.json", 1 << 20, retain=True)
    files = tooling["files"]["storage"]
    hashes = {k: files[k + ".apk"]["sha256"] for k in CODES}
    inputs = {k: frozen["inputs"]["scripts/android_parity_storage/" + k]["sha256"]
              for k in ("AndroidManifest.xml", "SettingsFixture.java")}
    require(digest == files["manifest.json"]["sha256"] and stage.decode(body) == dict(inputs=inputs, files=hashes),
            "Different Android storage manifest")
    seed = "legacy" if case == "D04" else "truncated"
    intent = stage._read(folder / "seed-intent.json")
    require(intent["name"] == seed and intent["fixture"] == hashes[seed], "Unexpected settings seed")
    expected = [[seed], ["-r", "target"]] + ([["-r", "witness"]] if case == "D05" else []) + [["target"]]
    installs = [(i, j) for i, j in enumerate(jobs) if j["argv"][3:4] == ["install"]]
    require(len(installs) == len(expected), "Unconfirmed settings fixture lifecycle")
    for (i, install), row in zip(installs, expected, strict=True):
        name = row[-1]
        path = artifact(frozen, name) if name == "target" else str(directory / (name + ".apk"))
        require(install["argv"][1:] == ["-s", device["serial"], "install", *row[:-1], path]
                and _checked(install).splitlines()[-1:] == ["Success"], "Unbound storage installation")
        if name == "target":
            continue
        pairs = [j for j in jobs if j["argv"][-1] == path and Path(j["argv"][0]).name in {"apksigner", "aapt"}]
        require(len(pairs) == (2 if name == "witness" else 4) and i+2 < len(jobs), "Missing settings APK inspection")
        _sequential([*pairs, install, *jobs[i+1:i+3]])
        for signing, metadata in zip(pairs[::2], pairs[1::2], strict=True):
            info = _checked(metadata)
            require(signing["argv"][1:] == ["verify", "--print-certs", path]
                    and metadata["argv"][1:] == ["dump", "badging", path]
                    and info.startswith(f"package: name='{PACKAGE}' versionCode='{CODES[name]}'")
                    and "application-debuggable" not in info and "uses-permission:" not in info,
                    "Wrong offline settings APK")
            _signer(signing, frozen["packages"]["target"]["signerSha256"])
        guest = _shell(jobs[i+1], "pm", "path", PACKAGE)
        location = guest.removeprefix("package:")
        require(re.fullmatch(r"package:/data/app/[A-Za-z0-9._~=/+-]+/base\.apk", guest) and ".." not in guest
                and _shell(jobs[i+2], "sha256sum", location).split() == [hashes[name], location],
                "Wrong settings APK on guest")


def fixtures(folder, case, jobs, frozen, device):
    if _uses_proxy(case):
        _proxy(folder, case, jobs, frozen, device)
    if case in {"D04", "D05"}:
        _storage(folder, case, jobs, frozen, device)
    if case == "I10":
        makers = [j for j in jobs if Path(j["argv"][0]).name in {"aapt2", "openssl"}
                  or Path(j["argv"][0]).name == "apksigner" and j["argv"][1] == "sign"]
        android = str(Path(frozen["tooling"]["sdk"]) / "platforms/android-35/android.jar")
        require([j["argv"][1] for j in makers] == ["link", "req", "pkcs8", "sign"]*2 and
                all(j["argv"][2:4] == ["-I", android] for j in makers[::4]), "Unbound negative package build")
        _sequential(makers)
        for job in makers:
            _checked(job)
