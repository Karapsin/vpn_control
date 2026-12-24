"""Execute one closed Android procedure and independently reopen its raw observations."""
from __future__ import annotations

from hashlib import sha256
import importlib
import os
from pathlib import Path
import shlex
import stat
import time

from . import android_acceptance_freeze as freeze
from . import android_acceptance_guest as guest
from . import android_acceptance_observations as observations
from . import linux_acceptance_stage as stage
from .linux_acceptance_stage import require
from .linux_acceptance_transport import journal
from scripts.android_parity import Device, PACKAGE, raw_commands
from scripts.android_parity_inventory import CASES, GROUPS
from scripts.android_parity_installer import DEPLOYMENTS, idle_guest, provision
from scripts.android_parity_reset import reset


def driver(case):
    require(case in CASES, "Unknown Android procedure")
    module = importlib.import_module("scripts.android_parity_" + GROUPS[case[0]])
    require(case in module.CASES and callable(module.validate) and callable(module.run), "Incomplete Android driver")
    return module


def packages(case):
    return DEPLOYMENTS.get(case, ("target", "target"))


def _check_installed(value, expected):
    require(value == dict(expected, path=value["path"], installedSha256=expected["sha256"])
            and value["path"].startswith("/data/app/") and value["path"].endswith("/base.apk"),
            "Android installation differs from the frozen build")


def first_install(device):
    idle_guest(device)
    require(not device.shell("pm", "list", "packages", PACKAGE), "Unexpected prior installation")
    journal(device.root / "install-intent.json", dict(package=PACKAGE, deployment=device.verify_identity()))
    result = device.adb_run("install", str(device.apk))
    require(result.stdout.strip().endswith(b"Success"), "Unknown initial installation")
    return device.verify_apk(device.apk)


def _prepare(device, case, previous):
    if case in DEPLOYMENTS:
        return provision(case, device, previous=previous)
    if previous is None:
        return first_install(device)
    reset(device, previous=previous)
    return device.verify_apk(device.apk)


def execute(repo, folder, frozen, intent, deployment, previous):
    """First installation, checked reset or installer provisioning. No failure path retries any command."""
    case = intent["caseId"]
    api = intent["api"]
    main = deployment["main"]
    original = main["prepared"]["identity"]
    primary = Path(main["lease"]["binding"]["root"])
    auxiliary = Path(deployment["auxiliary"]["lease"]["binding"]["root"]) if "auxiliary" in deployment else None
    cli, artifacts = guest.configure(repo, frozen, auxiliary)
    observations.configure(case, frozen)
    require(guest.deployment(repo, frozen, intent, live=True) == deployment, "Guest changed before execution")
    if previous is None:
        journal(primary / "product-install-intent.json", dict(deployment=intent["deploymentId"], package=PACKAGE))
    prepare = Device.open(primary, folder / "prepare", cli, artifacts)
    require(prepare.verify_identity() == original, "Different guest before admission")
    before = _prepare(prepare, case, previous)
    start, end = packages(case)
    _check_installed(before, frozen["packages"][start])
    journal(folder / "ready.json", dict(installed=before, previous=freeze.fingerprint(previous) if previous else None))
    evidence = folder / "observations"
    d = Device.open(primary, evidence, cli, artifacts)
    started = time.time_ns()
    # Control, document and product validators open the observations directory
    # independently of preparation. Runtime and installer drivers pin their own transitions.
    observe_package = case[0] in "CDP"
    if observe_package:
        require(d.verify_identity() == original and d.verify_apk(d.apk) == before, "Unbound opening observation")
    result = driver(case).run(case, d)
    if observe_package:
        require(d.verify_identity() == original, "Guest changed during procedure")
        _check_installed(d.verify_apk(d.apk), frozen["packages"][end])
    ended = time.time_ns()
    journal(folder / "measured.json", dict(case=case, api=api, measurements=result, startedNs=started, endedNs=ended))
    after = Device.open(primary, folder / "after", cli, artifacts)
    require(after.verify_identity() == original, "Unexpected device after execution")
    final = after.verify_apk(artifacts / (end + ".apk"))
    _check_installed(final, frozen["packages"][end])
    require(guest.deployment(repo, frozen, intent, live=True) == deployment, "Guest changed during execution")
    journal(folder / "closed.json", dict(installed=final, device=original, endedNs=time.time_ns()))
    return result


def streams(root):
    """Bind the command trace, raw images, peer logs and any auxiliary witness to a single immutable receipt."""
    files = {}
    for path in root.rglob("*"):
        info = path.lstat()
        require(info.st_uid == os.getuid() and not path.is_symlink(), "Aliased Android evidence")
        if stat.S_ISDIR(info.st_mode):
            continue
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "Indirect evidence file")
        with path.open("rb") as stream:
            require(stage.generation(os.fstat(stream.fileno())) == stage.generation(info), "Evidence was replaced")
            content = sha256()
            for part in iter(lambda: stream.read(1 << 20), b""):
                content.update(part)
            require(stage.generation(info) == stage.generation(os.fstat(stream.fileno()))
                    == stage.generation(path.lstat()), "Evidence changed during collection")
        files[path.relative_to(root).as_posix()] = content.hexdigest()
    require(files, "No preserved Android evidence")
    return dict(files=len(files), sha256=freeze.fingerprint(files))


def _proof(folder, frozen, main, jobs, earliest, latest):
    proof = stage._read(folder / "deployment.json")
    prepared = main["prepared"]
    files = frozen["tooling"]
    require(proof == dict(lease=main["lease"], server=prepared["daemon"], cliSha256=prepared["cliSha256"],
                          adbSha256=files["sdkFiles"]["platform-tools/adb"],
                          toolSha256=frozen["inputs"]["scripts/android_parity.py"]["sha256"]),
            "Changed child deployment")
    cli = str(Path(files["image"]) / "bin/vpn-control")
    adb = str(Path(files["sdk"]) / "platform-tools/adb")
    tools = Path(files["sdk"]) / "build-tools/35.0.0"
    public = shell = count = 0
    for command in jobs:
        require(earliest <= command["startedNs"] <= command["endedNs"] <= latest,
                "Observation occurred outside the assigned phase")
        exe = command["argv"][0]
        binary = Path(exe).name
        if binary == "vpn-control":
            require(exe == cli, "Non-frozen client")
            public += 1
        elif binary == "adb":
            require(exe == adb, "Non-frozen ADB transport")
            shell += 1
        elif binary in {"aapt", "apksigner", "aapt2", "d8"}:
            require(exe == str(tools / binary), "Non-frozen Android SDK tool")
        elif binary in {"javac", "openssl"}:
            require(exe == files["fixtureTools"][binary]["path"], "Non-frozen fixture tool")
        count += 1
    require(shell and count, "Missing native observations")
    return dict(**streams(folder), commands=count, public=public, adb=shell)


def _admission(jobs, api, count):
    """Reopen each OS idle inspection independently of the intent written by the live driver."""
    from scripts.android_parity_installer_session import session_ids, session_inventory
    from scripts.android_parity_reset import os_idle

    active = [text for job in jobs if (text := session_inventory(job)) is not None]
    links = _shell(jobs, "ip", "link")
    services = _shell(jobs, "dumpsys", "activity", "services", PACKAGE)
    require(len(active) == len(links) == len(services) == count
            and _shell(jobs, "am", "get-current-user") == ["0"] * count
            and _shell(jobs, "pm", "list", "packages", "org.vpncontrol.parity.") == [""] * count
            and all(not session_ids(text, api) for text in active), "Missing or unsafe preparation inventory")
    for pair in zip(links, services):
        os_idle(*pair)


def _shell(jobs, *args):
    command = ["shell", "-T", shlex.join(args)]
    return [job["stdout"].decode().strip() for job in jobs if job["argv"][3:] == command]


def _installed_bytes(jobs, installed):
    path = installed["path"]
    paths = _shell(jobs, "pm", "path", PACKAGE)
    hashes = _shell(jobs, "sha256sum", path)
    require(paths and len(paths) == len(hashes) and set(paths) == {"package:" + path}
            and all(text.split() == [installed["sha256"], path] for text in hashes),
            "Installed package bytes or location changed")


def _owner(jobs, *, pristine=False, marker=False):
    from scripts.android_parity_installer_session import validated_receipt
    from scripts.android_parity_reset import _idle

    lines = [(tuple(j["argv"][5:]), stage.decode(j["stdout"])) for j in jobs
             if Path(j["argv"][0]).name == "vpn-control"]
    calls = {}
    for args, reply in lines:
        calls.setdefault(args, []).append(reply)
    statuses = calls.get(("status",), [])
    histories = calls.get(("operations", "list"), [])
    updates = calls.get(("updates", "status"), [])
    require(len(statuses) == 2 and len(histories) == (1 if pristine else 2) and len(updates) == 1
            and len(lines) == 3 + len(histories) + int(marker), "Missing or repeated preparation reads")
    update = updates[0]
    first = _idle(statuses[0], histories[0], update)
    require(_idle(statuses[-1], histories[-1], update) == first, "Original application owner did not settle")
    receipt = validated_receipt(update["data"])
    if pristine:
        require(first["configurationRevision"] == 0 and not first["operations"] and receipt is None
                and update["data"]["phase"] == "idle" and update["data"]["checked"] is False,
                "Installer opened on a previously used owner")
    if marker:
        args, reply = lines[-1]
        require(args == ("settings", "show") and reply["controllerId"] == first["controllerId"]
                and reply["configurationRevision"] == first["configurationRevision"]
                and reply["data"]["validation.retry-count"] == 3, "Missing previous installer setting")
    return dict(first, receipt=receipt)


def _actions(jobs, device):
    """Require the exact serial and an acknowledged outcome for every destructive submission."""
    actions, requests = [], set()
    shell = boot = False
    for index, job in enumerate(jobs):
        argv = job["argv"]
        tool = Path(argv[0]).name
        tail = argv[3:]
        pid = tail == ["shell", "-T", "pidof " + PACKAGE]
        require(job["input"] is None and (job["returncode"] == 0 or
                (pid and job["returncode"] == 1 and not job["stdout"] and not job["stderr"])),
                "Unexpected preparation input or failed command")
        if tool == "vpn-control":
            reply = stage.decode(job["stdout"])
            require(shell and boot and argv[1:5] == ["--android", "--serial", device["serial"], "--json"]
                    and not job["stderr"]
                    and reply["schemaVersion"] == 1 and reply["ok"] is True and reply["final"] is True
                    and reply["code"] == "OK" and reply["controllerId"] and type(reply["configurationRevision"]) is int
                    and reply["requestId"] and reply["requestId"] not in requests, "Unverified preparation read")
            requests.add(reply["requestId"])
            continue
        if tool in ("aapt", "apksigner"):
            continue
        require(tool == "adb" and argv[1:3] == ["-s", device["serial"]] and tail
                and tail[0] not in ("root", "unroot"), "Unexpected preparation device")
        if tail == ["shell", "-T", "id -u"]:
            require(job["stdout"].strip() == b"2000", "Unexpected preparation shell")
            shell = True
        elif tail == ["shell", "-T", "cat /proc/sys/kernel/random/boot_id"]:
            require(job["stdout"].decode().strip() == device["bootId"], "Preparation crossed a guest reboot")
            boot = True
        if tail[0] in ("install", "uninstall"):
            action = tail[0]
        elif tail[:2] == ["shell", "-T"] and shlex.split(tail[2])[:2] == ["pm", "clear"]:
            action = "clear"
        else:
            continue
        body = job["stdout"].strip().splitlines()
        require(shell and boot and body and body[-1] == b"Success"
                and (action == "install" or len(body) == 1)
                and all(entry["endedNs"] <= job["startedNs"] for entry in jobs[:index])
                and all(entry["startedNs"] >= job["endedNs"] for entry in jobs[index + 1:]),
                "Unacknowledged or overlapping preparation")
        actions.append((index, action))
    return actions


def _preparation(directory, case, previous, installed, jobs, frozen, identity):
    """Re-derive one reset or installation from raw observations and the preceding measurements."""
    from scripts.android_parity_installer_session import session_ids, session_inventory

    installer = case in DEPLOYMENTS
    prior = previous is not None
    clear = prior and not installer
    expected = {k: v for k, v in installed.items() if k not in {"installedSha256", "path"}}
    if clear:
        saved = stage._read(directory / "before-reset.json", freeze.LIMIT)
        require(freeze.fingerprint(saved) == freeze.fingerprint(previous), "Reset used another case's result")
        intent = stage._read(directory / "reset-intent.json")
        device = intent["before"]["deployment"]
    else:
        intent = stage._read(directory / "install-intent.json")
        device = intent["device"] if installer else intent["deployment"]
        require((intent["case"] == case and intent["source"] == expected) if installer
                else intent["package"] == PACKAGE, "Unexpected installation intent")
    lease = stage._read(directory / "deployment.json")["lease"]
    require(device == identity and lease["bootId"] == device["bootId"] and device["uid"] == "2000"
            and all(lease["binding"][k] == device[k] for k in ("serial", "avd", "api")), "Preparation guest changed")
    observations.identity(jobs, device)
    start = packages(case)[0]
    assigned = observations.signed_products(jobs, frozen)
    if installer:
        require(assigned[:3] == ["prior", "base", "target"], "Missing installer family preflight")
    actions = _actions(jobs, device)
    required = ["clear"] if clear else (["uninstall", "install"] if prior else ["install"])
    require([action for _, action in actions] == required, "Missing or repeated install, uninstall or reset")
    first, final = actions[0][0], actions[-1][0]
    before, after = jobs[:first], jobs[final + 1:]
    # Fresh installation has no pre-existing owner. Between uninstall and
    # install the package must be absent, so no CLI command can be valid.
    unused = ([] if prior else before) + jobs[first + 1:final] + ([] if installer or clear else after)
    require(all(Path(j["argv"][0]).name != "vpn-control" for j in unused), "Unexpected preparation client")
    _admission(before, device["api"], 1 + int(prior and installer))
    _installed_bytes(after, installed)
    observations.installation(after, frozen, start, installed)
    if prior:
        observed = _owner(before, marker=installer)
        original = installed
        if installer:
            require(previous["stage"] == "complete" and previous["case"] in DEPLOYMENTS
                    and previous["device"] == device and previous["controller"] == observed["controllerId"]
                    and previous["terminal"] == observed["receipt"], "Installer predecessor changed")
            original = previous["installed"]
            intent = stage._read(directory / "uninstall-intent.json")
            require(intent["case"] == case and jobs[first]["argv"][3:] == ["uninstall", PACKAGE],
                    "Unbound uninstall")
        require(dict(observed, installed=original, deployment=device) == intent["before"],
                "Preparation did not match the previous observation")
        _installed_bytes(before, original)
        prior_slot = packages(previous["case"])[1] if installer else start
        _check_installed(original, frozen["packages"][prior_slot])
        observations.installation(before, frozen, prior_slot, original)
    if clear:
        command = ["pm", "clear", "--user", "0", PACKAGE]
        result = stage._read(directory / "reset-complete.json")
        source = [j for j in after if Path(j["argv"][0]).name == "vpn-control"]
        require(intent["command"] == command and jobs[first]["argv"][3:] == ["shell", "-T", shlex.join(command)]
                and len(source) == 1 and source[0]["argv"][5:] == ["source", "show"]
                and after[0]["argv"][3:] == ["shell", "-T", "pidof " + PACKAGE]
                and any(j["argv"][3:] == ["shell", "-T", "pidof " + PACKAGE] and j["returncode"] == 1
                        and j["endedNs"] <= source[0]["startedNs"] for j in after),
                "Missing process exit or source verification")
        fresh = stage.decode(source[0]["stdout"])
        require(fresh["configurationRevision"] == 0 and fresh["data"] == {"mode": "subscription", "subscriptionId": ""}
                and fresh["controllerId"] != observed["controllerId"] and result == dict(before=observed["controllerId"],
                    controllerId=fresh["controllerId"], configurationRevision=0), "Missing reset epoch transition")
    else:
        tail = jobs[final]["argv"][3:]
        empty = jobs[first + 1:final] if prior else before
        require(tail == ["install", observations.artifact(frozen, start)]
                and _shell(empty, "pm", "list", "packages", PACKAGE) == [""], "Unverified clean installation")
        if installer:
            current = _owner(after, pristine=True)
            inventories = [text for j in after if (text := session_inventory(j)) is not None]
            require(len(inventories) == 1 and not session_ids(inventories[0], device["api"])
                    and stage._read(directory / "installed.json") == installed
                    and (not prior or current["controllerId"] != observed["controllerId"]), "Unsettled installation")


def review(folder, frozen, intent, deployment, previous):
    """Offline phase. Re-execute the scenario-specific validator over original child streams."""
    case = intent["caseId"]
    main = deployment["main"]
    execution = stage._read(folder / "executing.json")
    worker = stage._read(folder / "worker.json")
    require(worker.keys() == {"pid", "ticks", "hostBootId"}
            and all(type(worker[k]) is int and worker[k] > 0 for k in ("pid", "ticks"))
            and worker["hostBootId"] == main["lease"]["actor"]["bootId"]
            and execution["correlationId"] == intent["correlationId"]
            and execution["workerSha256"] == freeze.fingerprint(worker)
            and type(execution["startedNs"]) is int and execution["startedNs"] > 0,
            "Unbound Android worker or operation")
    previous_digest = freeze.fingerprint(previous) if previous is not None else None
    ready = stage._read(folder / "ready.json")
    closed = stage._read(folder / "closed.json")
    data = stage._read(folder / "measured.json", freeze.LIMIT)
    start, end = packages(case)
    _check_installed(ready["installed"], frozen["packages"][start])
    _check_installed(closed["installed"], frozen["packages"][end])
    require(data["case"] == case and data["api"] == intent["api"] and ready["previous"] == previous_digest
            and closed["device"] == main["prepared"]["identity"]
            and 0 < data["startedNs"] < data["endedNs"] <= closed["endedNs"], "Case or deployment mismatch")
    device = main["prepared"]["identity"]
    require(device["api"] == data["api"], "Unrelated Android API")
    parts = {}
    for key, earliest, latest in (("prepare", execution["startedNs"], data["startedNs"]),
                                  ("observations", data["startedNs"], data["endedNs"]),
                                  ("after", data["endedNs"], closed["endedNs"])):
        directory = folder / key
        jobs = list(raw_commands(directory))
        parts[key] = _proof(directory, frozen, main, jobs, earliest, latest)
        if key == "prepare":
            _preparation(directory, case, previous, ready["installed"], jobs, frozen, device)
        elif key == "observations":
            slots = observations.signed_products(jobs, frozen)
            require(slots and slots[-1] == end and
                    (case not in DEPLOYMENTS or slots[:3] == ["prior", "base", "target"]),
                    "Unbound Android product inspection")
            if case in DEPLOYMENTS:
                observations.installer(case, jobs, frozen, ready, closed, data["measurements"], (start, end))
            observations.fixtures(directory, case, jobs, frozen, device)
        else:
            observations.closing(jobs, frozen, device, end, closed["installed"])
    require(parts["observations"]["public"], "Missing public client")
    context = {"frozen": frozen} if case[0] == "R" or case in {"C01", "D06", "I07", "I08"} else {}
    driver(case).validate(case, data["measurements"], api=data["api"], artifacts=frozen["packages"],
                          evidence=folder / "observations", **context)
    return dict(caseId=case, api=data["api"], startedNs=data["startedNs"], endedNs=data["endedNs"],
                executionSha256=freeze.fingerprint(execution),
                identitySha256=freeze.fingerprint(main["prepared"]["identity"]),
                measurementsSha256=freeze.fingerprint(data["measurements"]), raw=parts,
                applicationSha256=freeze.fingerprint(dict(ready=ready, closed=closed)))
