"""Bind one admitted, private emulator to one Android acceptance family and route."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import uuid

from . import android_acceptance_freeze as freeze
from . import linux_acceptance_stage as stage
from .linux_acceptance_stage import require
from .linux_acceptance_transport import journal
from scripts import android_parity_environment as environment
from scripts.android_parity import generation, raw_commands
from scripts.android_parity_inventory import APIS, ROUTES


GUESTS = Path(".rag_index/android-acceptance-guests")
LANES = {"C": "control", "D": "control", "P": "product", "R": "runtime", "I": "installer"}


def directory(repo, *, create=False):
    return freeze.store._directory(repo, GUESTS, create)


def role(key, *, auxiliary=False):
    return ("x-" if auxiliary else "a-") + freeze.identifier(key)


def paths(repo, frozen):
    return freeze.root(repo, frozen["build"]["correlationId"]), Path(frozen["tooling"]["image"]) / "bin/vpn-control"


def configure(repo, frozen, auxiliary=None):
    """Replace inherited device or fixture selections inside the single-use child."""
    base, cli = paths(repo, frozen)
    sdk = frozen["tooling"]["sdk"]
    for key in list(os.environ):
        if key.startswith(("VPN_CONTROL_PARITY_", "ANDROID_", "ADB_")):
            del os.environ[key]
    os.environ.update(ANDROID_HOME=sdk, ANDROID_SDK_ROOT=sdk, VPN_CONTROL_PARITY_PROBES=str(base / "probes"),
                      VPN_CONTROL_PARITY_STORAGE=str(base / "storage"), VPN_CONTROL_PARITY_SING_BOX=str(base / "sing-box"),
                      VPN_CONTROL_PARITY_STORAGE_MANIFEST=frozen["tooling"]["files"]["storage"]["manifest.json"]["sha256"],
                      VPN_CONTROL_PARITY_PROBE_MANIFEST=frozen["tooling"]["files"]["probes"]["probes.json"]["sha256"],
                      VPN_CONTROL_PARITY_SSH_TOOLS=json.dumps(frozen["tooling"]["sshTools"]))
    if auxiliary is not None:
        os.environ["VPN_CONTROL_PARITY_AUX"] = str(auxiliary)
    return cli, base / "apk"


def assign(repo, frozen, route, lane, api, key):
    """The local operator chooses an empty control/installer/product/runtime lane before starting a guest."""
    require(route in ROUTES and lane in LANES.values() and api in APIS, "Unexpected Android assignment")
    item = dict(schemaVersion=1, role=role(key), api=api, route=route, lane=lane,
                buildId=frozen["build"]["correlationId"], manifestSha256=frozen["artifacts"]["manifest"]["sha256"])
    journal(directory(repo, create=True) / (role(key) + ".json"), item)
    return item


def _probe_trace(memory, ready, rows, proof, frozen):
    """Require the complete, single-use probe pair between two matching guest observations."""
    from scripts.android_parity_runtime_probe import PACKAGES, SOURCE, parse_observation, frozen_inputs

    binding = ready["binding"]
    sdk = Path(binding["sdk"])
    adb = [str(sdk / "platform-tools/adb"), "-s", binding["serial"]]
    tools = sdk / "build-tools/35.0.0"
    digest, body = stage.inspect_file(memory / "probe-manifest.json", 1 << 20, retain=True)
    pair = stage.decode(body)
    packages = pair["packages"]
    sources = frozen_inputs(frozen) if frozen is not None else {
        k: stage.inspect_file(SOURCE / k)[0] for k in ("Probe.java", "Launcher.java", "AndroidManifest.xml")}
    require(pair["inputs"] == sources
            and packages.keys() == PACKAGES.keys() and len({p["signer"] for p in packages.values()}) == 1,
            "Missing ordinary application provenance")
    if frozen is not None:
        files = frozen["tooling"]["files"]["probes"]
        require(digest == files["probes.json"]["sha256"]
                and all(files[name + ".apk"]["sha256"] == info["sha256"]
                        and info["signer"] != frozen["packages"]["target"]["signerSha256"]
                        for name, info in packages.items()), "Probes differ from the frozen pair")
    expected = [dict(packages[name], role=name, phase=phase, uid=None if phase == "install" else proof[name]["uid"])
                for phases in (("install", "verified"), ("uninstall", "removed"))
                for name in PACKAGES for phase in phases]
    ledger = stage.inspect_file(memory / "probe-ownership.jsonl", 1 << 20, retain=True)[1]
    require([stage.decode(line) for line in ledger.splitlines()] == expected, "Probe owner or cleanup mismatch")
    stream = iter(rows)

    def read(expected):
        job = next(stream, None)
        require(job and not job["returncode"] and job["input"] is None
                and (expected is None or job["argv"] == expected), "Missing, failed or reordered memory proof")
        return job["argv"], job["stdout"].decode().strip()

    def shell(command):
        return read([*adb, "shell", "-T", command])[1]

    def guest_identity():
        require(read([*adb, "emu", "avd", "name"])[1].splitlines() == [binding["avd"], "OK"]
                and shell("cat /proc/sys/kernel/random/boot_id") == ready["bootId"] and shell("id -u") == "2000"
                and shell("getprop ro.build.version.sdk") == "29" and shell("getprop ro.product.cpu.abi") == "x86_64"
                and shell("getprop dalvik.vm.heapgrowthlimit") == "48m", "Unbound memory probe guest")

    def installed(name, package):
        location = shell("pm path " + package)
        path = location.removeprefix("package:")
        require(re.fullmatch(r"package:/data/app/[A-Za-z0-9_+~=./-]+/base\.apk", location) and ".." not in path
                and shell("sha256sum " + path).split() == [packages[name]["sha256"], path]
                and shell("pm list packages -U " + package) == f"package:{package} uid:{proof[name]['uid']}",
                "Installed memory probe bytes or UID changed")
        return path

    guest_identity()
    apks, locations = {}, {}
    for name, package in PACKAGES.items():
        argv, signing = read(None)
        apks[name] = argv[-1]
        path = Path(apks[name])
        require(path.is_absolute() and path.name == name + ".apk" and packages[name]["package"] == package
                and (frozen is None or path == Path(frozen["tooling"]["family"]) / "probes" / (name + ".apk"))
                and argv == [str(tools / "apksigner"), "verify", "--print-certs", str(path)]
                and re.findall(r"certificate SHA-256 digest: ([0-9a-f]{64})", signing) == [packages[name]["signer"]],
                "Memory probe signature not verified")
        _, info = read([str(tools / "aapt"), "dump", "badging", str(path)])
        require(f"package: name='{package}'" in info and "application-debuggable" not in info
                and set(re.findall(r"uses-permission: name='([^']+)'", info)) ==
                {"android.permission.INTERNET", "android.permission.ACCESS_NETWORK_STATE"}
                and not shell("pm list packages " + package), "Unexpected ordinary application")
    for name, package in PACKAGES.items():
        require(read([*adb, "install", "--no-streaming", apks[name]])[1].splitlines()[-1:] == ["Success"],
                "Missing probe installation")
        locations[name] = installed(name, package)
    seen = set()
    for name, package in PACKAGES.items():
        shell(f"am start -n {package}/org.vpncontrol.parity.Launcher")
        while True:
            argv, output = read(None)
            match = re.fullmatch(r"am broadcast --include-stopped-packages -n " + re.escape(package) +
                                 r"/org\.vpncontrol\.parity\.Probe --es check network --es nonce "
                                 r"([0-9a-f]{32}) --ei port 0", argv[-1])
            require(match and argv[:-1] == [*adb, "shell", "-T"] and match[1] not in seen,
                    "Unrelated or repeated memory observation")
            seen.add(match[1])
            try:
                observed = parse_observation(output, name, proof[name]["uid"], match[1], "network")
            except AssertionError as error:
                if str(error).endswith(("MissingActiveNetwork", "MissingCapabilities", "MissingLinkProperties")):
                    continue
                raise ValueError("Invalid ordinary memory observation") from error
            require(observed == proof[name], "Different ordinary memory observation")
            break
    for name, package in PACKAGES.items():
        require(installed(name, package) == locations[name]
                and read([*adb, "uninstall", package])[1] == "Success" and not shell("pm list packages " + package),
                "Missing independent probe cleanup")
    require(not shell("pm list packages org.vpncontrol.parity.") and not shell("pm list packages com.kardinal.vpncontrol"),
            "Unexpected package after memory probe cleanup")
    guest_identity()
    require(next(stream, None) is None, "Unexpected command after memory proof")


def _heap(path, prepared, ready, *, frozen=None):
    """The Q property, a new zygote and two independent ordinary applications must agree."""
    identity = prepared["identity"]
    if identity["api"] != 29:
        return {}
    from scripts.android_parity_runtime_probe import PACKAGES
    memory = path / "memory-proof"
    zygote = stage._read(path / "heap-observed.json")
    require(all(isinstance(pid, str) and pid.isdecimal() and int(pid) > 1
                for pid in (zygote["previousZygote"], zygote["zygote"]))
            and zygote["previousZygote"] != zygote["zygote"] and zygote["uid"] == 2000
            and zygote["boot"] == ready["bootId"] and zygote["growth"] == zygote["maximum"] == "48m",
            "Q heap limit was not applied before launching ordinary applications")
    require(stage._read(path / "heap-intent.json") ==
            dict(boot=ready["bootId"], previousZygote=zygote["previousZygote"]), "Missing original zygote")
    observed = stage._read(memory / "deployment.json")
    require(observed["lease"] == ready and observed["server"] == prepared["daemon"]
            and observed["cliSha256"] == prepared["cliSha256"] and identity["heapGrowthLimit"].lower() == "48m",
            "Unrelated Android memory proof")
    if frozen is not None:
        require(observed["adbSha256"] == frozen["tooling"]["sdkFiles"]["platform-tools/adb"],
                "Different ADB executable for constrained guest")
    rows = list(raw_commands(memory))
    proof = {}
    for name in PACKAGES:
        value = stage._read(memory / (name + ".json"))
        require(value["memoryClassMiB"] == 48 and value["maxMemoryBytes"] == 48 << 20
                and value["vpn"] is False, "Wrong probe or unconstrained heap")
        proof[name] = value
    require(proof["included"]["uid"] != proof["excluded"]["uid"], "Memory observations must be independent")
    _probe_trace(memory, ready, rows, proof, frozen)
    return dict(zygote=zygote, observations=proof, commands=[freeze.fingerprint(
        [row["argv"], row["returncode"], freeze.sha256(row["stdout"]).hexdigest()]) for row in rows])


def _environment(binding, opening):
    """A matching SDK field cannot authorize a child with different Android overrides."""
    sdk = binding["sdk"]
    home = Path.home() / (".vc-" + binding["deployment"][:12])
    avd = home / "avd"
    require(binding["home"] == str(home) and binding["environment"] == dict(
        ANDROID_HOME=sdk, ANDROID_SDK_ROOT=sdk, ANDROID_AVD_HOME=str(avd), ANDROID_USER_HOME=str(home / ".android"),
        ANDROID_EMULATOR_HOME=str(home / "emu"), HOME=str(home), TMPDIR=str(home / "tmp"),
        ANDROID_SERIAL=binding["serial"], ANDROID_ADB_SERVER_PORT=str(binding["server"]),
        ADB_LOCAL_TRANSPORT_MAX_PORT=str(binding["port"] + 1), ADB_SERVER_SOCKET=f"tcp:127.0.0.1:{binding['server']}"),
        "Unexpected Android child environment")
    require(opening["name"] == binding["avd"] and opening["path"] == str(avd / (binding["avd"] + ".avd")) and
            opening["api"] == str(binding["api"]) and opening["abi"] == "x86_64", "Unrelated Android opening")


def _actors(path, ready, daemon):
    """Retain both original generations for offline proof after the processes have exited."""
    actor = ready["actor"]
    for process in (actor, daemon):
        require(process.keys() == {"pid", "uid", "start", "exe", "bootId"} and
                type(process["pid"]) is int and process["pid"] > 1 and
                type(process["start"]) is int and process["start"] > 0 and
                type(process["uid"]) is int and process["uid"] == os.getuid() and
                Path(process["exe"]).is_absolute(), "Missing Android process generation")
    require(actor == stage._read(path / "actor.json") and actor["pid"] != daemon["pid"] and
            actor["bootId"] == freeze.identifier(daemon["bootId"]), "Inconsistent Android actor")
    binding = ready["binding"]
    sdk = Path(binding["sdk"])
    emulator, adb = sdk / "emulator/emulator", sdk / "platform-tools/adb"
    require(actor["exe"] == str(sdk / "emulator/qemu/linux-x86_64/qemu-system-x86_64-headless")
            and daemon["exe"] == str(adb)
            and stage._read(path / "spawn.json") in (actor, dict(actor, exe=str(emulator))),
            "Unexpected Android emulator or daemon executable")
    if binding["secondaryOf"] is None:
        require(stage._read(path / "adb-intent.json")["argv"] == environment.daemon_argv(adb, binding),
                "ADB launch does not match the reserved server")
    image = f"system-images;android-{binding['api']};google_apis;x86_64"
    create = [str(sdk / "cmdline-tools/latest/bin/avdmanager"), "create", "avd", "-n", binding["avd"],
              "-k", image, "-d", "pixel_6"]
    launch = stage._read(path / "launch.json")
    digest, body = stage.inspect_file(path / "created.ini", 1 << 20, retain=True)
    require(stage._read(path / "create-intent.json") == dict(argv=create)
            and launch["argv"] == environment.emulator_argv(emulator, binding)
            and launch["deployment"] == binding["deployment"] and launch["configSha256"] == digest,
            "Unrelated Android creation or launch")
    # The writable AVD may already be retired. Read only the preserved pre-boot copy.
    fields = {"image.sysdir.1": image.replace(";", "/") + "/", "abi.type": "x86_64", "tag.id": "google_apis",
              "hw.ramSize": str(environment.MEMORY_MIB), "hw.cpu.ncore": "2"}
    pairs = [line.split("=", 1) for line in body.decode().splitlines() if "=" in line]
    require(all([v.strip() for k, v in pairs if k.strip() == key] == [value] for key, value in fields.items())
            and not any(k.strip().startswith("image.sysdir.") and k.strip() != "image.sysdir.1" for k, _ in pairs),
            "Android image, ABI or resource settings changed")


def identity(repo, frozen, intent, *, auxiliary=False, live=False):
    key = intent["roleId"]
    root = directory(repo)
    path = environment.role_path(root, role(key, auxiliary=auxiliary))
    environment._private(path, directory=True)
    assignment = stage._read(root / (role(key) + ".json"))
    primary = role(key)
    require(intent["buildId"] == frozen["build"]["correlationId"] and
            assignment == dict(schemaVersion=1, role=primary, api=intent["api"], route=intent["route"],
                               lane=LANES[intent["caseId"][0]], buildId=intent["buildId"],
                               manifestSha256=frozen["artifacts"]["manifest"]["sha256"]),
            "Unrelated Android assignment")
    prepared = stage._read(path / "prepared.json")
    ready = stage._read(path / "ready.json")
    opening = stage._read(path / "opening.json")
    binding = stage._read(path / "binding.json")
    environment._ports(binding)
    require(binding == ready["binding"] and binding["root"] == str(path)
            and binding["secondaryOf"] == (primary if auxiliary else None)
            and binding["sdk"] == frozen["tooling"]["sdk"]
            and binding["api"] == intent["api"] and binding["operator"] == primary
            and binding["avd"] == f"vc{binding['api']}_" + uuid.UUID(freeze.identifier(binding["deployment"])).hex[:14]
            and (auxiliary or binding["deployment"] == intent["deploymentId"]), "Unexpected Android guest")
    _environment(binding, opening)
    _actors(path, ready, prepared["daemon"])
    transports = [binding["serial"]]
    if auxiliary:
        parent = stage._read(root / primary / "binding.json")
        require(parent["deployment"] == intent["deploymentId"] and
                all(parent[k] != binding[k] for k in ("deployment", "home", "avd", "serial")),
                "The auxiliary Android guest must be independent")
        transports.append(parent["serial"])
    entries = opening["devices"]
    require(entries and entries[0] == "List of devices attached" and
            sorted(line.split() for line in entries[1:]) == sorted([[serial, "device"] for serial in transports]),
            "Unexpected transports at Android admission")
    launcher = frozen["tooling"]["files"]["launcher"]["bin/vpn-control"]["sha256"]
    device = prepared["identity"]
    require(device == dict(bootId=ready["bootId"], uid="2000", api=binding["api"], abi="x86_64",
                           heapGrowthLimit=device["heapGrowthLimit"], avd=binding["avd"], serial=binding["serial"])
            and device["bootId"] == freeze.identifier(opening["boot"]) and opening["uid"] == "2000"
            and opening["mode"] == "Enforcing" and not opening["package"]
            and prepared["readySha256"] == stage.inspect_file(path / "ready.json")[0]
            and prepared["daemon"] == stage._read(path / "adb-actor.json")
            and prepared["cliSha256"] == launcher and prepared["artifacts"] ==
            {name + ".apk": app["sha256"] for name, app in frozen["packages"].items()}, "Unbound Android deployment")
    if live:
        for marker in ("launch-failed", "exit", "retire-intent", "released", "terminal"):
            require(not os.path.lexists(path / (marker + ".json")), "Android guest is closed")
        require(environment._files(path)[0] == binding, "Android guest reservation markers changed")
        environment._reservation(path, binding)
        environment._leases(binding)
        require(generation(ready["actor"]["pid"]) == ready["actor"]
                and generation(prepared["daemon"]["pid"]) == prepared["daemon"], "Emulator or daemon replaced")
        environment.verify_daemon(prepared["daemon"], binding)
    return dict(assignment=assignment, lease=ready, prepared=prepared, heap=_heap(path, prepared, ready, frozen=frozen))


def deployment(repo, frozen, intent, *, live=False):
    main = identity(repo, frozen, intent, live=live)
    result = dict(main=main)
    if intent["caseId"] == "C02":
        second = identity(repo, frozen, intent, auxiliary=True, live=live)
        first, other = main["lease"], second["lease"]
        require(main["prepared"]["daemon"] == second["prepared"]["daemon"]
                and first["binding"]["server"] == other["binding"]["server"]
                and first["binding"]["serial"] != other["binding"]["serial"]
                and first["bootId"] != other["bootId"] and first["actor"] != other["actor"],
                "The public selector requires two independent transports")
        result["auxiliary"] = second
    return result


def environment_command(repo, frozen, action, name, *, api, port=None, server=None):
    """Resolve an assigned guest's operator and executable paths from one frozen campaign."""
    prefix, _, key = name.partition("-")
    freeze.identifier(key)
    require(prefix in {"a", "x", "instrument"} and api in APIS and action in {"launch", "retire"},
            "Unknown Android guest role, API or action")
    root = directory(repo, create=action == "launch")
    operator = name if prefix == "instrument" else role(key)
    if prefix != "instrument":
        selection = stage._read(root / (operator + ".json"))
        require(selection["buildId"] == frozen["build"]["correlationId"]
                and selection["manifestSha256"] == frozen["artifacts"]["manifest"]["sha256"]
                and selection["api"] == api and selection["role"] == operator
                and (prefix != "x" or selection["lane"] == "control"), "Unrelated Android guest reservation")
    args = [action, "--root", str(root)]
    if action == "launch":
        require(type(port) is int and type(server) is int, "Missing port assignment")
        environment._ports(dict(api=api, port=port, server=server, serial=f"emulator-{port}"))
        args.extend(["--api", str(api), "--port", str(port), "--server", str(server),
                     "--sdk", frozen["tooling"]["sdk"], "--operator", operator])
        if prefix == "x":
            args.extend(["--secondary-of", operator])
    else:
        require(port is None and server is None, "Retirement uses the original reservation")
        path = environment.role_path(root, name)
        binding = stage._read(path / "binding.json")
        require(binding["operator"] == operator and binding["api"] == api, "Wrong retirement identity")
        if prefix == "instrument":
            require(stage._read(path / "terminal.json")["buildId"] == frozen["build"]["correlationId"],
                    "Unrelated instrumentation run")
    cli, apk = configure(repo, frozen)
    return args + ["--cli", str(cli), "--artifacts", str(apk), name]


def main():
    import argparse
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=("launch", "retire"))
    parser.add_argument("--build-id", required=True)
    parser.add_argument("--role", required=True)
    parser.add_argument("--api", type=int, choices=APIS, required=True)
    parser.add_argument("--port", type=int)
    parser.add_argument("--server", type=int)
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[1]
    frozen = freeze.load(repo, args.build_id, published=args.action == "launch")
    environment.main(environment_command(repo, frozen, args.action, args.role, api=args.api,
                                         port=args.port, server=args.server))


if __name__ == "__main__":
    main()
