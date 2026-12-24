"""Exercise admission and original worker errors without launching an emulator or an install."""
import base64
from contextlib import redirect_stderr
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

from agent_tools import android_acceptance_guest as guest
from agent_tools import android_acceptance_sweep as sweep
from scripts.android_parity_runtime_probe import PACKAGES, SOURCE


def key():
    return str(uuid.uuid4())


def save(path, value):
    path.write_text(json.dumps(value))
    path.chmod(0o600)


def update(file, **fields):
    save(file, {**guest.stage._read(file), **fields})


class GuestFixture:
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.repo = Path(directory.name)
        self.enterContext(patch.object(Path, "home", return_value=self.repo))
        self.enterContext(patch.object(guest.environment, "REPO", self.repo))
        self.sdk = str(self.repo / "sdk")
        self.role, self.build, self.deployment, self.host = (key() for _ in range(4))
        self.primary = guest.role(self.role)
        self.frozen = dict(
            build=dict(correlationId=self.build, sourceSha="a" * 40),
            packages={slot: {"sha256": value * 64} for slot, value in zip(("prior", "base", "target"), "bcd")},
            artifacts={"manifest": {"sha256": "e" * 64}},
            tooling=dict(sdk=self.sdk, image=str(self.repo / "image"),
                         files={"launcher": {"bin/vpn-control": {"sha256": "f" * 64}}}))
        self.intent = dict(schemaVersion=1, buildId=self.build, api=35, route="direct", caseId="C02",
                           roleId=self.role, deploymentId=self.deployment, correlationId=key())
        self.daemon = self.actor(810, self.sdk + "/platform-tools/adb")

    def actor(self, pid, binary):
        return dict(pid=pid, start=pid + 100, exe=binary, uid=os.getuid(), bootId=self.host)

    def create(self, *, secondary=False):
        api = self.intent["api"]
        if not secondary:
            guest.assign(self.repo, self.frozen, "direct", "control", api, self.role)
        root = guest.directory(self.repo)
        path = root / guest.role(self.role, auxiliary=secondary)
        path.mkdir(mode=0o700)
        deployment = key() if secondary else self.deployment
        home = self.repo / (".vc-" + deployment[:12])
        port, server = (5616 if secondary else 5614), 15391
        serial = f"emulator-{port}"
        avd = f"vc{api}_" + uuid.UUID(deployment).hex[:14]
        environment = dict(ANDROID_HOME=self.sdk, ANDROID_SDK_ROOT=self.sdk, ANDROID_AVD_HOME=str(home / "avd"),
                           ANDROID_EMULATOR_HOME=str(home / "emu"), ANDROID_USER_HOME=str(home / ".android"),
                           ANDROID_SERIAL=serial, ADB_LOCAL_TRANSPORT_MAX_PORT=str(port + 1),
                           ADB_SERVER_SOCKET=f"tcp:127.0.0.1:{server}", ANDROID_ADB_SERVER_PORT=str(server),
                           HOME=str(home), TMPDIR=str(home / "tmp"))
        binding = dict(api=api, serial=serial, sdk=self.sdk, home=str(home), port=port, server=server, root=str(path),
                       operator=self.primary, avd=avd, deployment=deployment, environment=environment,
                       secondaryOf=self.primary if secondary else None)
        actor = self.actor(port, self.sdk + "/emulator/qemu/linux-x86_64/qemu-system-x86_64-headless")
        boot = key()
        opening = dict(boot=boot, uid="2000", name=avd, path=str(home / "avd" / (avd + ".avd")), api=str(api),
                       abi="x86_64", mode="Enforcing", package="", devices=["List of devices attached",
                       "emulator-5614\tdevice"] + (["emulator-5616\tdevice"] if secondary else []))
        save(path / "actor.json", actor)
        save(path / "spawn.json", dict(actor, exe=self.sdk + "/emulator/emulator"))
        image = f"system-images;android-{api};google_apis;x86_64"
        config = path / "created.ini"
        config.write_text(f"abi.type=x86_64\nimage.sysdir.1={image.replace(';', '/')}/\n"
                          "tag.id=google_apis\nhw.ramSize=2048\nhw.cpu.ncore=2\n")
        save(path / "create-intent.json", dict(argv=[self.sdk + "/cmdline-tools/latest/bin/avdmanager",
                                                     "create", "avd", "-n", avd, "-k", image, "-d", "pixel_6"]))
        save(path / "launch.json", dict(argv=guest.environment.emulator_argv(self.sdk + "/emulator/emulator", binding),
                                        deployment=deployment, configSha256=hashlib.sha256(config.read_bytes()).hexdigest()))
        if not secondary:
            save(path / "adb-intent.json", dict(argv=guest.environment.daemon_argv(self.sdk + "/platform-tools/adb",
                                                                                 binding)))
        save(path / "adb-actor.json", self.daemon)
        save(path / "opening.json", opening)
        save(path / "binding.json", binding)
        save(path / "ready.json", dict(binding=binding, actor=actor, bootId=boot))
        device = dict(bootId=boot, uid="2000", api=api, abi="x86_64", avd=avd, serial=serial,
                      heapGrowthLimit="48m" if api == 29 else "192m")
        save(path / "prepared.json", dict(
            readySha256=guest.stage.inspect_file(path / "ready.json")[0], identity=device, daemon=self.daemon,
            cliSha256="f" * 64, artifacts={slot + ".apk": row["sha256"] for slot, row in self.frozen["packages"].items()}))
        pins = {}
        for port in guest.environment._ports(binding):
            marker = root / f"port-{port}"
            marker.write_text(deployment)
            marker.chmod(0o600)
            pins[marker.name] = guest.environment._pin(marker)
        save(path / "ports.json", pins)
        return path

    def replace_binding(self, path, **changes):
        update(path / "binding.json", **changes)
        update(path / "ready.json", binding=guest.stage._read(path / "binding.json"))
        update(path / "prepared.json", readySha256=guest.stage.inspect_file(path / "ready.json")[0])

    def identity(self, *, live=False):
        return guest.identity(self.repo, self.frozen, self.intent, live=live)

    def memory_proof(self):
        self.intent["api"] = 29
        path = self.create()
        ready = guest.stage._read(path / "ready.json")
        memory = path / "memory-proof"
        memory.mkdir(mode=0o700)
        save(path / "heap-intent.json", dict(boot=ready["bootId"], previousZygote="820"))
        save(path / "heap-observed.json", dict(boot=ready["bootId"], previousZygote="820", zygote="1023",
                                              maximum="48m", growth="48m", uid=2000))
        save(memory / "deployment.json", dict(lease=ready, server=self.daemon, cliSha256="f" * 64,
                                              adbSha256="7" * 64))
        self.frozen["tooling"]["sdkFiles"] = {"platform-tools/adb": "7" * 64}
        pair = {role: dict(package=package, signer="3" * 64, sha256=str(i + 1) * 64)
                for i, (role, package) in enumerate(PACKAGES.items())}
        inputs = {k: hashlib.sha256((SOURCE / k).read_bytes()).hexdigest()
                  for k in ("Probe.java", "Launcher.java", "AndroidManifest.xml")}
        self.frozen["tooling"]["family"] = "/sealed"
        self.frozen["inputs"] = {"scripts/android_parity_probe/" + k: {"sha256": v} for k, v in inputs.items()}
        manifest = memory / "probe-manifest.json"
        save(manifest, dict(inputs=inputs, packages=pair))
        files = {role + ".apk": dict(sha256=row["sha256"]) for role, row in pair.items()}
        self.frozen["tooling"]["files"]["probes"] = dict(files, **{
            "probes.json": dict(sha256=hashlib.sha256(manifest.read_bytes()).hexdigest())})
        self.frozen["packages"]["target"]["signerSha256"] = "f" * 64
        uids = {"included": 10112, "excluded": 10113}
        with (memory / "probe-ownership.jsonl").open("w") as log:
            for phases in (("install", "verified"), ("uninstall", "removed")):
                for role in PACKAGES:
                    for phase in phases:
                        item = dict(pair[role], role=role, phase=phase, uid=None if phase == "install" else uids[role])
                        print(json.dumps(item), file=log)

        serial = "emulator-5614"
        adb = [self.sdk + "/platform-tools/adb", "-s", serial]
        tools = self.sdk + "/build-tools/35.0.0/"
        self.jobs = []

        def command(args, text):
            i = len(self.jobs)
            job = memory / (str(1_000_000_000_000_000 + i) + "-" + uuid.uuid4().hex)
            job.mkdir(mode=0o700)
            self.jobs.append(job)
            save(job / "intent.json", dict(argv=args, startedNs=2*i+1, input=None))
            save(job / "child.json", dict(pid=i + 10))
            (job / "stdout").write_bytes(text.encode())
            (job / "stderr").write_bytes(b"")
            save(job / "exit.json", dict(returncode=0, endedNs=2*i+2, stdout=hashlib.sha256(text.encode()).hexdigest(),
                                           stderr=hashlib.sha256(b"").hexdigest()))
            return job

        def shell(line, text=""):
            return command([*adb, "shell", "-T", line], text)

        def identity():
            command([*adb, "emu", "avd", "name"], ready["binding"]["avd"] + "\nOK\n")
            shell("cat /proc/sys/kernel/random/boot_id", ready["bootId"])
            shell("id -u", "2000")
            shell("getprop ro.build.version.sdk", "29")
            shell("getprop ro.product.cpu.abi", "x86_64")
            shell("getprop dalvik.vm.heapgrowthlimit", "48m")

        def package_identity(role):
            package = PACKAGES[role]
            apk = f"/data/app/{package}-test/base.apk"
            shell("pm path " + package, "package:" + apk)
            shell("sha256sum " + apk, pair[role]["sha256"] + "  " + apk)
            shell("pm list packages -U " + package, f"package:{package} uid:{uids[role]}")

        identity()
        for role, package in PACKAGES.items():
            command([tools + "apksigner", "verify", "--print-certs", f"/sealed/probes/{role}.apk"],
                    "Signer #1 certificate SHA-256 digest: " + pair[role]["signer"])
            command([tools + "aapt", "dump", "badging", f"/sealed/probes/{role}.apk"],
                    f"package: name='{package}'\nuses-permission: name='android.permission.INTERNET'\n"
                    "uses-permission: name='android.permission.ACCESS_NETWORK_STATE'\n")
            shell("pm list packages " + package)
        for role in PACKAGES:
            command([*adb, "install", "--no-streaming", f"/sealed/probes/{role}.apk"], "Success\n")
            package_identity(role)
        for role, package in PACKAGES.items():
            nonce = uuid.uuid4().hex
            result = dict(package=package, uid=uids[role], check="network", vpn=False, interface="wlan0", dump=False,
                          nonce=nonce, memoryClassMiB=48, maxMemoryBytes=48 << 20, networkHandle="10734")
            save(memory / (role + ".json"), result)
            shell(f"am start -n {package}/org.vpncontrol.parity.Launcher", "Starting: Intent")
            args = (f"am broadcast --include-stopped-packages -n {package}/org.vpncontrol.parity.Probe "
                    f"--es check network --es nonce {nonce} --ei port 0")
            body = base64.urlsafe_b64encode(json.dumps(result).encode()).rstrip(b"=")
            broadcast = shell(args, f'Broadcast completed: result=210, data="{body.decode()}"\n')
        for role, package in PACKAGES.items():
            package_identity(role)
            command([*adb, "uninstall", package], "Success\n")
            shell("pm list packages " + package)
        shell("pm list packages org.vpncontrol.parity.")
        shell("pm list packages com.kardinal.vpncontrol")
        identity()
        return path, memory, broadcast


@unittest.skipUnless(sys.platform == "linux", "Local Linux builder and worker process")
class AndroidGuestTests(GuestFixture, unittest.TestCase):
    def test_launch_uses_the_matching_frozen_family_and_assigned_operator(self):
        guest.assign(self.repo, self.frozen, "direct", "control", 35, self.role)
        base = guest.freeze.store._directory(self.repo, guest.freeze.BUILDS / self.build, True)
        self.frozen["tooling"]["files"]["probes"] = {"probes.json": {"sha256": "c"*64}}
        self.frozen["tooling"]["files"]["storage"] = {"manifest.json": {"sha256": "d"*64}}
        self.frozen["tooling"]["sshTools"] = {}
        with patch.dict(os.environ, {"ANDROID_SERIAL": "unrelated", "VPN_CONTROL_PARITY_PROBES": "foreign"}):
            args = guest.environment_command(self.repo, self.frozen, "launch", guest.role(self.role, auxiliary=True),
                                             api=35, port=5632, server=15382)
            self.assertEqual(args[args.index("--operator")+1], self.primary)
            self.assertEqual(args[args.index("--secondary-of")+1], self.primary)
            self.assertEqual(args[args.index("--artifacts")+1], str(base / "apk"))
            self.assertEqual(str(base / "probes"), os.environ["VPN_CONTROL_PARITY_PROBES"])
            self.assertEqual("d"*64, os.environ["VPN_CONTROL_PARITY_STORAGE_MANIFEST"])
            self.assertNotIn("ANDROID_SERIAL", os.environ)
            for api, port in ((29, 5632), (35, 5554), (35, 5631)):
                with self.assertRaises((ValueError, AssertionError)):
                    guest.environment_command(self.repo, self.frozen, "launch", self.primary, api=api, port=port,
                                              server=15382)
            with self.assertRaises(ValueError):
                guest.environment_command(self.repo, self.frozen, "retire", self.primary, api=35, server=15382)
            unknown = dict(self.frozen, build=dict(self.frozen["build"], correlationId=key()))
            with self.assertRaises(ValueError):
                guest.environment_command(self.repo, unknown, "launch", self.primary, api=35, port=5632, server=15382)

    def test_rebound_sdk_socket_or_serial_cannot_override_the_assignment(self):
        path = self.create()
        old = self.identity()["lease"]["binding"]["environment"]
        for field in ("ANDROID_HOME", "ANDROID_SDK_ROOT", "ANDROID_SERIAL", "ADB_SERVER_SOCKET", "TMPDIR", "PATH"):
            self.replace_binding(path, environment={**old, field: "other"})
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.identity()
        self.replace_binding(path, environment=old, sdk="/elsewhere")
        with self.assertRaises(ValueError):
            self.identity()

    def test_changed_actor_or_missing_start_ticks_cannot_qualify_an_offline_receipt(self):
        path = self.create()
        actor = self.identity()["lease"]["actor"]
        update(path / "actor.json", start=actor["start"] + 1)
        with self.assertRaises(ValueError):
            self.identity()
        actor.pop("start")
        save(path / "actor.json", actor)
        update(path / "ready.json", actor=actor)
        self.replace_binding(path)
        with self.assertRaises(ValueError):
            self.identity()

    def test_opening_abi_or_platform_change_prevents_reusing_the_guest(self):
        path = self.create()
        old = guest.stage._read(path / "opening.json")
        for field, changed in (("boot", key()), ("api", "29"), ("abi", "arm64-v8a"), ("name", "other"),
                               ("mode", "Permissive"), ("uid", "0"), ("package", "preinstalled")):
            save(path / "opening.json", {**old, field: changed})
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.identity()

    def test_ill_formed_reused_or_mismatched_guest_assignment_is_refused(self):
        self.create()
        with self.assertRaises(FileExistsError):
            guest.assign(self.repo, self.frozen, "direct", "control", 35, self.role)
        for changed in (dict(route="mcp"), dict(roleId="../other"), dict(caseId="I09"),
                        dict(buildId=key()), dict(deploymentId=key()), dict(api=29)):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                guest.identity(self.repo, self.frozen, {**self.intent, **changed})

    def test_live_generation_and_original_port_markers_are_required(self):
        path = self.create()
        actor = self.identity()["lease"]["actor"]
        generations = {x["pid"]: x for x in (actor, self.daemon)}
        with patch.object(guest.environment, "_reservation"), patch.object(guest.environment, "verify_daemon"), \
                patch.object(guest, "generation", side_effect=generations.get):
            self.identity(live=True)
            for previous in (actor, self.daemon):
                generations[previous["pid"]] = {**previous, "start": previous["start"] + 1}
                with self.assertRaises(ValueError):
                    self.identity(live=True)
                generations[previous["pid"]] = previous
            marker = path.parent / "port-5614"
            marker.write_text("another guest")
            with self.assertRaises((AssertionError, ValueError)):
                self.identity(live=True)
            self.assertEqual("another guest", marker.read_text())

    def test_two_selectors_share_only_the_daemon_and_the_assigned_build(self):
        main, auxiliary = self.create(), self.create(secondary=True)
        pair = guest.deployment(self.repo, self.frozen, self.intent)
        self.assertEqual(pair["main"]["prepared"]["daemon"], pair["auxiliary"]["prepared"]["daemon"])
        self.assertNotEqual(pair["main"]["lease"]["bootId"], pair["auxiliary"]["lease"]["bootId"])
        self.replace_binding(auxiliary, secondaryOf=None)
        with self.assertRaises(ValueError):
            guest.deployment(self.repo, self.frozen, self.intent)
        update(main / "prepared.json", cliSha256="0" * 64)
        with self.assertRaises(ValueError):
            self.identity()

    def test_auxiliary_requires_a_distinct_deployment_and_its_original_two_transports(self):
        main, second = self.create(), self.create(secondary=True)
        opening = guest.stage._read(second / "opening.json")
        update(second / "opening.json", devices=["List of devices attached", "emulator-5616\tdevice"])
        with self.subTest(missing="transport"), self.assertRaises(ValueError):
            guest.deployment(self.repo, self.frozen, self.intent)
        save(second / "opening.json", opening)
        original = guest.stage._read(main / "binding.json")
        auxiliary = guest.stage._read(second / "binding.json")
        environment = {**auxiliary["environment"], **{
            k: original["environment"][k] for k in ("HOME", "TMPDIR", "ANDROID_AVD_HOME",
                                                      "ANDROID_USER_HOME", "ANDROID_EMULATOR_HOME")}}
        self.replace_binding(second, environment=environment, **{
            k: original[k] for k in ("deployment", "avd", "home")})
        update(second / "opening.json", name=original["avd"], path=guest.stage._read(main / "opening.json")["path"])
        device = guest.stage._read(second / "prepared.json")["identity"]
        update(second / "prepared.json", identity={**device, "avd": original["avd"]})
        with self.subTest(missing="independence"), self.assertRaises(ValueError):
            guest.deployment(self.repo, self.frozen, self.intent)

    def test_q_requires_independent_48_mib_observations_from_the_new_zygote(self):
        path, memory, job = self.memory_proof()
        self.assertEqual(2, len(self.identity()["heap"]["observations"]))
        update(path / "heap-observed.json", zygote="820")
        with self.assertRaises(ValueError):
            self.identity()
        update(path / "heap-observed.json", zygote="1023")
        update(memory / "excluded.json", maxMemoryBytes=192 << 20)
        with self.assertRaises(ValueError):
            self.identity()
        update(memory / "excluded.json", maxMemoryBytes=48 << 20)
        command = guest.stage._read(job / "intent.json")["argv"]
        command[-1] = command[-1].replace("--es check network", "--es check vpn")
        update(job / "intent.json", argv=command)
        with self.assertRaises(ValueError):
            self.identity()

    def test_q_memory_proof_requires_the_enrolled_probe_family_and_source(self):
        self.memory_proof()
        with patch("scripts.android_parity_runtime_probe.SOURCE", self.repo / "removed"):
            self.assertEqual(2, len(self.identity()["heap"]["observations"]))
        with patch.dict(self.frozen["tooling"], family="/unrelated"), self.assertRaises(ValueError):
            self.identity()
        for item in self.frozen["inputs"].values():
            with patch.dict(item, sha256="1" * 64), self.assertRaises(ValueError):
                self.identity()

    def test_sdk_inventory_includes_fixture_compiler_and_packager(self):
        sdk = self.repo / "sdk-tools"
        files = ["platform-tools/adb", "emulator/emulator", "platforms/android-35/android.jar",
                 "emulator/qemu/linux-x86_64/qemu-system-x86_64-headless", "cmdline-tools/latest/bin/avdmanager"]
        compiler = ["aapt2", "d8", "lib/d8.jar", "zipalign"]
        files += ["build-tools/35.0.0/" + name for name in ["aapt", "apksigner", "lib/apksigner.jar", *compiler]]
        for api in (29, 35):
            files += [f"system-images/android-{api}/google_apis/x86_64/" + name for name in
                      ("kernel-ranchu", "ramdisk.img", "system.img", "vendor.img", "userdata.img",
                       "source.properties", "package.xml", "build.prop")]
        for name in files:
            path = sdk / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(name.encode())
        original = guest.freeze._sdk(sdk)
        for name in compiler:
            path = sdk / "build-tools/35.0.0" / name
            before = path.read_bytes()
            path.write_bytes(b"changed")
            with self.subTest(tool=name):
                self.assertNotEqual(original, guest.freeze._sdk(sdk, previous=original))
            path.write_bytes(before)

    def test_fixture_builders_use_the_staged_sources(self):
        from scripts import android_parity_build as build
        builder = build.Builder(self.repo / "source", self.repo, Path(self.sdk), self.repo / "host")
        with patch.object(build.storage, "build") as storage, patch.object(build.probes, "build") as probes:
            builder.fixtures()
        for subdir, call in (("storage", storage), ("probe", probes)):
            with self.subTest(fixture=subdir):
                self.assertEqual(builder.source / "scripts" / ("android_parity_" + subdir),
                                 call.call_args.kwargs.get("source"))

    def test_frozen_storage_manifest_is_independent_of_a_later_checkout(self):
        from scripts import android_parity_storage_fixture as storage
        from types import SimpleNamespace
        image = self.repo / "legacy.apk"
        image.write_bytes(b"offline")
        manifest = self.repo / "manifest.json"
        save(manifest, dict(inputs={"SettingsFixture.java": "a" * 64}, files={"legacy": storage.digest(image)}))
        env = dict(VPN_CONTROL_PARITY_STORAGE=str(self.repo), VPN_CONTROL_PARITY_STORAGE_MANIFEST=storage.digest(manifest))
        def command(args):
            output = ("Signer #1 certificate SHA-256 digest: " + "e" * 64 if args[0].name == "apksigner"
                      else f"package: name='{storage.PACKAGE}' versionCode='1'")
            return SimpleNamespace(stdout=output.encode())
        device = SimpleNamespace(sdk=Path(self.sdk), apk=self.repo / "target.apk", command=command, env=env)
        with patch.dict(os.environ, env), patch.object(storage, "SOURCE", self.repo), \
                patch.object(storage, "apk", return_value=SimpleNamespace(signer="e" * 64)):
            self.assertEqual(image, storage.fixture(device, "legacy"))
            update(manifest, inputs={})
            with self.assertRaises(AssertionError):
                storage.fixture(device, "legacy")

    def test_host_java_and_signing_tools_share_a_jdk_and_ssh_is_pinned(self):
        from scripts.android_parity_runtime_ssh import _executable
        from types import SimpleNamespace
        home = self.repo / "jdk"
        folder = home / "bin"
        folder.mkdir(parents=True)
        for name in ("java", "javac", "keytool", "openssl", "sshd", "ssh-keygen"):
            path = folder / name
            path.write_bytes(name.encode())
            path.chmod(0o700)
        with patch.dict(os.environ, JAVA_HOME=str(home), PATH=str(folder)):
            tools = guest.freeze._host_tools()
            self.assertEqual({"java", "javac", "keytool", "openssl"}, tools["fixtureTools"].keys())
            with patch.dict(os.environ, JAVA_HOME=str(self.repo)), self.assertRaises(ValueError):
                guest.freeze._host_tools()
        d = SimpleNamespace(env={"VPN_CONTROL_PARITY_SSH_TOOLS": json.dumps(tools["sshTools"])})
        for name in ("sshd", "ssh-keygen"):
            self.assertEqual(folder / name, _executable(d, name))
            (folder / name).write_bytes(b"replaced")
            with self.assertRaises(AssertionError):
                _executable(d, name)

    def test_worker_preserves_the_original_traceback_and_never_reexecutes(self):
        request = {name: self.intent[name] for name in sweep.START}
        intent = sweep._intent(self.frozen, request, "direct", None)
        correlation = request["correlationId"]
        claims = guest.freeze.store._directory(self.repo, sweep.CLAIMS, True)
        destination = sweep._folder(self.repo, intent)
        guest.freeze.store._directory(self.repo, destination.relative_to(self.repo), True)
        save(claims / (correlation + ".json"), intent)
        save(destination / "intent.json", intent)
        save(destination / "worker.json", sweep._process(os.getpid()))
        save(destination / "deployment.json", {})
        error = ValueError("emulator generation changed before step")
        log = io.StringIO()
        with patch.object(sweep.freeze, "load", return_value=self.frozen), \
                patch.object(sweep.runner, "execute", side_effect=error) as execute, redirect_stderr(log):
            self.assertEqual(2, sweep._worker(self.repo, correlation, "direct"))
            self.assertIn("Traceback (most recent call last)", log.getvalue())
            self.assertIn("ValueError: emulator generation changed before step", log.getvalue())
            self.assertEqual(guest.stage._read(destination / "terminal.json"),
                             dict(status="unknown", intentSha256=sweep.freeze.fingerprint(intent)))
            result = sweep.status(self.repo, {"correlationId": correlation}, "direct")
            self.assertEqual("unknown", result["state"])
            self.assertFalse(result["replayAllowed"])
            self.assertNotIn("emulator generation", json.dumps(result))
            with self.assertRaises(FileExistsError):
                sweep._worker(self.repo, correlation, "direct")
            execute.assert_called_once()
