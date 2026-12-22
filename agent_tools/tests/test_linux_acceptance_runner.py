"""Reconcile local Linux receipts and command observations without guest access."""
from __future__ import annotations

import hashlib
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import Mock, patch
import uuid

from agent_tools import linux_acceptance_runner as runner
from agent_tools import linux_acceptance_transport as transport
from scripts.integration.linux_acceptance_common import canonical, evidence_digest


def nonce():
    return str(uuid.uuid4())


def sha(data):
    return hashlib.sha256(data).hexdigest()


def save(path, value):
    path.write_bytes(canonical(value))


class OfflineRunner(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.job = self.root / "job"
        (self.job / "default").mkdir(parents=True)
        self.frozen = dict(job="job", build=dict(sourceSha="a" * 40, correlationId=nonce()), runtimeSha256="d" * 64,
                           families={family: dict(base=dict(name="older." + family, sha256="b" * 64),
                                                  target=dict(name="newer." + family, sha256="c" * 64))
                                     for family in runner.cases.GUESTS})
        self.seal = "f" * 64
        self.before, self.after, self.disk = nonce(), nonce(), nonce()
        self.host = nonce()

    def select(self, key):
        self.driver = runner.cases.resolve(key)
        self.folder = runner.private(self.root / key)
        self.deployment = dict(role="seat", deploymentId=nonce(), sourceSha=self.frozen["build"]["sourceSha"],
                               distribution=runner.cases.GUESTS[self.driver.family], hostBootId=self.host)
        self.intent = dict(caseId=key, route="direct", deploymentId=self.deployment["deploymentId"],
                           role="seat", correlationId=nonce())

    def record(self, label, command, raw=b"", code=0):
        directory = runner.private(self.calls / f"{len(self.history):04d}-{label}")
        self.history.append((label, directory))
        runner.journal(directory / "intent.json", dict(deployment=self.deployment["deploymentId"],
                                                       start=100, command=command))
        (directory / "stdout").write_bytes(raw)
        (directory / "stderr").write_bytes(b"")
        runner.journal(directory / "terminal.json", dict(exit=code, ended=200, stdoutSha256=sha(raw),
                                                         stderrSha256=sha(b"")))
        return code, directory / "stdout"

    def records(self, label):
        return [folder for name, folder in self.history if name == label]

    def simulate(self, key="O13", fail=None, drift=None):
        """Use production observation, phase orchestration and reboot logic with a local command sink."""
        self.select(key)
        self.job = self.root / ".runtime/linux-kvm-Abcd1234/build"
        self.frozen.update(job=self.job.relative_to(self.root).as_posix(), files={})
        source = self.job / ("arch" if self.driver.family == "arch" else "default") / "source"
        entries = []
        for name in sorted({transport.SERVER, *self.driver.payload}):
            for tree in (source, self.root):
                path = tree / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(name.encode())
            entries.append(dict(path=name, sha256=sha(name.encode())))
        fingerprint = sha(canonical(entries))
        self.frozen["fingerprint"] = fingerprint
        save(source.parent / "snapshot.json", dict(schemaVersion=1, files=entries, sourceFingerprint=fingerprint,
             canonicalVersion="2.3.13", sourceHead=self.frozen["build"]["sourceSha"]))
        builds = [dict(label=label, version=version, mainJar=f"lib/app/{label}.jar", mainJarSha256=sha(label.encode()))
                  for label, version in (("base", "2.3.12"), ("target", "2.3.13"))]
        save(source.parent / "fixture-receipt.json", dict(builds=builds))
        for label, asset in self.frozen["families"][self.driver.family].items():
            package = source.parent / "packages" / label / asset["name"]
            package.parent.mkdir(parents=True)
            package.write_bytes(label.encode())
            asset["sha256"] = sha(label.encode())
        for path in source.parent.rglob("*"):
            if path.is_file() and source not in path.parents:
                self.frozen["files"][path.relative_to(self.job).as_posix()] = sha(path.read_bytes())
        self.history = []
        link = transport.Transport(self.root, self.deployment, self.folder)
        self.calls = link.calls
        self.boot = self.before

        def command(label, args, **kwargs):
            if label == "helper-exists":
                return self.record(label, args, code=int(key == "I06"))
            if label in ("directory", "helper"):
                return self.record(label, args)
            if label == "installed-version":
                return self.record(label, args, b"2.3.12")
            if label == "installed-main":
                return self.record(label, args, (sha(b"base") + "  /opt/vpn-control/lib/app/base.jar").encode())
            if label == "verify-helper":
                return self.record(label, args, (sha(transport.SERVER.encode()) + "  " + transport.HELPER).encode())
            if label == "helper-mode":
                return self.record(label, args, b"0:0:444:1")
            if label == "reboot":
                self.boot = self.after
                return self.record(label, args, code=255)
            volume = nonce() if drift is not None and len(self.records("volume")) == drift else self.disk
            output = dict(boot=self.boot, stable=self.boot, volume=volume, user="vpnfixture",
                          machine="vpn-install-x86", virtual="kvm")
            output["wait-login"] = self.boot
            return self.record(label, args, (output[label] + "\n").encode())

        def action(request, label, value, response):
            args = transport.transport_arguments(label, request["correlationId"], value)
            self.record(label, args, canonical(dict(status=response)))

        def stage(request, selected):
            out = io.BytesIO()
            self.seal = runner.stage.write_archive(out, selected, request)
            runner.journal(self.folder / "staging.json", dict(manifestSha256=self.seal, bytes=out.tell(),
                                                               archiveSha256=sha(out.getvalue())))
            action(request, "stage", self.seal, "staged")
            return self.seal

        def execute(request, phase):
            failed = phase == fail
            self.record("execute-" + phase, self.driver.argv(request, phase), code=int(failed))
            action(request, "status", phase, "ready")
            folder = runner.private(self.folder / phase)
            (folder / "observation").write_bytes(b"raw")
            (folder / "observation").chmod(0o600)
            status = "reboot_required" if phase == "before-reboot" else "passed"
            flags = {"before-reboot": ("xdg", "i3", "unrelatedPreserved"),
                     "after-reboot": ("oneLaunch", "tray", "removed", "unrelatedPreserved"),
                     "run": ("installedBase", "headless", "gui", "tray", "proxyTraffic", "tunTraffic")}
            facts = dict.fromkeys((*flags[phase], "tree", "privateState", "quiet"), True)
            if key == "I06":
                facts = dict.fromkeys(self.driver.contract._EXTRA[key], True)
                facts.update(verified=True, privateState=True, quiet=True, ready=True, savedState=True,
                             jobId=nonce(), operationId=nonce())
            facts["controllerId"] = nonce()
            result = dict(request, phase=phase, status="failed" if failed else status,
                          observations={} if failed else facts, observedBootId=self.boot,
                          evidenceSha256=evidence_digest(folder))
            runner.journal(folder / "result.json", result)
            out = io.BytesIO()
            with tarfile.open(fileobj=out, mode="w", format=tarfile.GNU_FORMAT) as archive:
                for path in sorted(folder.iterdir()):
                    info = tarfile.TarInfo(path.name)
                    info.size, info.mode = path.stat().st_size, 0o600
                    archive.addfile(info, io.BytesIO(path.read_bytes()))
            self.record("collect", transport.transport_arguments("collect", request["correlationId"], phase),
                        out.getvalue())
            return result

        link._command = command
        link.stage = stage
        link.execute = execute
        link.retire = lambda request, seal: action(request, "retire", seal, "retired")
        helper = self.job / "default/source" / transport.SERVER
        helper.parent.mkdir(parents=True, exist_ok=True)
        helper.write_bytes(transport.SERVER.encode())
        with patch.object(runner.guest, "qualify", return_value=self.deployment), \
                patch.object(runner.transport, "Transport", return_value=link), \
                patch.object(transport.time, "sleep"), patch.object(runner.guest, "ssh", side_effect=AssertionError):
            return runner.execute(self.root, self.folder, self.intent, self.frozen, self.deployment)

    def review(self):
        with patch.object(runner, "__file__", str(self.root / "agent_tools/linux_acceptance_runner.py")), \
                patch.object(transport, "Transport", wraps=transport.Transport) as client:
            result = runner.review(self.folder, self.frozen, self.intent, self.deployment)
            client.assert_not_called()
            return result

    def test_archive_identity_and_original_stage_inputs_are_rechecked_offline(self):
        self.simulate("I13")
        self.review()
        path = self.folder / "staging.json"
        saved = runner.stage._read(path)
        for change in (dict(bytes=saved["bytes"] + 1), dict(archiveSha256="f" * 64)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                save(path, dict(saved, **change))
                self.review()
            save(path, saved)
        for name in ("stage", "retire"):
            intent = self.records(name)[0] / "intent.json"
            row = runner.stage._read(intent)
            row["command"][-1] = "c" * 64
            save(intent, row)
        save(path, dict(saved, manifestSha256="c" * 64))
        save(self.folder / "retired.json", dict(manifestSha256="c" * 64,
             finalBoot=runner.stage._read(self.folder / "boot.json")))
        with self.assertRaises(ValueError):
            self.review()

    def test_authentic_stream_hash_alone_cannot_substitute_for_helper_mode_or_collection(self):
        self.simulate("I13")
        self.review()
        for label, forged in (("helper-mode", b"0:0:644:1"), ("verify-helper", b"wrong"), ("collect", b"raw")):
            folder, = self.records(label)
            stream, receipt = folder / "stdout", folder / "terminal.json"
            before, terminal = stream.read_bytes(), runner.stage._read(receipt)
            with self.subTest(label=label), self.assertRaises(ValueError):
                stream.write_bytes(forged)
                save(receipt, dict(terminal, stdoutSha256=sha(forged)))
                self.review()
            stream.write_bytes(before)
            save(receipt, terminal)

    def test_review_rechecks_installed_main_after_working_copies_are_retired(self):
        self.simulate("I06")
        self.assertTrue(self.records("helper"))
        (self.job / "default/source").rename(self.job / "source")
        (self.root / transport.SERVER).unlink()
        self.review()
        step, = self.records("installed-main")
        stream = step / "stdout"
        replacement = sha(b"other").encode() + stream.read_bytes()[64:]
        stream.write_bytes(replacement)
        receipt = step / "terminal.json"
        save(receipt, dict(runner.stage._read(receipt), stdoutSha256=sha(replacement)))
        with self.assertRaises(ValueError):
            self.review()

    def test_reboot_retains_every_observed_boot_and_disk_generation(self):
        results = self.simulate()
        self.assertEqual(self.review()["results"], results)
        for name, values in (("volume", [self.disk] * 6), ("boot", [self.before] * 4 + [self.after] * 2),
                             ("stable", [self.before] * 4 + [self.after] * 2)):
            calls = self.records(name)
            self.assertEqual([(p / "stdout").read_text().strip() for p in calls], values)
            for index, path in enumerate(calls):
                with self.subTest(name=name, index=index):
                    stream, terminal = path / "stdout", path / "terminal.json"
                    original = stream.read_bytes()
                    receipt = runner.stage._read(terminal)
                    replacement = (nonce() + "\n").encode()
                    stream.write_bytes(replacement)
                    save(terminal, dict(receipt, stdoutSha256=sha(replacement)))
                    try:
                        with self.assertRaises(ValueError):
                            self.review()
                    finally:
                        stream.write_bytes(original)
                        save(terminal, receipt)

    def test_consistent_disk_claim_must_match_original_volume(self):
        self.simulate("I13")
        self.review()
        boot = dict(runner.stage._read(self.folder / "boot.json"), disk=nonce())
        save(self.folder / "boot.json", boot)
        save(self.folder / "retired.json", dict(manifestSha256=self.seal, finalBoot=boot))
        with self.assertRaises(ValueError):
            self.review()

    def test_disk_change_before_admission_never_executes(self):
        with self.assertRaisesRegex(ValueError, "changed before admission"):
            self.simulate(drift=1)
        self.assertFalse(self.records("execute-before-reboot"))
        self.assertFalse(self.records("reboot"))

    def test_disk_change_after_reboot_never_runs_second_phase(self):
        with self.assertRaisesRegex(ValueError, "Reboot continuity"):
            self.simulate(drift=4)
        self.assertEqual(len(self.records("reboot")), 1)
        self.assertFalse(self.records("execute-after-reboot"))
        self.assertFalse(self.records("retire"))

    def test_failed_before_reboot_neither_reboots_nor_retires(self):
        results = self.simulate(fail="before-reboot")
        self.assertEqual([row["status"] for row in results], ["failed"])
        self.assertEqual(self.review()["results"], results)
        self.assertFalse(self.records("reboot"))
        self.assertFalse(self.records("retire"))

    def test_failed_after_reboot_preserves_both_originals(self):
        results = self.simulate(fail="after-reboot")
        self.assertEqual([row["status"] for row in results], ["reboot_required", "failed"])
        self.assertEqual(self.review()["results"], results)
        self.assertFalse(self.records("retire"))
        (self.folder / "before-reboot/observation").write_bytes(b"replacement")
        with self.assertRaisesRegex(ValueError, "raw Linux evidence"):
            self.review()

    def test_reboot_intent_disk_and_terminal_must_agree(self):
        self.simulate()
        for name, changes in (("reboot-intent", dict(bootId=nonce())), ("reboot-receipt", dict(disk=nonce())),
                              ("reboot-receipt", dict(bootId=self.before)), ("reboot-receipt", dict(deploymentId=nonce())),
                              ("retired", dict(manifestSha256="0" * 64)), ("request", dict(route="mcp"))):
            path = self.folder / (name + ".json")
            original = runner.stage._read(path)
            with self.subTest(name=name, changes=changes):
                save(path, dict(original, **changes))
                try:
                    with self.assertRaises(ValueError):
                        self.review()
                finally:
                    save(path, original)

    def test_original_streams_exit_status_and_command_are_rechecked(self):
        self.simulate("I13")
        verified = self.review()
        self.assertEqual(len(verified["transportSha256"]), 64)
        for label, field in (("collect", "stdout"), ("execute-run", "stderr"), ("status", "stdout")):
            path = self.records(label)[0] / field
            original = path.read_bytes()
            with self.subTest(label=label, field=field):
                path.write_bytes(original + b"!")
                with self.assertRaisesRegex(ValueError, "stream changed"):
                    self.review()
                path.write_bytes(original)
        for label, field, changes in (("execute-run", "intent", dict(command=["other"])),
                                      ("collect", "intent", dict(deployment=nonce())),
                                      ("collect", "terminal", dict(exit=1)),
                                      ("retire", "terminal", dict(ended=1))):
            path = self.records(label)[0] / (field + ".json")
            original = runner.stage._read(path)
            with self.subTest(label=label, field=field):
                save(path, dict(original, **changes))
                with self.assertRaises(ValueError):
                    self.review()
                save(path, original)
        self.assertEqual(verified, self.review())

    def test_identity_rechecks_local_qualification_before_connecting(self):
        self.select("I13")
        for changes in (dict(distribution="ubuntu"), dict(deploymentId=nonce()), dict(startTicks=999)):
            with self.subTest(changes=changes), patch.object(runner.transport, "Transport") as connect, \
                    patch.object(runner.guest, "qualify", return_value=dict(self.deployment, **changes)) as qualify:
                with self.assertRaises(ValueError):
                    runner.execute(self.root, self.folder, self.intent, self.frozen, self.deployment)
                qualify.assert_called_once_with(self.root, self.root / "seat", self.deployment["sourceSha"])
                connect.assert_not_called()
        for role in ("host", "../seat", "/tmp"):
            with self.assertRaises(ValueError):
                runner.identity(self.root, self.frozen, dict(self.intent, role=role))

    def test_host_suite_must_own_reserved_build_generation(self):
        intent = dict(role="host", deploymentId=self.frozen["build"]["correlationId"], caseId="S01")
        with patch.object(runner.guest, "host_boot", return_value=self.host):
            identity = runner.identity(self.root, self.frozen, intent)
            self.assertEqual(identity["hostBootId"], self.host)
            with self.assertRaises(ValueError):
                runner.identity(self.root, self.frozen, dict(intent, deploymentId=nonce()))

    def test_pty_classpath_binds_sibling_suite_route_identity_and_jar_bytes(self):
        self.select("S02")
        suite = runner.private(self.root / "S01")
        run = runner.private(suite / "run")
        pty = runner.private(run / "pty")
        parent = dict(caseId="S01", route="direct", correlationId=nonce(),
                      sourceSha=self.deployment["sourceSha"], schemaVersion=1)
        save(suite / "request.json", parent)
        names = ["probe.jar", *(dep + "-1.2.jar" for dep in runner.cases.terminal.DEPENDENCIES)]
        files = {}
        for name in names:
            (pty / name).write_bytes(name.encode())
            files[name] = sha(name.encode())
        save(pty / "classpath.json", dict(parent, files=files))
        files["classpath.json"] = sha((pty / "classpath.json").read_bytes())
        receipt = dict(parent, status="passed", hostBootId=self.host, classpathSha256=files["classpath.json"])

        def request(result):
            with patch.object(runner.suite, "collect", return_value=result) as collect:
                value = runner._request(self.frozen, self.intent, self.folder, self.deployment, self.before)
                collect.assert_called_once_with(run, parent)
                return value

        bound = request(receipt)
        self.assertEqual(bound["suiteRunId"], parent["correlationId"])
        selected = {}
        runner._bundle(selected, run, bound)
        self.assertEqual(selected, {"fixture/suite/" + name: (pty / name, digest) for name, digest in files.items()})
        for changes in (dict(route="mcp"), dict(status="failed"), dict(hostBootId=nonce())):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                request(dict(receipt, **changes))
        for changes in (dict(suiteRunId=nonce()), dict(classpathSha256="9" * 64)):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                runner._bundle({}, run, dict(bound, **changes))
        with self.assertRaises(ValueError):
            runner._bundle(selected, run, bound)
        (pty / "probe.jar").write_bytes(b"replaced")
        with self.assertRaises(ValueError):
            runner._bundle({}, run, bound)


class InstalledInput(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.job = Path(tmp.name).resolve()
        receipt = "default/fixture-receipt.json"
        self.receipt = self.job / receipt
        self.receipt.parent.mkdir()
        self.images = {label: dict(label=label, version=version, mainJar=f"lib/app/{label}.jar",
                                   mainJarSha256=sha(label.encode()))
                       for label, version in (("base", "2.3.12"), ("target", "2.3.13"))}
        save(self.receipt, dict(builds=list(self.images.values())))
        self.frozen = dict(files={receipt: sha(self.receipt.read_bytes())},
                           families={family: {label: dict(name=label + "." + family) for label in self.images}
                                     for family in ("rpm", "deb")})

    def prepare(self, key, installed, expected, **changes):
        family = runner.cases.resolve(key).family
        self.request = dict(correlationId=nonce(), caseId=key, family=family,
                            baseSha256="a" * 64, targetSha256="b" * 64)
        row = self.images[installed]
        self.package = str(runner.cases.STAGE / self.request["correlationId"] / "fixture/packages" /
                           expected / (expected + "." + family))
        self.jar = "/opt/vpn-control/" + row["mainJar"]
        replies = {"installed-version": row["version"] + ("-1" if family == "deb" else ""),
                   "installed-main": row["mainJarSha256"] + "  " + self.jar,
                   "no-tun": "", "installed-files": "",
                   "package-bytes": self.request[expected + "Sha256"] + "  " + self.package}
        replies.update(changes)
        self.link = Mock(spec=transport.Transport)
        self.link._text.side_effect = lambda label, args: replies[label]

    def guard(self):
        runner._installed_input(self.link, self.job, self.frozen, self.request)

    def test_clean_install_arch_and_terminal_skip_replacement(self):
        for key in ("I01", "I05", "I13", "I14", "I15", "O07", "O13", "S02"):
            with self.subTest(key=key):
                self.prepare(key, "target", "base")
                self.guard()
                self.assertFalse(self.link.mock_calls)

    def test_matching_version_rechecks_jar_even_without_replacement(self):
        for key, label in (("I06", "base"), ("I03", "base"), ("C01", "target")):
            with self.subTest(key=key):
                self.prepare(key, label, label)
                self.guard()
                self.link._text.assert_called_with("installed-main", ["/usr/bin/sha256sum", self.jar])
                self.link._command.assert_not_called()
                self.prepare(key, label, label, **{"installed-main": "different"})
                with self.assertRaisesRegex(ValueError, "Unrelated installed image"):
                    self.guard()
                self.link._command.assert_not_called()

    def test_restore_uses_only_checked_pair_bytes_and_native_manager(self):
        for key, old, required in (("I06", "target", "base"), ("I03", "target", "base"), ("C01", "base", "target")):
            with self.subTest(key=key):
                self.prepare(key, old, required)
                self.guard()
                rpm = self.request["family"] == "rpm"
                verify = ["/usr/bin/rpm", "-V"] if rpm else ["/usr/bin/dpkg", "--verify"]
                install = ["/usr/bin/rpm", "-U", "--oldpackage"] if rpm else ["/usr/bin/dpkg", "-i"]
                self.link._text.assert_any_call("installed-files", [*verify, "vpn-control"])
                self.link._text.assert_any_call("package-bytes", ["/usr/bin/sha256sum", self.package])
                self.assertEqual([call.args[0] for call in self.link.mock_calls], [
                    "installed-version", "installed-main", "no-owner", "no-tun", "installed-files",
                    "package-bytes", "restore"])
                self.assertEqual(self.link._command.call_args_list[0].kwargs, {"allowed": (1,)})
                self.link._command.assert_called_with("restore", [*transport.SUDO, *install, self.package], timeout=300)

    def test_unknown_version_owner_tunnel_drift_or_replaced_package_never_installs(self):
        for key in ("I06", "I03"):
            for step in ("installed-version", "installed-main", "no-tun", "installed-files", "package-bytes"):
                with self.subTest(key=key, step=step):
                    self.prepare(key, "target", "base", **{step: "unexpected"})
                    with self.assertRaises(ValueError):
                        self.guard()
                    self.assertFalse(any(call.args[0] == "restore" for call in self.link.mock_calls))
            self.prepare(key, "target", "base")
            self.link._command.side_effect = ValueError("active owner")
            with self.assertRaisesRegex(ValueError, "active owner"):
                self.guard()
            self.assertEqual(self.link._command.call_args.args[0], "no-owner")

    def test_replaced_receipt_fails_before_guest_call(self):
        self.prepare("I06", "target", "base")
        self.receipt.write_bytes(self.receipt.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "Changed package receipt"):
            self.guard()
        self.assertFalse(self.link.mock_calls)
