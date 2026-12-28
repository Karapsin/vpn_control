"""Synthetic direct discovery only. No transport, installer, privilege or guest process."""
from __future__ import annotations

import json
import os
from dataclasses import replace
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import UUID

if sys.platform != "linux":
    if __name__ == "__main__":
        sys.exit(0)
    raise unittest.SkipTest("The updater requires Linux directory descriptor and ownership checks")

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts import test_linux_tui_update_receipts as journals
from scripts import test_linux_tui_update_stage as fixture
from scripts.integration import linux_tui_collect as collector
from scripts.integration import linux_tui_guest_check as guest_check
from scripts.integration import linux_tui_guest_path as guest_path
from scripts.integration import linux_tui_package_recipe as package_recipe
from scripts.integration import linux_tui_update_commands as commands
from scripts.integration import linux_tui_update_mask as mask
from scripts.integration import linux_tui_update_recipe as recipe
from scripts.integration import linux_tui_update_stage as stages
from scripts.integration import linux_tui_update_witness as witness
from scripts.integration import linux_tui_upload as upload
from scripts.integration.linux_tui_recipe import ARCHIVE, DRIVERS, Guest, Result, canonical, document, sha

TOKEN, DEPLOYMENT = (str(UUID(int=n, version=4)) for n in (17000, 17001))
GROUPS = ("case-update-pty", "case-update-xterm", "case-install-pty")
PREFIX = "collect-" + TOKEN + "-"
ORDER = ("init", "upload-drivers-a", "deps", "update-prepare", GROUPS[0], GROUPS[1], "cancel-witness",
         GROUPS[2], "settle-fixture", "upload-collect-" + TOKEN, PREFIX + "seal", PREFIX + "status", PREFIX + "collect")
APPROVALS = ((0, "prepare"), (4, "cancel"), (7, "install"), (8, "seal"), (12, "collect"))
LAUNCHER = "/opt/vpn-control/bin/vpn-control"
TOOLS = b"/usr/bin/xterm\n/usr/bin/Xvfb\n/usr/bin/xdotool\n"


def admitted(root, distro, method):
    pair = fixture.Pair(root)
    stage = stages.build_stage(root, **pair.options(distro))
    drivers = {key: ("synthetic " + key).encode() for key in recipe._PAYLOAD}
    artifacts = pair.ids[distro]
    guest = Guest(source=fixture.SOURCE, distribution=distro,
                  family={"ubuntu": "deb", "fedora": "rpm", "arch": "arch"}[distro],
                  deployment=DEPLOYMENT, boot=fixture.BOOT, port=29000,
                  cloud=dict(guestBootId=fixture.BOOT, cloudInit="done"), correlation=fixture.CORRELATION,
                  target=artifacts["targetPackage"][7:], tokens={"update": TOKEN},
                  drivers=drivers, collector=Path(collector.__file__).read_bytes())
    original = (pair.pair / "fixture-receipt.json").read_bytes()
    verification = (pair.pair / "fixture-verification.json").read_bytes()
    launcher = sha(b"launcher")
    frozen, binding = sha(b"pinned inputs"), sha(b"guest binding")
    qemu = dict(pid=12031, startTicks=654321)
    descriptor = dict(inputs=frozen, binding=binding, token=TOKEN, fields=stage.intent_fields(),
                      admission=stage.admission, manifest=stage.manifest, qemu=qemu)
    inputs = recipe.Inputs(install_method=method, stage=stage, stage_sha256=sha(canonical(descriptor) + b"\n"),
                           frozen_sha256=frozen, binding_sha256=binding, admitted_ns=10**18, observer_pid=1329,
                           qemu_pid=qemu["pid"], qemu_start_ticks=qemu["startTicks"], base_launcher_sha256=launcher,
                           target_size=pair.packages["target", fixture.KINDS[distro]].stat().st_size,
                           fixture_receipt=original, fixture_verification=verification,
                           verification_sha256=sha(verification), driver_manifest_sha256=sha(canonical(upload.hashes(drivers))))
    base = pair.receipt["builds"][0]
    runner = {LAUNCHER: launcher, "/opt/vpn-control/" + base["mainJar"]: base["mainJarSha256"]}
    runner.update({"/opt/tui-drivers-a/" + key: sha(raw) for key, raw in drivers.items()
                   if key.startswith("scripts/linux_tui_")})
    data = journals.Fixture(method, distro)
    data.files = {}
    data.source, data.target = pair.source, guest.target
    data.cases(distro, method, LAUNCHER, "/opt/tui-drivers-a/scripts", runner)
    return guest, inputs, data.files


def witness_tree(home, files):
    for name in witness.inventory():
        path = home / name
        path.parent.mkdir(parents=True, exist_ok=True)
        for folder in path.parents:
            if folder == home:
                break
            folder.chmod(0o700)
        path.write_bytes(files[name])
        path.chmod(0o600)


def read_witness(home, request):
    fd = os.open(home, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        return witness.witness(fd, request)
    finally:
        os.close(fd)


class Offline:
    """A Session stub. Only the pure validators and streams over tiny synthetic files run."""

    def __init__(self, case, root, distro, method):
        self.test, self.root = case, root
        self.guest, self.inputs, self.files = admitted(root, distro, method)
        self.home = root / "synthetic"
        self.home.mkdir(mode=0o700)
        witness_tree(self.home, self.files)
        self.steps, self.decisions, self.responses, self.receipts = {}, {}, {}, {}
        self.alter = {}
        self.deny = None
        self.unknown = None

    def approve(self, phase, review):
        self.test.assertEqual((len(self.steps), phase), APPROVALS[len(self.decisions)])
        self.test.assertTrue(all(type(v) is int or (type(v) is str and len(v) == 64) for v in review.values()))
        self.test.assertLess(len(canonical(review)), 1024)
        self.decisions[phase] = review
        if phase == self.deny:
            raise PermissionError("Rejected synthetic phase")

    def _seal(self):
        plan = self.steps["upload-collect-" + TOKEN][1]["files"]["plan.json"]
        self.archive = journals.transfer(self.files)
        info = dict(state="sealed", token=TOKEN, boot=fixture.BOOT, planSha256=sha(plan),
                    archiveSha256=sha(self.archive), bytes=len(self.archive), rawBytes=sum(map(len, self.files.values())),
                    members=len(self.files), sourceIdentitiesSha256=sha(b"synthetic snapshots"))
        return canonical(info) + b"\n"

    def response(self, name, command, options):
        if "files" in options:
            expected = upload.hashes(options["files"])
            return "".join(f"{h}  ./{k}\n" for k, h in sorted(expected.items())).encode()
        if name == "init":
            return b"synthetic cloud readiness\n"
        if name == "deps":
            return TOOLS + (b"" if self.guest.distribution == "ubuntu" else
                            b"/usr/bin/ssh-keygen\n/usr/bin/script\ndependencies verified\n")
        if name == "update-prepare":
            return canonical(fixture.stdout(self.inputs.stage)) + b"\n"
        if name in GROUPS:
            _, task, terminal = name.split("-")
            methods = ("keyboard", "mixed", "mouse") if task == "update" else (self.inputs.install_method,)
            lines = [f"[linux-tui] {terminal}-{m}-{task}\n" for m in methods]
            return ("".join(lines) + f"[linux-tui] {len(lines)} cases passed\n").encode()
        if name == "cancel-witness":
            program, flags, switch, source, argument = shlex.split(command)
            self.test.assertEqual((program, flags, switch), ("/usr/bin/python3", "-IBS", "-c"))
            self.test.assertEqual(source.encode(), Path(witness.__file__).read_bytes())
            self.request = document(argument.encode())
            return canonical(read_witness(self.home, self.request)) + b"\n"
        if name == "settle-fixture":
            return commands.SETTLED.encode()
        if name == PREFIX + "seal":
            return self._seal()
        if name == PREFIX + "status":
            return self.responses[PREFIX + "seal"]
        self.test.assertEqual(name, PREFIX + "collect")
        return self.archive

    def step(self, name, command, **options):
        self.test.assertEqual(name, ORDER[len(self.steps)])
        self.test.assertEqual(len(self.decisions), sum(start <= len(self.steps) for start, _ in APPROVALS))
        self.steps[name] = (command, options)
        if name == self.unknown:
            raise TimeoutError("Unknown observation")
        out = self.response(name, command, options)
        if name in self.alter:
            out = self.alter[name](out)
        self.responses[name] = out
        path = self.root / ("response-" + name)
        path.write_bytes(out)
        if "files" in options:
            upload.uploaded(out, upload.hashes(options["files"]))
        elif "archive" in options:
            self.test.assertEqual(options["archive"]["bytes"], len(out))
            self.test.assertEqual(options["archive"]["archiveSha256"], sha(out))
            options["check"](path)
            options["check"](path)
        else:
            options["check"](out)
        pin = sha(canonical([name, sha(out)]))
        self.receipts[name] = pin
        return Result(out, pin, path)

    def exercise(self):
        return recipe.run(self, self.guest, self.inputs)


class UpdateRecipe(unittest.TestCase):
    def candidate(self, distro="ubuntu", method="keyboard"):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        return Offline(self, Path(root.name), distro, method)

    def test_exact_phases_outcomes_and_witness_on_each_distribution(self):
        for distro, method in (("ubuntu", "keyboard"), ("arch", "mixed"), ("fedora", "mouse")):
            with self.subTest(distro=distro):
                session = self.candidate(distro, method)
                result = session.exercise()
                self.assertEqual(tuple(session.steps), ORDER)
                self.assertEqual(tuple(session.decisions), tuple(name for _, name in APPROVALS))
                self.assertEqual((result["cases"], result["operations"]), (7, 13))
                proof, final = result["proof"], result["fixture"]
                self.assertEqual(result["proofSha256"], sha(canonical(proof)))
                self.assertEqual(result["fixtureSha256"], sha(canonical(final) + b"\n"))
                self.assertEqual(final["settleSha256"], session.receipts["settle-fixture"])
                self.assertEqual(final["jobId"], proof["cases"]["pty-" + method + "-install"]["job"])
                self.assertEqual(len(proof["members"]), 40)
                self.assertEqual(len(session.request["names"]), 35)
                observed = document(session.responses["cancel-witness"])
                self.assertEqual(observed["cases"], {k: v for k, v in proof["cases"].items() if k.endswith("-update")})
                self.assertEqual(len({case["cancelledOperation"] for case in observed["cases"].values()}), 6)
                self.assertEqual(session.decisions["install"]["witness"], session.receipts["cancel-witness"])
                self.assertEqual(session.decisions["install"][method], 1)
                self.assertEqual(sum(session.decisions["install"][key] for key in ("keyboard", "mixed", "mouse")), 1)
                self.assertEqual(session.decisions["collect"]["archive"], proof["archiveSha256"])
                self.assertEqual(session.decisions["collect"]["seal"], sha(session.responses[PREFIX + "seal"]))
                self.assertEqual(proof["transferSha256"], sha(session.inputs.stage.wire))
                self.assertNotIn("private-fixture-auth", str(result))
                self.assertNotIn("intent.json", str(result))

    def test_pacman_proxy_only_applies_to_the_dependency_transactions(self):
        self.assertEqual(package_recipe._DEPENDENCIES["arch"], commands.ARCH)
        self.assertEqual(commands.ARCH.count('"${pacman_env[@]}" pacman -S'), 2)
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "proxy"
            prefix = commands.ARCH_PROXY.replace("/etc/fixture-pacman-proxy", shlex.quote(str(path)))
            prefix = prefix.replace("0:0:644:1", f"{os.geteuid()}:{path.parent.stat().st_gid}:644:1")
            script = prefix + """
env LC_ALL=C "${pacman_env[@]}" bash -c 'echo "${http_proxy-unset} ${https_proxy-unset}"'
echo "${http_proxy-unset} ${https_proxy-unset}"
"""

            def observe():
                return subprocess.run(["/bin/bash", "-euc", script], env={"PATH": "/usr/bin:/bin"},
                                      text=True, capture_output=True, timeout=5)

            self.assertEqual(observe().stdout, "unset unset\nunset unset\n")
            endpoint = "http://192.168.14.9:3128"
            path.write_text(endpoint + "\n")
            path.chmod(0o644)
            result = observe()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, f"{endpoint} {endpoint}\nunset unset\n")
            path.chmod(0o666)
            self.assertEqual(observe().returncode, 78)
            path.chmod(0o644)
            for value in (endpoint + "\nmore\n", endpoint + " --bad\n", "http://guest:secret@10.0.0.5:8080\n"):
                path.write_text(value)
                self.assertEqual(observe().returncode, 78)
            path.unlink()
            path.symlink_to("missing")
            self.assertEqual(observe().returncode, 78)

    def test_fixed_command_catalog_and_observers(self):
        names = ("arch", "fedora", "init", "rpm-readiness", "settle", "settled", "ubuntu")
        catalog = {name: getattr(commands, name.upper().replace("-", "_")) for name in names}
        for name in ("WAIT", "CLEAN", "BASE_CHECK", "PUBLIC_STAGE"):
            catalog[name] = getattr(commands, name)
        self.assertEqual(sha(canonical(catalog)), "f75194d8baae1de1de20924bc9c508d04ba4591e3fb21d5ab6b4fdafa5923903")
        self.assertEqual(sha(guest_check.UPDATE.encode()),
                         "2daee3837f2740ea297e08ee17b21814527fa6b80e20adc96335c26df6e58682")
        self.assertEqual(sha(guest_check.UPDATE_BEFORE.encode()),
                         "d1ac129e50d55ecfda7caef9f105d06aecb9c550ff78b26fd8bcb0719c31c5d6")
        self.assertEqual(guest_path.GUEST_PATH, "/usr/bin:/usr/sbin:/bin:/sbin")
        self.assertNotIn("reservation-linux", guest_check.UPDATE_BEFORE)
        self.assertIn("reservation-linux", guest_check.UPDATE)
        self.assertEqual(sha(Path(witness.__file__).read_bytes()), recipe._WITNESS)

    def test_exact_guarded_preparation_and_install_boundaries(self):
        for distro in ("ubuntu", "arch", "fedora"):
            with self.subTest(distro=distro):
                session = self.candidate(distro)
                result = session.exercise()
                s = session.inputs.stage
                original, kw = session.steps["update-prepare"]
                self.assertEqual(original.encode(), s.command)
                self.assertIs(kw["wire"], s.wire)
                self.assertTrue(kw["before"].startswith(session.steps["deps"][1]["before"] + "\n"))
                self.assertIn(upload.lock_command(DRIVERS, upload.hashes(session.guest.drivers)), kw["before"])
                self.assertEqual(sum("wire" in row[1] for row in session.steps.values()), 1)
                self.assertEqual(set(kw["metadata"]), {"request", "admission", "intent.json", "manifest.json"})
                intent = dict(boot=fixture.BOOT, command=sha(s.command), identity=s.request,
                              admitted=session.inputs.admitted_ns, transfer=sha(s.wire),
                              length=len(s.wire), observer=session.inputs.observer_pid)
                if distro == "fedora":
                    self.assertIsNone(kw["execution"])
                    intent.update(qemu=dict(pid=12031, startTicks=654321), admissionSha256=sha(canonical(s.admission)),
                                  replayAllowed=False)
                    expected = canonical(intent) + b"\n"
                    self.assertEqual(kw["metadata"]["request"], canonical(s.request) + b"\n")
                else:
                    expected = json.dumps(intent).encode() + b"\n"
                    self.assertEqual(kw["metadata"]["request"], json.dumps(s.request).encode())
                    marked = mask.guarded_command(s.command, distribution=distro, boot=s.boot,
                        correlation_id=fixture.CORRELATION, transfer_sha256=sha(s.wire), length=len(s.wire))
                    publication = shlex.join(("sudo", "-n", "/usr/bin/python3", "-IBS", "-c",
                        commands.PUBLIC_STAGE, distro, fixture.CORRELATION, sha(canonical(s.manifest) + b"\n")))
                    self.assertEqual(kw["execution"], marked + "\n" + publication)
                self.assertEqual(kw["metadata"]["intent.json"], expected)
                self.assertEqual(result["proof"]["intentSha256"], sha(expected))
                for name in (*GROUPS, "cancel-witness"):
                    body, opts = session.steps[name]
                    self.assertEqual(body.count("--allow-install"), int(name == GROUPS[2]))
                    self.assertEqual(opts["before"], session.steps["cancel-witness"][1]["before"])
                    self.assertIn(guest_check.UPDATE_BEFORE, opts["before"])
                    self.assertIn(commands.BASE_CHECK, opts["before"])
                settle = session.steps["settle-fixture"][0]
                self.assertIn("passwd -S vpnfixture", settle)
                self.assertIn(')" = L', settle)
                self.assertNotIn("@", settle)
                self.assertIn("private-fixture-auth", settle)
                files = session.steps["upload-collect-" + TOKEN][1]["files"]
                self.assertEqual(files[ARCHIVE], session.guest.collector)
                self.assertEqual(document(files["plan.json"])["names"], sorted(session.files))

    def test_fedora_readiness_binds_only_the_qualified_warning(self):
        session = self.candidate("fedora")
        cloud = dict(session.guest.cloud, hostnameWarning="fedora44-nocloud", cloudStatusSha256="a" * 64)
        session.guest = replace(session.guest, cloud=cloud)
        session.exercise()
        self.assertIn('test "$rc" = 2', session.steps["init"][0])
        self.assertIn("a" * 64 + " | sha256sum --check --status -", session.steps["init"][0])
        for wrong in (dict(hostnameWarning="unexpected"), dict(cloudStatusSha256="a" * 64 + "x"),
                      dict(guestBootId=TOKEN), dict(extra=True)):
            with self.assertRaises(ValueError):
                recipe._startup(replace(session.guest, cloud=cloud | wrong))

    def test_unbound_input_fails_before_first_decision(self):
        session = self.candidate()
        g, i = session.guest, session.inputs
        wrong = "f" * 64
        for changes in (dict(distribution="ubuntu;"), dict(family="rpm"), dict(boot=TOKEN),
                        dict(correlation=DEPLOYMENT), dict(target=wrong), dict(source=wrong[:40]),
                        dict(port=True), dict(collector=g.collector + b" "), dict(tokens={"update": TOKEN + "\n"}),
                        dict(drivers=g.drivers | {"other": b"payload"}),
                        dict(drivers=g.drivers | {"scripts/linux_tui_guest.py": b"changed"})):
            with self.subTest(field=tuple(changes)), self.assertRaises(ValueError):
                recipe.run(session, replace(g, **changes), i)
        for changes in (dict(install_method="keyboard "), dict(admitted_ns=True), dict(observer_pid=1),
                        dict(qemu_pid=i.qemu_pid + 1), dict(qemu_start_ticks=True), dict(frozen_sha256=wrong),
                        dict(binding_sha256=wrong), dict(stage_sha256=wrong), dict(driver_manifest_sha256=wrong),
                        dict(verification_sha256=wrong), dict(fixture_verification=i.fixture_verification + b" "),
                        dict(fixture_receipt=i.fixture_receipt + b" "), dict(target_size=i.target_size + 1),
                        dict(stage=replace(i.stage, wire=i.stage.wire[:-1])),
                        dict(stage=replace(i.stage, command=i.stage.command + b"extra\n")),
                        dict(stage=replace(i.stage, boot=TOKEN))):
            with self.subTest(field=tuple(changes)), self.assertRaises(ValueError):
                recipe.run(session, g, replace(i, **changes))
        self.assertFalse(session.steps)
        self.assertFalse(session.decisions)

    def test_separate_decisions_and_no_retry_on_unknown_result(self):
        for previous, phase in APPROVALS:
            with self.subTest(phase=phase):
                session = self.candidate()
                session.deny = phase
                with self.assertRaises(PermissionError):
                    session.exercise()
                self.assertEqual(tuple(session.steps), ORDER[:previous])
        for job in ("update-prepare", GROUPS[2], PREFIX + "collect"):
            with self.subTest(job=job):
                session = self.candidate()
                session.unknown = job
                with self.assertRaises(TimeoutError):
                    session.exercise()
                self.assertEqual(tuple(session.steps), ORDER[:ORDER.index(job) + 1])
                self.assertNotIn(job, session.receipts)

    def test_failures_stop_without_publishing_a_receipt(self):
        for name in ORDER[:-1]:
            with self.subTest(job=name):
                session = self.candidate()
                session.alter[name] = lambda _: b""
                with self.assertRaises(ValueError):
                    session.exercise()
                self.assertNotIn(name, session.receipts)
                self.assertEqual(tuple(session.steps), ORDER[:ORDER.index(name) + 1])

    def test_preinstall_observer_checks_exact_input_causality_and_snapshots(self):
        for fault in ("failure", "link", "missing", "key", "changed", "role"):
            with self.subTest(fault=fault):
                session = self.candidate()
                events = session.home / journals.KEYBOARD / "events.jsonl"
                if fault == "failure":
                    events.with_name("failure.txt").write_bytes(b"unfinished")
                elif fault == "link":
                    events.with_name("alias").hardlink_to(events)
                elif fault == "missing":
                    events.unlink()
                elif fault == "key":
                    raw = events.read_bytes()
                    self.assertIn(b'"key":"Escape"', raw)
                    events.write_bytes(raw.replace(b'"key":"Escape"', b'"key":"Return"', 1))
                elif fault == "changed":
                    original = witness._snapshot

                    def changed(home, name):
                        if events == session.home / name:
                            events.write_bytes(events.read_bytes() + b"\n")
                        return original(home, name)

                    with patch.object(witness, "_snapshot", changed), self.assertRaises(ValueError):
                        session.exercise()
                    self.assertNotIn("install", session.decisions)
                    continue
                else:
                    events.chmod(0o644)
                with self.assertRaises((ValueError, FileNotFoundError)):
                    session.exercise()
                self.assertNotIn("install", session.decisions)
                self.assertNotIn("cancel-witness", session.receipts)

    def test_reject_incomplete_or_inconsistent_witness_before_install(self):
        for fault in ("missing", "reused", "bool", "mouse", "member", "different-boot", "extra"):
            def corrupt(raw):
                row = document(raw)
                case = row["cases"]["pty-mouse-update"]
                if fault == "missing":
                    del row["cases"]["xterm-keyboard-update"]
                elif fault == "reused":
                    case["controller"] = row["cases"]["pty-keyboard-update"]["controller"]
                elif fault == "bool":
                    case["restored"] = 1
                elif fault == "mouse":
                    case["keys"] = 1
                elif fault == "member":
                    row["members"].popitem()
                elif fault == "different-boot":
                    row["boot"] = TOKEN
                else:
                    row["extra"] = True
                return canonical(row) + b"\n"

            with self.subTest(fault=fault):
                session = self.candidate()
                session.alter["cancel-witness"] = corrupt
                with self.assertRaises(ValueError):
                    session.exercise()
                self.assertNotIn("install", session.decisions)

    def test_only_the_reviewed_cancellation_inventory_is_readable(self):
        session = self.candidate()
        session.deny = "install"
        with self.assertRaises(PermissionError):
            session.exercise()
        request = session.request
        for changes in ({"case-update-pty/../extra": 1024}, {"case-install-pty/inputs.json": 8192},
                        {"case-update-pty/inputs.json": 65536}):
            with self.subTest(extra=tuple(changes)), patch.object(witness, "_read") as read:
                with self.assertRaises(ValueError):
                    read_witness(session.home, dict(request, names=request["names"] | changes))
                read.assert_not_called()

    def test_bad_seal_cannot_reach_collection(self):
        for change in (dict(rawBytes=14 * 1024**2 + 1), dict(bytes=8 * 1024**2 + 1), dict(bytes=True),
                       dict(members=39), dict(token=DEPLOYMENT), dict(boot=TOKEN),
                       dict(archiveSha256="a" * 63), dict(planSha256="a" * 64)):
            with self.subTest(change=tuple(change)):
                session = self.candidate()
                session.alter[PREFIX + "seal"] = lambda raw: canonical(document(raw) | change) + b"\n"
                with self.assertRaises(ValueError):
                    session.exercise()
                self.assertNotIn("collect", session.decisions)

    def test_resealed_disagreement_or_invalid_install_never_mints_a_proof(self):
        for fault in ("cancellation", "protected", "restoration", "authorization", "owner"):
            with self.subTest(fault=fault):
                session = self.candidate()
                if fault == "cancellation":
                    # This log is permitted to vary by the archive reader. Only the pre-install
                    # witness commits to its original digest.
                    session.files[journals.MIXED + "Xvfb.log"] = b"changed"
                else:
                    path = journals.INSTALL + "events.jsonl"
                    rows = [document(line) for line in session.files[path].splitlines()]
                    bad = {"protected": ("protected", "phase", "FAILED"),
                           "restoration": ("restored", "client", "wrong"),
                           "authorization": ("native-authorized-input", "identitySelected", 1),
                           "owner": ("closed", "controller", TOKEN)}
                    event, key, value = bad[fault]
                    next(r for r in rows if r["event"] == event)[key] = value
                    session.files[path] = journals.journal(rows)
                with self.assertRaises(ValueError):
                    session.exercise()
                self.assertIn(PREFIX + "collect", session.steps)
                self.assertNotIn(PREFIX + "collect", session.receipts)


if __name__ == "__main__":
    unittest.main()
