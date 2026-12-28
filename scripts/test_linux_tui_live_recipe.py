"""Synthetic Ubuntu live continuation. No command, guest or network access."""
from dataclasses import replace
import json
from pathlib import Path
import shlex
import tempfile
import sys
import unittest
import uuid

if sys.platform == "win32":
    if __name__ == "__main__":
        sys.exit(0)
    raise unittest.SkipTest("The Linux guest helpers require POSIX accounts and file descriptors")

from scripts import test_linux_tui_live_evidence as samples
from scripts.integration import linux_tui_collect as collector
from scripts.integration import linux_tui_live_recipe as recipe
from scripts.integration import linux_tui_receipts as package
from scripts.integration import linux_tui_upload as upload
from scripts.integration.linux_tui_recipe import DRIVERS, HOME, Guest, Result, canonical, document, sha

AUTO = ["case-autostart-pty", "case-autostart-xterm"]
LIVE = ["case-subscription-pty", "case-subscription-xterm", "case-gui-xterm", "case-runtime-pty", "case-runtime-xterm"]
RUNTIME = "fdf44dd63aa9d04668f37629067aa6bd008e04b993dd3825ea829f17919af765"
TOKENS = {kind: str(uuid.UUID(int=i, version=4)) for i, kind in enumerate(("fresh", "autostart", "live"), 100)}


def collect_names(kind):
    token = TOKENS[kind]
    return ["upload-collect-" + token, *(f"collect-{token}-{op}" for op in ("seal", "status", "collect"))]


ORDER = [*AUTO, *collect_names("autostart"), "traffic", "traffic-live", *LIVE, "traffic-stop", *collect_names("live")]


def fresh_proof(guest, pins):
    result = dict(boot=guest.boot, evidence=HOME, manifestSha256="a" * 64, tier="full", method="all",
                  results=dict(pty="passed", xterm="passed"))
    names = package.receipt_names(dict(family="deb", mode="fresh", passName="pass-test_001"))
    receipts = {name: sha(name.encode()) for name in names}
    receipts["tui/pass-test_001/result.json"] = sha((json.dumps(result, sort_keys=True) + "\n").encode())
    tree = {k: v for k, v in pins["inputSha256"].items() if k.startswith("/opt/vpn-control/")}
    stage = {f"scripts/linux_tui_{mod}.py": sha(guest.drivers[f"scripts/linux_tui_{mod}.py"])
             for mod in package.MODULES}
    stage["target/vpn-control_2.4.0-1_amd64.deb"] = guest.target
    return dict(family="deb", mode="fresh", source=guest.source, manifestSha256=result["manifestSha256"],
                targetSha256=guest.target, stageSha256=stage, installedSha256=dict(target=tree),
                archiveSha256="b" * 64, receiptSha256=receipts)


class Fixture:
    """Supply closed synthetic replies. The real collectors and both live readers inspect the bytes."""

    def __init__(self):
        sample = samples.Sample()
        pins = {k: v for k, v in sample.pins.items() if k not in ("traffic", "archiveSha256")}
        pins["runtimeSha256"] = RUNTIME
        drivers = {p: f"{DRIVERS}/{p}".encode() for p in recipe._DRIVERS}
        guest = Guest(source=pins["source"], distribution="ubuntu", family="deb", target="d" * 64,
                      deployment=str(uuid.UUID(int=22, version=4)), boot=pins["boot"], correlation="",
                      port=1, cloud={}, tokens=TOKENS.copy(), drivers=drivers,
                      collector=Path(collector.__file__).read_bytes())
        observer = Path(recipe.__file__).with_name("linux_tui_traffic_owner.py").read_bytes()
        proof = fresh_proof(guest, pins)
        self.guest = guest
        self.inputs = recipe.Inputs("c" * 64, collector.canonical(proof), collector.canonical(pins), observer)
        self.request = dict(binding=self.inputs.binding, collector=TOKENS["live"], boot=guest.boot,
                            driver=sha(drivers["scripts/integration/linux_acceptance_traffic.py"]),
                            installed=proof["receiptSha256"]["tui/installed.json"], owner=sha(observer))
        self.info = dict(boot=guest.boot, pid=197, start="123", url=samples.URL, subscription=samples.SUB)
        ready = json.dumps(dict(pid=197, socks=dict(A=28081, B=28082, slow=28083), url=samples.URL,
                                subscription=samples.SUB, boot=guest.boot, start="123")).encode()
        generation = dict(root=[88, 1234], pid=197, waiterPid=196, ticks=123, waiterTicks=122,
                          intent=sha(canonical(self.request)))
        self.row = dict(generation, readySha256=sha(ready))
        waited = dict(exit=0, stopped=True, bytes={"owner-out": 0, "owner-err": 0},
                      generation=sha(canonical(generation)))
        self.stop = dict(waited=waited, readySha256=sha(ready), stopSha256=sha(b""))
        sample.parts["live"]["traffic/ready.json"] = ready
        self.parts = sample.parts


class Stub:
    def __init__(self, base: Fixture, directory: Path):
        self.base, self.directory = base, directory
        self.decisions, self.commands, self.completed, self.metadata = {}, {}, {}, {}
        self.reject, self.fail, self.duplicate, self.changed_archive = None, None, None, None
        self.overrides = {}

    def approve(self, phase, review):
        if self.reject == phase:
            raise PermissionError("Test declined the phase")
        self.decisions[phase] = (len(self.commands), review)

    def upload(self, files):
        self.plan = document(files["plan.json"])
        part = self.plan["kind"]
        evidence = dict(self.base.parts[part])
        evidence["verified-runtime-copies.json"] = collector._copies(self.plan)
        if self.changed_archive == part:
            # Stay within the exact projection and seal bounds but break a client restoration or ready identity.
            if part == "autostart":
                evidence["case-autostart-pty/pty-keyboard-autostart/tty-1/after"] = b"wrong\n"
            else:
                evidence["traffic/ready.json"] += b"\n"
        self.data, size = collector._compress(self.plan, lambda path, limit: evidence[path])
        summary = collector._summary(self.plan, self.data, size, "f" * 64)
        self.seal = collector.canonical(summary) + b"\n"
        raw = "".join(f"{sha(v)}  ./{k}\n" for k, v in sorted(files.items())).encode()
        upload.uploaded(raw, upload.hashes(files))
        return raw

    def reply(self, name):
        if name in AUTO + LIVE:
            _, case, term = name.split("-")
            rows = [f"[linux-tui] {term}-{method}-{case}" for method in ("keyboard", "mixed", "mouse")]
            return ("\n".join(rows) + "\n[linux-tui] 3 cases passed\n").encode()
        if name == "traffic":
            return canonical(self.base.row) + b"\n"
        if name == "traffic-live":
            return (repr(self.base.info) + "\n").encode()
        if name == "traffic-stop":
            return canonical(self.base.stop) + b"\n"
        if name.endswith(("-seal", "-status")):
            return self.seal
        if name.endswith("-collect"):
            return self.data
        raise AssertionError("Unexpected job")

    def step(self, name, command, *, files=None, metadata=None, archive=None, check=None):
        if ORDER[len(self.commands)] != name:
            raise AssertionError("Unexpected step order")
        self.commands[name] = command
        self.metadata[name] = metadata
        if self.fail == name:
            raise ConnectionError("Unknown synthetic result")
        raw = self.upload(files) if files else self.reply(name)
        if name in self.overrides:
            raw = self.overrides[name](raw)
        path = self.directory / name
        if archive:
            if len(raw) != archive["bytes"] or sha(raw) != archive["archiveSha256"]:
                raise AssertionError("Invalid archive handoff")
            path.write_bytes(raw)
            path.chmod(0o600)
            check(path)
        elif not files:
            check(raw)
        digest = sha((name + command).encode() + raw)
        if self.duplicate == name:
            digest = self.completed["traffic"].receipt
        self.completed[name] = Result(raw, digest, path)
        return self.completed[name]


class LiveRecipe(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = Fixture()

    def stub(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return Stub(self.base, Path(tmp.name).resolve(strict=True))

    def exercise(self, session, guest=None, inputs=None):
        return recipe.run(session, guest or self.base.guest, inputs or self.base.inputs)

    def test_exact_18_jobs_and_21_cases(self):
        session = self.stub()
        result = self.exercise(session)
        self.assertEqual(list(session.completed), ORDER)
        self.assertEqual([(k, v[0]) for k, v in session.decisions.items()],
                         [("autostart-exercise", 0), ("autostart-collect", 5),
                          ("live-exercise", 6), ("live-collect", 17)])
        proofs = result["proofs"]
        self.assertEqual(collector.canonical(proofs["live-inputs"]), self.base.inputs.pins)
        self.assertEqual(proofs["autostart"], dict(verifiedTransfer=result["seals"]["autostart"]["archive"],
                                                   pending="live"))
        self.assertEqual(proofs["live"]["counts"]["cases"], 21)
        self.assertEqual(proofs["live"]["counts"]["clients"], 45)
        self.assertEqual(proofs["live"]["counts"]["fetches"], 24)
        self.assertEqual(result["fixture"], dict(
            boot=self.base.guest.boot, pid=197, ticks=123, readySha256=self.base.row["readySha256"],
            stopReceiptSha256=session.completed["traffic-stop"].receipt,
            liveArchiveSha256=result["seals"]["live"]["archive"]))
        self.assertEqual(session.metadata["traffic"], {"owner-intent.json": canonical(self.base.request)})
        prior = sha(self.base.inputs.fresh)
        for part, count in (("autostart", 51), ("live", 283)):
            upload_job, seal, status, collect = collect_names(part)
            proof = result["seals"][part]
            meta = session.metadata[upload_job]
            self.assertEqual(meta["pins.json"], self.base.inputs.pins)
            self.assertEqual(proof["plan"], sha(meta["plan.json"]))
            self.assertEqual(proof["members"], count)
            self.assertEqual(proof["seal"], sha(session.completed[status].out))
            self.assertEqual(proof["archive"], sha(session.completed[collect].out))
            self.assertEqual(session.completed[seal].out, session.metadata[collect]["transferred.json"] + b"\n")
            self.assertIn("--archive-sha256 " + proof["archive"], session.commands[collect])
            self.assertEqual(session.decisions[part + "-collect"][1], proof)
            self.assertEqual(session.decisions[part + "-exercise"][1]["previous"], prior)
            prior = sha(collector.canonical(proofs[part]))
        self.assertNotIn("/home/", repr(session.decisions))
        self.assertNotIn("traffic/", repr(result))

    def test_fixed_guards_surround_the_only_permitted_commands(self):
        session = self.stub()
        self.exercise(session)
        lock = upload.lock_command(DRIVERS, upload.hashes(self.base.guest.drivers)) + "\n"

        def observer(action):
            observed = self.base.row if action in ("stop", "check") else None
            return shlex.join(("/usr/bin/python3", "-IBS", "-c", self.base.inputs.observer.decode(), action,
                               canonical(self.base.request).decode(), canonical(observed).decode()))

        expected = {"traffic": ("begin",), "traffic-live": ("check", "check"), "traffic-stop": ("stop",)}
        expected.update({name: ("clear", "clear") if name in AUTO else ("check", "check") for name in AUTO + LIVE})
        for name, checks in expected.items():
            body = session.commands[name]
            self.assertTrue(body.startswith(lock))
            self.assertLess(len(body.encode()), 120 << 10)
            code = body[len(lock):]
            self.assertTrue(code.endswith(observer(checks[-1])))
            if len(checks) == 2:
                self.assertTrue(code.startswith(observer(checks[0]) + "\n"))
            if name in AUTO + LIVE:
                _, case, term = name.split("-")
                command = code[len(observer(checks[0])) + 1:-len(observer(checks[-1])) - 1]
                self.assertIn(f'test ! -e "$HOME/{name}"; test ! -L "$HOME/{name}"', command)
                self.assertIn("ip -o link show type tun", command)
                self.assertIn(f"--guest-boot-id {self.base.guest.boot} --method all --terminal {term} "
                              f"--guest-case {case} ", command)
                self.assertEqual("--traffic-dir" in command, name in LIVE)
                self.assertEqual("--runtime-sha256 " + RUNTIME in command, case == "runtime")
                self.assertTrue(command.endswith(f"--evidence /home/vpnfixture/{name} "))

    def test_unqualified_binding_files_fresh_install_and_tokens_never_reach_a_decision(self):
        guest, inputs = self.base.guest, self.base.inputs
        proof, pins = document(inputs.fresh), document(inputs.pins)
        for changes in (dict(binding="bad"), dict(observer=inputs.observer + b"\n"),
                        dict(fresh=canonical(dict(proof, mode="upgrade"))),
                        dict(fresh=canonical(dict(proof, installedSha256={"target": {}}))),
                        dict(fresh=canonical(dict(proof, receiptSha256={}))),
                        dict(pins=canonical(dict(pins, runtimeBytes=True))),
                        dict(pins=canonical(dict(pins, runtimeSha256="0" * 64))),
                        dict(pins=canonical(dict(pins, source="1" * 40))),
                        dict(pins=inputs.pins + b"\n")):
            session = self.stub()
            with self.assertRaises(ValueError):
                self.exercise(session, inputs=replace(inputs, **changes))
            self.assertFalse(session.decisions or session.commands)
        for changes in (dict(family="rpm"), dict(distribution="arch"), dict(boot=guest.boot + "\n"),
                        dict(tokens=dict(TOKENS, live=TOKENS["autostart"])),
                        dict(tokens=dict(TOKENS, live=guest.boot)), dict(collector=b"foreign"),
                        dict(drivers=guest.drivers | {"scripts/other.py": b"other"}),
                        dict(drivers=guest.drivers | {"scripts/linux_tui_guest.py": b"other"})):
            session = self.stub()
            with self.assertRaises(ValueError):
                self.exercise(session, guest=replace(guest, **changes))
            self.assertFalse(session.decisions or session.commands)

    def test_each_declined_approval_stops_at_its_own_boundary(self):
        for phase, end in (("autostart-exercise", 0), ("autostart-collect", 5),
                           ("live-exercise", 6), ("live-collect", 17)):
            session = self.stub()
            session.reject = phase
            with self.assertRaises(PermissionError):
                self.exercise(session)
            self.assertEqual(list(session.commands), ORDER[:end])

    def test_uncertain_job_never_retries_or_retires_the_fixture(self):
        for failed in ("traffic", *LIVE, "traffic-stop"):
            session = self.stub()
            session.fail = failed
            with self.assertRaises(ConnectionError):
                self.exercise(session)
            self.assertEqual(list(session.commands), ORDER[:ORDER.index(failed) + 1])
            self.assertEqual(list(session.completed), ORDER[:ORDER.index(failed)])

    def test_wrong_owner_receipt_status_or_output_never_yields_a_completion(self):
        changes = [("traffic", lambda raw, patch=p: canonical(document(raw) | patch) + b"\n") for p in (
            dict(waiterPid=197), dict(waiterTicks=124), dict(pid=True), dict(root=[88, 1234, 2]),
            dict(intent="2" * 64), dict(readySha256="2" * 64))]
        changes.extend((name, lambda raw: raw + b"\n") for name in
                       (AUTO[0], ORDER[3], ORDER[4], "traffic-live", LIVE[-1], "traffic-stop", ORDER[16]))
        changes.append(("traffic-stop", lambda raw: raw.replace(b'"exit":0', b'"exit":1')))
        changes.append((ORDER[3], lambda raw: canonical(document(raw) | {"members": True}) + b"\n"))
        for name, change in changes:
            session = self.stub()
            session.overrides[name] = change
            with self.assertRaises(ValueError):
                self.exercise(session)
            self.assertEqual(list(session.completed), ORDER[:ORDER.index(name)])

    def test_duplicate_stop_receipt_blocks_collection(self):
        session = self.stub()
        session.duplicate = "traffic-stop"
        with self.assertRaisesRegex(ValueError, "Repeated"):
            self.exercise(session)
        self.assertEqual(list(session.commands)[-1], "traffic-stop")

    def test_both_approved_archives_still_require_content_before_completion(self):
        for part in ("autostart", "live"):
            session = self.stub()
            session.changed_archive = part
            with self.assertRaisesRegex(ValueError, f"Unverified Ubuntu {part} archive"):
                self.exercise(session)
            self.assertEqual(list(session.commands)[-1], collect_names(part)[-1])
            self.assertNotIn(collect_names(part)[-1], session.completed)

    def test_final_proof_reads_the_same_original_autostart_archive(self):
        session = self.stub()
        auto, final = (collect_names(part)[-1] for part in ("autostart", "live"))

        def altered_first(raw):
            session.completed[auto].path.write_bytes(b"substituted")
            return raw

        session.overrides[final] = altered_first
        with self.assertRaisesRegex(ValueError, "Unverified Ubuntu live archive"):
            self.exercise(session)
        self.assertNotIn(final, session.completed)


if __name__ == "__main__":
    unittest.main()
