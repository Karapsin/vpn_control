"""Causal NF5 S4 private caller regressions with inert native I/O boundaries."""

import ast
import base64
from contextlib import contextmanager
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import textwrap
import time
from types import SimpleNamespace
import unittest
from unittest import mock
from uuid import uuid4

if os.name == "posix":
    from agent_tools import readiness
    from agent_tools import readiness_windows as windows
    from agent_tools import readiness_windows_login as login
    from agent_tools.tests import test_readiness_reservation_observation as reservation_tests


FIXTURE = Path(__file__).with_name("fixtures") / "windows_s4_enrollment_callers"
PROVENANCE_SHA256 = "737c206ddd790ba826e70ce746f7ce9ad83282d7ad64a0d88c241fd58349147c"
SID = "S-1-5-21-1-2-3-1004"
LEASE = "01234567:0000000000000001:0000000000000002"
PIN, LOCK, CAPTURE = "login-screen-pin", "login-lock-fixture", "login-field-capture"
SESSION = "2:9300001"
BOOT = "2026-12-02T15:16:31.5000000Z"
CONNECTION = "owned-fixture-route|qmp:1"
AGE_ADVANCE_MS = 61_034


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def fragments():
    raw = (FIXTURE / "provenance.json").read_bytes()
    if digest(raw) != PROVENANCE_SHA256:
        raise AssertionError("caller span provenance drift")
    index = json.loads(raw)
    compiled = {}
    for caller in index["callers"].values():
        for name, row in caller["spans"].items():
            path = FIXTURE / name
            raw = path.read_bytes()
            if path.is_symlink() or len(raw) != row["bytes"] or digest(raw) != row["sha256"]:
                raise AssertionError("retained caller span drift: " + name)
            if len(raw.splitlines()) != row["lastLine"] - row["firstLine"] + 1:
                raise AssertionError("retained caller line range drift: " + name)
            tree = ast.parse(textwrap.dedent(raw.decode("utf-8")), filename=str(path))
            ast.increment_lineno(tree, row["firstLine"] - 1)
            compiled[name] = compile(tree, str(path), "exec", dont_inherit=True)
    return compiled


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


class InertReferenceBoundary:
    """Only resource samples, a console state and a callable transport frontier."""

    def __init__(self, test, fixture, *, already_pinned=False, expire_at=None, unavailable=False):
        self.test = test
        self.fixture = fixture
        self.already_pinned = already_pinned
        self.expire_at = expire_at
        self.unavailable = unavailable
        self.state = "ready"
        self.effects = []
        self.dispatched_operations = []
        self.observations = []
        self.retained = {}
        self.source_packets = {}
        self.proof = None
        self.ids = {mode: str(uuid4()) for mode in (PIN, LOCK, CAPTURE)}
        self.idle_owner = SimpleNamespace(observe=self.observe_idle, reservation_proof=None, last_facts=None)
        self.ordinary_owner = SimpleNamespace(observe=self.observe_ordinary, last_facts=None)
        test.addCleanup(self.close)
        if already_pinned:
            fixture.now += AGE_ADVANCE_MS

    def close(self):
        if self.proof is not None:
            self.proof.close()
            self.proof = None

    def facts(self):
        return {**self.fixture.facts, "sessionFacts": {"boot": BOOT, "console": 2,
                    "session": {"Logon": 9300001, "User": "ordinary"}}}

    def observation(self, *, full_idle):
        return readiness.Observation(
            "owned-windows-test", self.fixture.machine, connection=CONNECTION, boot=BOOT,
            account=SID, session=SESSION, transport="ready", guest="running", guest_agent=True,
            ordinary_session=self.state, display="ready", owned=True, trusted=True, integrity=True,
            idle_visibility=readiness.IDLE_VISIBILITY if full_idle else frozenset(),
            idle_blockers=frozenset() if full_idle else frozenset({"reservations"}),
        )

    def observe_idle(self, requirements, deadline):
        self.close()
        self.fixture.census = self.fixture.measurement()
        # This is a full canonical ReservationProof from owned claim, intent
        # and QEMU/census fixture files. Only its millisecond clock is controlled.
        self.proof = self.fixture.observe(census=not self.unavailable)
        self.idle_owner.reservation_proof = self.proof
        self.idle_owner.last_facts = self.facts()
        self.observations.append(self.state)
        return self.observation(full_idle=self.proof.visibility_complete and not self.proof.blockers)

    def observe_ordinary(self, requirements, deadline):
        self.ordinary_owner.last_facts = self.facts()
        return self.observation(full_idle=False)

    def retain(self, name, value):
        self.test.assertNotIn(name, self.retained)
        self.retained[name] = value
        return value

    def program(self, binding, mode, operation, *, expected_sid, expected, original_operation, original_frame):
        self.test.assertEqual(SID, expected_sid)
        self.test.assertEqual(self.ids[mode], operation)
        self.test.assertEqual(login.expected_from_facts(self.facts()), expected)
        self.test.assertIsNone(original_operation)
        self.test.assertEqual(0, original_frame)
        self.source_packets[operation] = mode
        return json.dumps([mode, operation]).encode()

    @contextmanager
    def admitted_transport(self, root, host, operation, *, deadline, requirements):
        def revalidate():
            if self.source_packets[operation] == self.expire_at:
                self.fixture.now += AGE_ADVANCE_MS

        yield SimpleNamespace(revalidate=revalidate)

    @staticmethod
    def build_argv(config, host, *, command):
        stub = ast.parse(command[-1]).body[-1].value
        return json.loads(base64.b64decode(stub.args[0].args[0].value, validate=True))

    def dispatch(self, argv, *, stdin, stdout, stderr, timeout, check):
        self.test.assertEqual(subprocess.DEVNULL, stdin)
        mode, operation = argv
        self.test.assertEqual(self.source_packets[operation], mode)
        self.test.assertNotIn(mode, self.effects)
        self.effects.append(mode)
        self.dispatched_operations.append(operation)
        if mode == PIN:
            self.test.assertFalse(self.already_pinned, "the settled wallpaper must never be sent again")
            self.already_pinned = True
            self.fixture.now += AGE_ADVANCE_MS
            result = {"state": "screen-pinned"}
        elif mode == LOCK:
            self.test.assertTrue(self.already_pinned)
            self.test.assertEqual("ready", self.state)
            self.state = "locked"
            result = {"state": "intentional-lock-submitted"}
        else:
            self.test.assertEqual(CAPTURE, mode)
            self.test.assertEqual("locked", self.state)
            result = {"state": "field-capture-observed", "frames": 7}
        return SimpleNamespace(returncode=0, stderr=b"", stdout=json.dumps({
            "state": "observed", "login": result,
        }).encode())

    def scope(self):
        return {
            "idle_backend": self.idle_owner, "backend": self.ordinary_owner,
            "root": self.fixture.root, "host": self.fixture.spec["host"], "binding": self.fixture.binding,
            "sid": SID, "boot": BOOT, "steps": self.ids, "ids": {
                "connection": CONNECTION, "hostBoot": self.fixture.boot, "actor": self.fixture.actor,
            },
            "asdict": asdict, "base64": base64, "json": json, "subprocess": subprocess,
            "time": time, "uuid4": uuid4, "need": require, "readiness": readiness,
            "route_only": readiness.Requirements(frozenset({"transport"}), frozenset()),
            "interactive": readiness.Requirements(frozenset({"interactive_desktop"}), frozenset()),
            "guard": lambda: None, "retain": self.retain, "raw": self.retain, "observed_effects": {},
            "prior_lock": {"pinnedWallpaperOriginal": self.ids[PIN]},
            "current_idle": {"observation": {"session": SESSION}},
            "login": SimpleNamespace(program=self.program, expected_from_facts=login.expected_from_facts),
            "dispatch": SimpleNamespace(add_dispatch_guard=lambda admission, guard: None),
            "transport": SimpleNamespace(admitted_transport=self.admitted_transport,
                build_ssh_argv=self.build_argv, load_config=lambda root: None, run_ssh=self.dispatch),
        }


@unittest.skipUnless(os.name == "posix", "stock Windows readiness custody uses POSIX handles")
class S4EnrollmentCallerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.code = fragments()

    def fixture(self):
        case = reservation_tests.ReservationObservationTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        return case

    def locator_scope(self):
        case = self.fixture()
        external = case.write(".codex/deploy-census.secret", b"inert test file\n")
        lifecycle = case.write(".runtime/host-lifecycle.secret", b"inert test file\n")
        st = external.lstat()
        observed = []
        owners = []
        self.addCleanup(lambda: [owner.close() for owner in owners])

        def register(label, owner):
            owners.append(owner)
            return owner

        def observe(owner, requirements, deadline):
            observed.append((owner, requirements))
            return "inert idle observation"

        scope = {
            "ROOT": case.root, "Path": Path, "os": os, "stat": stat, "time": time,
            "windows": windows, "readiness": readiness, "need": require,
            "binding": case.binding, "sid": SID, "lease_generation": LEASE, "guard": lambda: None,
            "register": register, "approved": {
                "args": {"credentialFile": str(external)},
                "credentialPathStatOnly": [st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid,
                    st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns],
            },
            "prior_approved": {"credentialReferences": {"hostLifecycle": str(lifecycle)}},
        }
        return scope, observed, observe, external, lifecycle

    def run_locator(self, variant, scope, observe):
        with mock.patch.object(windows.WindowsBackend, "observe", new=observe), mock.patch.object(
            windows, "SecretFile", side_effect=AssertionError("credential contents opened")
        ):
            exec(self.code[f"locator-{variant}.binding.source"], scope)
            exec(self.code[f"locator-{variant}.first-observe.source"], scope)

    def qualify_locator(self, variant, subject):
        scope, observed, observe, _external, lifecycle = subject
        self.run_locator(variant, scope, observe)
        self.assertEqual("inert idle observation", scope["idle"])
        self.assertEqual(1, len(observed))
        owner, requirements = observed[0]
        self.assertIsInstance(owner, windows.WindowsBackend)
        self.assertEqual(str(lifecycle), owner.credential_file)
        self.assertIsNotNone(owner.credential_pin)
        self.assertEqual(frozenset({"transport"}), requirements.required)
        self.assertEqual(frozenset(), requirements.permitted_recoveries)

    def test_locator_actual_before_refuses_before_observe_then_fixed_uses_lifecycle(self):
        subject = self.locator_scope()
        with self.assertRaisesRegex(windows.providers.ProviderError, "^windows_credential_binding$"):
            self.qualify_locator("before", subject)
        self.assertEqual([], subject[1])
        self.assertNotIn("lifecycle", subject[0])
        self.qualify_locator("fixed", subject)

    def test_locator_corrected_caller_denies_external_or_loose_mode(self):
        for external_path in (True, False):
            with self.subTest(outside_runtime=external_path):
                scope, observed, observe, external, lifecycle = self.locator_scope()
                if external_path:
                    scope["prior_approved"]["credentialReferences"]["hostLifecycle"] = str(external)
                else:
                    lifecycle.chmod(0o644)
                with self.assertRaisesRegex(ValueError, "^approved-stock-host-lifecycle-path-metadata$"):
                    self.run_locator("fixed", scope, observe)
                self.assertEqual([], observed)
                self.assertNotIn("lifecycle", scope)

    def run_reference(self, variant, world):
        scope = world.scope()
        exec(self.code[f"lock-{variant}.effects.source"], scope)
        return scope

    def qualify_reference(self, variant, world):
        effects_before = list(world.effects)
        scope = self.run_reference(variant, world)
        self.assertEqual([LOCK, CAPTURE], world.effects[len(effects_before):])
        self.assertEqual({"priorScreenPin": world.ids[PIN], "lock": world.ids[LOCK],
                          "capture": world.ids[CAPTURE]}, scope["observed_effects"])
        self.assertEqual(7, scope["count"])
        for mode in (LOCK, CAPTURE):
            self.assertTrue(world.retained[f"{mode}-{world.ids[mode]}-0-last-local-fence"]["freshReservation"])
        self.assertFalse(any(name.startswith(PIN) for name in world.retained))

    def test_reference_actual_before_ages_then_fixed_refreshes_and_never_repins(self):
        world = InertReferenceBoundary(self, self.fixture())
        with self.assertRaisesRegex(ValueError, "^reservation_visibility_unavailable$"):
            self.qualify_reference("before", world)
        self.assertEqual([PIN], world.effects)
        self.assertEqual(["ready"], world.observations)
        self.assertEqual("ready", world.state)
        original_lock = f"{LOCK}-{world.ids[LOCK]}-0"
        self.assertIn(original_lock + "-intent", world.retained)
        self.assertNotIn(original_lock + "-callback", world.retained)
        with self.assertRaisesRegex(ValueError, "^reservation_visibility_unavailable$"):
            world.proof.guard()
        original_ids = dict(world.ids)
        world.ids = {PIN: original_ids[PIN], LOCK: str(uuid4()), CAPTURE: str(uuid4())}
        # The continuation has its own fresh operation IDs and evidence directory.
        world.retained = {}
        self.qualify_reference("fixed", world)
        self.assertNotIn(original_ids[LOCK], world.dispatched_operations)
        self.assertNotIn(original_ids[CAPTURE], world.dispatched_operations)
        self.assertEqual([original_ids[PIN], world.ids[LOCK], world.ids[CAPTURE]], world.dispatched_operations)
        self.assertEqual([PIN, LOCK, CAPTURE], world.effects)
        self.assertEqual(["ready", "ready", "locked"], world.observations)

    def test_reference_corrected_final_fence_denies_late_expiry_for_each_effect(self):
        for mode, admitted in ((LOCK, []), (CAPTURE, [LOCK])):
            with self.subTest(mode=mode):
                world = InertReferenceBoundary(self, self.fixture(), already_pinned=True, expire_at=mode)
                with self.assertRaisesRegex(ValueError, "^reservation_visibility_unavailable$"):
                    self.run_reference("fixed", world)
                self.assertEqual(admitted, world.effects)
                prefix = f"{mode}-{world.ids[mode]}-0"
                self.assertIn(prefix + "-intent", world.retained)
                self.assertNotIn(prefix + "-last-local-fence", world.retained)
                self.assertNotIn(prefix + "-callback", world.retained)
                self.assertFalse(any(name.startswith(PIN) for name in world.retained))

    def test_reference_corrected_missing_census_denies_before_local_dispatch_fence(self):
        world = InertReferenceBoundary(self, self.fixture(), already_pinned=True, unavailable=True)
        with self.assertRaisesRegex(ValueError, "^full-current-idle-and-no-blockers$"):
            self.run_reference("fixed", world)
        self.assertEqual([], world.effects)
        self.assertEqual({}, world.source_packets)


if __name__ == "__main__":
    unittest.main()
