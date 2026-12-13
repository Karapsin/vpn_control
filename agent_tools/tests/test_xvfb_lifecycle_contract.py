"""Causal checks for the owned Linux display qualification decisions."""

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from agent_tools.tests import red_gate


FIXTURE = Path(__file__).with_name("fixtures") / "xvfb_lifecycle_contract" / "observed-display-decisions.json"
FIXTURE_SHA256 = "062119d7def6d0c52eff0619fe48e0ab6b318fdea8bfb9efcd71603234ae9d4a"
BEFORE = "VPN_CONTROL_XVFB_LIFECYCLE_BEFORE"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def evaluate(fragment, namespace):
    raw = fragment["projection"].encode()
    if sha(raw) != fragment["projectionSha256"]:
        raise ValueError("preserved display decision changed")
    exec(compile(raw, "<preserved display lifecycle decision>", "exec"), namespace)


class XvfbLifecycleContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        raw = FIXTURE.read_bytes()
        if sha(raw) != FIXTURE_SHA256:
            raise ValueError("preserved display lifecycle fixture changed")
        cls.cases = json.loads(raw)

    def arm(self, key):
        return self.cases[key]["before" if os.environ.get(BEFORE) == "1" else "after"]

    def admitted(self, callback):
        try:
            callback()
        except (RuntimeError, ValueError, FileNotFoundError) as refusal:
            self.fail(str(refusal))

    def test_namespace_locale_reaches_owned_display(self):
        case = self.arm("locale")
        namespace = {key: "/owned/" + key.lower() for key in ("SDK", "ANDROID_USER", "GRADLE_USER", "GH")}
        evaluate(case["renderer"], namespace)
        env = namespace["environment"]
        self.admitted(lambda: evaluate(case["worker"], {"os": SimpleNamespace(environ=env)}))
        self.assertEqual({"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
                         {key: env[key] for key in ("LANG", "LC_ALL")})

    def test_current_namespace_admits_exact_trusted_connection_digest(self):
        case = self.cases["binding"]["actualInputs"]
        # Rebind only the source stream to owned local bytes. Keep the
        # observed e12 connection, dispatch and epoch policy values.
        source = b"bounded original source in the controlled test environment"
        namespace = {
            "require": require, "digest": sha, "host_source": source, "epoch": case["epoch"],
            "intent": case["intent"], "dispatch": {**case["admittedDispatch"], "sourceSha256": sha(source)},
            "closed": {**case["outcome"], "boundSourceSha256": sha(source)},
        }
        decision = self.arm("binding")
        self.admitted(lambda: evaluate(decision, namespace))
        private_epoch = {**case["epoch"], "trustedRoute": {"connection": "0" * 64}}
        self.assertNotEqual(private_epoch["trustedRoute"], case["epoch"]["trustedRoute"])
        with self.assertRaisesRegex(ValueError, "current namespace source, epoch or toolchain closure changed"):
            evaluate(decision, {**namespace, "epoch": private_epoch})

    def test_machine_id_generation_remains_distinct_from_libx11(self):
        case = self.cases["machine"]
        lib = case["actualLibX11"]
        arm = self.arm("machine")
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            machine = root / "machine-id"
            body = b"0123456789abcdef0123456789abcdef\n"
            machine.write_bytes(body)

            def observe(replace_during_check=False):
                calls = 0

                def held_machine_id(etc, source):
                    nonlocal calls
                    self.assertEqual((etc, source), (root, machine))
                    calls += 1
                    if replace_during_check and calls == 2:
                        replacement = root / "replacement"
                        replacement.write_bytes(body)
                        replacement.replace(machine)
                    with machine.open("rb") as stream:
                        current = os.fstat(stream.fileno())
                        return stream.read(), (current.st_dev, current.st_ino, current.st_mode)

                evaluate(arm, {"held_machine_id": held_machine_id, "etc": root, "machine": machine,
                              "sha": sha, "proof": {"sha256": sha(body)},
                              "PUBLISHED_REVIEW": {"currentDisplayInputs": {"files": {"/usr/lib/libX11.so.6": lib}}},
                              "libx11_public": {"path": lib["resolved"], "generation": lib["generation"],
                                                "sha256": lib["sha256"]}})

            self.admitted(observe)
            with self.assertRaisesRegex(RuntimeError, "host_machine_id_changed_at_close"):
                observe(replace_during_check=True)

    def test_authenticated_software_display_enforces_glx_absence(self):
        arm = self.arm("gpu")
        positive = self.cases["gpu"]["actualPositivePeer"]
        socket_path = PurePosixPath(positive["peerPath"].lstrip("\0"))
        namespace = {"success": SimpleNamespace(returncode=0), "positive": positive,
                     "proc": SimpleNamespace(pid=positive["peerPid"]), "socket_path": socket_path}
        self.admitted(lambda: evaluate(arm["authorizedPeerGate"], namespace))
        # The routine control checks the application decision for an
        # authenticated peer that advertises GLX. The vendor crash itself
        # was observed and rerun on the original native Xvfb host.
        with self.assertRaisesRegex(RuntimeError, "actual_X11_headless_GLX_policy"):
            evaluate(arm["authorizedPeerGate"], {**namespace, "positive": {**positive, "glxPresent": True}})
        launch = {"BIN": Path("/owned/bin/Xvfb"), "write_fd": 11, "scope": Path("/owned")}
        evaluate(arm["argv"], launch)
        argv = launch["argv"]
        self.assertEqual(["-extension", "GLX"], argv[argv.index("-extension"):argv.index("-extension") + 2])
        self.assertEqual(["-nolisten", "tcp"], argv[argv.index("-nolisten"):argv.index("-nolisten") + 2])

    def test_dynamic_display_lock_is_optional_with_real_file_custody(self):
        arm = self.arm("locks")
        with tempfile.TemporaryDirectory() as scratch:
            scope = Path(scratch)
            socket_path, selected, startup = (scope / name for name in ("X1", ".X1-lock", ".X0-lock"))
            pid = os.getpid()
            # This projection begins after native socket ownership admission.
            # The actual socket/PID/peer proof is pinned in the native receipt.
            socket_path.touch()
            startup.write_bytes(f"{pid:10d}\n".encode())
            native_os = SimpleNamespace(**vars(os))
            native_os.geteuid = lambda: scope.stat().st_uid
            native_os.O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
            native_os.O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
            namespace = {"os": native_os, "stat": stat, "TMP": scope, "lock_path": selected,
                         "socket_path": socket_path, "proc": SimpleNamespace(pid=pid), "d": scope.stat()}
            self.admitted(lambda: evaluate(arm, namespace))
            pins = namespace["lock_generations"]
            self.assertIsNone(pins[selected])
            self.assertEqual(namespace["generation"](startup.lstat()), pins[startup])
            self.assertEqual({selected, startup}, set(pins))
            foreign = f"{pid + 1:10d}\n".encode()
            selected.write_bytes(foreign)
            with self.assertRaisesRegex(RuntimeError, "exact_owned_display_lock"):
                evaluate(arm, namespace)
            self.assertEqual(foreign, selected.read_bytes())
            namespace["named"] = {socket_path: namespace["generation"](socket_path.lstat())}
            closure = self.cases["locks"]["closure"]
            evaluate(closure, namespace)
            self.assertFalse(namespace["socket_and_lock_absent"])
            socket_path.unlink()
            selected.unlink()
            evaluate(closure, namespace)
            self.assertFalse(namespace["socket_and_lock_absent"])
            startup.unlink()
            evaluate(closure, namespace)
            self.assertTrue(namespace["socket_and_lock_absent"])

    def test_actual_preserved_display_decisions_fail_all_five_oracles(self):
        if not red_gate.red_required(self, FIXTURE):
            return
        names = ("test_namespace_locale_reaches_owned_display",
                 "test_current_namespace_admits_exact_trusted_connection_digest",
                 "test_machine_id_generation_remains_distinct_from_libx11",
                 "test_authenticated_software_display_enforces_glx_absence",
                 "test_dynamic_display_lock_is_optional_with_real_file_custody")
        result = unittest.TestResult()
        with mock.patch.dict(os.environ, {BEFORE: "1"}):
            unittest.TestSuite(type(self)(name) for name in names).run(result)
        self.assertEqual(5, result.testsRun)
        self.assertEqual([], result.errors)
        self.assertEqual(5, len(result.failures), result.failures)
        failures = {test._testMethodName: failure for test, failure in result.failures}
        for name, reason in zip(names, ("qualified_worker_utf8_environment_changed",
                                       "current namespace source, epoch or toolchain closure changed",
                                       "host_machine_id_changed_at_close",
                                       "RuntimeError not raised", "No such file or directory"), strict=True):
            self.assertIn(reason, failures[name])


if __name__ == "__main__":
    unittest.main()
