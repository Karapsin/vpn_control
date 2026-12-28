"""Deterministic receipts from injected readers. No host inspection or action callbacks."""
import errno
from pathlib import PurePosixPath
import unittest

if __package__:
    from .integration import linux_tui_capacity_window as policy
else:
    from integration import linux_tui_capacity_window as policy


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


class Fixture:
    """Only the observer's exception and sample protocol, with no system resources."""
    need = staticmethod(need)
    PROC = PurePosixPath("/proc")
    PROTECTED = {"sing-box", "systemd"}
    NAMES = ("qemu-", "emulator")

    def __init__(self, *rows):
        self.os = self
        self.rows = list(rows)
        self.now = 10.0
        self.checks = self.scans = self.reads = self.lstats = self.completed = 0
        self.fail_scan = None
        self.pid = 905503
        self.name = "transient"
        self.exe = ""
        self.denied = False
        self.link_error = self.after_error = errno.ENOENT
        self.wrong_file = False
        self.hidden = False
        self.events = {}
        self.args = dict(check=self.check, audit=self.audit, clock=self)

    def check(self):
        self.checks += 1

    def audit(self, name, data):
        need(name not in self.events, "duplicate observation")
        self.events[name] = data

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds

    def getuid(self):
        return 1000

    def readlink(self, path):
        if self.wrong_file:
            path = path.with_name("stat")
        raise OSError(self.link_error, "fixture", str(path))

    def lstat(self, path):
        self.lstats += 1
        need(path == self.PROC / str(self.pid), "wrong PID")
        if self.after_error is not None:
            raise OSError(self.after_error, "fixture", str(path))
        return object()

    def visible(self, proc):
        need(proc == self.PROC and not self.hidden, "hidden_proc")

    def actors(self, wanted):
        self.scans += 1
        if self.scans != self.fail_scan:
            return
        proc, pid = self.PROC, self.pid
        path, denied, uid = proc / str(pid), self.denied, self.getuid()
        state, ticks, flags = b"S", 1200, 0
        name, exe, comm = self.name, self.exe, self.name.encode() + b"\n"
        try:
            self.readlink(path / "exe")
        except (FileNotFoundError, ProcessLookupError):
            need(False, "process_visibility_unknown")

    def sample(self):
        self.reads += 1
        options = self.rows.pop(0) if self.rows else {}
        psi = options.get("psi", dict(some=0.0, full=0.0))
        mem = dict(MemTotal=options.get("physical", 100), MemAvailable=options.get("available", 80),
                   SwapTotal=options.get("total", 20), SwapFree=options.get("free", 10))
        vm = dict(pswpin=1, pswpout=options.get("out", 20), oom_kill=options.get("oom", 0))
        need(psi == dict(some=0.0, full=0.0), "host_pressure")
        return dict(physical=mem["MemTotal"], availableMemoryBytes=mem["MemAvailable"],
                    swapFree=mem["SwapFree"], swapTotal=mem["SwapTotal"], psi="normal",
                    psiSomeAvg10=0.0, psiFullAvg10=0.0, observedAtUnixMs=int(self.now * 1000),
                    vmstat=dict(pswpin=1, pswpout=vm["pswpout"], oomKill=vm["oom_kill"]))

    def measurement(self, a, b):
        need(all((not s["swapTotal"] or s["swapFree"]) and s["availableMemoryBytes"] <= s["physical"]
                 for s in (a, b)), "invalid_sample")
        need(a["vmstat"] == b["vmstat"] and a["swapFree"] <= b["swapFree"], "unstable_sample")

    def census(self, manifest, phase, *, birth):
        self.actors(birth)
        a = self.sample()
        self.sleep(1.5)
        b = self.sample()
        self.actors(birth)
        self.measurement(a, b)
        self.completed += 1
        self.original = dict(manifest=manifest, phase=phase, birth=birth, samples=[a, b])
        return self.original

    def inspect(self, phase="exited", birth=None):
        return policy.census(self, {}, phase, birth=birth, **self.args)

    def pace(self, phase="admit"):
        return policy.wait_stable(self, phase, **self.args)


PRESSURE = dict(psi=dict(some=0.9, full=0.0))


class Timing(unittest.TestCase):
    def test_recorded_pressure_and_paging_counters(self):
        def counters(available, free, out):
            return dict(physical=63158000 * 1024, total=15728640 * 1024,
                        available=available * 1024, free=free * 1024, out=out)

        # The observed preparations spiked to 0.90 PSI, then free swap fell from 84 KiB to 12 KiB.
        high = dict(counters(26092500, 84, 78939219), **PRESSURE)
        normal = counters(25878664, 12, 78939219)
        f = Fixture(*([high] * 12 + [normal] * 8))
        f.pace()
        self.assertEqual(f.events["admit"]["unsettled"], 13)
        self.assertIs(f.inspect("start"), f.original)
        self.assertEqual((f.reads, f.completed), (19, 1))

        # In a later quiet pair, pswpout increased by 18 during the census.
        a = counters(24902972, 1352, 78941527)
        b = counters(25652548, 1276, 78941545)
        f = Fixture(a, b, b, b)
        actual = f.inspect("bootstrap")
        failed = f.events["reading-bootstrap-00"]["readings"]
        self.assertEqual([x["swapout"] for x in failed], [78941527, 78941545])
        self.assertEqual([x["vmstat"]["pswpout"] for x in actual["samples"]], [78941545] * 2)
        self.assertEqual((f.scans, f.reads, f.completed), (4, 4, 1))

    def test_quiet_interval_and_fresh_reads(self):
        for phase, seconds in (("bootstrap", 3), ("admit", 3), ("promotion", 8), ("terminal-proof", 3)):
            f = Fixture(PRESSURE, dict(free=0), {}, {})
            f.pace(phase)
            self.assertEqual(f.now - 10, seconds + 2)
            self.assertEqual(f.events[phase]["unsettled"], 2)
            self.assertEqual(f.events[phase]["observed"], seconds + 1)
            self.assertEqual(f.completed, 0)
            self.assertIs(f.inspect(), f.original)
            self.assertEqual((f.scans, f.completed), (2, 1))

    def test_restarts_for_swap_movement_even_without_pressure(self):
        f = Fixture(dict(out=19), dict(out=20), dict(free=9))
        f.pace()
        self.assertEqual((f.reads, f.events["admit"]["unsettled"]), (7, 2))

    def test_entire_pair_replaced_on_transient_read(self):
        for a, b, reason in ((dict(out=19), {}, "unstable_sample"), ({}, dict(free=9), "unstable_sample"),
                             ({}, dict(free=0), "invalid_sample"), ({}, PRESSURE, "host_pressure")):
            f = Fixture(a, b)
            result = f.inspect()
            self.assertIs(result, f.original)
            self.assertEqual([x["vmstat"]["pswpout"] for x in result["samples"]], [20, 20])
            self.assertEqual((f.scans, f.reads, f.completed), (3 if b == PRESSURE else 4, 4, 1))
            self.assertEqual(f.events["reading-exited-00"]["reason"], reason)
            self.assertEqual(len(f.events["reading-exited-00"]["readings"]), 2)

    def test_zero_configured_swap_is_valid(self):
        row = dict(total=0, free=0)
        f = Fixture(row, row)
        self.assertIs(f.inspect("start"), f.original)
        self.assertEqual(f.events, {})

    def test_bad_samples_and_oom_do_not_retry(self):
        for row in (dict(oom=1), dict(out=19), dict(out=21, total=19), dict(available=101, free=0),
                    dict(psi=dict(some=0.1)), dict(psi=dict(some=-1, full=0)),
                    dict(psi=dict(some=float("nan"), full=0))):
            f = Fixture({}, row)
            with self.assertRaises(ValueError):
                f.inspect()
            self.assertEqual((f.reads, f.completed), (2, 0))
            with self.assertRaises(ValueError):
                Fixture({}, row).pace()

    def test_oom_between_windows_holds(self):
        f = Fixture({}, PRESSURE, dict(oom=1), dict(oom=1))
        with self.assertRaises(ValueError):
            f.inspect()
        self.assertEqual(f.reads, 4)

    def test_bounded_without_progress(self):
        for func, bound, seconds in (("inspect", 90, 270), ("pace", 300, 300)):
            f = Fixture(*([PRESSURE] * 400))
            with self.assertRaisesRegex(ValueError, "expired|no stable"):
                getattr(f, func)()
            self.assertEqual((f.reads, len(f.events), f.now - 10), (bound, bound, seconds))
            self.assertEqual(f.completed, 0)

    def test_wrong_role_or_birth_never_reads(self):
        f = Fixture()
        for phase, birth in (("reserve", None), ("exited", {}), ("running", None),
                             ("running", dict(qemuPid="905503", startTicks=33)),
                             ("running", dict(qemuPid=905503, startTicks=False))):
            with self.assertRaises(ValueError):
                f.inspect(phase, birth)
        with self.assertRaises(ValueError):
            f.pace("reserve")
        self.assertEqual((f.scans, f.reads), (0, 0))

    def test_checks_audit_and_unrelated_errors_never_replayed(self):
        for part in ("check", "audit", "census", "sample"):
            f = Fixture(PRESSURE)
            calls = []
            def stop(*args, **kwargs):
                calls.append(True)
                raise ValueError("host_pressure")
            if part in f.args:
                f.args[part] = stop
            else:
                setattr(f, part, stop)
            with self.assertRaisesRegex(ValueError, "host_pressure"):
                f.inspect()
            self.assertEqual(calls, [True])
        f = Fixture()
        def interrupted():
            raise InterruptedError
        f.args["check"] = interrupted
        with self.assertRaises(InterruptedError):
            f.pace()
        self.assertEqual(f.reads, 0)


class Visibility(unittest.TestCase):
    def fixture(self, when=1):
        f = Fixture()
        f.fail_scan = when
        return f

    def test_only_a_whole_new_census_after_enoent(self):
        for when in (1, 2):
            f = self.fixture(when)
            other = dict(qemuPid=111, startTicks=222)
            result = f.inspect("running", other)
            self.assertIs(result["birth"], other)
            self.assertEqual((f.scans, f.reads, f.lstats, f.completed), (when + 2, 2 * when, 1, 1))
            self.assertEqual(f.events["reading-running-00"]["reason"], "process_visibility_unknown")
            self.assertNotIn(f.name, repr(f.events))

    def test_no_retry_for_known_or_possible_guest_or_ambiguous_source(self):
        for key, value in (("name", "qemu-system"), ("name", "sing-box"), ("name", "emulator"),
                           ("denied", True), ("wrong_file", True), ("exe", "already-observed"),
                           ("link_error", errno.ESRCH), ("link_error", errno.EACCES), ("hidden", True)):
            f = self.fixture()
            setattr(f, key, value)
            with self.assertRaises((ValueError, PermissionError)):
                f.inspect()
            self.assertEqual((f.scans, f.lstats, f.completed), (1, 0, 0))
        f = self.fixture()
        with self.assertRaisesRegex(ValueError, "process_visibility_unknown"):
            f.inspect("running", dict(qemuPid=f.pid, startTicks=99))
        self.assertEqual((f.scans, f.lstats), (1, 0))

    def test_confirm_absence_cannot_use_access_failures_or_presence(self):
        for fault in (None, errno.EPERM, errno.EACCES, errno.EIO, errno.ESRCH):
            f = self.fixture()
            f.after_error = fault
            with self.assertRaises((ValueError, OSError)):
                f.inspect()
            self.assertEqual((f.scans, f.lstats, f.completed), (1, 1, 0))

    def test_nested_or_masked_failures_stay_held(self):
        def nested(path):
            def unrelated():
                raise FileNotFoundError(errno.ENOENT, "fixture", str(path))
            unrelated()

        def hidden(path):
            try:
                raise PermissionError
            except PermissionError:
                raise FileNotFoundError(errno.ENOENT, "fixture", str(path))

        def wrong(path):
            raise FileNotFoundError(errno.ENOENT, "fixture", str(path.parent / "12345"))

        for method in ("readlink", "lstat"):
            for op in (nested, hidden, wrong):
                f = self.fixture()
                setattr(f, method, op)
                with self.assertRaisesRegex(ValueError, "process_visibility_unknown"):
                    f.inspect()
                self.assertEqual((f.scans, f.completed), (1, 0))

    def test_still_guarded_between_disappearance_and_full_scan(self):
        f = self.fixture()
        def guard():
            if f.lstats:
                raise InterruptedError
        f.args["check"] = guard
        with self.assertRaises(InterruptedError):
            f.inspect()
        self.assertEqual((f.scans, f.reads, f.completed, len(f.events)), (1, 0, 0, 1))

    def test_bare_text_and_chained_error_are_not_the_observer(self):
        f = self.fixture()
        try:
            try:
                f.readlink(f.PROC / str(f.pid) / "exe")
            except FileNotFoundError:
                need(False, "process_visibility_unknown")
        except ValueError as exc:
            self.assertFalse(policy.vanished_process(f, exc, check=f.check, clock=f))
        self.assertEqual((f.lstats, f.now), (0, 10))


if __name__ == "__main__":
    unittest.main()
