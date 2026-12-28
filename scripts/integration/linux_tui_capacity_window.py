"""Bounded pacing for the independently authenticated, read-only Linux capacity observer.

Only call this before any request or effect. A failed reading cannot serve as a
successful census. The caller retains the original guards and records each failure.
"""
import errno
import math
import stat
from pathlib import PurePosixPath
import time

QUIET = {"bootstrap": 3, "admit": 3, "promotion": 8, "terminal-proof": 3}
PHASES = ("bootstrap", "start", "running", "exited")
TRANSIENT = ("host_pressure", "unstable_sample", "invalid_sample", "process_visibility_unknown", "census_changed")


def _need(condition):
    if not condition:
        raise ValueError("unqualified capacity observation")


def refusal_site(error, *guards):
    """Report the check that refused an observation without exception text or caller data."""
    allowed = {"direct.py", "tui_capacity.py", "tui_identity.py", "tui_manifest.py",
               "linux_tui_capacity_window.py", "linux_tui_processes.py", "linux_acceptance_boot.py",
               "linux_acceptance_guest.py", "linux_tui_package.py", "vm_workflow.py", "native_environment.py",
               "native_fixture_storage.py"}
    location = "unavailable"
    trace = error.__traceback__
    while trace:
        frame = trace.tb_frame
        name = PurePosixPath(frame.f_code.co_filename).name
        shared = name == "linux_tui_processes.py" and frame.f_code.co_name == "need"
        if name in allowed and not shared and not any(frame.f_code is fn.__code__ and frame.f_globals is fn.__globals__
                                                      for fn in (_need, *guards)):
            location = f"{name}@{trace.tb_lineno}"
        trace = trace.tb_next
    return location


def _origin(error, *functions):
    """Match the actual loaded observer functions. Never classify formatted stack text."""
    if type(error) is not ValueError or error.__cause__ is not None or error.__suppress_context__:
        return ()
    frames = []
    node = error.__traceback__
    while node:
        frames.append(node.tb_frame)
        node = node.tb_next
    tail = frames[-len(functions):]
    if len(tail) == len(functions) and all(f.f_code is fn.__code__ and f.f_globals is fn.__globals__
                                           for f, fn in zip(tail, functions)):
        return tail
    return ()


def _missing(error, path, operation):
    if not (type(error) is FileNotFoundError and error.errno == errno.ENOENT
            and error.filename == str(path) and error.filename2 is None
            and error.__cause__ is None and not error.__suppress_context__ and error.__traceback__):
        return False
    # Native calls raise directly. A Python binding must itself be the immediate source.
    leaf = error.__traceback__.tb_next
    return leaf is None or (leaf.tb_next is None
                            and leaf.tb_frame.f_code is getattr(operation, "__code__", None)
                            and leaf.tb_frame.f_globals is operation.__globals__)


def _birth(value):
    return type(value) is dict and all(type(value.get(k)) is int and value[k] > 0
                                       for k in ("qemuPid", "startTicks"))


def vanished_process(cap, error, *, birth=None, check, clock=time):
    """Permit only a fresh read-only inspection after one specific unrelated PID disappeared.

    A true result supplies no inventory, authorization or evidence of quiet state.
    Unknown visibility, permission errors, VM candidates and protected services stay held.
    """
    frames = _origin(error, cap.actors, cap.need)
    if not frames or error.args != ("process_visibility_unknown",):
        return False
    actor = frames[0]
    row = actor.f_locals
    pid, path, name = row.get("pid"), row.get("path"), row.get("name")
    proc = PurePosixPath("/proc")
    if not (row.get("proc") == cap.PROC == proc and type(pid) is int and pid > 1 and path == proc / str(pid)
            and row["wanted"] is birth and (birth is None or (_birth(birth) and pid != birth["qemuPid"]))):
        return False
    cause = error.__context__
    if not (_missing(cause, path / "exe", cap.os.readlink) and cause.__context__ is None
            and cause.__traceback__.tb_frame is actor):
        return False
    if not (row.get("denied") is False and row.get("uid") == cap.os.getuid() != 0
            and row.get("state") in (b"R", b"S", b"D") and row["ticks"] > 0
            and not row["flags"] & 0x00200000 and row.get("exe") == ""
            and name and row["comm"] == name.encode() + b"\n"
            and not name.startswith(cap.NAMES) and name not in cap.PROTECTED):
        return False
    check()
    clock.sleep(0.1)
    check()
    cap.visible(cap.PROC)
    try:
        cap.os.lstat(path)
    except FileNotFoundError as absent:
        if (_missing(absent, path, cap.os.lstat)
                and (absent.__context__ is None or absent.__context__ is error)):
            cap.visible(cap.PROC)
            return True
    return False


def _reading(physical, available, total, free, swapin, swapout, oom):
    _need(all(type(n) is int and 0 <= n < 2**63 for n in
              (physical, available, total, free, swapin, swapout, oom)))
    _need(physical > 0 and available <= physical and free <= total)
    return dict(physical=physical, available=available, total=total, free=free,
                swapin=swapin, swapout=swapout, oom=oom)


def _sample(row):
    vm = row["vmstat"]
    stamp = row["observedAtUnixMs"]
    _need(row.keys() == {"observedAtUnixMs", "physical", "availableMemoryBytes", "swapTotal", "swapFree",
                         "psi", "psiSomeAvg10", "psiFullAvg10", "vmstat"}
          and type(stamp) is int and 0 < stamp < 2**63 and row["psi"] == "normal"
          and all(type(row[k]) in (int, float) and row[k] == 0 for k in ("psiSomeAvg10", "psiFullAvg10"))
          and vm.keys() == {"pswpin", "pswpout", "oomKill"})
    values = _reading(row["physical"], row["availableMemoryBytes"], row["swapTotal"], row["swapFree"],
                      vm["pswpin"], vm["pswpout"], vm["oomKill"])
    return dict(values, at=stamp)


def _pressure(frame):
    values = frame.f_locals
    psi, mem, vm = values["psi"], values["mem"], values["vm"]
    _need(psi.keys() == {"some", "full"} and any(psi.values()) and all(
        type(n) in (float, int) and math.isfinite(n) and 0 <= n <= 100 for n in psi.values()))
    return dict(_reading(mem["MemTotal"], mem["MemAvailable"], mem["SwapTotal"], mem["SwapFree"],
                         vm["pswpin"], vm["pswpout"], vm["oom_kill"]), psi=psi.copy())


def _comparable(last, current):
    return not last or (all(last[k] == current[k] for k in ("physical", "total", "oom"))
                        and all(last[k] <= current[k] for k in ("swapin", "swapout"))
                        and ("at" not in last or "at" not in current or current["at"] > last["at"]))


def _steady(last, current):
    _need(_comparable(last, current))
    return (not current["total"] or current["free"] > 0) and (
        not last or (last["swapout"] == current["swapout"] and last["free"] <= current["free"]))


def _elapsed(clock, start):
    elapsed = clock.monotonic() - start
    _need(math.isfinite(elapsed) and elapsed >= 0)
    return elapsed


def _standalone_pid(cap, tree, error):
    if type(error) is not ValueError or error.args != ("process_visibility_unknown",):
        return None
    frames = _origin(error, actors, cap.actors, cap.need)
    if not frames:
        return None
    # The comm read must still describe the non-VM process in the first stat.
    row = frames[1].f_locals
    pid, name, state, first = (row.get(k) for k in ("pid", "name", "state", "first"))
    if not (row.get("tree") is tree and row.get("services") is None
            and type(pid) is int and pid > 1 and type(name) is str and name.isprintable()
            and type(state) is bytes and type(first) is bytes
            and first.startswith(f"{pid} ({name}) ".encode() + state + b" ")
            and type(row.get("comm")) is bytes and type(row.get("exe")) is str
            and all(type(row.get(k)) is int and 0 <= row[k] < 2**63 for k in ("uid", "ticks", "flags"))):
        return None
    return pid


def actors(cap, tree, wanted=None, *, check, audit, clock=time, retired_pid=None):
    """Repeat only a standalone read-only actor scan. The owner prefixes audit names per scan."""
    _need(wanted is None or (_birth(wanted) and wanted["qemuPid"] > 1))
    _need(retired_pid is None or (wanted is None and type(retired_pid) is int and retired_pid > 1))
    start, vanished = clock.monotonic(), set()
    for attempt in range(4):
        check()
        if _elapsed(clock, start) >= 2:
            break
        try:
            result = cap.actors(tree, wanted)
        except Exception as error:
            reason = "refused"
            try:
                pid = _standalone_pid(cap, tree, error)
                if pid is None or pid == retired_pid or pid in vanished:
                    raise
                if attempt == 3 or _elapsed(clock, start) + 0.1 >= 2:
                    break
                if not vanished_process(cap, error, birth=wanted, check=check, clock=clock):
                    raise
                vanished.add(pid)
                reason = "process_visibility_unknown"
            finally:
                audit(f"actors-{attempt:02d}", dict(reason=reason, elapsed=round(_elapsed(clock, start), 3)))
        else:
            check()
            if _elapsed(clock, start) < 2:
                return result
            break
    raise ValueError("actor observation expired")


def wait_stable(cap, phase, *, check, audit, clock=time):
    """Require consecutive quiet intervals before the normal admission guards."""
    _need(phase in QUIET)
    start, last = clock.monotonic(), None
    stable = stale = 0
    for attempt in range(300):
        check()
        if _elapsed(clock, start) >= 300:
            break
        try:
            row = cap.sample()
        except ValueError as error:
            frames = _origin(error, cap.sample, cap.need)
            if not frames or error.args != ("host_pressure",) or error.__context__ is not None:
                raise
            current = _pressure(frames[0])
            del frames
            reason = "host_pressure"
        else:
            current = _sample(row)
            reason = "unsettled_counters"
        quiet = _steady(last, current) and "psi" not in current
        last = current
        if quiet:
            stable += 1
        else:
            stable = 0
            stale += 1
            audit(f"pacing-{phase}-{attempt:03d}", dict(reason=reason, reading=current.copy(),
                                                       elapsed=round(_elapsed(clock, start), 3)))
        if stable > QUIET[phase]:
            check()
            elapsed = _elapsed(clock, start)
            if elapsed >= 300:
                break
            _need(elapsed >= QUIET[phase])
            audit(phase, dict(observed=stable, unsettled=stale, elapsed=round(elapsed, 3)))
            return
        clock.sleep(1)
    raise ValueError("no stable resource window")


def protected_signature(service, *, allowed, excluded):
    """Keep the same generation across repeated observations, excluding only the R/S byte."""
    _need(type(service) is tuple and len(service) == 3)
    name, fields, snapshot = service
    _need(type(name) is str and name in allowed and not name.startswith(excluded)
          and type(fields) is tuple and len(fields) == 8
          and type(fields[0]) is bytes and fields[0] in (b"R", b"S")
          and all(type(n) is bytes and 0 < len(n) <= 20 and n.isdigit() for n in fields[1:])
          and not int(fields[4]) & 0x00200000 and int(fields[5]) > 0 and int(fields[6]) > 0
          and type(snapshot) is tuple and len(snapshot) == 2)
    metadata, peak = snapshot
    _need(type(metadata) is tuple and len(metadata) == 3 and all(
        type(row) is tuple and len(row) == 5 and all(type(n) is int and n >= 0 for n in row)
        and row[1] > 0 for row in metadata))
    directory, link, cmd = metadata
    owner = directory[3] if name == "systemd" else 0
    limit = (4 * 1024 if name == "sing-box" else 512) * 1024
    _need(directory[0] == link[0] == cmd[0] and directory[3] > 0 and cmd[3] == link[3] == owner
          and stat.S_ISDIR(directory[2]) and not directory[2] & 0o022 and stat.S_ISLNK(link[2])
          and stat.S_ISREG(cmd[2]) and not cmd[2] & 0o222
          and type(peak) is bytes and 4 <= len(peak) <= 10 and peak.endswith(b" kB")
          and peak[:-3].isdigit() and not peak.startswith(b"0") and int(fields[7]) % 1024 == 0
          and 0 < int(fields[7]) // 1024 <= int(peak[:-3]) < limit)
    return name, fields[1:], snapshot


def _scheduler_only(cap, values, manifest, phase, birth, readings):
    """Discard a pair only when every other protected and VM observation is identical."""
    host = values.get("host")
    initial, current = values.get("initial"), values.get("current")
    before, after = values.get("initial_services"), values.get("current_services")
    if not (values.get("m") is manifest and values.get("phase") == phase and values.get("birth") is birth
            and type(host) is str and host and host == values.get("final_host") == manifest.get("hostBootId")
            and type(initial) is type(current) is list and cap.same(initial, current)
            and len(current) == int(birth is not None)
            and type(before) is type(after) is dict and before and before.keys() == after.keys()
            and all(type(pid) is int and pid > 1 for services in (before, after) for pid in services)
            and before != after and "a" in values and "b" in values):
        return False
    if birth is not None and not (birth["qemuPid"] not in before and type(current[0]) is dict
                                  and current[0].get("pid") == birth["qemuPid"]
                                  and current[0].get("startTicks") == birth["startTicks"]):
        return False
    for pid in before:
        if (protected_signature(before[pid], allowed=cap.PROTECTED, excluded=cap.NAMES)
                != protected_signature(after[pid], allowed=cap.PROTECTED, excluded=cap.NAMES)):
            return False
    # census_changed precedes measurement. Apply its exact pure guard before permitting a new pair.
    pair = [values["a"], values["b"]]
    readings.extend(map(_sample, pair))
    cap.measurement(pair, current, launch=phase in ("bootstrap", "start"))
    return _steady(*readings)


def _classify(cap, error, birth, check, clock, note, manifest, phase):
    reason = note["reason"]
    if reason not in TRANSIENT:
        return False
    if reason == "census_changed":
        frames = _origin(error, cap.census, cap.need)
        return bool(frames) and error.__context__ is None and _scheduler_only(
            cap, frames[0].f_locals, manifest, phase, birth, note["readings"])
    source = {"host_pressure": cap.sample, "process_visibility_unknown": cap.actors}.get(reason, cap.measurement)
    frames = _origin(error, cap.census, source, cap.need)
    if not frames:
        return False
    census_frame, origin, _ = frames
    values = census_frame.f_locals
    readings = note["readings"]
    for field in ("a", "b"):
        if field in values:
            readings.append(_sample(values[field]))
    if reason == "process_visibility_unknown":
        return vanished_process(cap, error, birth=birth, check=check, clock=clock)
    if error.__context__ is not None:
        return False
    if reason == "host_pressure":
        readings.append(_pressure(origin))
        return True
    a, b = readings
    measured = origin.f_locals
    if not (values["a"] is measured["a"] and values["b"] is measured["b"] and a["total"] > 0
            and _comparable(a, b)
            and 1000 <= values["b"]["observedAtUnixMs"] - values["a"]["observedAtUnixMs"] <= 30000):
        return False
    if reason == "invalid_sample":
        return a["free"] == 0 or b["free"] == 0
    return b["free"] < a["free"] or b["swapout"] > a["swapout"]


def census(cap, manifest, phase, *, birth=None, check, audit, clock=time):
    """Repeat the entire original census only. No operation, request or effect callback."""
    _need(phase in PHASES and (_birth(birth) if phase == "running" else birth is None))
    start, last = clock.monotonic(), None
    for attempt in range(90):
        check()
        if _elapsed(clock, start) >= 270:
            break
        try:
            facts = cap.census(manifest, phase, birth=birth)
        except ValueError as error:
            known = type(error) is ValueError and len(error.args) == 1 and type(error.args[0]) is str
            note = dict(reason=error.args[0] if known and error.args[0] in TRANSIENT else "refused", readings=[])
            try:
                if not _classify(cap, error, birth, check, clock, note, manifest, phase):
                    raise
                for reading in note["readings"]:
                    if not _comparable(last, reading):
                        raise
                    last = reading.copy()
            finally:
                note["elapsed"] = round(_elapsed(clock, start), 3)
                audit(f"reading-{phase}-{attempt:02d}", note)
        else:
            a, b = map(_sample, facts["samples"])
            _need(facts["phase"] == phase and _comparable(last, a) and _steady(a, b)
                  and (not a["total"] or a["free"] > 0) and 1000 <= b["at"] - a["at"] <= 30000)
            check()
            if _elapsed(clock, start) >= 270:
                break
            return facts
        remaining = 270 - _elapsed(clock, start)
        if remaining <= 0:
            break
        clock.sleep(min(3, remaining))
    raise ValueError("capacity observation expired")
