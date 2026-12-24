"""Packaged CLI stream lifetimes and a scoped interruption of a waiting ADB client."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
import json
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import threading
import time
import uuid

from scripts.android_parity import digest, generation, require, write_once
from scripts.android_parity_runtime_refresh import subscribe, _arrivals


class Client:
    def __init__(self, child, job):
        self.child, self.job = child, job
        self.closed = threading.Event()
        self.reader = threading.Thread(target=self._drain, daemon=True)
        self.error = None
        self.reader.start()

    def _drain(self):
        try:
            with self.child.stdout as pipe, (self.job / "stdout").open("xb", buffering=0) as out:
                while True:
                    if not select.select([pipe], [], [], .05)[0]:
                        if self.closed.is_set():
                            return
                        continue
                    chunk = os.read(pipe.fileno(), 65536)
                    if not chunk:
                        return
                    out.write(chunk)
        except BaseException as error:
            self.error = error

    def read(self):
        if self.error:
            raise self.error
        path = self.job / "stdout"
        data = path.read_bytes() if path.exists() else b""
        return [json.loads(line) for line in data.split(b"\n")[:-1]]

    def close_output(self):
        write_once(self.job / "detach.json", {"atNs": time.time_ns()})
        self.closed.set()
        require(self.child.wait(timeout=25) == 130, "Detached observer did not terminate with exit 130")


@contextmanager
def client(d, *args):
    """Use the public executable and its unmodified assigned ADB environment."""
    d.guard()
    job = d.root / f"{time.time_ns()}-{uuid.uuid4().hex}"
    job.mkdir(mode=0o700)
    argv = [str(d.cli), "--android", "--serial", d.serial, "--json", *args]
    write_once(job / "intent.json", dict(startedNs=time.time_ns(), argv=argv, input=None, timeoutSeconds=0))
    with (job / "stderr").open("xb") as err:
        proc = subprocess.Popen(argv, env=d.env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=err,
                                start_new_session=True)
        observer = Client(proc, job)
        try:
            identity = generation(proc.pid)
            write_once(job / "child.json", identity)
            require(d.cli.samefile(identity["exe"]) and identity["uid"] == os.getuid(), "Unexpected observer process")
            yield observer
        finally:
            if proc.poll() is None:
                write_once(job / "unknown.json", dict(endedNs=time.time_ns(), reason="observer-not-terminal"))
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            observer.reader.join(timeout=10)
            require(not observer.reader.is_alive() and not observer.error, "Observer output capture failed")
            write_once(job / "exit.json", dict(endedNs=time.time_ns(), returncode=proc.returncode,
                                               stdout=digest(job / "stdout"), stderr=digest(job / "stderr")))
            d.guard()


def stream_checks(records, owner):
    for stream in records.values():
        require(stream and all(row["controllerId"] == owner and row["code"] == "OK" and row["ok"] is True
                               and row["final"] is False and row["operationId"] is None for row in stream)
                and len({row["requestId"] for row in stream}) == len(stream), "Invalid or rebound live read")
    logs = records["logs"]
    ids = []
    require(logs[0]["data"]["entries"] == [] and logs[0]["data"]["nextCursor"],
            "Follow did not establish a tail cursor")
    for result in logs:
        data = result["data"]
        require(data["gap"] is False and "LOG_HISTORY_GAP" not in result["warnings"], "Lost log history")
        entries = data["entries"]
        if entries:
            require(entries[-1]["id"] == data["nextCursor"], "Log cursor does not identify the last row")
        for row in entries:
            require(row["id"].startswith(f"log-{owner}-") and type(row["createdAtEpochMillis"]) is int
                    and isinstance(row["message"], str), "Unscoped log identity")
            ids.append(row["id"])
    require(ids and len(set(ids)) == len(ids), "Missing or repeated log cursor")
    return ids


def streams(r):
    d = r.d
    r.seed("proxy-only")
    d.launch()
    before = r.call("operations", "list")
    owner = before["controllerId"]
    with ExitStack() as stack:
        clients = {kind: stack.enter_context(client(d, kind, *options)) for kind, options in (
            ("status", ("--watch",)), ("stats", ("--watch",)), ("logs", ("--follow", "--limit", "0")))}
        d.wait(lambda: all(x.read() for x in clients.values()), timeout=55)
        initial = r.call("operations", "list")
        require(before["controllerId"] == initial["controllerId"] and before["data"] == initial["data"]
                and before["configurationRevision"] == initial["configurationRevision"], "Live reads mutated state")
        for name in ("status", "stats"):
            require(clients[name].read()[0]["data"]["runtimeId"] is None, "Stream did not begin disconnected")
        r.call("on")
        a = r.status("proxy-only")
        r.traffic("proxy-only", "A")
        r.call("locations", "select", r.saved("B"))
        pending = r.status("proxy-only")
        d.wait(lambda: any(row["data"] == pending for row in clients["status"].read()), timeout=30)
        r.traffic("proxy-only", "A")
        r.call("restart")
        b = r.status("proxy-only")
        require(a["runtimeId"] != b["runtimeId"] and pending["restartRequired"] and not b["restartRequired"],
                "Expected a staged and explicitly restarted connection")
        r.traffic("proxy-only", "B")

        def latest():
            return all(any(row["data"].get("runtimeId") == b["runtimeId"] for row in clients[kind].read())
                       for kind in ("status", "stats")) and len(clients["logs"].read()) >= 2

        d.wait(latest, timeout=30)
        for observer in clients.values():
            observer.close_output()
        records = {name: observer.read() for name, observer in clients.items()}
        ids = stream_checks(records, owner)
        for kind in ("status", "stats"):
            require({a["runtimeId"], b["runtimeId"]}.issubset({x["data"]["runtimeId"] for x in records[kind]}),
                    "Live stream missed an activation")
        require(r.status("proxy-only") == b, "Detaching streams interrupted the connection")
        r.traffic("proxy-only", "B")
        observed = r.call("logs", "--limit", "100")
        require(set(ids) <= {entry["id"] for entry in observed["data"]["entries"]},
                "Independent log readback lost streamed entries")
    r.off()
    return dict(live={key: len(entries) for key, entries in records.items()}, logEntries=len(ids))


def _status_reader(args, serial):
    # Modern clients read the immutable result descriptor after document
    # submission. Never interrupt submission, discard or reconciliation.
    return (len(args) == 13 and args[1:10] == ["-s", serial, "shell", "-T", "content", "call", "--uri",
            "content://com.kardinal.vpncontrol.control", "--method"] and
            args[10] in {"status", "document-status", "document-result"} and args[11] == "--arg" and
            re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", args[12]))


def interrupt_read(d, observer):
    """Disconnect one ADB *client* poll. Never touch the private server or device transport."""
    process = observer.child
    require(process.poll() is None, "Waiter already terminal")
    for task in Path(f"/proc/{process.pid}/task").glob("*/children"):
        try:
            children = task.read_text().split()
        except FileNotFoundError:
            continue
        for value in children:
            pid = int(value)
            if pid in (d.actor["pid"], d.server["pid"]):
                continue
            try:
                fd = os.pidfd_open(pid)
            except ProcessLookupError:
                continue
            try:
                path = Path(f"/proc/{pid}")
                args = (path / "cmdline").read_bytes().decode().rstrip("\0").split("\0")
                if not _status_reader(args, d.serial):
                    continue
                who = generation(pid)
                parent = int((path / "stat").read_text().rsplit(") ", 1)[1].split()[1])
                require(parent == process.pid == os.getpgid(pid) and who["uid"] == os.getuid()
                        and d.adb.samefile(who["exe"]), "Waiting ADB client is not owned")
                proof = dict(parent=parent, child=who, argv=args, interruptNs=time.time_ns())
                write_once(observer.job / f"disconnect-intent-{pid}.json", proof)
                signal.pidfd_send_signal(fd, signal.SIGTERM)
                write_once(observer.job / "disconnected.json", proof)
                return proof
            except (FileNotFoundError, ProcessLookupError):
                # A completed poll is no longer a possible interruption target.
                continue
            finally:
                os.close(fd)
    return None


def interrupted_wait(r):
    d, peers = r.d, r.peers
    sub = subscribe(r)["primary"]
    r.seed("proxy-only", names=("A",))
    active = r.start("proxy-only")
    r.traffic("proxy-only", "A")
    peers.subscriptions["primary"] = peers.body("A", "B", "slow")
    gate = peers.blocks["primary"] = threading.Event()
    peers.progressive.add("primary")
    since = time.monotonic_ns()
    try:
        accepted = r.call("--async", "subscriptions", "refresh", sub, code="ACCEPTED")
        op, owner = accepted["operationId"], accepted["controllerId"]
        d.wait(lambda: _arrivals(peers, since, ["primary"], "A"), timeout=15)
        wait = ("--controller-id", owner, "operations", "wait", op)
        with ThreadPoolExecutor(max_workers=1) as pool, client(d, *wait) as observer:
            deadline = pool.submit(d.json, "--timeout-seconds", "1", *wait, expect=2, timeout=35)
            cut = d.wait(lambda: interrupt_read(d, observer), timeout=18, interval=.012)
            require(observer.child.wait(timeout=20) == 2, "Interrupted ADB poll had unexpected exit status")
            timeout = deadline.result(timeout=25)
            r.traffic("proxy-only", "A")
        unknown, = observer.read()
        for result, code in [(unknown, "OUTCOME_UNKNOWN"), (timeout, "TIMEOUT")]:
            require(result["code"] == code and result["operationId"] == op and result["final"] is False
                    and not result["ok"], "Client failure lost the original pending operation")
    finally:
        gate.set()
        del peers.blocks["primary"]
        peers.progressive.remove("primary")

    terminal = r.terminal(accepted)
    require(terminal["data"]["refreshedCount"] == 1 and terminal["data"]["committed"] and
            len(_arrivals(peers, since, ["primary"], "A")) == 1 and r.status("proxy-only") == active,
            "Waiter loss replayed or interrupted the original operation")
    conflict = r.call("--controller-id", owner, "operations", "cancel", op, code="CONFLICT", expect=1)
    target = conflict["data"]["operation"]
    require(conflict["controllerId"] == owner and conflict["operationId"] and conflict["operationId"] != op
            and target["id"] == op and target["requestId"] == accepted["requestId"]
            and target["controllerId"] == owner and target["final"] and target["code"] == "OK",
            "Late cancellation changed or failed to identify the original terminal operation")
    r.traffic("proxy-only", "A")
    r.off()
    before = r.call("settings", "show", "mode")
    require(all(item["final"] for item in r.call("operations", "list")["data"]["operations"]),
            "Nonterminal work before owner replacement")
    d.stop_app()
    d.launch()
    fresh = r.call("status")
    require(fresh["controllerId"] != owner and not fresh["data"]["runtimeRunning"], "Owner not replaced")
    r.call("--controller-id", owner, "settings", "set", "mode", "vpn", code="CONFLICT", expect=1)
    require(r.call("settings", "show", "mode")["data"] == before["data"], "Stale mutation reached a new owner")
    r.call("operations", "status", op, code="NOT_FOUND", expect=1)
    return dict(operationId=op, owner=owner, successor=fresh["controllerId"], disconnectedPid=cut["child"]["pid"],
                lateCancellation=conflict["operationId"])
