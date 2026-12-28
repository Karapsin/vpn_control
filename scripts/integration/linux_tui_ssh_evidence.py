"""Offline proof of one complete, fixed Ubuntu TUI SSH task. No transports."""
from collections import Counter
import re
import tarfile
import zlib

from . import linux_tui_live_evidence as live
from . import linux_tui_ssh as task

need, same, sha = live.need, live.same, live.digest


def seal(*, case, token, boot, source, tag, packages, scripts, supervisor, installed, tree, runtime_sha256):
    """Only for the coordinator, using a distinct issued task and independently frozen inputs."""
    try:
        raw = task.canonical(dict(protocol=task.PROTOCOL, case=case, token=token, boot=boot, source=source,
                                  driver=source, tag=tag, packages=packages, scripts=scripts, supervisor=supervisor,
                                  installed=installed, tree=tree, runtimeSha256=runtime_sha256,
                                  terminal="both", method="all"))
        pin = sha(raw)
        _bound(raw, pin, source, boot, token, case)
        return raw, pin
    except Exception:
        raise ValueError("Invalid frozen TUI SSH task") from None


def _bound(raw, pin, source, boot, token, case):
    plan = task.fixed_plan(raw, pin)
    need((plan["source"], plan["boot"], plan["token"], plan["case"]) == (source, boot, token, case)
         and task.sha(task.SCRIPT) == plan["supervisor"])
    return plan


def _json(raw):
    need(type(raw) is bytes and 0 < len(raw) <= 64 << 10 and raw.endswith(b"\n") and raw.count(b"\n") == 1)
    return live.decode(raw)


def _preflight(plan, pin, observed):
    identity = dict(boot=plan["boot"], evidence=str(task.HOME / "tui"),
                    manifestSha256=plan["packages"]["manifest.json"])
    need(same(_json(observed), dict(preflight=True, protocol=task.PROTOCOL, pin=pin,
                                   request=task.request_for(plan), installed=identity, tree=plan["tree"],
                                   driver=plan["source"], rows=list(task.rows(plan)))))


def check_preflight(plan_bytes, pin, *, source, boot, token, case, preflight):
    """Only after the original preflight exited successfully on the admitted boot."""
    try:
        _preflight(_bound(plan_bytes, pin, source, boot, token, case), pin, preflight)
        return sha(preflight)
    except Exception:
        raise ValueError("Invalid TUI SSH preflight") from None


def _unpack(plan, archive, expected):
    # The producer emits one deterministic USTAR layout. Match the complete
    # headers before reading payloads. There is no pathname extraction.
    need(type(archive) is bytes and 0 < len(archive) <= task.TOTAL_LIMIT + 65536 and sha(archive) == expected)
    dec = zlib.decompressobj(31)
    raw = dec.decompress(archive, task.TOTAL_LIMIT + 65536)
    need(dec.eof and not dec.unused_data and not dec.unconsumed_tail)
    out = {}
    pos = total = 0
    for name in task.receipt_names(plan):
        header = raw[pos:pos + 512]
        item = tarfile.TarInfo(name)
        item.mode = 0o600
        item.size = int(header[124:135], 8)
        total += item.size
        need(header == item.tobuf(format=tarfile.USTAR_FORMAT) and 0 < item.size <= task.FILE_LIMIT
             and total <= task.TOTAL_LIMIT and name not in out)
        begin = pos + 512
        end = begin + item.size
        pos = (end + 511) // 512 * 512
        need(end <= len(raw) and not raw[end:pos].strip(b"\0"))
        out[name] = raw[begin:end]
    need(len(raw) == ((pos + 1024 + 10239) // 10240) * 10240 and not raw[pos:].strip(b"\0"))
    return out


class _Matrix(live._Proof):
    def __init__(self, plan, pin, submission, status, files):
        super().__init__(plan["boot"])
        self.unique(plan["token"])
        self.files, self.plan = files, plan
        self.drop = plan["case"] == "ssh-drop"
        self.after = self.op = 0
        self.modes = {}
        self.authorizations = set()
        self.inputs = dict(plan["tree"])
        for rel in task.HARNESS:
            self.inputs[f"/opt/tui-drivers-{plan['tag']}/{rel}"] = plan["scripts"][rel]
        self.expect("intent.json", dict(work=str(task.HOME / ("tui-ssh-" + plan["token"])), pin=pin,
                                        case=plan["case"], boot=plan["boot"]))
        self.expect("admitted.json", dict(boot=plan["boot"], driverSource=plan["source"], tree=plan["tree"],
                                          request=task.request_for(plan), manifest=plan["packages"]["manifest.json"]))
        actor = live.decode(files["worker.json"])
        self.ticks = self.process(actor, 1)
        need(same(_json(submission), dict(state="submitted", token=plan["token"], pin=pin, worker=actor)))
        self.completed = status["completed"]
        need(type(self.completed) is list and len(self.completed) == 6)
        pins = {k: sha(v) for k, v in files.items() if k != "result.json"}
        expected = dict(state="passed", case=plan["case"], token=plan["token"], boot=plan["boot"], pin=pin,
                        source=plan["source"], driver=plan["source"], cleanup=True, completed=self.completed,
                        protocol=task.PROTOCOL, receipts=pins)
        need(same(status, expected))
        self.expect("result.json", expected)
        self.service()

    def expect(self, name, value):
        need(same(live.decode(self.files[name]), value))

    def process(self, row, since):
        need(row.keys() == {"pid", "ticks"} and live.number(row["ticks"], since))
        self.unique(row["pid"], pid=True)
        return row["ticks"]

    def service(self):
        ready = live.decode(self.files["ready.json"])
        base = ".desktop-state/" + ("traffic/" if self.drop else "ssh/")
        traffic = ready["traffic"]
        ticks = self.process(traffic, self.ticks)
        self.expect(base + "ready.json", dict(pid=traffic["pid"], start=str(ticks), boot=self.boot,
                    url=live.URL, subscription=live.SUB, socks=dict(A=28081, B=28082, slow=28083)))
        if self.drop:
            need(ready.keys() == {"traffic", "ssh", "port"} and same(ready["port"], task.PORT))
            self.ticks = self.process(ready["ssh"], ticks)
        else:
            need(ready.keys() == {"traffic", "namespace", "inode", "jobs"}
                 and ready["namespace"] == "vc-" + self.plan["token"][:8] and live.number(ready["inode"], 1)
                 and type(ready["jobs"]) is list and len(ready["jobs"]) == 3)
            self.ticks = max(ticks, *(self.process(job, self.ticks) for job in ready["jobs"]))
        self.probes, self.hits = [iter(live.lines(self.files[base + name + ".jsonl"], "t"))
                                  for name in ("probes", "traffic")]

    def probe(self, mode, start, end, token=None):
        row, hit = next(self.probes), next(self.hits)
        token = row["token"] if token is None else token
        need(re.fullmatch("[a-f0-9]{12}4[a-f0-9]{3}[89ab][a-f0-9]{15}", token) and token not in self.ids
             and live.number(row["started"], start) and row["started"] <= hit["t"] <= row["t"] <= end
             and row["t"] - row["started"] < 5_000_000_000 and live._arrival(hit, "/traffic/" + token)
             and same(row, dict(t=row["t"], started=row["started"], mode=mode, via="A", token=token,
                                rc=0, success=True, err="")))
        self.ids.add(token)
        self.totals[mode + "Probes"] += 1

    def terminal(self, item, endpoint):
        need(item.keys() == {"app", "recorder", "modeSha256", "size"} and same(item["size"], [38, 120]))
        mode = item["modeSha256"]
        need(live.DIGEST(mode) and mode != live.EMPTY and self.modes.setdefault(endpoint, mode) == mode)
        app = self.unique(item["app"], pid=True)
        if endpoint == "xterm":
            need(self.unique(item["recorder"], pid=True) < app)
        else:
            need(item["recorder"] is None)
        self.totals["terminals"] += 1
        return app

    def check(self):
        for completed, (terminal, method, name) in zip(self.completed, task.rows(self.plan), strict=True):
            raw = self.files[name + ".proof.json"]
            info = live.decode(raw)
            need(same(completed, dict(case=name, proofSha256=sha(raw), traffic=info["traffic"])))
            need(info.keys() == {"acceptedSha256", "authentications", "controller", "eventsSha256", "terminal",
                                 "method", "traffic", "owner", "clients"} and live.number(info["traffic"], 1)
                 and same(info["authentications"], 1) and (info["terminal"], info["method"]) == (terminal, method))
            digest = info["acceptedSha256"]
            need(live.DIGEST(digest) and digest != live.EMPTY and digest not in self.authorizations)
            self.authorizations.add(digest)
            driver = live.decode(self.files[name + ".settled.json"])
            op = driver["submission"]
            need(driver.keys() == {"submission", "row", "driver"} and driver["row"] == name
                 and re.fullmatch("op-[0-9]{4}", op) and int(op[3:]) > self.op)
            self.op = int(op[3:])
            self.expect(name + ".exit.json", dict(exit=0, submission=op))
            self.ticks = self.process(driver["driver"], self.ticks)
            self.expect("cases/" + name + "/inputs.json", self.inputs)
            flow = _Row(self, self.files, f"cases/{name}/{name}/", self.plan["case"], terminal, method)
            flow.run(name, info, driver["driver"]["pid"])
            self.after = flow.end
            self.totals[method + "Cases"] += 1
            self.totals[terminal + "Cases"] += 1
            self.totals.update(cases=1, authentications=1, controllers=1)
        need(next(self.probes, None) is None and next(self.hits, None) is None
             and len(set(self.modes.values())) == 2)
        return dict(self.totals)


class _Row(live._Flow):
    """Use the same strict TUI action, input and CLI grammar as the live matrix."""
    def run(self, name, info, pid):
        proof = self.proof
        opened = self.take("open", "pid", client="tty-1")
        primary = proof.unique(opened["pid"], pid=True)
        clients = info["clients"]
        need(clients.keys() == ({"tty-1", "ssh-client"} if proof.drop else {"tty-1"}))
        app = proof.terminal(clients["tty-1"], self.endpoint)
        self.lock = proof.unique(info["owner"], pid=True)
        self.controller = proof.unique(info["controller"])
        need(self.start > proof.after and sha(self.file("events.jsonl")) == info["eventsSha256"]
             and pid < primary < app < self.lock)
        if self.endpoint == "xterm":
            need(primary < clients["tty-1"]["recorder"])
        transport = proof.terminal(clients["ssh-client"], "pty") if proof.drop else None
        self.transcript(name, opened, transport, info["traffic"])

    def transcript(self, name, opened, transport, traffic):
        proof = self.proof
        self.take("attached", client="tty-1", controller=self.controller)
        self.stack.append(dict(name="tty-1", counts=Counter(), actions=0, hits=[]))
        self.act("Additional settings", "Import settings", "settings.json", "Confirm", "Back",
                 "2 Profile", "Saved Locations", "3 Locations", "Add Location")
        self.text("Location config (proxy link or JSON)")
        self.act("Save", live.LOCATION, "Select this location", "1 Main")
        self.cli(4, "status")
        if proof.drop:
            proof.probe("self", self.start, opened["time"])
            self.disconnect(name, transport, traffic)
        else:
            need(same(traffic, 1))
            self.route()
        self.act("Disconnect")
        self.cli(self.revision, "status")
        self.act("Exit")
        counts = self.user["counts"]
        need((counts["keys"] == 0) == (self.method == "mouse")
             and (counts["mouse"] == 0) == (self.method == "keyboard"))
        self.take("input-counts", **counts)
        proof.totals.update(counts)
        self.restore()
        self.cli(self.revision, "status")
        row = self.take("retiring", "startTicks", controller=self.controller, pid=self.lock)
        need(live.number(row["startTicks"], proof.ticks)
             and (not proof.drop or row["startTicks"] <= self.remote_ticks))
        proof.ticks = self.remote_ticks if proof.drop else row["startTicks"]
        self.cli(self.revision, "--if-revision", str(self.revision), "quit", operation=True)
        self.take("closed", controller=self.controller)
        self.take("passed")
        need(self.at == len(self.events))

    def route(self):
        self.act("Additional settings", "SSH private key", "Import Private Key", "peer", "Confirm")
        self.cli(5, "ssh", "key", "status")
        self.act("Import settings", "ports.json", "Confirm", live.label("SSH Routing ·"))
        for field in ("SSH host", "SSH user"):
            if self.events[self.at]["event"] != "text":
                self._input(live.label(field), text=True)
            self.take("text", field=field, private=False)
            self.user["counts"]["text"] += 1
        self.text("Pinned SSH host key")
        self.act("Route connections through SSH", "Save")
        self.cli(7, "settings", "show")
        self.act("Back", "Connect")
        self.cli(7, "status")
        self.proof.probe("proxy", self.now, self.events[self.at]["time"])

    def disconnect(self, name, app, count):
        self.act("Connect")
        self.cli(4, "status")
        begin = self.now
        session = live.decode(self.files[f".desktop-state/drop/{name}.session.json"])
        need(session.keys() == {"controller", "opened", "process"} and session["controller"] == self.controller
             and live.number(session["opened"], begin) and self.lock < app < session["process"]["pid"])
        opened = session["opened"]
        self.remote_ticks = self.proof.process(session["process"], self.proof.ticks)
        hangup = self.take("ssh-disconnect", pid=app)["time"]
        self.act("4 Stats", "1 Main")
        self.cli(4, "status")
        self.monitor("proxy", begin, opened)
        _, samples, _, end, _ = self.monitors[0]
        need(len(samples) == count and samples[0][1] <= opened < hangup < samples[-1][0])
        last, finished = None, begin
        for start, stop, token in samples:
            need(live.number(start, finished) and live.number(stop, start + 1) and stop <= end
                 and stop - start < 5_000_000_000 and (last is None or start - last < 3_000_000_000))
            self.proof.probe("proxy", start, stop, token)
            last, finished = start, stop
        self.proof.totals["disconnects"] += 1


def verify(plan_bytes, pin, *, source, boot, token, case, preflight, submission, status, archive, archive_sha256):
    """Require the original independently approved task and its four successful observations."""
    try:
        plan = _bound(plan_bytes, pin, source, boot, token, case)
        _preflight(plan, pin, preflight)
        files = _unpack(plan, archive, archive_sha256)
        counts = _Matrix(plan, pin, submission, _json(status), files).check()
        parts = (task.PROTOCOL, case, pin, sha(preflight), sha(submission), sha(status), archive_sha256, counts)
        return dict(case=case, counts=counts, proofSha256=sha(task.canonical(parts)))
    except Exception:
        raise ValueError("Invalid TUI SSH receipt") from None

