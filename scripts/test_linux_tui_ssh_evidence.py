"""Synthetic six-row receipts. No guest, shell, display, credentials or network."""
from copy import deepcopy
import io
import json
from pathlib import Path
import shlex
import tarfile
import tempfile
import sys
import unittest
from unittest.mock import patch

if sys.platform == "win32":
    if __name__ == "__main__":
        sys.exit(0)
    raise unittest.SkipTest("The Linux guest helpers require POSIX accounts and file descriptors")

if __package__:
    from .integration import linux_tui_live_evidence as live
    from .integration import linux_tui_ssh as task
    from .integration import linux_tui_ssh_evidence as host
    from .test_linux_tui_live_evidence import Sample, archive, rows
else:
    from integration import linux_tui_live_evidence as live
    from integration import linux_tui_ssh as task
    from integration import linux_tui_ssh_evidence as host
    from test_linux_tui_live_evidence import Sample, archive, rows


def data(value):
    return json.dumps(value, sort_keys=True).encode() + b"\n"


def digest(value):
    return live.digest(value.encode())


class Bundle(Sample):
    def __init__(self, case, *, offset=0, boot=None, runtime="runtime"):
        self.counter, self.pid = 2000 + offset, 4000 + offset
        self.time = 1_779_000_000_000_000_000 + offset * 1_000_000_000
        scripts = {k: digest(k) for k in task.DRIVERS}
        packages = {k: digest(k) for k in task.PACKAGED | {"manifest.json", "base/SHA256SUMS.txt",
                    "base/update-manifest.json", "scripts/integration/linux_tui_package.py",
                    "base/vpn-control-linux-x86_64-v2.3.19.deb", "target/vpn-control_2.4.0-1_amd64.deb"}}
        tree = {live.BIN: digest("launcher"), "/opt/vpn-control/lib/app/desktopApp-12de34.jar": digest("app")}
        self.keys = dict(case=case, token=self.uid(), boot=boot or self.uid(), source="3" * 40)
        self.arguments = dict(self.keys, tag="a", packages=packages, scripts=scripts, tree=tree, installed=["target"],
                              supervisor=task.sha(task.SCRIPT), runtime_sha256=digest(runtime))
        self.plan_bytes, self.pin = host.seal(**self.arguments)
        self.plan = p = json.loads(self.plan_bytes)
        self.drop = case == "ssh-drop"
        self.files = {}
        self.probes, self.arrivals = [], []
        self.pre = dict(preflight=True, protocol=task.PROTOCOL, pin=self.pin, request=task.request_for(p),
                        installed=dict(boot=p["boot"], evidence="/home/vpnfixture/tui",
                                       manifestSha256=p["packages"]["manifest.json"]),
                        tree=p["tree"], driver=p["source"], rows=list(task.rows(p)))
        worker = dict(pid=212 + offset, ticks=20 + offset)
        self.sub = dict(state="submitted", token=p["token"], pin=self.pin, worker=worker)
        self.files["intent.json"] = data(dict(work="/home/vpnfixture/tui-ssh-" + p["token"], pin=self.pin,
                                              case=case, boot=p["boot"]))
        self.files["admitted.json"] = data(dict(boot=p["boot"], driverSource=p["driver"], tree=p["tree"],
                                                request=self.pre["request"], manifest=p["packages"]["manifest.json"]))
        self.files["worker.json"] = data(worker)
        self.result = dict(**self.keys, state="passed", cleanup=True, pin=self.pin, protocol=task.PROTOCOL,
                           completed=[], driver=p["driver"])
        ready = dict(traffic=dict(pid=300 + offset, ticks=41 + offset))
        if self.drop:
            ready.update(port=28723, ssh=dict(pid=301 + offset, ticks=42 + offset))
        else:
            ready.update(namespace="vc-" + p["token"][:8], inode=99,
                         jobs=[dict(pid=i + offset, ticks=35 + offset) for i in [295, 296, 297]])
        self.files["ready.json"] = data(ready)
        self.base = ".desktop-state/" + ("traffic/" if self.drop else "ssh/")
        self.files[self.base + "ready.json"] = data(dict(pid=300 + offset, start=str(41 + offset),
                    boot=p["boot"], url=live.URL,
                    subscription=live.SUB, socks=dict(A=28081, B=28082, slow=28083)))
        for terminal, method, name in task.rows(p):
            self.row(terminal, method, name)
        self.files[self.base + "probes.jsonl"] = rows(self.probes)
        self.files[self.base + "traffic.jsonl"] = rows(self.arrivals)

    def row(self, terminal, method, name):
        self.pid += 20
        self.method = method
        self.logs, self.events, self.active = [], [], []
        self.clients = 0
        self.owner = self.uid()
        self.prefix = f"cases/{name}/{name}/"
        expected = dict(self.plan["tree"])
        expected.update({"/opt/tui-drivers-a/" + k: self.plan["scripts"][k] for k in task.HARNESS})
        self.files[f"cases/{name}/inputs.json"] = data(expected)
        job = "op-%04d" % self.pid
        self.files[name + ".settled.json"] = data(dict(driver=dict(pid=self.pid, ticks=self.pid), row=name, submission=job))
        self.files[name + ".exit.json"] = data(dict(exit=0, submission=job))
        self.event("guest", boot=self.plan["boot"], case=self.plan["case"])
        if self.drop:
            self.probe("self", self.time + 1)
        self.opened()
        clients = {"tty-1": dict(app=self.pid + 2, recorder=self.pid + 1 if terminal == "xterm" else None,
                                 modeSha256=digest(terminal), size=[38, 120])}
        controller_pid = self.pid + 3
        self.act("Additional settings", "Import settings", "settings.json", "Confirm", "Back", "2 Profile",
                 "Saved Locations", "3 Locations", "Add Location")
        self.text("Location config (proxy link or JSON)")
        self.act("Save", "1 A", "Select this location", "1 Main")
        self.cli(4, "status")
        if self.drop:
            revision = 4
            self.act("Connect")
            self.cli(revision, "status")
            start = self.time
            session = dict(process=dict(pid=self.pid + 5, ticks=self.pid + 5), controller=self.owner, opened=start + 100)
            self.files[".desktop-state/drop/" + name + ".session.json"] = data(session)
            clients["ssh-client"] = dict(app=self.pid + 4, recorder=None, modeSha256=digest("pty"), size=[38, 120])
            self.event("ssh-disconnect", pid=self.pid + 4)
            self.act("4 Stats", "1 Main")
            self.cli(revision, "status")
            self.continuous("proxy", start)
        else:
            revision = 7
            self.act("Additional settings", "SSH private key", "Import Private Key", "peer", "Confirm")
            self.cli(5, "ssh", "key", "status")
            self.act("Import settings", "ports.json", "Confirm", "SSH Routing ·")
            for field in ("SSH host", "SSH user", "Pinned SSH host key"):
                self.text(field)
                self.events[-1]["private"] = field.startswith("Pinned")
            self.act("Route connections through SSH", "Save")
            self.cli(7, "settings", "show")
            self.act("Back", "Connect")
            self.cli(revision, "status")
            self.probe("proxy", self.time + 1)
        self.act("Disconnect")
        self.cli(revision, "status")
        self.act("Exit")
        self.event("input-counts", **self.active[0][2])
        self.restored()
        self.cli(revision, "status")
        self.event("retiring", controller=self.owner, pid=controller_pid, startTicks=controller_pid)
        self.cli(revision, "--if-revision", str(revision), "quit", operation=self.uid())
        self.event("closed", controller=self.owner)
        self.event("passed")
        events = rows(self.events)
        self.put("events.jsonl", events)
        n = 3 if self.drop else 1
        proof = data(dict(terminal=terminal, method=method, eventsSha256=live.digest(events), authentications=1,
                          acceptedSha256=digest(name), traffic=n, owner=controller_pid,
                          controller=self.owner, clients=clients))
        self.files[name + ".proof.json"] = proof
        self.result["completed"].append(dict(case=name, proofSha256=live.digest(proof), traffic=n))

    def packet(self, *, reseal=True):
        if reseal:
            for completed in self.result["completed"]:
                name = completed["case"]
                events = self.files[f"cases/{name}/{name}/events.jsonl"]
                key = name + ".proof.json"
                proof = json.loads(self.files[key])
                proof["eventsSha256"] = live.digest(events)
                self.files[key] = data(proof)
                completed["proofSha256"] = live.digest(self.files[key])
            self.result["receipts"] = {name: live.digest(b) for name, b in self.files.items() if name != "result.json"}
            self.files["result.json"] = data(self.result)
        payload = archive({k:self.files[k] for k in task.receipt_names(self.plan)})
        return dict(self.keys, preflight=data(self.pre), submission=data(self.sub), status=data(self.result),
                    archive=payload, archive_sha256=live.digest(payload))

    def verify(self, **mutations):
        return host.verify(self.plan_bytes, self.pin, **{**self.packet(), **mutations})


class Evidence(unittest.TestCase):
    def reject(self, bundle, **values):
        with self.assertRaisesRegex(ValueError, "^Invalid TUI SSH receipt$"):
            bundle.verify(**values)

    def change_file(self, bundle, name, mutate):
        other = deepcopy(bundle)
        original = other.files[name]
        obj = json.loads(original)
        mutate(obj)
        other.files[name] = data(obj)
        self.assertNotEqual(other.files[name], original)
        self.reject(other)

    def change_lines(self, bundle, name, mutate):
        other = deepcopy(bundle)
        original = other.files[name]
        records = list(map(json.loads, original.splitlines()))
        mutate(records)
        other.files[name] = rows(records)
        self.assertNotEqual(other.files[name], original)
        self.reject(other)

    def test_exact_matrix_and_redacted_summary(self):
        for case in ("ssh", "ssh-drop"):
            b = Bundle(case)
            self.assertEqual(live.digest(data(b.pre)), host.check_preflight(b.plan_bytes, b.pin,
                             **b.keys, preflight=data(b.pre)))
            summary = b.verify()
            self.assertEqual(set(summary), {"case", "counts", "proofSha256"})
            self.assertNotIn(b.keys["boot"], repr(summary))
            self.assertNotIn("vpnfixture", repr(summary))
            self.assertRegex(summary["proofSha256"], "^[a-f0-9]{64}$")
            counts = summary["counts"]
            for key, n in dict(cases=6, controllers=6, authentications=6, ptyCases=3, xtermCases=3,
                               keyboardCases=2, mixedCases=2, mouseCases=2, terminals=12 if b.drop else 6,
                               replies=36 if b.drop else 42, proxyProbes=18 if b.drop else 6).items():
                self.assertEqual(counts[key], n)
            self.assertEqual(counts.get("disconnects", 0), 6 if b.drop else 0)

    def test_frozen_plan_rejects_discovery_and_ambiguous_source(self):
        b = Bundle("ssh")
        for edits in [dict(supervisor="7"*64), dict(installed=["base"]), dict(tag="../a"), dict(case="shell"),
                      dict(token=b.keys["boot"]), dict(source="7"*38), dict(runtime_sha256="bad")]:
            with self.assertRaises(ValueError):
                host.seal(**{**b.arguments, **edits})
        for edits in [dict(terminal="pty"), dict(method="mouse"), dict(discoveryOnly=True), dict(protocol="initial"),
                      dict(driver="8"*40), dict(command="unused"), dict(case="not-an-ssh-case")]:
            raw = task.canonical(dict(b.plan, **edits))
            with self.assertRaises(RuntimeError):
                task.fixed_plan(raw, live.digest(raw))
        for field in ["packages", "scripts", "tree"]:
            for key in ["../other", "unused.py"]:
                with self.assertRaises(ValueError):
                    host.seal(**{**b.arguments, field: {**b.plan[field], key:"a"*64}})
        scripts = dict(b.plan["scripts"])
        scripts["scripts/linux_tui_terminal.py"] = "1" * 64
        with self.assertRaises(ValueError):
            host.seal(**dict(b.arguments, scripts=scripts))
        raw = b.plan_bytes.replace(b"{", b'{"method":"all",', 1)
        with self.assertRaises(RuntimeError):
            task.fixed_plan(raw, live.digest(raw))

    def test_wrong_role_boot_source_preflight_or_submission(self):
        b = Bundle("ssh")
        for mutation in [dict(boot=b.uid()), dict(token=b.uid()), dict(case="ssh-drop"), dict(source="8"*40),
                         dict(preflight=data(dict(b.pre, protocol="discovery"))), dict(status=data(b.sub)),
                         dict(submission=data(dict(b.sub, state="unknown"))), dict(archive_sha256="b"*64)]:
            self.reject(b, **mutation)
        wrong = data(dict(b.pre, request=dict(b.pre["request"], targetSha256="0"*64)))
        with self.assertRaises(ValueError):
            host.check_preflight(b.plan_bytes, b.pin, **b.keys, preflight=wrong)
        self.reject(b, preflight=wrong)
        b.result["cleanup"] = False
        self.reject(b)

    def test_transfer_is_exact_private_and_complete(self):
        b = Bundle("ssh-drop")
        first = b.packet()
        raw = first["archive"]
        def invalid(blob):
            self.reject(b, archive=blob, archive_sha256=live.digest(blob))
        for blob in (raw[:-1], raw[:100], raw + raw, raw + b"\0"):
            invalid(blob)
        files = {k:b.files[k] for k in task.receipt_names(b.plan)}
        for name, kind in (("ready.json", tarfile.REGTYPE), ("../alias",tarfile.REGTYPE),
                           ("alias", tarfile.SYMTYPE), ("alias", tarfile.LNKTYPE)):
            member = tarfile.TarInfo(name)
            member.type = kind
            invalid(archive(files, member))
        files.pop("ready.json")
        invalid(archive(files))
        b.files["worker.json"] += b"\n"
        with self.assertRaises(ValueError):
            host.verify(b.plan_bytes, b.pin, **b.packet(reseal=False))


    def test_exact_actions_and_registration_after_resealing(self):
        for case in ("ssh", "ssh-drop"):
            b = Bundle(case)
            row = "xterm-mouse-" + case
            log = f"cases/{row}/{row}/events.jsonl"
            def event(key, **update):
                self.change_lines(b, log, lambda ev: next(e for e in ev if e["event"] == key).update(**update))
            event("guest", boot=b.uid())
            event("open", pid=True)
            event("attached", controller=b.uid())
            event("cli", status=1)
            event("reply", configurationRevision=3)
            event("reply", final=False)
            event("action", target="Exit")
            event("mouse", button=3)
            event("text", private=False)
            event("input-counts", keys=1)
            event("restored", client="tty-2")
            event("retiring", startTicks=1)
            event("closed", controller=b.uid())
            event("passed", event="failed")
            def change_input(records):
                pos = next(i for i,e in enumerate(records) if e["event"] == "mouse")
                records[pos] = dict(time=records[pos]["time"], event="key", key="Return")
                counts = next(e for e in records if e["event"] == "input-counts")
                counts.update(keys=1, mouse=counts["mouse"] - 1)
            self.change_lines(b, log, change_input)
            self.change_lines(b, log, lambda ev: ev.pop())
            key = row + ".proof.json"
            self.change_file(b, key, lambda obj: obj.update(authentications=2))
            self.change_file(b, key, lambda obj: obj.update(owner=42))
            self.change_file(b, key, lambda obj: obj["clients"]["tty-1"].update(size=[38, 121]))
            self.change_file(b, key, lambda obj: obj["clients"]["tty-1"].update(modeSha256="4"*64))
            self.change_file(b, row + ".exit.json", lambda obj: obj.update(exit=False))
            self.change_file(b, row + ".settled.json", lambda obj: obj.update(submission="op-0000"))
            self.change_file(b, f"cases/{row}/inputs.json", lambda obj: obj.update({live.BIN:"6"*64}))
            self.change_file(b, "admitted.json", lambda obj: obj.update(driverSource="7"*40))
            swapped = deepcopy(b)
            swapped.files[log] = swapped.files[log.replace("mouse", "mixed")]
            self.reject(swapped)

    def test_order_and_closed_controller_even_with_recomputed_hashes(self):
        for case in ("ssh", "ssh-drop"):
            with self.subTest(case=case):
                bundle = Bundle(case)
                expected = [(term, method, f"{term}-{method}-{case}")
                            for term in ("pty", "xterm") for method in ("keyboard", "mixed", "mouse")]
                self.assertEqual(list(task.rows(bundle.plan)), expected)
                self.assertEqual(len(set(task.receipt_names(bundle.plan))), 44 if bundle.drop else 38)
                for change in (lambda result: result["completed"].reverse(),
                               lambda result: result["completed"].pop(),
                               lambda result: result.update(state="failed"),
                               lambda result: result.update(state="unknown", cleanup=False)):
                    other = deepcopy(bundle)
                    change(other.result)
                    self.reject(other)
                first, second = [name for _, _, name in expected[:2]]
                repeated = json.loads(bundle.files[first + ".proof.json"])["acceptedSha256"]
                self.change_file(bundle, second + ".proof.json", lambda proof: proof.update(acceptedSha256=repeated))
                log = f"cases/{second}/{second}/events.jsonl"
                for tag in ("restored", "retiring", "closed"):
                    def omit(events):
                        events.remove(next(event for event in events if event["event"] == tag))
                    self.change_lines(bundle, log, omit)
                # The worker must predate and differ from its own traffic job.
                for actor in (dict(pid=300, ticks=20), dict(pid=212, ticks=45)):
                    other = deepcopy(bundle)
                    other.files["worker.json"] = data(actor)
                    other.sub["worker"] = actor
                    self.reject(other)

    def test_routing_requires_real_fixture_and_pinned_key_flow(self):
        b = Bundle("ssh")
        self.change_file(b, "ready.json", lambda obj: obj.update(namespace="vc-wrong"))
        self.change_file(b, "ready.json", lambda obj: obj.update(inode=False))
        self.change_file(b, "ready.json", lambda obj: obj["jobs"].pop())
        self.change_file(b, "ready.json", lambda obj: obj["jobs"][0].update(pid=300))
        name = "cases/pty-keyboard-ssh/pty-keyboard-ssh/events.jsonl"
        def change(events, label):
            next(e for e in events if e.get("target") == label)["target"] = "Other"
        self.change_lines(b, name, lambda ev: change(ev, "Route connections through SSH"))
        self.change_lines(b, name, lambda ev: change(ev, "Import Private Key"))
        self.change_lines(b, name, lambda ev: next(e for e in ev if e.get("field") == "Pinned SSH host key").update(private=False))
        self.change_lines(b, b.base + "probes.jsonl", lambda ev: ev[0].update(mode="self"))
        self.change_lines(b, b.base + "traffic.jsonl", lambda ev: ev[0].update(via="B"))

    def test_drop_requires_continuity_through_the_right_transport(self):
        b = Bundle("ssh-drop")
        row = "xterm-mixed-ssh-drop"
        session = ".desktop-state/drop/" + row + ".session.json"
        log = f"cases/{row}/{row}/events.jsonl"
        self.change_file(b, "ready.json", lambda obj: obj.update(port=22))
        self.change_file(b, "ready.json", lambda obj: obj["ssh"].update(ticks=1))
        self.change_file(b, session, lambda obj: obj.update(opened=0))
        self.change_file(b, session, lambda obj: obj.update(controller=b.uid()))
        self.change_file(b, session, lambda obj: obj["process"].update(pid=345))
        self.change_file(b, row + ".proof.json", lambda obj: obj["clients"].pop("ssh-client"))
        self.change_lines(b, log, lambda ev: next(e for e in ev if e["event"] == "ssh-disconnect").update(pid=34))
        def samples(events):
            return next(e for e in events if e["event"] == "traffic")["witnesses"]
        self.change_lines(b, log, lambda ev: samples(ev).pop())
        self.change_lines(b, log, lambda ev: samples(ev)[1].__setitem__(2, samples(ev)[0][2]))
        self.change_lines(b, b.base + "probes.jsonl", lambda ev: ev[0].update(success=False))
        self.change_lines(b, b.base + "traffic.jsonl", lambda ev: ev[1].update(host="127.0.0.1"))
        self.change_lines(b, b.base + "traffic.jsonl", lambda ev: ev.append(dict(ev[-1], t=ev[-1]["t"] + 1)))


class GuestStatus(unittest.TestCase):
    def setUp(self):
        self.sample = Bundle("ssh")
        self.final = self.sample.packet()["status"]
        self.worker = self.sample.sub["worker"]
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.work / "worker.json").write_bytes(self.sample.files["worker.json"])
        self.result = self.work / "result.json"
        self.output = io.StringIO()
        self.enterContext(patch.object(task.sys, "stdout", self.output))
        self.enterContext(patch.object(task, "private", lambda path: path))
        self.bound = self.enterContext(patch.object(task, "bound"))
        self.alive = self.enterContext(patch.object(task, "alive"))

    def poll(self):
        code = task.status(self.sample.plan, self.work, self.sample.pin)
        self.bound.assert_called_once_with(self.work, self.sample.pin)
        return code, self.output.getvalue().encode()

    def test_existing_result_needs_no_live_worker(self):
        self.result.write_bytes(self.final)
        self.assertEqual(self.poll(), (0, self.final))
        self.alive.assert_not_called()

    def test_worker_publishes_and_exits_during_status(self):
        def finish(worker):
            if not self.result.exists():
                task.save(self.result, self.sample.result)
            return False

        self.alive.side_effect = finish
        code, raw = self.poll()
        self.assertEqual(code, 0)
        self.assertEqual(raw, self.final)
        self.alive.assert_called_once_with(self.worker)

    def test_running_response_and_exit_use_one_observation(self):
        self.alive.side_effect = [True, False]
        code, raw = self.poll()
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(raw), dict(state="running", token=self.sample.plan["token"],
                                               worker=self.worker, ready=False, row=None, completed=[]))
        self.alive.assert_called_once_with(self.worker)

    def test_running_worker_keeps_row_and_proofs(self):
        self.alive.return_value = True
        first, current = [item["case"] for item in self.sample.result["completed"][:2]]
        proof = first + ".proof.json"
        for name in ("ready.json", proof):
            (self.work / name).write_bytes(self.sample.files[name])
        task.save(self.work / "current.json", dict(row=current))
        code, raw = self.poll()
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(raw), dict(state="running", token=self.sample.plan["token"],
                                               worker=self.worker, ready=True, row=current, completed=[proof]))

    def test_worker_exited_without_result(self):
        self.alive.return_value = False
        code, raw = self.poll()
        self.assertEqual((code, json.loads(raw)["state"]), (2, "unknown"))

    def reject_publication(self, raw, error):
        def publish(worker):
            self.result.write_bytes(raw)
            return True

        self.alive.side_effect = publish
        with self.assertRaises(error):
            self.poll()
        self.assertEqual(self.output.getvalue(), "")

    def test_malformed_publication_cannot_be_reported_as_running(self):
        self.reject_publication(b"{", json.JSONDecodeError)

    def test_late_publication_still_checks_the_pin(self):
        self.reject_publication(data(dict(self.sample.result, pin="0" * 64)), RuntimeError)

    def test_denied_result_check_is_not_absence(self):
        self.alive.return_value = True
        with patch.object(task.os, "lstat", side_effect=[FileNotFoundError, PermissionError]):
            with self.assertRaises(PermissionError):
                self.poll()
        self.assertEqual(self.output.getvalue(), "")


class GuestGuards(unittest.TestCase):
    def test_immutable_row_and_no_arbitrary_session(self):
        plan = Bundle("ssh-drop").plan
        work = Path("/home/vpnfixture/private")
        for terminal, method, name in task.rows(plan):
            original = shlex.join([str(task.PUBLIC), "--state-dir", str(work / "cases" / name / name / "TUI Москва"), "tui"])
            self.assertEqual(task.selected_row(plan, work, original), name)
            for wrong in ("", "tui", original + " ", original + " --help", original.replace("Москва", "other")):
                with self.assertRaises(RuntimeError):
                    task.selected_row(plan, work, wrong)
            with self.assertRaises(RuntimeError):
                task.selected_row(dict(plan, case="ssh"), work, original)

    def test_loopback_listener_is_owned_and_restricted(self):
        row = b'LISTEN 0 128 127.0.0.1:28723 0.0.0.0:* users:(("sshd",pid=487,fd=3))'
        self.assertTrue(task.listener_matches([row], 487))
        for bad in ([], [row, row], [row.replace(b"127.0.0.1", b"0.0.0.0")], [row.replace(b"487", b"488")]):
            self.assertFalse(task.listener_matches(bad, 487))
        args = task.server_arguments(Path("/guest/private"), "8" * 64)
        for option in ("PermitRootLogin no", "AllowUsers vpnfixture@127.0.0.1", "PasswordAuthentication no",
                       "AuthenticationMethods publickey", "DisableForwarding yes", "ListenAddress 127.0.0.1",
                       "PermitUserRC no", "PermitTTY yes", "AuthorizedKeysFile /guest/private/authorized"):
            self.assertIn(option, args)
        self.assertEqual(sum(v.startswith("ForceCommand ") for v in args), 1)
        self.assertNotIn(".ssh/", " ".join(args))

    def test_permanent_attempt_claim_and_closed_owner(self):
        sample = Bundle("ssh")
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            with patch.object(task, "HOME", directory), patch.object(task, "ACTIVE", directory / "active"):
                task.fresh(sample.plan, directory / "one")
                marker = task.role_marker("ssh", sample.keys["boot"])
                task.save(marker, {"fixed":True})
                with self.assertRaises(FileExistsError):
                    task.save(marker, {"other":True})
                with self.assertRaises(RuntimeError):
                    task.fresh(sample.plan, directory / "replacement")
                task.fresh(dict(sample.plan, case="ssh-drop"), directory / "different-role")
                task.ACTIVE.mkdir()
                with self.assertRaises(RuntimeError):
                    task.fresh(dict(sample.plan, case="ssh-drop"), directory / "different-role")
        a, b = dict(event="attached", controller="one"), dict(event="closed", controller="one")
        self.assertEqual(task.finished([a, b]), "one")
        for bad in ([], [a], [b], [b,a], [a, dict(b, controller="two")], [a,a,b]):
            with self.assertRaises(RuntimeError):
                task.finished(bad)

    def test_bounded_terminal_projection_rejects_changed_modes(self):
        with tempfile.TemporaryDirectory() as root, patch.object(task, "private", side_effect=lambda path,*_:path):
            directory = Path(root)
            mode = b"4500:5:bf:8a3b" + b":0"*32 + b"\n"
            for name, value in (("app", b"501\n"), ("recorder", b"500\n"), ("before",mode), ("after",mode),
                                ("size",b"38 120\n")):
                (directory / name).write_bytes(value)
            record = task.terminal_receipt(directory, True)
            self.assertEqual(record, dict(app=501, recorder=500, modeSha256=live.digest(mode), size=[38,120]))
            with self.assertRaises(RuntimeError):
                task.terminal_receipt(directory, False)
            (directory / "after").write_bytes(mode + b"\n")
            with self.assertRaises(RuntimeError):
                task.terminal_receipt(directory, True)

    def test_guest_projection_round_trips_and_refuses_extra_or_changed_data(self):
        b = Bundle("ssh-drop")
        args = b.packet()
        with tempfile.TemporaryDirectory() as root:
            work = Path(root)
            for name, raw in b.files.items():
                target = work / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(raw)
            (work / "workspace.json").write_bytes(b"must remain local")
            with patch.object(task, "private", side_effect=lambda path:path), patch.object(task, "bound"), \
                 patch.object(task.sys, "stdout") as stdout:
                stdout.buffer = io.BytesIO()
                task.collect(b.plan, work, b.pin)
                raw = stdout.buffer.getvalue()
                observed = host.verify(b.plan_bytes, b.pin, **dict(args, archive=raw, archive_sha256=live.digest(raw)))
                self.assertEqual(observed["counts"]["cases"], 6)
                self.assertNotIn("workspace.json", host._unpack(b.plan, raw, live.digest(raw)))
                for altered in [b'{"changed":true}\n', b'{"sentinel":"PRIVATE KEY"}\n', b"x"*(task.FILE_LIMIT+1)]:
                    (work / "ready.json").write_bytes(altered)
                    stdout.buffer = io.BytesIO()
                    with self.assertRaises(RuntimeError):
                        task.collect(b.plan, work, b.pin)
                    self.assertFalse(stdout.buffer.getvalue())


if __name__ == "__main__":
    unittest.main()

