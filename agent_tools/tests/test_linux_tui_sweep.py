"""Private on-disk TUI claims and local evidence review, with inert guest and submit fixtures."""
from contextlib import ExitStack, redirect_stderr
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sys
import tempfile
from threading import Barrier
import time
import unittest
from unittest.mock import patch

if sys.platform != "linux":
    raise unittest.SkipTest("The installed terminal supervisor requires Linux")

from agent_tools import linux_acceptance_sweep as sweep
from agent_tools import linux_tui_campaign as campaign
from agent_tools.tests.test_linux_tui_campaign import inventory, routes, uid
from scripts.integration import linux_tui_link as link
from scripts.integration import linux_tui_processes as processes
from scripts.integration import linux_tui_runner as runner
from scripts.integration.linux_tui_records import Records, encode
from scripts.integration.linux_tui_session import Transcript


class InstalledSweep(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.frozen = inventory()
        self.build = self.frozen["build"]["correlationId"]
        self.tables = routes(self.frozen)
        self.manifest = self.freeze(self.frozen)
        self.submits = sweep.freeze._directory(self.root, Path(".rag_index/dispatch-source"), True)
        self.boots = Records(sweep.freeze._directory(self.root, Path(".rag_index/linux-tui-boots"), True))
        self.host = self.tables["direct"]["T01"]["deployment"]["hostBootId"]
        self.worker = dict(hostBootId=self.host, pid=372, ticks=81)

        def fake(module, key, **options):
            return stack.enter_context(patch.object(module, key, **options))

        # Build custody and runner behavior have their own tests. The claim, handoff,
        # ordering, dispatch reconciliation and two complete route checks are real.
        self.qualify = fake(campaign, "_evaluate", side_effect=lambda *a, expected: expected)
        self.submit = fake(sweep, "_submit")
        self.origin = fake(sweep, "_mcp_origin")
        self.process = fake(sweep, "_process", return_value=self.worker)
        fake(sweep.guest, "host_boot", return_value=self.host)
        self.identity = fake(runner, "identity", side_effect=self.member)
        self.execute = fake(runner, "execute", side_effect=self.exercise)
        self.observe = fake(runner, "observe", side_effect=self.read)
        self.replay = fake(runner, "replay", side_effect=self.cold)

    def freeze(self, frozen):
        folder = sweep.freeze._index(self.root, frozen["build"]["correlationId"], True)
        path = folder / "manifest.json"
        sweep.freeze._publish(path, sweep.canonical(frozen))
        return path

    def member(self, repo, frozen, intent):
        row = self.tables[intent["route"]][intent["caseId"]]
        self.assertEqual((repo, frozen, intent), (self.root, self.frozen, row["intent"]))
        return row["deployment"]

    def read(self, repo, frozen, intent, deployment):
        self.assertEqual(self.member(repo, frozen, intent), deployment)
        return self.tables[intent["route"]][intent["caseId"]]["result"]

    def cold(self, *args, closed):
        self.assertIs(closed, True)
        return self.read(*args)

    def exercise(self, repo, frozen, intent, deployment):
        result = self.read(repo, frozen, intent, deployment)
        folder = self.boots.folder(intent["deploymentId"], create=True)
        start = dict(observer=self.worker["pid"], admitted=time.time_ns(), scope=deployment["anchor"])
        folder.put("start.json", encode(start))
        result["summary"]["start"] = runner._digest(folder, "start")
        exit_path = folder.path / "run.exit"
        exit_path.write_bytes(b"0\n")
        exit_path.chmod(0o600)
        return result

    def request(self, key, route="direct"):
        return {k: self.tables[route][key]["intent"][k] for k in sweep.START}

    def start(self, key, route="direct", **source):
        request = self.request(key, route)
        if route == "direct":
            return sweep.start(self.root, request)
        self.origin.return_value = self.tables["mcp"][key]["intent"]["origin"]
        sha = self.frozen["build"]["sourceSha"]
        record = dict(schemaVersion=1, identity=request["correlationId"], action="linux-acceptance-start",
                      reference=sha, head=sha, basis="origin-dev")
        path = self.submits / (request["correlationId"] + ".json")
        if not path.exists():
            # The dispatcher uses sorted JSON plus LF, while the copied claim is compact.
            path.write_bytes((json.dumps(dict(record, **source), sort_keys=True) + "\n").encode())
            path.chmod(0o600)
        return sweep.mcp_workflow(self.root, "start", request)

    def finish(self, key, route="direct", code=0):
        self.assertEqual(self.start(key, route)["state"], "submitted")
        _, folder, intent = self.submit.call_args.args
        sweep.journal(folder / "worker.json", self.worker)
        with patch.object(sweep.os, "umask"):
            self.assertEqual(sweep._worker(self.root, intent["correlationId"], route), code)
        return folder

    def test_strict_profile_and_conflicts_before_submission(self):
        good = self.request("T01")
        for change in (dict(caseId="T16"), dict(caseId="T00"), dict(caseId="I01"), dict(route="direct"),
                       dict(role="host"), dict(inputs=[]), dict(deploymentId=self.build), dict(approve=True)):
            with self.assertRaises((ValueError, KeyError)):
                sweep.start(self.root, dict(good, **change))
        with patch.object(campaign, "check_conflicts", side_effect=ValueError("conflict")):
            with self.assertRaisesRegex(ValueError, "conflict"):
                self.start("T01")
        legacy = dict(build=self.frozen["build"], families={}, artifacts={})
        with self.assertRaisesRegex(ValueError, "profile"):
            sweep._intent(legacy, good, "direct", None)
        self.origin.side_effect = ValueError("live MCP")
        with self.assertRaisesRegex(ValueError, "live MCP"):
            sweep.mcp_workflow(self.root, "start", good)
        self.identity.assert_not_called()
        self.submit.assert_not_called()

    def test_unknown_submission_and_cross_build_overlap(self):
        self.submit.side_effect = OSError("no reply")
        self.assertEqual(self.start("T04")["state"], "unknown")
        correlation = self.request("T04")["correlationId"]
        observation = dict(correlationId=correlation)
        self.assertFalse(sweep.collect(self.root, observation, "direct")["replayAllowed"])
        for key in ("T04", "T05"):
            with self.assertRaises(ValueError):
                self.start(key)
        for overlap in ("source", "assets"):
            candidate = inventory()
            if overlap == "assets":
                candidate["build"]["sourceSha"] = "c" * 40
                candidate["updates"]["assets"]["arch"] = self.frozen["updates"]["assets"]["arch"]
            self.freeze(candidate)
            with self.assertRaisesRegex(ValueError, "Prior"):
                sweep.eligibility(self.root, dict(buildId=candidate["build"]["correlationId"]))
        self.submit.assert_called_once()

    def test_worker_failure_is_held_even_if_the_terminal_has_no_result(self):
        self.execute.side_effect = ValueError("private diagnostic")
        folder = self.finish("T13", code=2)
        self.assertEqual(sweep._record(folder / "terminal.json")["status"], "unknown")
        self.assertNotIn(b"diagnostic", (folder / "terminal.json").read_bytes())
        with self.assertRaises(ValueError):
            self.start("T13")
        self.execute.assert_called_once()

    def failed_worker(self, mode="a"):
        # Mirror _submit's inherited private descriptor without launching a worker.
        with ExitStack() as stack:
            def submit(repo, folder, intent):
                path = folder / "worker.log"
                path.touch(mode=0o600, exist_ok=False)
                stream = stack.enter_context(path.open(mode))
                stack.enter_context(redirect_stderr(stream))

            self.submit.side_effect = submit
            folder = self.finish("T01", code=2)
        intent = self.tables["direct"]["T01"]["intent"]
        self.assertEqual(sweep._record(folder / "terminal.json"),
                         dict(intentSha256=sweep.runner.digest(intent), status="unknown"))
        query = dict(correlationId=intent["correlationId"])
        self.assertEqual(sweep.collect(self.root, query, "direct"), sweep._summarize(intent, "unknown"))
        self.assertFalse(sweep.status(self.root, query, "direct")["replayAllowed"])
        with self.assertRaises(ValueError):
            self.start("T01")
        self.submit.assert_called_once()
        return (folder / "worker.log").read_text()

    def test_unknown_before_fifth_autostart_effect_retains_only_safe_locations(self):
        # Reproduce the empty status directory after 15 completions. The executable
        # race is a synthetic trigger. The original exception was lost.
        proc = self.root / "private-proc"
        item = proc / "123"
        item.mkdir(parents=True)
        (item / "stat").write_text("123 (private) S " + "0 " * 18 + "15\n")
        (item / "comm").write_text("private\n")
        status = f"collect-{uid()}-status"
        pending = "015-" + status
        faults = []

        def observe(*args):
            if self.exercise_dir.contains(pending):
                try:
                    processes.actors(self.root, proc=proc)
                except ValueError as exc:
                    faults.append((exc.__traceback__.tb_next.tb_lineno, exc.__context__.__traceback__.tb_lineno))
                    raise
            return {}

        def receive(prefix, command, folder, sender):
            folder.put("out", b"fixture")
            folder.put("err", b"")
            folder.put("exit", b"0")

        def exercise(repo, frozen, intent, deployment):
            mapped = runner._mapping(frozen, intent, deployment["guestBootId"], deployment["plan"],
                                     deployment["binding"])
            scope = link.Scope(**mapped["scope"])
            journal = self.boots.folder(scope.deployment, create=True)
            journal.put("channel.json", b"fixture")
            self.exercise_dir = journal.folder("exercise", create=True)
            boot = link.Boot(mapped["plan"], "fixture", "ubuntu", "live-ssh", "a" * 64, 1, "b" * 64, "c" * 64, b"x")
            owner = link.Operator(repo, self.boots, journal, scope, boot, lambda: None)
            self.transcript = Transcript(self.exercise_dir, scope, owner.guard, operator=owner)

            def decide(phase, digest):
                link.approve(journal, phase, digest, uid())
                link.Operator.approve(owner, phase, digest)

            with patch.object(owner, "approve", decide):
                for phase, count in (("package-exercise", 10), ("package-collect", 1), ("autostart-exercise", 4)):
                    self.transcript.approve(phase, dict(count=count))
                    for index in range(count):
                        self.transcript.step(f"{phase}-{index}", "fixture",
                                             check=lambda raw: self.assertEqual(raw, b"fixture"))
                self.transcript.step(status, "private command", check=self.fail)

        self.execute.side_effect = exercise
        bound = dict(directory="fixture", sshPort=3022), {}, {}, {}
        with (patch.object(link, "checked_boot", return_value=bound), patch.object(link, "_owned"),
              patch.object(link.host, "observe", side_effect=observe), patch.object(processes, "visible"),
              patch.object(link, "_run", side_effect=receive) as channel):
            log = self.failed_worker()
        self.assertEqual(channel.call_count, 15)
        self.assertEqual(self.exercise_dir.folder(pending).inventory(), set())
        records = self.transcript.operator.journal
        self.assertEqual(len(link.chain(records, self.transcript.scope.binding, self.transcript.jobs)), 15)
        self.assertEqual(sum(name.startswith("op-") for name in self.boots.inventory()), 18)
        (guard, missing), = faults
        self.assertEqual(log, f"tui-unknown validation linux_tui_processes.py:{guard} "
                              f"context missing linux_tui_processes.py:{missing}\n")

    def test_unknown_log_never_formats_an_exception_or_follows_a_second_context(self):
        class PrivateFailure(Exception):
            def __str__(self):
                raise AssertionError("private exception was formatted")

        def fail(*args):
            try:
                raise FileNotFoundError("private path")
            except FileNotFoundError:
                try:
                    raise PermissionError("private cause")
                except PermissionError:
                    raise PrivateFailure("private value\nextra")

        self.execute.side_effect = fail
        self.assertRegex(self.failed_worker(),
                         r"\Atui-unknown other linux_tui_sweep\.py:[1-9]\d{0,4} context denied unavailable\n\Z")

    def test_unwritable_worker_log_cannot_prevent_unknown(self):
        self.execute.side_effect = ValueError("private failure")
        self.assertEqual(self.failed_worker("r"), "")

    def test_swapped_worker_log_does_not_redirect_diagnostics(self):
        def fail(*args):
            folder = self.submit.call_args.args[1]
            log = folder / "worker.log"
            log.rename(folder / "original")
            log.touch(mode=0o600)
            raise OSError("private failure")

        self.execute.side_effect = fail
        self.assertEqual(self.failed_worker(), "")
        self.assertEqual((self.submit.call_args.args[1] / "original").read_bytes(), b"")

    def test_running_status_only_observes_an_exact_private_numeric_worker(self):
        self.start("T03")
        _, folder, intent = self.submit.call_args.args
        query = dict(correlationId=intent["correlationId"])
        path = folder / "worker.json"
        sweep.journal(path, self.worker)
        self.assertEqual(sweep.status(self.root, query, "direct")["state"], "running")
        self.process.assert_called_once_with(self.worker["pid"])
        self.process.reset_mock()
        for field in (dict(pid="not-a-pid"), dict(pid=True), dict(pid=1), dict(ticks=0), dict(extra=1)):
            path.write_bytes(encode(dict(self.worker, **field)))
            self.assertEqual(sweep.status(self.root, query, "direct")["state"], "unknown")
        path.write_bytes(encode(self.worker))
        path.chmod(0o644)
        self.assertEqual(sweep.status(self.root, query, "direct")["state"], "unknown")
        self.process.assert_not_called()

    def test_only_a_distinct_same_wave_row_can_follow_a_proven_closed_failure(self):
        # A nonconforming decision count in a complete closed result is a
        # deterministic negative. The original guest is never issued again.
        item = self.tables["direct"]["T03"]
        item["result"]["decisions"] += 1
        self.finish("T03", code=1)
        observation = dict(correlationId=item["intent"]["correlationId"])
        self.assertEqual(sweep.collect(self.root, observation, "direct")["state"], "failed")
        for action in (lambda: self.start("T03"), lambda: self.start("T04", "mcp"),
                       lambda: sweep.eligibility(self.root, dict(buildId=self.build)),
                       lambda: sweep.collect_all(self.root, self.frozen)):
            with self.assertRaises(ValueError):
                action()
        exit_file = self.boots.path / item["intent"]["deploymentId"] / "run.exit"
        exit_file.write_bytes(b"1\n")
        with self.assertRaisesRegex(ValueError, "retirement"):
            self.start("T04")
        exit_file.write_bytes(b"0\n")
        self.replay.reset_mock()
        self.finish("T04")
        self.replay.assert_called_once()
        self.assertEqual(self.replay.call_args.args[2], item["intent"])
        self.assertEqual(self.execute.call_count, 2)
        with self.assertRaises(ValueError):
            sweep.eligibility(self.root, dict(buildId=self.build))

    def test_editing_a_status_cannot_certify_a_closed_failure(self):
        folder = self.finish("T03")
        marker = folder / "terminal.json"
        marker.write_bytes(encode(dict(sweep._record(marker), status="failed")))
        with self.assertRaises(ValueError):
            self.start("T04")
        self.execute.assert_called_once()

    def test_receipt_reconciliation_cannot_report_a_different_initial_status(self):
        item = self.tables["direct"]["T03"]
        item["result"]["decisions"] += 1
        marker = self.finish("T03", code=1) / "terminal.json"
        actual = marker.read_bytes()
        marker.write_bytes(encode(dict(sweep._record(marker), status="passed")))

        def replaced(*args):
            marker.write_bytes(actual)
            return self.read(*args)

        self.observe.side_effect = replaced
        with self.assertRaises(ValueError):
            sweep.collect(self.root, dict(correlationId=item["intent"]["correlationId"]), "direct")

    def test_one_claim_for_concurrent_starts_and_no_reuse_of_an_old_boot(self):
        begin = Barrier(2)

        def claim(_):
            begin.wait(timeout=10)
            try:
                return self.start("T01")["state"]
            except ValueError:
                return "blocked"

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertCountEqual(pool.map(claim, (1, 2)), ["submitted", "blocked"])
        self.submit.assert_called_once()
        _, folder, intent = self.submit.call_args.args
        sweep.journal(folder / "worker.json", self.worker)
        with patch.object(sweep.os, "umask"):
            self.assertEqual(sweep._worker(self.root, intent["correlationId"], "direct"), 0)
        a = self.tables["direct"]["T01"]["deployment"]
        b = self.tables["direct"]["T02"]["deployment"]
        for field in ("guestBootId", "reservationId"):
            with patch.dict(b, {field: a[field]}), self.assertRaisesRegex(ValueError, "Reused"):
                self.start("T02")
        self.submit.assert_called_once()

    def test_incomplete_or_colliding_terminal_membership_cannot_reserve_a_worker(self):
        member = self.tables["direct"]["T03"]["deployment"]
        for field in (dict(hostBootId=self.build), dict(reservationId="unexpected"), dict(sshSocketInode=0),
                      dict(deploymentId=uid())):
            with self.subTest(field=field), patch.dict(member, field), self.assertRaises(ValueError):
                self.start("T03")
        self.assertEqual(self.identity.call_count, 4)
        self.submit.assert_not_called()

    def test_legacy_and_terminal_profiles_share_unsettled_target_checks(self):
        legacy = dict(schemaVersion=1, build=dict(correlationId=uid(), sourceSha="d" * 40,
                                                  baseVersion="2.3.19", targetVersion="2.4.0"),
                      families=dict(deb=dict(target=dict(sha256=campaign.targets(self.frozen)[0]))),
                      fingerprint="a" * 64, runtimeSha256="b" * 64, job="build", files={}, artifacts={})
        self.freeze(legacy)
        # The older scheme appends the manifest artifact only after hashing its contents.
        legacy["artifacts"]["manifest"] = dict(sha256=sweep.runner.digest(legacy))
        request = dict(self.request("T04"), caseId="I01", buildId=legacy["build"]["correlationId"])
        with patch.object(sweep.freeze, "load", return_value=legacy), patch.object(sweep.matrix, "check_conflicts"), \
                patch.object(sweep.runner, "identity", return_value=dict(role="fixture")):
            self.assertEqual(sweep.start(self.root, request)["state"], "submitted")
        with self.assertRaisesRegex(ValueError, "same Linux package"):
            sweep.eligibility(self.root, dict(buildId=self.build))
        _, folder, intent = self.submit.call_args.args
        receipt = dict(results=[dict(status="passed")])
        sweep.journal(folder / "terminal.json", dict(
            status="passed", intentSha256=sweep.runner.digest(intent),
            deploymentSha256=sweep.runner.digest(dict(role="fixture")), evidence=receipt))
        with patch.object(sweep.runner, "review", return_value=receipt) as review:
            self.assertEqual(sweep.eligibility(self.root, dict(buildId=self.build))["state"], "eligible")
            review.assert_called_once()
            review.return_value = dict(results=[dict(status="failed")])
            with self.assertRaisesRegex(ValueError, "settlement"):
                sweep.eligibility(self.root, dict(buildId=self.build))
        legacy["families"]["deb"]["target"]["sha256"] = "0" * 64
        changed = sweep._intent(legacy, request, "direct", None)
        (self.root / sweep.INDEX / (intent["correlationId"] + ".json")).write_bytes(encode(changed))
        (folder / "intent.json").write_bytes(encode(changed))
        (folder / "frozen.json").write_bytes(encode(legacy))
        with self.assertRaises(ValueError):
            sweep.eligibility(self.root, dict(buildId=self.build))
        self.identity.assert_not_called()
        self.submit.assert_called_once()

    def test_terminal_target_held_against_a_legacy_build_using_the_same_package(self):
        self.start("T04")
        legacy = dict(build=dict(correlationId=uid(), sourceSha="d" * 40),
                      families=dict(deb=dict(target=dict(sha256=campaign.targets(self.frozen)[0]))),
                      artifacts=dict(manifest=dict(sha256="7" * 64)))
        with patch.object(sweep.freeze, "load", return_value=legacy), patch.object(sweep.matrix, "check_conflicts"):
            query = dict(buildId=legacy["build"]["correlationId"])
            with self.assertRaisesRegex(ValueError, "same Linux package"):
                sweep.eligibility(self.root, query)
            self.submit.assert_called_once()

    def test_falsified_unsettled_claim_cannot_hide_overlap_with_another_build(self):
        self.submit.side_effect = OSError("no reply")
        self.start("T04")
        _, folder, intent = self.submit.call_args.args
        unrelated = inventory()
        unrelated["build"].update(sourceSha="a" * 40, correlationId=self.build)
        fake = sweep._intent(unrelated, self.request("T04"), "direct", None)
        (self.root / sweep.INDEX / (intent["correlationId"] + ".json")).write_bytes(encode(fake))
        (folder / "intent.json").write_bytes(encode(fake))
        (folder / "frozen.json").write_bytes(encode(unrelated))
        other = inventory()
        self.freeze(other)
        with self.assertRaises(ValueError):
            sweep.eligibility(self.root, dict(buildId=other["build"]["correlationId"]))

    def test_partial_publication_holds_original_without_poisoning_disjoint_builds(self):
        self.start("T04")
        _, folder, intent = self.submit.call_args.args
        claim = self.root / sweep.INDEX / (intent["correlationId"] + ".json")
        claim.rename(claim.with_name("." + claim.name + ".pending"))
        with self.assertRaises((ValueError, OSError)):
            sweep.eligibility(self.root, dict(buildId=self.build))
        same_source = inventory()
        self.freeze(same_source)
        with self.assertRaises(ValueError):
            sweep.eligibility(self.root, dict(buildId=same_source["build"]["correlationId"]))
        other = inventory()
        other["build"]["sourceSha"] = "d" * 40
        self.freeze(other)
        request = dict(buildId=other["build"]["correlationId"])
        self.assertEqual(sweep.eligibility(self.root, request)["state"], "eligible")
        sweep.journal(folder / "worker.json", self.worker)
        with self.assertRaises(ValueError):
            sweep.eligibility(self.root, request)

    def test_local_readback_binds_claim_worker_and_original_exit(self):
        folder = self.finish("T01")
        data = self.request("T01")
        observation = dict(correlationId=data["correlationId"])
        self.qualify.reset_mock()
        result = sweep.collect(self.root, observation, "direct")
        self.assertEqual((result["cases"], result["state"]), (87, "passed"))
        self.assertFalse(result["replayAllowed"])
        self.assertLess(len(sweep.canonical(result)), 1024)
        self.replay.assert_not_called()
        self.qualify.assert_not_called()
        for path, replacement in ((self.boots.path / data["deploymentId"] / "run.exit", b"1\n"),
                                  (folder / "worker.json", encode(dict(self.worker, ticks=82))),
                                  (folder / "deployment.json", b"{}\n"), (self.manifest, b"{}")):
            with self.subTest(path=path):
                original = path.read_bytes()
                mode = path.stat().st_mode & 0o777
                path.chmod(0o600)
                path.write_bytes(replacement)
                path.chmod(mode)
                for observe in (sweep.status, sweep.collect):
                    with self.assertRaises((ValueError, KeyError)):
                        observe(self.root, observation, "direct")
                path.chmod(0o600)
                path.write_bytes(original)
                path.chmod(mode)
        journal = self.boots.path / data["deploymentId"]
        (journal / "hold.json").write_bytes(b"{}\n")
        with self.assertRaisesRegex(ValueError, "retirement"):
            sweep.collect(self.root, observation, "direct")
        (journal / "hold.json").unlink()
        # A rewritten digest must never override the original runner's admission.
        executing = dict(boot=self.host, start=sweep._record(journal / "start.json")["admitted"] + 1)
        (folder / "executing.json").write_bytes(encode(executing))
        terminal = sweep._record(folder / "terminal.json")
        terminal["workerSha256"] = sweep.runner.digest([self.worker, executing])
        (folder / "terminal.json").write_bytes(encode(terminal))
        with self.assertRaisesRegex(ValueError, "retirement"):
            sweep.collect(self.root, observation, "direct")
        self.execute.assert_called_once()

    def test_all_thirty_original_rows_required_including_matched_twin(self):
        request = dict(buildId=self.build)
        self.assertEqual(sweep.eligibility(self.root, request)["cases"], 15)
        for key in campaign.CASES[:-1]:
            self.finish(key)
        with patch.dict(self.tables["mcp"]["T01"]["intent"], correlationId=uid(), deploymentId=uid()), \
                self.assertRaisesRegex(ValueError, "Incomplete Linux direct"):
            self.start("T01", "mcp")
        self.finish("T15")
        self.assertEqual(sweep.eligibility(self.root, request)["state"], "eligible")
        self.replay.reset_mock()
        first = self.finish("T01", "mcp")
        self.assertEqual([call.args[2]["caseId"] for call in self.replay.call_args_list], list(campaign.CASES))
        self.replay.reset_mock()
        self.observe.reset_mock()
        self.finish("T02", "mcp")
        self.assertEqual(self.replay.call_count, 1)
        self.assertEqual(self.replay.call_args.args[2], self.tables["direct"]["T02"]["intent"])
        self.assertEqual({call.args[2]["caseId"] for call in self.observe.call_args_list
                          if call.args[2]["route"] == "direct"}, set(campaign.CASES) - {"T02"})
        with self.assertRaisesRegex(ValueError, "Incomplete Linux mcp"):
            sweep.collect_all(self.root, self.frozen)
        for key in campaign.CASES[2:]:
            self.finish(key, "mcp")
        self.replay.reset_mock()
        projection = campaign._document(self.root, self.frozen)
        self.assertEqual(projection["routes"], {
            route: campaign.route(self.frozen, route, self.tables[route], set()) for route in sweep.ROUTES})
        self.assertEqual(len(projection["immutableArtifactIDs"]), 12)
        self.assertEqual(self.replay.call_count, 30)
        self.assertEqual(self.execute.call_count, 30)
        self.assertEqual(self.submit.call_count, 30)
        data = dict(correlationId=self.request("T01", "mcp")["correlationId"])
        self.assertEqual(sweep.mcp_workflow(self.root, "collect", data)["state"], "passed")
        original = self.submits / (data["correlationId"] + ".json")
        raw = original.read_bytes()
        original.write_bytes(raw + b"\n")
        with self.assertRaises(ValueError):
            sweep.mcp_workflow(self.root, "collect", data)
        changed = dict(sweep._record(first / "dispatch.json"), basis="gate-ledger")
        (first / "dispatch.json").write_bytes(encode(changed))
        original.write_bytes((json.dumps(changed, sort_keys=True) + "\n").encode())
        with self.assertRaises(ValueError):
            sweep.mcp_workflow(self.root, "collect", data)
        (first / "dispatch.json").unlink()
        sweep.journal(first / "dispatch.json", dict(action="other"))
        with self.assertRaisesRegex(ValueError, "dispatch"):
            sweep.mcp_workflow(self.root, "status", data)

    def test_no_dispatch_downgrade_and_second_twin_rechecks_untouched_originals(self):
        for key in campaign.CASES:
            self.finish(key)
        self.identity.reset_mock()
        for field in ("head", "reference"):
            key = "T03" if field == "head" else "T04"
            with self.assertRaisesRegex(ValueError, "dispatch"):
                self.start(key, "mcp", **{field: "c" * 40})
        origin = self.tables["mcp"]["T05"]["intent"]["origin"]
        self.origin.side_effect = [origin, dict(origin, requestId=uid())]
        with self.assertRaisesRegex(ValueError, "MCP request changed"):
            self.start("T05", "mcp")
        self.origin.side_effect = None
        self.identity.assert_not_called()
        self.finish("T01", "mcp")
        self.identity.reset_mock()
        base = self.root / sweep.STORE / self.build
        original = self.tables["direct"]["T15"]["intent"]
        path = self.boots.path / original["deploymentId"] / "run.exit"
        path.write_bytes(b"1\n")
        with self.assertRaisesRegex(ValueError, "retirement"):
            self.start("T06", "mcp")
        path.write_bytes(b"0\n")
        marker = base / "direct.json"
        marker.chmod(0o644)
        with self.assertRaises(ValueError):
            self.start("T02", "mcp")
        self.identity.assert_not_called()

    def test_empty_route_after_refused_identity_is_not_a_completed_mcp_twin(self):
        for key in campaign.CASES:
            self.finish(key)
        with patch.object(runner, "identity", side_effect=ValueError("not admitted")), \
                self.assertRaisesRegex(ValueError, "not admitted"):
            self.start("T01", "mcp")
        self.replay.reset_mock()
        self.finish("T02", "mcp")
        self.assertEqual(self.replay.call_count, 15)
