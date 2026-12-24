"""Native Ubuntu update assertions and authorization lifetime."""
from pathlib import Path
import hashlib
import importlib.util
import json
import tempfile
import unittest
from unittest.mock import Mock, patch
import uuid

from agent_tools import linux_acceptance_deb_update as policy


def uid():
    return str(uuid.uuid4())


def request(case):
    return dict(schemaVersion=1, correlationId=uid(), deploymentId=uid(), bootId=uid(),
                sourceSha="e" * 40, family="deb", route="direct", caseId=case,
                baseSha256="1" * 64, targetSha256="2" * 64, runtimeSha256="3" * 64)


repo = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("direct", repo / "scripts/integration/linux_acceptance_deb_update.py")
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)


class DebUpdate(unittest.TestCase):
    def test_exact_case_assertions_and_correlated_identifiers(self):
        specific = {
            "C15": (("cliOperationId", "readyOperationId"),
                    ("ready", "gui", "dismissed", "noTransaction", "cancelled", "cliCancelled", "waiterLoss")),
            "I02": (("jobId", "originControllerId"), ("recovered", "ready", "waiterLoss", "singleDownload")),
            "I03": (("jobId", "originControllerId"),
                    ("recovered", "ready", "gui", "tunTraffic", "controlledStop", "authorized", "delayedResolver")),
            "I04": ((), ("gui", "cancelled", "noTransaction", "dismissed")),
        }
        self.assertEqual(set(specific), set(policy.CASES))
        for case, (extra, flags) in specific.items():
            req = request(case)
            facts = dict(verified=True, savedState=True, quiet=True, privateState=True,
                         controllerId=uid(), operationId=uid())
            facts.update({k: uid() for k in extra})
            facts.update(dict.fromkeys(flags, True))
            receipt = dict(req, phase="run", observedBootId=req["bootId"], status="passed",
                           evidenceSha256="4" * 64, observations=facts)
            self.assertIs(policy.validate_result(receipt, req, "run"), receipt)
            for key in facts:
                with self.assertRaises(ValueError):
                    policy.validate_result(dict(receipt, observations=dict(facts, **{key: False})), req, "run")
            for updates in (dict(status="unknown"), dict(route="mcp"), dict(family="rpm"),
                            dict(observations=dict(facts, operationId=facts["controllerId"]))):
                with self.assertRaises(ValueError):
                    policy.validate_result(dict(receipt, **updates), req, "run")
            with self.assertRaises(ValueError):
                policy.validate_request(req, "after-reboot")

    def test_immutable_deb_pair_and_complete_payload(self):
        def sha(data):
            return hashlib.sha256(data).hexdigest()

        req = request("I03")
        with tempfile.TemporaryDirectory() as directory, patch.object(policy.shared, "_root_path"):
            stage = Path(directory) / req["correlationId"]
            listing = {}

            def write(name, data):
                path = stage / name
                path.parent.mkdir(exist_ok=True, parents=True)
                path.write_bytes(data)
                listing[name] = sha(data)
                return path

            files = []
            for name in policy.PAYLOAD:
                source = (repo / name).read_bytes()
                files.append(dict(path=name, sha256=sha(source)))
                write("source/" + name, source)
            fingerprint = sha(json.dumps(files, sort_keys=True, separators=(",", ":")).encode())
            write("fixture/snapshot.json", json.dumps(dict(files=files, sourceHead=req["sourceSha"],
                                                          sourceFingerprint=fingerprint)).encode())
            builds = []
            for i, label in enumerate(("base", "target")):
                version = f"2.3.{i}"
                name = f"vpn-control_{version}-1_amd64.deb"
                data = label.encode()
                req[label + "Sha256"] = sha(data)
                package = write(f"fixture/packages/{label}/{name}", data)
                package.chmod(0o400)
                asset = dict(fileName=name, platform="linux", packageType="deb", displayVersion=version,
                             sizeBytes=len(data), sha256=sha(data), architecture="x86_64")
                builds.append(dict(buildNumber=i, version=version, assets=[asset], label=label,
                                   sourceFingerprint=fingerprint, codeFingerprint="5" * 64))
            receipt = dict(builds=builds, manifest=dict(assets=builds[1]["assets"]), sourceFingerprint=fingerprint,
                           architecture="x86_64", productionTrustChanged=False, testOnly=True)
            write("fixture/fixture-receipt.json", json.dumps(receipt).encode())
            write("request.json", json.dumps(req).encode())
            index = stage / "stage-manifest.json"
            index.write_text(json.dumps(dict(schemaVersion=1, files=listing)))
            self.assertEqual(policy.verify_stage(stage, "run"), (req, receipt))
            # Even an updated stage manifest cannot authorize a substituted driver.
            write("source/scripts/integration/linux_acceptance_deb_update.py", b"substituted")
            index.write_text(json.dumps(dict(schemaVersion=1, files=listing)))
            with self.assertRaisesRegex(ValueError, "driver differs"):
                policy.verify_stage(stage, "run")

    def test_no_agent_for_an_off_owner(self):
        guest, desktop = Mock(), Mock()
        controller = uid()
        guest.ok.return_value = dict(controllerId=controller, data=dict(activeMode=None, runtimeRunning=False))
        try:
            driver.authorize_gui(guest, desktop, Mock(), controller, Mock(), Mock())
        except ValueError:
            pass
        desktop.start.assert_not_called()
        desktop.install.assert_not_called()

    def test_agent_stops_only_after_correlated_protected_authorization(self):
        guest, desktop, agent = Mock(), Mock(), Mock()
        controller, job = uid(), uid()
        guest.ok.return_value = dict(controllerId=controller, data=dict(activeMode="vpn", runtimeRunning=True))
        desktop.start.return_value = agent
        agent.poll.return_value = None
        response = dict(data=dict(jobId=job))
        desktop.install.return_value = response
        states = iter([None, (job, "PREPARING"), (uid(), "AUTHORIZED"), (job, "AUTHORIZED")])

        def read(job_id):
            self.assertEqual(job_id, job)
            agent.terminate.assert_not_called()
            item = next(states)
            if not item:
                raise FileNotFoundError()
            return dict(jobId=item[0], phase=item[1])

        def observe():
            agent.terminate.assert_not_called()
            self.assertEqual(list(states), [])

        guest.observe_resolver.side_effect = observe
        with patch.object(driver.time, "sleep"):
            self.assertEqual(driver.authorize_gui(guest, desktop, Mock(), controller, Mock(), read), response)
        guest.observe_resolver.assert_called_once()
        agent.terminate.assert_called_once()
        agent.wait.assert_called_once()
        self.assertEqual(list(states), [])

    def test_cancel_requires_exact_operation_and_no_staged_bytes(self):
        guest = Mock()
        controller, op = uid(), uid()
        with tempfile.TemporaryDirectory() as tmp:
            guest.workspace = Path(tmp)
            guest.jobs.return_value = []
            guest.invoke.return_value = (1, dict(controllerId=controller, operationId=op, final=True,
                                                code="CANCELLED", ok=False))
            guest.ok.return_value = dict(controllerId=controller, data=dict(phase="idle", installations=[]))
            driver.cancelled(guest, controller, op, [])
            with self.assertRaisesRegex(ValueError, "Wrong cancellation"):
                driver.cancelled(guest, controller, uid(), [])
            (guest.workspace / "updates").mkdir()
            (guest.workspace / "updates" / ".partial").write_bytes(b"bad")
            with self.assertRaisesRegex(ValueError, "Partial download"):
                driver.cancelled(guest, controller, op, [])

    def transport_trace(self, fault=None):
        with tempfile.TemporaryDirectory() as tmp:
            controller, server = uid(), uid()
            g = Mock(case="C15", root=Path(tmp), request=request("C15"))
            g.jobs.return_value = []
            g.package.return_value.stat.return_value.st_size = 100
            # Keep the stage receipt intact. The actual fixture serves one family.
            spec = importlib.util.spec_from_file_location(
                "fixture", repo / "scripts/integration/linux_acceptance_rpm_fixture.py")
            fixture = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(fixture)
            stage = g.root / "stage"
            builds = []
            for i, label in enumerate(("base", "target")):
                version = f"2.3.{13 + i}"
                path = stage / "fixture/packages" / label / f"vpn-control_{version}-1_amd64.deb"
                path.parent.mkdir(parents=True)
                path.write_bytes(bytes([i]) * 100)
                g.request[label + "Sha256"] = fixture.digest(path)
                deb = dict(packageType="deb", platform="linux", displayVersion=version, fileName=path.name,
                           sha256=g.request[label + "Sha256"], sizeBytes=100, downloadUrl="https://example.invalid/deb")
                assets = [deb, dict(deb, packageType="rpm"), dict(deb, packageType="arch-bundle")]
                builds.append(dict(label=label, assets=assets, version=version, buildNumber=14 + i,
                                   sourceFingerprint="1" * 64, codeFingerprint="2" * 64))
            manifest = dict(buildNumber=15, assets=builds[1]["assets"])
            g.receipt = dict(builds=builds, manifest=manifest, sourceFingerprint="1" * 64,
                             testOnly=True, productionTrustChanged=False)
            # Use portable JSON writes in this unit test. The guest fsyncs Linux directories.
            def save(path, value):
                path.write_text(json.dumps(value, sort_keys=True))

            original = stage / "fixture/fixture-receipt.json"
            save(original, g.receipt)
            with patch.object(fixture, "save", save):
                fixture.package_pair(g.root, stage, g.request)
            served = json.loads((g.root / "update-fixture/fixture-receipt.json").read_bytes())["manifest"]
            self.assertEqual([a["packageType"] for a in served["assets"]], ["deb"])
            if fault == "full":
                served = manifest
            if fault == "url-change":
                served["assets"][0]["downloadUrl"] += "/wrong"
            body = json.dumps(served, separators=(",", ":")).encode()
            correlation = g.request["correlationId"]
            digest = "b" * 64 if fault == "digest" else hashlib.sha256(body).hexdigest()
            trust = dict(peer="a" * 64, manifest=digest)
            ready = dict(serverInstanceId=server, manifest=served, manifestSha256=trust["manifest"],
                         peerCertificateSha256=trust["peer"])
            (g.root / "trust.json").write_text(json.dumps(trust))
            (g.root / "ready.json").write_text(json.dumps(ready))
            events = g.root / "update-fixture/probe-events"
            events.mkdir(parents=True)
            claim = events / (correlation + ".claim")
            event = events / (correlation + ".json")
            if fault == "reuse":
                claim.touch()
            probes = []

            def command(*args):
                self.assertEqual(args[:2], ("--controller-id", controller))
                cmd = args[2:]
                result = dict(controllerId=controller, configurationRevision=6, operationId=None)
                if cmd == ("operations", "list"):
                    rows = [dict(controllerId=controller, id=uid())] if fault == "ledger" and probes else []
                    result["data"] = dict(operations=rows)
                elif cmd == ("updates", "status"):
                    result["data"] = dict(phase="idle", installations=[], checked=bool(probes and fault == "state"))
                elif cmd == ("updates", "check"):
                    self.assertEqual(probes, [correlation], "Missing installed transport probe")
                    raise StopIteration
                else:
                    self.assertEqual(cmd, ("updates", "transport-probe", correlation))
                    probes.append(correlation)
                    self.assertEqual(len(probes), 1)
                    if fault != "claim":
                        claim.touch(exist_ok=False)
                    if fault != "missing":
                        event.write_text(json.dumps(dict(
                            schemaVersion=1, serverInstanceId=uid() if fault == "server" else server,
                            correlationId=correlation, tlsSucceeded=True, connectAccepted=True,
                            exactManifestGet=fault != "url", manifestSha256=trust["manifest"],
                            peerCertificateSha256=trust["peer"], servedBytes=len(body) + int(fault == "size"))))
                    result["data"] = dict(correlationId=correlation, manifestSha256=trust["manifest"],
                                          peerCertificateSha256="wrong" if fault == "peer" else trust["peer"],
                                          manifestBuildNumber=15, availableVersion="2.3.14", assetSizeBytes=100,
                                          assetSha256="wrong" if fault == "asset" else g.request["targetSha256"])
                    if fault == "revision":
                        result["configurationRevision"] += 1
                    if fault == "job":
                        g.jobs.return_value = ["job"]
                return result

            g.ok.side_effect = command
            self.addCleanup(self.assertEqual, g.receipt, json.loads(original.read_bytes()))
            if fault in ("full", "url-change", "digest"):
                self.addCleanup(g.ok.assert_not_called)
            with patch.object(driver.time, "sleep"):
                driver.observe_cancellation(g, Mock(), Mock(), controller, Mock())

    def test_c15_rejects_expanded_or_changed_transport_manifest_before_probe(self):
        for fault in ("full", "url-change", "digest"):
            with self.subTest(fault=fault), self.assertRaisesRegex(ValueError, "Transport fixture changed"):
                self.transport_trace(fault)

    def test_c15_probes_installed_owner_once_before_check(self):
        with self.assertRaises(StopIteration):
            self.transport_trace()
        for fault in ("reuse", "claim", "missing", "server", "url", "peer", "asset", "revision", "state",
                      "ledger", "job", "size"):
            with self.subTest(fault=fault), self.assertRaisesRegex(ValueError, "(?i)transport probe"):
                self.transport_trace(fault)

    def dismissal_trace(self, seat, owner, fault=None):
        # Earlier C15 runs clicked through a status modal into a still-visible Ready
        # dialog. A later CLI dismiss could mask both the missed click and stale UI.
        g, public = Mock(case="C15"), Mock()
        controller, op, fresh = uid(), uid(), uid()
        g.observations, g.jobs.return_value = {}, []
        g.request = dict(targetSha256="a" * 64)
        g.package.return_value.stat.return_value.st_size = 100
        g.receipt = dict(builds=[{}, dict(version="2.3.14")])
        public.lose_download_wait_client.return_value = controller, uid(), 8, 15, 3, 1
        public._process_birth.return_value = 8
        owner.poll.return_value = None
        state = "idle"
        close = False

        def command(*args, **kwargs):
            nonlocal state
            cmd = args[2:] if args[:2] == ("--controller-id", controller) else args
            row = dict(controllerId=controller, data={})
            if cmd == ("updates", "check"):
                state = "available"
            elif cmd == ("updates", "dismiss"):
                if close and fault:
                    self.fail("CLI dismissal masked an unconfirmed GUI close")
                state = "idle"
            elif cmd == ("operations", "wait", fresh):
                state = "ready"
                row.update(operationId=fresh, controllerId=uid() if fault == "controller" else controller)
            elif cmd == ("operations", "list"):
                rows = [dict(controllerId=controller, id=fresh, operation="updates.download",
                             final=True, code="OK", phase="succeeded")]
                if close and fault != "ledger":
                    rows.append(dict(controllerId=controller, id="new", operation="updates.cancel",
                                     final=True, code="OK", phase="succeeded"))
                row["data"] = dict(operations=rows)
            elif cmd == ("updates", "status"):
                row["data"] = dict(available=state != "idle", checked=state != "idle", phase=state,
                                   compatible=True, availableVersion="2.3.14", installations=[],
                                   downloadedBytes=100 if state == "ready" else 0, totalBytes=100)
            return row

        def click(x, y):
            nonlocal state, close
            if x == 438:
                close = True
                if fault != "idle":
                    state = "idle"

        seat.click.side_effect = click
        g.ok.side_effect = command
        with patch.object(driver, "verify_transport"), \
                patch.object(driver, "gui_download", side_effect=[op, fresh]), patch.object(driver, "cancelled"), \
                patch.object(driver.time, "sleep"):
            driver.observe_cancellation(g, seat, owner, controller, public)
        self.assertTrue(close and g.observations["dismissed"])

    def test_status_overlay_blocks_close_even_if_cli_can_dismiss(self):
        seat = Mock()
        seat.wait_update.side_effect = lambda owner, action: (
            self.block() if action == "Install" else None)
        with self.assertRaises(TimeoutError):
            self.dismissal_trace(seat, Mock())
        self.assertNotIn(((438, 455), {}), seat.click.call_args_list)

    @staticmethod
    def block():
        raise TimeoutError("masked frame")

    def test_gui_close_requires_home_ledger_owner_and_idle_before_cli(self):
        self.dismissal_trace(Mock(), Mock())
        for fault in ("controller", "ledger", "idle", "home"):
            seat = Mock()
            if fault == "home":
                seat.wait_update.side_effect = lambda *args: self.block() if seat.click.call_count == 2 else None
            with self.subTest(fault=fault), self.assertRaises((ValueError, TimeoutError)):
                self.dismissal_trace(seat, Mock(), fault)

    def test_cancellable_download_requires_visible_early_progress(self):
        for fault in (None, "stale", "owner", "late", "different", "not cancellable"):
            with self.subTest(fault=fault):
                g, seat, owner = Mock(), Mock(), Mock()
                cid, op = uid(), uid()
                size = 120 * 1024 * 1024
                g.package.return_value.stat.return_value.st_size = size
                g.receipt = dict(builds=[{}, dict(version="2.3.14")])
                row = dict(phase="downloading", compatible=True, availableVersion="2.3.14",
                           totalBytes=size, downloadedBytes=4096, installations=[])
                active = dict(operation="updates.download", id=op, controllerId=cid, phase="running",
                              final=False, cancellable=fault != "not cancellable")
                g.ok.side_effect = [dict(controllerId=uid() if fault == "owner" else cid, data=row),
                                    dict(controllerId=cid, data=dict(operations=[active]))]
                if fault == "different":
                    row["totalBytes"] -= 1
                if fault == "stale":
                    seat.wait_update.side_effect = [None, TimeoutError("unconfirmed download")]
                with patch.object(driver.time, "monotonic", side_effect=[0, 14 if fault == "late" else 2]):
                    if fault:
                        with self.assertRaises((TimeoutError, ValueError)):
                            driver.gui_download(g, seat, owner, cid)
                    else:
                        self.assertEqual(driver.gui_download(g, seat, owner, cid), op)
                        seat.wait_update.assert_called_with(owner, "Download")
