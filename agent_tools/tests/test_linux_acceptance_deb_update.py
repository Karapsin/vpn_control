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
            guest.ok.return_value = dict(data=dict(phase="idle", installations=[]))
            driver.cancelled(guest, controller, op, [])
            with self.assertRaisesRegex(ValueError, "Wrong cancellation"):
                driver.cancelled(guest, controller, uid(), [])
            (guest.workspace / "updates").mkdir()
            (guest.workspace / "updates" / ".partial").write_bytes(b"bad")
            with self.assertRaisesRegex(ValueError, "Partial download"):
                driver.cancelled(guest, controller, op, [])
