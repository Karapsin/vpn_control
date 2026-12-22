"""Arch request, manifest closure and exact controller identity contracts."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import uuid

from agent_tools import linux_acceptance_arch as arch


def request(case="I14"):
    return dict(schemaVersion=1, caseId=case, family="arch", route="direct", sourceSha="a" * 40,
                baseSha256=hashlib.sha256(b"base").hexdigest(), targetSha256=hashlib.sha256(b"target").hexdigest(),
                runtimeSha256="d" * 64, correlationId=str(uuid.uuid4()), deploymentId=str(uuid.uuid4()),
                bootId=str(uuid.uuid4()))


def receipt(req, phase):
    data = {name: True for name in arch._FLAGS[phase if phase != "run" else req["caseId"]]}
    data.update(tree=True, quiet=True, privateState=True, controllerId=str(uuid.uuid4()))
    if req["caseId"] in ("I14", "I15"):
        data.update(originControllerId=str(uuid.uuid4()), jobId=str(uuid.uuid4()), operationId=str(uuid.uuid4()))
    return dict(req, phase=phase, observations=data, status="reboot_required" if phase == "before-reboot" else "passed",
                evidenceSha256="b" * 64, observedBootId=str(uuid.uuid4()) if phase == "after-reboot" else req["bootId"])


def stage_fixture(root, req):
    stage = root / req["correlationId"]
    stage.mkdir()
    inventory = {}
    def put(name, value):
        data = value if isinstance(value, bytes) else json.dumps(value).encode()
        path = stage / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(data)
        inventory[name] = hashlib.sha256(data).hexdigest()
        return path
    put("request.json", req)
    files = []
    for name in arch.PAYLOAD:
        put("source/" + name, name.encode())
        files.append(dict(path=name, sha256=inventory["source/" + name]))
    digest = hashlib.sha256(json.dumps(files, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    put("fixture/snapshot.json", dict(schemaVersion=1, sourceHead=req["sourceSha"], files=files, sourceFingerprint=digest))
    builds = []
    for i, label in enumerate(("base", "target")):
        version = f"1.0.{i}"
        name = f"vpn-control-arch-x86_64-{version}.tar.gz"
        put(f"fixture/packages/{label}/{name}", label.encode()).chmod(0o444)
        asset = dict(fileName=name, sizeBytes=len(label), sha256=req[label + "Sha256"], platform="linux",
                     architecture="x86_64", displayVersion=version, packageType="arch-bundle")
        builds.append(dict(label=label, buildNumber=i, assets=[asset], version=version,
                           codeFingerprint="f"*64, sourceFingerprint=digest))
    put("fixture/fixture-receipt.json", dict(schemaVersion=1, testOnly=True, productionTrustChanged=False,
                                             architecture="x86_64", sourceFingerprint=digest, builds=builds,
                                             manifest={"assets": builds[1]["assets"]}))
    (stage / "stage-manifest.json").write_text(json.dumps(dict(schemaVersion=1, files=inventory)))
    return stage


class ArchContractTest(unittest.TestCase):
    def test_closed_cases_have_distinct_required_observations(self):
        for case in arch.CASES:
            for phase in (("before-reboot", "after-reboot") if case == "O13" else ("run",)):
                req = request(case)
                result = receipt(req, phase)
                self.assertEqual(result, arch.validate_result(result, req, phase))
                for field in result["observations"]:
                    with self.subTest(case=case, phase=phase, field=field):
                        missing = dict(result["observations"])
                        del missing[field]
                        with self.assertRaises(ValueError):
                            arch.validate_result(dict(result, observations=missing), req, phase)
                with self.assertRaises(ValueError):
                    arch.validate_result(dict(result, route="mcp"), req, phase)

    def test_recovery_rejects_same_owner_or_changed_boot(self):
        req = request()
        result = receipt(req, "run")
        result["observations"]["originControllerId"] = result["observations"]["controllerId"]
        with self.assertRaises(ValueError):
            arch.validate_result(result, req, "run")
        req = request("O13")
        with self.assertRaises(ValueError):
            arch.validate_result(dict(receipt(req, "after-reboot"), observedBootId=req["bootId"]), req, "after-reboot")
        with self.assertRaises(ValueError):
            arch.validate_request(req, "run")

    def test_no_arbitrary_stage_path_or_command(self):
        for field, value in (("command", "exec"), ("caseId", "O08"), ("correlationId", "../"),
                             ("bootId", str(uuid.uuid1())), ("schemaVersion", True), ("route", "trial")):
            with self.subTest(field=field), self.assertRaises(ValueError):
                arch.validate_request(dict(request(), **{field: value}), "run")

    def test_exact_manifest_cannot_rebind_scripts_at_same_source(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(arch, "root_path"):
            req = request()
            stage = stage_fixture(Path(tmp), req)
            self.assertEqual(req, arch.verify_stage(stage, "run")[0])
            script = stage / "source" / arch.PAYLOAD[0]
            script.write_bytes(b"replacement")
            with self.assertRaisesRegex(ValueError, "staged bytes"):
                arch.verify_stage(stage, "run")
            manifest = stage / "stage-manifest.json"
            data = json.loads(manifest.read_text())
            data["files"]["source/" + arch.PAYLOAD[0]] = arch.sha256(script)
            manifest.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, "frozen source"):
                arch.verify_stage(stage, "run")

    def test_missing_package_or_extra_stage_files(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(arch, "root_path"):
            stage = stage_fixture(Path(tmp), request())
            (stage / "unexpected").write_text("extra")
            with self.assertRaises(ValueError):
                arch.verify_stage(stage, "run")
            (stage / "unexpected").unlink()
            file, = (stage / "fixture/packages/base").glob("*.gz")
            file.chmod(0o644)
            with self.assertRaises(ValueError):
                arch.verify_stage(stage, "run")
            file.unlink()
            with self.assertRaises(ValueError):
                arch.verify_stage(stage, "run")


if __name__ == "__main__":
    unittest.main()
