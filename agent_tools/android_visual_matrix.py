"""Reopen canonical Pixel 6 review evidence and exact-commit LFS objects for matrix admission."""
from __future__ import annotations

from pathlib import Path
import re
import subprocess

from . import linux_acceptance_stage as stage
from . import native_artifact_registry as registry
from .linux_acceptance_stage import require
from scripts import visual_review as visual


SCHEMA = "android-visual-evidence-v1"
KIND = "visual-capture-provenance"


def _committed(repo, sha, name):
    return subprocess.check_output(["git", "-C", repo, "cat-file", "blob", sha + ":" + name], timeout=15)


def _capture(repo, sha, receipt, register):
    listed = receipt["captures"]["android"]
    require(type(listed) is list and len(listed) == 1, "Expected the complete local Android capture")
    path = Path(listed[0]["path"])
    digest = stage.inspect_file(path)[0]
    data = stage._read(path)
    require(digest == listed[0]["sha256"] and data["platform"] == "android" and data["provider"] == "local"
            and data["target_sha"] == sha and data["manifest_sha256"] == receipt["manifest_sha256"]
            and data["environment"]["canonical_environment"] == "android-api35-pixel6",
            "Capture provenance differs from the reviewed Android platform")
    if register:
        registry.register_artifact(repo, dict(platform="android", artifactKind=KIND, localPath=str(path),
            sha256=digest, size=path.stat().st_size, evidenceClass="local-verified", sourceSha=sha))
    artifact = "sha256-" + digest
    verified = registry.verify_artifact_readonly(repo, artifact)
    item = verified["artifact"]
    require(verified["verification"] == "verified" and item["platform"] == "android" and item["sourceSha"] == sha
            and item["artifactKind"] == KIND and item["sha256"] == digest
            and verified["location"]["localPath"] == str(path), "Missing verified Android capture")
    return artifact


def review(repo, sha, *, register=False):
    """Use the shared evidence verifier before accepting any individual SHA, comparison or verdict."""
    require(type(sha) is str and re.fullmatch("[a-f0-9]{40}", sha), "Exact Android review SHA required")
    receipt = stage._read(repo / ".rag_index/visual-review-receipts" / (sha + ".json"), 16 << 20)
    content = {k: v for k, v in receipt.items() if k != "receipt_sha256"}
    require(receipt["schema_version"] == 1 and receipt["target_sha"] == sha and "android" in receipt["platforms"]
            and receipt["receipt_sha256"] == visual._canonical_hash(content), "Unexpected visual receipt")
    manifest = stage.decode(_committed(repo, sha, "visual-tests/scenes.json"))
    environments = stage.decode(_committed(repo, sha, "visual-tests/environments.json"))
    require(receipt["manifest_sha256"] == visual._canonical_hash(manifest)
            and receipt["environments_sha256"] == visual._canonical_hash(environments)
            and not visual.verify_session_evidence(receipt, root=repo), "Reviewed capture inputs changed")
    expected = {s["id"]: s for s in manifest["scenes"] if "android" in s["platforms"]}
    details = receipt["reports"]["android"]
    report = stage._read(Path(details["path"]), 16 << 20)
    results = {r["id"]: r for r in report["scenes"]}
    entries = {k.removeprefix("android/"): v for k, v in receipt["scenes"].items() if k.startswith("android/")}
    require(results and results.keys() == entries.keys() == expected.keys()
            and len(results) == len(report["scenes"]), "Missing, extra or repeated Android scenes")
    rows = []
    for name, scene in expected.items():
        item, result = entries[name], results[name]
        require(re.fullmatch(r"[a-z0-9][a-z0-9-]{0,80}", name), "Unsafe scene name")
        pointer = _committed(repo, sha, "visual-tests/baselines/android/" + name + ".png")
        match = re.fullmatch(rb"version https://git-lfs.github.com/spec/v1\noid sha256:([0-9a-f]{64})\nsize [1-9][0-9]*\n", pointer)
        require(match and match.group(1).decode() == result["baseline_sha256"], "Stale Android baseline " + name)
        require(item["review"] == item["automation"] == "pass" and not item["automation_errors"]
                and type(item["reviewed_at_epoch"]) is int and result["passed"] is True and not result["errors"]
                and item["reviewed_actual_sha256"] == item["actual_sha256"] == result["actual_sha256"]
                and item.get("contact_sha256") and item["reviewed_contact_sha256"] == item["contact_sha256"]
                and (not scene.get("geometry_required", True) or item.get("geometry_sha256")),
                "Missing review, comparison or geometry for " + name)
        rows.append(dict(id=name, verdict="pass", actualSha256=item["actual_sha256"],
                         baselineSha256=result["baseline_sha256"], contactSha256=item["contact_sha256"],
                         geometrySha256=item.get("geometry_sha256") or None, changedPixels=result["metrics"]["changed_pixels"]))
    artifact = _capture(repo, sha, receipt, register)
    return dict(schema=SCHEMA, requirementId="android-visual", build=dict(sourceSha=sha),
                coverage={"35": {key: [row["id"] for row in rows] for key in
                                 ("scene-capture", "geometry-contrast", "agent-verdict")}},
                immutableArtifactIDs=[artifact], receiptSha256=receipt["receipt_sha256"],
                comparisonSha256=details["sha256"], manifestSha256=receipt["manifest_sha256"], scenes=rows)
