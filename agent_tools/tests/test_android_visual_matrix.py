"""A real Android comparison, review receipt, LFS Git tree and isolated acceptance ledger."""
from __future__ import annotations

import argparse
from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from agent_tools import android_acceptance_matrix as evidence
from agent_tools import android_visual_matrix as producer
from agent_tools import native_acceptance_matrix as ledger
from scripts import visual_platform as platform, visual_regression as compare, visual_review as review


class AndroidVisualEvidenceTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = root = Path(temp.name).resolve()
        output = root / ".rag_index"
        output.mkdir(mode=0o700)
        for module in (platform, review):
            for key, value in dict(ROOT=root, MANIFEST_PATH=root / "visual-tests/scenes.json",
                                   ENVIRONMENTS_PATH=root / "visual-tests/environments.json").items():
                self.enterContext(patch.object(module, key, value))
        self.enterContext(patch.object(review, "SESSION_ROOT", output / "visual-review-sessions"))
        self.enterContext(patch.object(review, "RECEIPT_ROOT", output / "visual-review-receipts"))
        baseline = root / "visual-tests/baselines/android"
        baseline.mkdir(parents=True)
        self.actual = output / "actual"
        self.actual.mkdir()
        scenes = [{"id": "profile", "platforms": ["android", "linux"], "required_elements": ["connect"]},
                  {"id": "consent", "platforms": ["android"], "geometry_required": False},
                  {"id": "linux-only", "platforms": ["linux"]}]
        review.MANIFEST_PATH.write_text(json.dumps(dict(schema_version=1, scenes=scenes,
                                                      capture_contract=dict(review_batch_size=6))))
        review.ENVIRONMENTS_PATH.write_text(json.dumps(dict(platforms=dict(
            android=dict(canonical_environment="android-api35-pixel6")), status_context="vpn-control/agent-visual")))
        names = ["profile", "consent"]
        for i, name in enumerate(names):
            raw = compare.encode_png(compare.PngImage(64, 64, bytes((9, 24 + i, 31, 255)) * 4096))
            (self.actual / (name + ".png")).write_bytes(raw)
            digest = hashlib.sha256(raw).hexdigest()
            (baseline / (name + ".png")).write_text(
                f"version https://git-lfs.github.com/spec/v1\noid sha256:{digest}\nsize {len(raw)}\n")

        def git(*args):
            return subprocess.check_output(["git", "-C", root, *args], text=True).strip()

        git("init", "-q")
        git("add", "--", "visual-tests")
        git("-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "scenes")
        self.sha = git("rev-parse", "HEAD")
        for name in names:
            (baseline / (name + ".png")).write_bytes((self.actual / (name + ".png")).read_bytes())
        geometry = dict(viewport=[64, 64], density=1, elements=[
            dict(id="connect", bounds=[4, 4, 60, 60], interactive=True, label="Connect")])
        (self.actual / "profile.geometry.json").write_text(json.dumps(geometry))
        platform.stamp_capture("android", self.sha, "local", self.actual, names)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(0, compare.verify(argparse.Namespace(platform="android", manifest=review.MANIFEST_PATH,
                baseline_dir=baseline.parent, actual_dir=self.actual, report_dir=output)))
        review.start_review(self.sha, ["android"], release=False)
        review.ingest_report(self.sha, "android", output / "android/report.json", self.actual)
        review.record_reviews(self.sha, [dict(platform="android", scene_id=name, verdict="pass", notes="")
                                         for name in names])
        review.complete_review(self.sha)

    def test_record_reopens_signed_off_scene_files_and_geometry(self):
        doc = producer.review(self.root, self.sha, register=True)
        self.assertEqual(["profile", "consent"], [row["id"] for row in doc["scenes"]])
        item = evidence.publish(self.root, doc, "Opened both scenes, their geometry and contact sheets.")
        receipt = evidence._record_once(self.root, item)
        self.assertEqual(receipt, evidence._record_once(self.root, item))
        with self.assertRaises(ValueError):
            evidence._record_once(self.root, dict(item, reviewerAttestation="Other review"))
        for name in ("profile.geometry.json", "consent.png"):
            path = self.actual / name
            original = path.read_bytes()
            path.write_bytes(original + b" ")
            with self.assertRaises(ledger.NativeAcceptanceMatrixError):
                evidence._record_once(self.root, item)
            path.write_bytes(original)

    def test_resealed_receipt_cannot_turn_unreviewed_scene_into_a_pass(self):
        path = review.receipt_path(self.sha)
        receipt = json.loads(path.read_bytes())
        receipt["scenes"]["android/consent"]["review"] = "pending"
        del receipt["receipt_sha256"]
        receipt["receipt_sha256"] = review._canonical_hash(receipt)
        path.write_text(json.dumps(receipt))
        with self.assertRaises(ValueError):
            producer.review(self.root, self.sha, register=True)
