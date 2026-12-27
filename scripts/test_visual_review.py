#!/usr/bin/env python3
from __future__ import annotations

from argparse import Namespace
import hashlib
import importlib.util
import json
import sys
import tempfile
from types import ModuleType
import unittest
from pathlib import Path
from unittest import mock


MODULE_PATH = Path(__file__).with_name("visual_review.py")
SPEC = importlib.util.spec_from_file_location("visual_review", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
visual_review = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = visual_review
SPEC.loader.exec_module(visual_review)

visual_platform = visual_review.visual_platform
visual_region = visual_platform.visual_region
visual_regression = visual_region.visual_regression
BEFORE = Path(__file__).parent / "tests" / "fixtures" / "visual_review_evidence_binding"


class VisualReviewTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.manifest = self.root / "scenes.json"
        self.environments = self.root / "environments.json"
        self.sessions = self.root / "sessions"
        self.receipts = self.root / "receipts"
        self.manifest.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "capture_contract": {"review_batch_size": 2},
                    "scenes": [
                        {"id": "app", "platforms": ["android"]},
                        {"id": "native", "platforms": ["linux"], "geometry_required": False},
                        {"id": "region", "platforms": ["windows"], "geometry_required": False},
                        {"id": "mac", "platforms": ["macos"]},
                    ],
                },
            ),
            encoding="utf-8",
        )
        self.environments.write_text(
            json.dumps({
                "status_context": "vpn-control/agent-visual",
                "platforms": {
                    platform: {"canonical_environment": "local review fixture"}
                    for platform in visual_review.PLATFORMS
                },
            }),
            encoding="utf-8",
        )
        self.patches = [
            mock.patch.object(visual_review, "ROOT", self.root),
            mock.patch.object(visual_review, "MANIFEST_PATH", self.manifest),
            mock.patch.object(visual_review, "ENVIRONMENTS_PATH", self.environments),
            mock.patch.object(visual_review, "SESSION_ROOT", self.sessions),
            mock.patch.object(visual_review, "RECEIPT_ROOT", self.receipts),
            mock.patch.object(visual_platform, "MANIFEST_PATH", self.manifest),
            mock.patch.object(visual_platform, "ENVIRONMENTS_PATH", self.environments),
            mock.patch.object(
                visual_review,
                "_git",
                side_effect=lambda *arguments: "" if arguments == ("status", "--porcelain") else "a" * 40,
            ),
        ]
        for patch in self.patches:
            patch.start()

    def tearDown(self) -> None:
        for patch in reversed(self.patches):
            patch.stop()
        self.temporary.cleanup()

    def _start(self, platforms: list[str] | None = None, release: bool = False) -> str:
        sha = "a" * 40
        visual_review.start_review(sha, platforms or ["android"], release=release)
        return sha

    def _before_review(self) -> ModuleType:
        fixture = BEFORE / "visual_review.py.before.source"
        source = fixture.read_bytes()
        provenance = json.loads((BEFORE / "provenance.json").read_text(encoding="utf-8"))
        self.assertEqual(provenance["before_sha256"], hashlib.sha256(source).hexdigest())
        before = ModuleType("visual_review_before")
        before.__file__ = str(fixture)
        exec(compile(source, str(fixture), "exec"), before.__dict__)
        for key in ("ROOT", "MANIFEST_PATH", "ENVIRONMENTS_PATH", "SESSION_ROOT", "RECEIPT_ROOT", "_git"):
            setattr(before, key, getattr(visual_review, key))
        return before

    def _png(self, path: Path, channel: int = 70) -> None:
        visual_regression.write_png(path, visual_regression.PngImage(2, 1, bytes([channel, 0, 0, 255]) * 2))

    def _capture(self, sha: str, platform: str, scene_id: str, actual_dir: Path) -> None:
        actual_dir.mkdir(parents=True, exist_ok=True)
        manifest = json.loads(self.manifest.read_text(encoding="utf-8"))
        scene = next(value for value in manifest["scenes"] if value["id"] == scene_id)
        if visual_region.requires_region(platform, scene):
            frames = [actual_dir / "input-1.png", actual_dir / "input-2.png"]
            for frame in frames:
                self._png(frame)
            visual_region.crop_frames(
                platform=platform,
                scene_id=scene_id,
                frames=frames,
                region={
                    "schema_version": 1,
                    "platform": platform,
                    "scene": scene_id,
                    "frame_size": [2, 1],
                    "parts": [{
                        "role": "dialog",
                        "target": {"kind": "fixture", "locator": "owned-dialog"},
                        "rect": [0, 0, 1, 1],
                    }],
                    "occlusion": {"status": "clear"},
                },
                output=actual_dir,
            )
        else:
            self._png(actual_dir / f"{scene_id}.png")
        if scene.get("geometry_required", True):
            (actual_dir / f"{scene_id}.geometry.json").write_text(
                json.dumps({"viewport": [2, 1], "elements": []}),
                encoding="utf-8",
            )
        visual_platform.stamp_capture(platform, sha, "local", actual_dir, [scene_id])

    def _passing_report(self, platform: str, scene_id: str, actual_dir: Path, report_dir: Path) -> Path:
        baseline_dir = report_dir / "baselines"
        baseline = baseline_dir / platform / f"{scene_id}.png"
        baseline.parent.mkdir(parents=True)
        baseline.write_bytes((actual_dir / f"{scene_id}.png").read_bytes())
        compare = Namespace(
            manifest=self.manifest,
            platform=platform,
            baseline_dir=baseline_dir,
            actual_dir=actual_dir,
            report_dir=report_dir,
        )
        self.assertEqual(0, visual_regression.verify(compare))
        return report_dir / platform / "report.json"

    def _ingest(self, sha: str, platform: str, scene_id: str, passed: bool = True) -> None:
        actual_dir = self.root / f"actual-{platform}"
        report_dir = self.root / f"report-{platform}"
        self._capture(sha, platform, scene_id, actual_dir)
        report_dir.mkdir(exist_ok=True)
        actual = actual_dir / f"{scene_id}.png"
        contact = report_dir / f"{scene_id}.contact.png"
        contact.write_bytes(b"contact")
        report = report_dir / "report.json"
        report.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "platform": platform,
                    "passed": passed,
                    "scenes": [
                        {
                            "id": scene_id,
                            "passed": passed,
                            "errors": [] if passed else ["changed pixels"],
                            "actual_sha256": visual_review._file_hash(actual),
                            "contact_sheet": str(contact),
                        },
                    ],
                },
            ),
            encoding="utf-8",
        )
        visual_review.ingest_report(sha, platform, report, actual_dir)

    def test_json_provenance_hash_ignores_line_endings_and_formatting(self) -> None:
        compact = self.root / "compact.json"
        pretty = self.root / "pretty.json"
        compact.write_bytes(b'{"b":2,"a":1}\r\n')
        pretty.write_text('{\n  "a": 1,\n  "b": 2\n}\n', encoding="utf-8")
        self.assertNotEqual(visual_review._file_hash(compact), visual_review._file_hash(pretty))
        self.assertEqual(visual_review._json_hash(compact), visual_review._json_hash(pretty))

    def test_release_review_requires_all_supported_platforms(self) -> None:
        with self.assertRaises(visual_review.VisualReviewError):
            self._start(["android"], release=True)

    def test_release_2318_records_macos_omission_in_review_receipt_and_status(self) -> None:
        self._check_release_omission("2.3.18")

    def test_release_2319_records_macos_omission_in_review_receipt_and_status(self) -> None:
        self._check_release_omission("2.3.19")

    def test_release_240_records_macos_omission_in_review_receipt_and_status(self) -> None:
        self._check_release_omission("2.4.0")

    def _check_release_omission(self, version: str) -> None:
        (self.root / "gradle.properties").write_text(f"vpnControlVersion={version}\n")
        platforms = list(visual_review.PLATFORMS)
        sha = "a" * 40
        # Version alone, a targeted request and an ordinary review cannot opt out.
        self.assertEqual(platforms, visual_review.start_review(sha, platforms, release=True)["platforms"])
        (self.root / "docs").mkdir()
        changelog = self.root / "docs/CHANGELOG.md"
        section = f"## {version} - 2026-12-27\n\n- The macOS visual review was skipped for v{version}.\n"
        for prefix in ("## Unreleased\n\n- Pending changes.\n\n", "## 2.4.1 - 2026-12-28\n\n"):
            changelog.write_text(prefix + section)
            self.assertEqual(platforms, visual_review.start_review(sha, platforms, release=True, replace=True)["platforms"])
        changelog.write_text(section)
        with self.assertRaises(visual_review.VisualReviewError):
            visual_review.start_review(sha, platforms[:-1], release=True, replace=True)
        ordinary = visual_review.start_review(sha, platforms, release=False, replace=True)
        self.assertEqual(platforms, ordinary["platforms"])
        with mock.patch.object(visual_review, "post_commit_status") as post:
            start = visual_review.start_review(sha, platforms, release=True, replace=True, post_status=True)
            self.assertIn(f"macOS skipped for v{version}", post.call_args.args[2])
            self.assertEqual(["android", "linux", "windows"], start["platforms"])
            self.assertEqual({"macos": f"v{version}"}, start["skipped_visual_reviews"])
            for platform, scene in (("android", "app"), ("linux", "native"), ("windows", "region")):
                self._ingest(sha, platform, scene)
                visual_review.record_reviews(sha, [{"platform": platform, "scene_id": scene, "verdict": "pass"}])
            result = visual_review.complete_review(sha, post_status=True)
        self.assertEqual("success", post.call_args.args[1])
        self.assertIn(f"macOS skipped for v{version}", post.call_args.args[2])
        self.assertIn(result["receipt_sha256"][:16], post.call_args.args[2])
        receipt = json.loads(Path(result["receipt"]).read_text())
        self.assertEqual(start["skipped_visual_reviews"], receipt["skipped_visual_reviews"])
        self.assertEqual({"android/app", "linux/native", "windows/region"}, set(receipt["scenes"]))
        (self.root / "gradle.properties").write_text("vpnControlVersion=2.4.1\n")
        with self.assertRaisesRegex(visual_review.VisualReviewError, "release review"):
            visual_review.complete_review(sha)
        self.assertEqual(platforms, visual_review.start_review(sha, platforms, release=True, replace=True)["platforms"])
        # Copying a previous exception into a future release cannot authorize it.
        changelog.write_text(section.replace(version, "2.4.1"))
        self.assertEqual(platforms, visual_review.start_review(sha, platforms, release=True, replace=True)["platforms"])

    def test_receipt_requires_automation_and_agent_pass(self) -> None:
        sha = self._start()
        self._ingest(sha, "android", "app")
        with self.assertRaises(visual_review.VisualReviewError):
            visual_review.complete_review(sha)
        visual_review.record_reviews(
            sha,
            [{"platform": "android", "scene_id": "app", "verdict": "pass", "notes": ""}],
        )
        result = visual_review.complete_review(sha)
        self.assertTrue(Path(result["receipt"]).is_file())
        self.assertEqual(64, len(result["receipt_sha256"]))

    def test_agent_cannot_waive_failed_automation(self) -> None:
        sha = self._start()
        self._ingest(sha, "android", "app", passed=False)
        visual_review.record_reviews(
            sha,
            [{"platform": "android", "scene_id": "app", "verdict": "pass", "notes": "looks acceptable"}],
        )
        with self.assertRaisesRegex(visual_review.VisualReviewError, "failed automation"):
            visual_review.complete_review(sha)

    def test_evidence_changed_after_agent_review_blocks_receipt(self) -> None:
        sha = self._start()
        self._ingest(sha, "android", "app")
        visual_review.record_reviews(
            sha,
            [{"platform": "android", "scene_id": "app", "verdict": "pass", "notes": ""}],
        )
        (self.root / "actual-android" / "app.png").write_bytes(b"changed after review")
        with self.assertRaisesRegex(visual_review.VisualReviewError, "evidence changed"):
            visual_review.complete_review(sha)

    def _stale_comparison(self, subject: ModuleType, label: str) -> tuple[str, Path, Path]:
        sha = "a" * 40
        subject.start_review(sha, ["android"], release=False, replace=True)
        actual_dir = self.root / label / "actual"
        self._capture(sha, "android", "app", actual_dir)
        report = self._passing_report("android", "app", actual_dir, self.root / label / "report")
        compared = json.loads(report.read_text(encoding="utf-8"))["scenes"][0]
        self.assertTrue(compared["passed"])
        self._png(actual_dir / "app.png", channel=195)
        visual_platform.stamp_capture("android", sha, "local", actual_dir, ["app"])
        self.assertNotEqual(compared["actual_sha256"], visual_review._file_hash(actual_dir / "app.png"))
        return sha, report, actual_dir

    def _reject_stale_comparison(self, subject: ModuleType, label: str) -> None:
        sha, report, actual_dir = self._stale_comparison(subject, label)
        session = subject.session_path(sha)
        untouched = session.read_bytes()
        with self.assertRaisesRegex(subject.VisualReviewError, "report actual SHA-256"):
            subject.ingest_report(sha, "android", report, actual_dir)
        self.assertEqual(untouched, session.read_bytes())

    def test_stale_success_cannot_be_ingested_against_a_new_capture(self) -> None:
        before = self._before_review()
        with self.assertRaisesRegex(AssertionError, "VisualReviewError not raised"):
            self._reject_stale_comparison(before, "before")
        self._reject_stale_comparison(visual_review, "fixed")

    def _reject_inconsistent_report_summary(self, subject: ModuleType, label: str, passed: object) -> None:
        sha = "a" * 40
        subject.start_review(sha, ["android"], release=False, replace=True)
        actual_dir = self.root / label / "actual"
        self._capture(sha, "android", "app", actual_dir)
        report = self._passing_report("android", "app", actual_dir, self.root / label / "report")
        contents = json.loads(report.read_text(encoding="utf-8"))
        if passed is None:
            del contents["passed"]
        else:
            contents["passed"] = passed
        report.write_text(json.dumps(contents), encoding="utf-8")
        with self.assertRaisesRegex(subject.VisualReviewError, "report passed flag"):
            subject.ingest_report(sha, "android", report, actual_dir)
        self.assertEqual(1, subject.review_status(sha)["automated_pending"])

    def test_ingest_rejects_inconsistent_comparator_summary(self) -> None:
        before = self._before_review()
        with self.assertRaisesRegex(AssertionError, "VisualReviewError not raised"):
            self._reject_inconsistent_report_summary(before, "before", False)
        for index, passed in enumerate((False, None, "true")):
            with self.subTest(passed=passed):
                self._reject_inconsistent_report_summary(visual_review, f"fixed-{index}", passed)

    def test_fresh_failing_comparison_is_ingested_as_failure(self) -> None:
        sha, old_report, actual_dir = self._stale_comparison(visual_review, "changed")
        baseline_dir = old_report.parents[1] / "baselines"
        report_dir = self.root / "fresh-failure"
        compare = Namespace(
            manifest=self.manifest,
            platform="android",
            baseline_dir=baseline_dir,
            actual_dir=actual_dir,
            report_dir=report_dir,
        )
        self.assertEqual(1, visual_regression.verify(compare))
        status = visual_review.ingest_report(sha, "android", report_dir / "android" / "report.json", actual_dir)
        self.assertEqual(0, status["automated_pass"])
        self.assertEqual(["android/app"], status["failed_automation"])

    def test_failed_comparison_without_a_baseline_remains_diagnostic(self) -> None:
        sha = self._start()
        actual_dir = self.root / "actual"
        report_dir = self.root / "missing-baseline"
        self._capture(sha, "android", "app", actual_dir)
        compare = Namespace(
            manifest=self.manifest,
            platform="android",
            baseline_dir=self.root / "baselines",
            actual_dir=actual_dir,
            report_dir=report_dir,
        )
        self.assertEqual(1, visual_regression.verify(compare))
        status = visual_review.ingest_report(sha, "android", report_dir / "android" / "report.json", actual_dir)
        self.assertEqual(0, status["automated_pass"])
        self.assertEqual(["android/app"], status["failed_automation"])
        self.assertIn("missing Git LFS baseline", status["next_batch"][0]["automation_errors"][0])

    def test_completion_rechecks_a_report_ingested_by_the_old_version(self) -> None:
        before = self._before_review()
        sha, report, actual_dir = self._stale_comparison(before, "existing-session")
        before.ingest_report(sha, "android", report, actual_dir)
        visual_review.record_reviews(
            sha, [{"platform": "android", "scene_id": "app", "verdict": "pass"}],
        )
        self.assertEqual(1, visual_review.review_status(sha)["reviewed_pass"])
        with self.assertRaisesRegex(visual_review.VisualReviewError, "report actual SHA-256"):
            visual_review.complete_review(sha)
        self.assertFalse(visual_review.receipt_path(sha).exists())

    def _reject_unbound_verdict(self, subject: ModuleType, label: str, field: str, value: object) -> None:
        sha = "a" * 40
        subject.start_review(sha, ["android"], release=False, replace=True)
        actual_dir = self.root / label / "actual"
        self._capture(sha, "android", "app", actual_dir)
        report = self._passing_report("android", "app", actual_dir, self.root / label / "report")
        subject.ingest_report(sha, "android", report, actual_dir)
        subject.record_reviews(
            sha, [{"platform": "android", "scene_id": "app", "verdict": "pass"}],
        )
        session = subject.session_path(sha)
        contents = json.loads(session.read_text(encoding="utf-8"))
        contents["scenes"]["android/app"][field] = value
        session.write_text(json.dumps(contents), encoding="utf-8")
        with self.assertRaisesRegex(subject.VisualReviewError, "agent verdict is not bound"):
            subject.complete_review(sha)
        self.assertFalse(subject.receipt_path(sha).exists())

    def test_completion_requires_the_agent_verdict_byte_binding(self) -> None:
        before = self._before_review()
        for field, value in (
            ("reviewed_actual_sha256", "0" * 64),
            ("reviewed_contact_sha256", "0" * 64),
            ("reviewed_at_epoch", True),
        ):
            with self.subTest(field=field):
                with self.assertRaisesRegex(AssertionError, "VisualReviewError not raised"):
                    self._reject_unbound_verdict(before, f"before-{field}", field, value)
                self._reject_unbound_verdict(visual_review, f"fixed-{field}", field, value)

    def test_ingest_reopens_the_never_compared_region_frame(self) -> None:
        sha = self._start(["windows"])
        actual_dir = self.root / "actual"
        self._capture(sha, "windows", "region", actual_dir)
        report = self._passing_report("windows", "region", actual_dir, self.root / "report")
        visual_review.ingest_report(sha, "windows", report, actual_dir)
        self._png(actual_dir / "region.frame.png", channel=195)
        with self.assertRaisesRegex(visual_review.VisualReviewError, "captured frame changed"):
            visual_review.ingest_report(sha, "windows", report, actual_dir)

    def _reject_changed_nested_capture(self, subject: ModuleType, label: str, kind: str) -> None:
        sha = "a" * 40
        subject.start_review(sha, ["windows"], release=False, replace=True)
        actual_dir = self.root / label / "actual"
        self._capture(sha, "windows", "region", actual_dir)
        report = self._passing_report("windows", "region", actual_dir, self.root / label / "report")
        subject.ingest_report(sha, "windows", report, actual_dir)
        subject.record_reviews(
            sha, [{"platform": "windows", "scene_id": "region", "verdict": "pass"}],
        )
        stamp = actual_dir / "capture-local.json"
        original_stamp = stamp.read_bytes()
        if kind == "frame":
            self._png(actual_dir / "region.frame.png", channel=195)
        else:
            record_path = actual_dir / "region.region.json"
            region = json.loads(record_path.read_text(encoding="utf-8"))
            region["parts"][0]["target"]["locator"] = "different-dialog"
            record_path.write_text(json.dumps(region), encoding="utf-8")
        self.assertEqual(original_stamp, stamp.read_bytes())
        with self.assertRaisesRegex(subject.VisualReviewError, f"captured {kind} changed"):
            subject.complete_review(sha)
        self.assertFalse(subject.receipt_path(sha).exists())

    def test_completion_reopens_nested_frame_and_region_records(self) -> None:
        before = self._before_review()
        for kind in ("frame", "region"):
            with self.subTest(kind=kind):
                with self.assertRaisesRegex(AssertionError, "VisualReviewError not raised"):
                    self._reject_changed_nested_capture(before, f"before-{kind}", kind)
                self._reject_changed_nested_capture(visual_review, f"fixed-{kind}", kind)

    def test_reingest_resets_agent_verdict(self) -> None:
        sha = self._start()
        self._ingest(sha, "android", "app")
        visual_review.record_reviews(
            sha,
            [{"platform": "android", "scene_id": "app", "verdict": "pass", "notes": ""}],
        )
        self._ingest(sha, "android", "app")
        status = visual_review.review_status(sha)
        self.assertEqual(1, status["review_pending"])
        with self.assertRaisesRegex(visual_review.VisualReviewError, "not been reviewed"):
            visual_review.complete_review(sha)

    def test_a_verdict_binds_the_bytes_the_agent_opened_until_reingest(self) -> None:
        sha = self._start()
        self._ingest(sha, "android", "app")
        visual_review.record_reviews(
            sha,
            [{"platform": "android", "scene_id": "app", "verdict": "pass", "notes": ""}],
        )
        entry = json.loads(visual_review.session_path(sha).read_text(encoding="utf-8"))["scenes"]["android/app"]
        self.assertEqual(visual_review._file_hash(self.root / "actual-android" / "app.png"), entry["reviewed_actual_sha256"])
        self.assertEqual(visual_review._file_hash(self.root / "report-android" / "app.contact.png"), entry["reviewed_contact_sha256"])
        receipt = json.loads(Path(visual_review.complete_review(sha)["receipt"]).read_text(encoding="utf-8"))
        self.assertEqual(entry["actual_sha256"], receipt["scenes"]["android/app"]["reviewed_actual_sha256"])
        self._ingest(sha, "android", "app")
        entry = json.loads(visual_review.session_path(sha).read_text(encoding="utf-8"))["scenes"]["android/app"]
        self.assertNotIn("reviewed_actual_sha256", entry)
        self.assertNotIn("reviewed_contact_sha256", entry)

    def test_non_pass_review_requires_reason_and_blocks(self) -> None:
        sha = self._start()
        self._ingest(sha, "android", "app")
        with self.assertRaises(visual_review.VisualReviewError):
            visual_review.record_reviews(
                sha,
                [{"platform": "android", "scene_id": "app", "verdict": "product_defect", "notes": ""}],
            )
        visual_review.record_reviews(
            sha,
            [{
                "platform": "android",
                "scene_id": "app",
                "verdict": "product_defect",
                "notes": "button is clipped",
            }],
        )
        with self.assertRaisesRegex(visual_review.VisualReviewError, "agent reviews are blocking"):
            visual_review.complete_review(sha)

    def test_release_success_posts_receipt_digest_status(self) -> None:
        sha = self._start(list(visual_review.PLATFORMS), release=True)
        for platform, scene in (("android", "app"), ("linux", "native"), ("windows", "region"), ("macos", "mac")):
            self._ingest(sha, platform, scene)
            visual_review.record_reviews(
                sha,
                [{"platform": platform, "scene_id": scene, "verdict": "pass", "notes": ""}],
            )
        with mock.patch.object(visual_review, "post_commit_status") as post:
            result = visual_review.complete_review(sha, post_status=True)
        post.assert_called_once()
        self.assertEqual("success", post.call_args.args[1])
        self.assertIn(result["receipt_sha256"][:16], post.call_args.args[2])

    def test_release_completion_rechecks_exact_head_and_clean_tree(self) -> None:
        sha = self._start(list(visual_review.PLATFORMS), release=True)
        for platform, scene in (("android", "app"), ("linux", "native"), ("windows", "region"), ("macos", "mac")):
            self._ingest(sha, platform, scene)
            visual_review.record_reviews(
                sha,
                [{"platform": platform, "scene_id": scene, "verdict": "pass", "notes": ""}],
            )
        with (
            mock.patch.object(
                visual_review,
                "_git",
                side_effect=lambda *arguments: "b" * 40 if arguments == ("rev-parse", "HEAD") else "",
            ),
            self.assertRaisesRegex(visual_review.VisualReviewError, "no longer equals"),
        ):
            visual_review.complete_review(sha)


if __name__ == "__main__":
    unittest.main()
