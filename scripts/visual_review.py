#!/usr/bin/env python3
"""Track exact-SHA automated visual results and mandatory agent inspection."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

if __package__:
    from . import visual_platform
else:
    import visual_platform


ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = ROOT / "visual-tests" / "scenes.json"
ENVIRONMENTS_PATH = ROOT / "visual-tests" / "environments.json"
SESSION_ROOT = ROOT / ".rag_index" / "visual-review-sessions"
RECEIPT_ROOT = ROOT / ".rag_index" / "visual-review-receipts"
PLATFORMS = ("android", "linux", "windows", "macos")
VERDICTS = ("pass", "product_defect", "expected_change", "infrastructure_failure")


class VisualReviewError(ValueError):
    pass


def _read_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise VisualReviewError(f"expected JSON object: {path}")
    return value


def _write_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(path)


def _canonical_hash(value: object) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _json_hash(path: Path) -> str:
    return _canonical_hash(_read_json(path))


def _file_hash(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _git(*arguments: str) -> str:
    completed = subprocess.run(
        ["git", *arguments], cwd=ROOT, text=True, capture_output=True, check=False,
    )
    if completed.returncode != 0:
        raise VisualReviewError(completed.stderr.strip() or "git command failed")
    return completed.stdout.strip()


def validate_sha(target_sha: str) -> None:
    if len(target_sha) != 40 or any(char not in "0123456789abcdef" for char in target_sha):
        raise VisualReviewError("target SHA must be 40 lowercase hexadecimal characters")


def normalize_platforms(platforms: list[str], release: bool = False) -> list[str]:
    normalized = list(dict.fromkeys(platforms or list(PLATFORMS)))
    unknown = sorted(set(normalized) - set(PLATFORMS))
    if unknown:
        raise VisualReviewError("unsupported visual platforms: " + ", ".join(unknown))
    if release and set(normalized) != set(PLATFORMS):
        raise VisualReviewError("a release visual review requires android, linux, windows, and macos")
    return [platform for platform in PLATFORMS if platform in normalized]


def _release_omissions(root: Path) -> dict[str, str]:
    """The approved macOS omission must also be disclosed in the current release notes."""
    properties = root / "gradle.properties"
    changelog = root / "docs" / "CHANGELOG.md"
    if not properties.is_file() or not changelog.is_file():
        return {}
    versions = re.findall(r"^vpnControlVersion=(\S+)$", properties.read_text(encoding="utf-8"), re.MULTILINE)
    if len(versions) != 1 or versions[0] not in {"2.3.18", "2.3.19", "2.4.0"}:
        return {}
    version = versions[0]
    sections = re.split(r"^## ", changelog.read_text(encoding="utf-8"), flags=re.MULTILINE)[1:]
    if sections and sections[0].strip() == "Unreleased":
        sections = sections[1:]
    if (
        sections and sections[0].startswith(f"{version} - ")
        and f"- The macOS visual review was skipped for v{version}." in sections[0].splitlines()
    ):
        return {"macos": f"v{version}"}
    return {}


def _status_suffix(review: dict[str, Any]) -> str:
    skipped = review.get("skipped_visual_reviews", {}).get("macos")
    return f", macOS skipped for {skipped}" if skipped else ""


def scene_inventory(platforms: list[str], manifest_path: Path | None = None) -> dict[str, dict[str, Any]]:
    manifest_path = manifest_path or MANIFEST_PATH
    manifest = _read_json(manifest_path)
    if manifest.get("schema_version") != 1 or not isinstance(manifest.get("scenes"), list):
        raise VisualReviewError("visual scene manifest must use schema_version 1")
    secure = set(manifest.get("capture_contract", {}).get("secure_scene_ids", []))
    inventory: dict[str, dict[str, Any]] = {}
    for raw in manifest["scenes"]:
        if not isinstance(raw, dict):
            raise VisualReviewError("every visual scene must be an object")
        scene_id = raw.get("id")
        scene_platforms = raw.get("platforms")
        if not isinstance(scene_id, str) or not scene_id or not isinstance(scene_platforms, list):
            raise VisualReviewError("every visual scene needs an id and platform list")
        capability = "secure_desktop" if scene_id in secure else (
            "app" if raw.get("geometry_required", True) else "native"
        )
        for platform in platforms:
            if platform not in scene_platforms:
                continue
            key = f"{platform}/{scene_id}"
            if key in inventory:
                raise VisualReviewError(f"duplicate visual scene: {key}")
            inventory[key] = {
                "platform": platform,
                "scene_id": scene_id,
                "capability": capability,
                "automation": "pending",
                "automation_errors": [],
                "review": "pending",
                "review_notes": "",
                "actual": "",
                "actual_sha256": "",
                "contact_sheet": "",
                "contact_sha256": "",
                "geometry": "",
                "geometry_sha256": "",
            }
    if not inventory:
        raise VisualReviewError("no visual scenes matched the requested platforms")
    return inventory


def session_path(target_sha: str) -> Path:
    validate_sha(target_sha)
    return SESSION_ROOT / f"{target_sha}.json"


def receipt_path(target_sha: str) -> Path:
    validate_sha(target_sha)
    return RECEIPT_ROOT / f"{target_sha}.json"


def _load_session(target_sha: str) -> dict[str, Any]:
    path = session_path(target_sha)
    if not path.is_file():
        raise VisualReviewError(f"visual review has not been started for {target_sha}")
    session = _read_json(path)
    if session.get("target_sha") != target_sha:
        raise VisualReviewError("visual review session SHA mismatch")
    return session


def _repository_name() -> str:
    completed = subprocess.run(
        ["gh", "repo", "view", "--json", "nameWithOwner", "--jq", ".nameWithOwner"],
        cwd=ROOT, text=True, capture_output=True, check=False,
    )
    if completed.returncode != 0 or not completed.stdout.strip():
        raise VisualReviewError(completed.stderr.strip() or "could not resolve GitHub repository")
    return completed.stdout.strip()


def post_commit_status(target_sha: str, state: str, description: str) -> None:
    if state not in {"pending", "success", "failure", "error"}:
        raise VisualReviewError(f"invalid commit status state: {state}")
    environments = _read_json(ENVIRONMENTS_PATH)
    context = str(environments.get("status_context", "vpn-control/agent-visual"))
    repository = _repository_name()
    completed = subprocess.run(
        [
            "gh", "api", "--method", "POST", f"repos/{repository}/statuses/{target_sha}",
            "-f", f"state={state}", "-f", f"context={context}",
            "-f", f"description={description[:140]}",
        ],
        cwd=ROOT, text=True, capture_output=True, check=False,
    )
    if completed.returncode != 0:
        raise VisualReviewError(completed.stderr.strip() or "could not post visual commit status")


def start_review(
    target_sha: str,
    platforms: list[str],
    *,
    release: bool,
    replace: bool = False,
    post_status: bool = False,
) -> dict[str, Any]:
    validate_sha(target_sha)
    normalized = normalize_platforms(platforms, release)
    if _git("rev-parse", "HEAD") != target_sha:
        raise VisualReviewError("visual review target must equal the checked-out HEAD")
    if release and _git("status", "--porcelain"):
        raise VisualReviewError("release visual review requires a clean worktree")
    path = session_path(target_sha)
    if path.exists() and not replace:
        raise VisualReviewError("visual review already exists; use --replace to restart it")
    omissions = _release_omissions(ROOT) if release else {}
    normalized = [platform for platform in normalized if platform not in omissions]
    inventory = scene_inventory(normalized)
    session = {
        "schema_version": 1,
        "target_sha": target_sha,
        "release": release,
        "platforms": normalized,
        "manifest_sha256": _json_hash(MANIFEST_PATH),
        "environments_sha256": _json_hash(ENVIRONMENTS_PATH),
        "created_at_epoch": int(time.time()),
        "updated_at_epoch": int(time.time()),
        "scenes": inventory,
    }
    if omissions:
        session["skipped_visual_reviews"] = omissions
    _write_json(path, session)
    receipt = receipt_path(target_sha)
    if receipt.exists():
        receipt.unlink()
    if post_status and release:
        post_commit_status(
            target_sha, "pending", f"Agent visual review started: 0/{len(inventory)} scenes{_status_suffix(session)}",
        )
    return review_status(target_sha)


def _platform_scenes(
    session: dict[str, Any], platform: str, manifest: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    if _canonical_hash(manifest) != session.get("manifest_sha256"):
        raise VisualReviewError("scene manifest changed after review start")
    inventory = manifest.get("scenes")
    if manifest.get("schema_version") != 1 or not isinstance(inventory, list):
        raise VisualReviewError("invalid scene manifest")
    scenes = {}
    for scene in inventory:
        if not isinstance(scene, dict) or not isinstance(scene.get("platforms"), list):
            raise VisualReviewError("invalid scene manifest")
        if platform not in scene["platforms"]:
            continue
        scene_id = scene.get("id")
        if not isinstance(scene_id, str) or not scene_id or scene_id in scenes:
            raise VisualReviewError(f"invalid scene manifest inventory: {platform}")
        scenes[scene_id] = scene
    expected = {
        scene["scene_id"]
        for scene in session["scenes"].values()
        if scene["platform"] == platform
    }
    if not scenes or set(scenes) != expected:
        raise VisualReviewError(f"review scene inventory differs from the manifest: {platform}")
    return scenes


def _read_report(
    path: Path, platform: str, scene_ids: set[str], *, expected_hash: str | None = None,
) -> tuple[dict[str, dict[str, Any]], str]:
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if expected_hash is not None and expected_hash != digest:
        raise VisualReviewError(f"report evidence changed after ingestion: {platform}")
    report = json.loads(raw)
    if not isinstance(report, dict) or report.get("schema_version") != 1 or report.get("platform") != platform:
        raise VisualReviewError("visual report schema or platform mismatch")
    results = report.get("scenes")
    if not isinstance(results, list):
        raise VisualReviewError("visual report scenes must be a list")
    by_id = {}
    for item in results:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("id"), str)
            or type(item.get("passed")) is not bool
            or not isinstance(item.get("errors", []), list)
        ):
            raise VisualReviewError("visual report has an invalid scene result")
        scene_id = item["id"]
        if scene_id in by_id:
            raise VisualReviewError(f"visual report repeats a scene: {platform}/{scene_id}")
        by_id[scene_id] = item
    if by_id.keys() != scene_ids:
        missing = sorted(scene_ids - by_id.keys())
        unexpected = sorted(by_id.keys() - scene_ids)
        raise VisualReviewError(f"report scene mismatch; missing={missing}, unexpected={unexpected}")
    if (
        type(report.get("passed")) is not bool
        or report["passed"] != all(item["passed"] for item in by_id.values())
    ):
        raise VisualReviewError(f"report passed flag is inconsistent with its scene results: {platform}")
    return by_id, digest


def _verify_report_image(result: dict[str, Any], actual_sha256: str, key: str) -> None:
    reported = result.get("actual_sha256")
    # An infrastructure failure before comparison (for example a missing
    # baseline) can leave no digest. It can only be recorded as a failure.
    if (result["passed"] or reported is not None) and reported != actual_sha256:
        raise VisualReviewError(f"report actual SHA-256 does not match captured screenshot: {key}")


def _verify_captures(
    source_root: Path,
    session: dict[str, Any],
    platform: str,
    scenes: dict[str, dict[str, Any]],
    captures: object,
) -> dict[str, tuple[Path, dict[str, Any]]]:
    if not isinstance(captures, list) or not captures:
        raise VisualReviewError(f"capture provenance is missing for {platform}")
    verified: dict[str, tuple[Path, dict[str, Any]]] = {}
    for record in captures:
        if not isinstance(record, dict) or not all(
            isinstance(record.get(key), str) and record[key] for key in ("path", "sha256")
        ):
            raise VisualReviewError(f"invalid capture provenance: {platform}")
        path = Path(record["path"])
        expected_hash = record["sha256"]
        if not path.is_file() or path.is_symlink() or _file_hash(path) != expected_hash:
            raise VisualReviewError(f"capture provenance changed after ingestion: {platform}")
        try:
            capture = visual_platform.verify_capture_manifest(
                source_root, platform, session["target_sha"], path,
                manifest_sha256=session["manifest_sha256"], scenes=scenes,
            )
        except (OSError, ValueError) as exc:
            raise VisualReviewError(f"capture evidence changed or invalid: {exc}") from exc
        if _file_hash(path) != expected_hash:
            raise VisualReviewError(f"capture provenance changed during verification: {platform}")
        for scene_id, files in capture["scenes"].items():
            if scene_id in verified:
                raise VisualReviewError(f"scene appears in multiple capture providers: {platform}/{scene_id}")
            verified[scene_id] = (path.parent, files)
    if verified.keys() != scenes.keys():
        missing = sorted(scenes.keys() - verified.keys())
        unexpected = sorted(verified.keys() - scenes.keys())
        raise VisualReviewError(f"capture provenance scene mismatch; missing={missing}, unexpected={unexpected}")
    return verified


def ingest_report(target_sha: str, platform: str, report_path: Path, actual_dir: Path) -> dict[str, Any]:
    session = _load_session(target_sha)
    if platform not in session["platforms"]:
        raise VisualReviewError(f"platform is not part of this review: {platform}")
    scenes = _platform_scenes(session, platform, _read_json(MANIFEST_PATH))
    report_path = report_path.resolve()
    results, report_hash = _read_report(report_path, platform, set(scenes))
    actual_dir = actual_dir.resolve()
    capture_evidence = []
    for path in sorted(actual_dir.glob("capture-*.json")):
        if not path.is_file() or path.is_symlink():
            raise VisualReviewError(f"invalid capture provenance file: {path}")
        capture_evidence.append({"path": str(path), "sha256": _file_hash(path)})
    captured = _verify_captures(ROOT, session, platform, scenes, capture_evidence)
    for scene_id, result in results.items():
        key = f"{platform}/{scene_id}"
        entry = session["scenes"][key]
        root, files = captured[scene_id]
        actual = root / files["actual"]
        actual_hash = files["actual_sha256"]
        _verify_report_image(result, actual_hash, key)
        contact_raw = result.get("contact_sheet")
        contact = Path(str(contact_raw)).resolve() if contact_raw else Path()
        geometry = root / files["geometry"] if "geometry" in files else None
        entry.update(
            {
                "automation": "pass" if result["passed"] else "fail",
                "automation_errors": [str(value) for value in result.get("errors", [])],
                "actual": str(actual),
                "actual_sha256": actual_hash,
                "contact_sheet": str(contact) if contact.is_file() else "",
                "contact_sha256": _file_hash(contact) if contact.is_file() else "",
                "geometry": str(geometry) if geometry else "",
                "geometry_sha256": files["geometry_sha256"] if geometry else "",
                "review": "pending",
                "review_notes": "",
            },
        )
        for field in ("reviewed_at_epoch", "reviewed_actual_sha256", "reviewed_contact_sha256"):
            entry.pop(field, None)
    session.setdefault("reports", {})[platform] = {"path": str(report_path), "sha256": report_hash}
    session.setdefault("captures", {})[platform] = capture_evidence
    session["updated_at_epoch"] = int(time.time())
    _write_json(session_path(target_sha), session)
    return review_status(target_sha)


def record_reviews(target_sha: str, reviews: list[dict[str, str]]) -> dict[str, Any]:
    session = _load_session(target_sha)
    if not reviews:
        raise VisualReviewError("at least one scene review is required")
    for review in reviews:
        platform = str(review.get("platform", ""))
        scene_id = str(review.get("scene_id", ""))
        verdict = str(review.get("verdict", ""))
        notes = str(review.get("notes", "")).strip()
        key = f"{platform}/{scene_id}"
        if key not in session["scenes"]:
            raise VisualReviewError(f"scene is not part of this review: {key}")
        if verdict not in VERDICTS:
            raise VisualReviewError(f"invalid visual verdict for {key}: {verdict}")
        entry = session["scenes"][key]
        if not entry.get("actual") or not Path(str(entry["actual"])).is_file():
            raise VisualReviewError(f"cannot review a scene without its screenshot: {key}")
        if verdict != "pass" and not notes:
            raise VisualReviewError(f"non-pass verdict requires notes: {key}")
        entry["review"] = verdict
        entry["review_notes"] = notes
        entry["reviewed_at_epoch"] = int(time.time())
        # The verdict is on exactly these bytes: the screenshot and contact sheet the agent opened. A baseline
        # re-record and the windows-visual matrix producer refuse a verdict bound to any other image.
        entry["reviewed_actual_sha256"] = str(entry.get("actual_sha256", ""))
        entry["reviewed_contact_sha256"] = str(entry.get("contact_sha256", ""))
    session["updated_at_epoch"] = int(time.time())
    _write_json(session_path(target_sha), session)
    return review_status(target_sha)


def review_status(target_sha: str) -> dict[str, Any]:
    session = _load_session(target_sha)
    scenes = list(session["scenes"].values())
    batch_size = int(_read_json(MANIFEST_PATH).get("capture_contract", {}).get("review_batch_size", 6))
    pending = [scene for scene in scenes if scene.get("review") == "pending"]
    failed_automation = [
        f"{scene['platform']}/{scene['scene_id']}" for scene in scenes if scene.get("automation") == "fail"
    ]
    blocking_reviews = [
        f"{scene['platform']}/{scene['scene_id']}:{scene.get('review')}"
        for scene in scenes if scene.get("review") not in {"pending", "pass"}
    ]
    next_batch = [
        {
            "platform": scene["platform"],
            "scene_id": scene["scene_id"],
            "actual": scene.get("actual", ""),
            "contact_sheet": scene.get("contact_sheet", ""),
            "automation": scene.get("automation", "pending"),
            "automation_errors": scene.get("automation_errors", []),
        }
        for scene in pending[:batch_size]
    ]
    return {
        "target_sha": target_sha,
        "release": bool(session.get("release")),
        "platforms": session["platforms"],
        "skipped_visual_reviews": session.get("skipped_visual_reviews", {}),
        "scene_count": len(scenes),
        "automated_pass": sum(scene.get("automation") == "pass" for scene in scenes),
        "automated_fail": len(failed_automation),
        "automated_pending": sum(scene.get("automation") == "pending" for scene in scenes),
        "reviewed_pass": sum(scene.get("review") == "pass" for scene in scenes),
        "review_pending": len(pending),
        "failed_automation": failed_automation,
        "blocking_reviews": blocking_reviews,
        "next_batch": next_batch,
    }


def verify_session_evidence(
    session: dict[str, Any],
    *,
    root: Path | None = None,
) -> list[str]:
    """Read back the nested files bound by a review session or completed receipt."""
    manifest_path = root / "visual-tests" / "scenes.json" if root is not None else MANIFEST_PATH
    environments_path = root / "visual-tests" / "environments.json" if root is not None else ENVIRONMENTS_PATH
    platforms = session.get("platforms")
    stored_scenes = session.get("scenes")
    captures = session.get("captures", {})
    reports = session.get("reports", {})
    if (
        not isinstance(platforms, list)
        or not platforms
        or any(platform not in PLATFORMS for platform in platforms)
        or len(set(platforms)) != len(platforms)
        or not all(isinstance(value, dict) for value in (stored_scenes, captures, reports))
        or not isinstance(session.get("target_sha"), str)
        or captures.keys() - set(platforms)
        or reports.keys() - set(platforms)
    ):
        return ["invalid review evidence inventory"]
    # This runs both before signing off a session and when the publisher reopens its receipt.
    if session.get("release"):
        omissions = _release_omissions(root or ROOT)
        if (
            set(platforms) != set(PLATFORMS) - omissions.keys()
            or session.get("skipped_visual_reviews", {}) != omissions
        ):
            return ["release review does not match the required platforms and disclosed omissions"]
    if any(
        not isinstance(scene, dict)
        or scene.get("platform") not in platforms
        or not isinstance(scene.get("scene_id"), str)
        or key != f"{scene['platform']}/{scene['scene_id']}"
        for key, scene in stored_scenes.items()
    ):
        return ["invalid review scene evidence"]
    errors: list[str] = []
    try:
        manifest = _read_json(manifest_path)
        if _canonical_hash(manifest) != session.get("manifest_sha256"):
            raise VisualReviewError("scene manifest changed after review start")
    except (OSError, ValueError) as exc:
        return [str(exc)]
    try:
        if _json_hash(environments_path) != session.get("environments_sha256"):
            errors.append("environment contract changed after review start")
    except (OSError, ValueError) as exc:
        errors.append(f"environment contract changed after review start: {exc}")
    for platform in platforms:
        try:
            scenes = _platform_scenes(session, platform, manifest)
            verified = _verify_captures(root or ROOT, session, platform, scenes, captures.get(platform))
            report = reports.get(platform)
            if not isinstance(report, dict) or not all(
                isinstance(report.get(key), str) and report[key] for key in ("path", "sha256")
            ):
                raise VisualReviewError(f"missing report evidence: {platform}")
            results, _ = _read_report(Path(report["path"]), platform, set(scenes), expected_hash=report["sha256"])
        except (OSError, ValueError) as exc:
            errors.append(str(exc))
            continue
        for scene_id, result in results.items():
            key = f"{platform}/{scene_id}"
            scene = stored_scenes[key]
            capture_root, files = verified[scene_id]
            for kind in ("actual", "geometry"):
                expected_path = str(capture_root / files[kind]) if kind in files else ""
                if scene.get(kind) != expected_path or scene.get(f"{kind}_sha256") != files.get(f"{kind}_sha256", ""):
                    errors.append(f"{kind} evidence changed after ingestion: {key}")
            try:
                _verify_report_image(result, files["actual_sha256"], key)
            except VisualReviewError as exc:
                errors.append(str(exc))
            if scene.get("automation") != ("pass" if result["passed"] else "fail"):
                errors.append(f"automation result differs from its report: {key}")
            contact = scene.get("contact_sheet")
            if result["passed"] and scene.get("review") == "pass" and (
                type(scene.get("reviewed_at_epoch")) is not int
                or scene["reviewed_at_epoch"] <= 0
                or scene.get("reviewed_actual_sha256") != files["actual_sha256"]
                or not contact
                or not scene.get("contact_sha256")
                or scene.get("reviewed_contact_sha256") != scene["contact_sha256"]
            ):
                errors.append(f"agent verdict is not bound to the reviewed image and contact sheet: {key}")
            if contact:
                try:
                    if not isinstance(contact, str) or _file_hash(Path(contact)) != scene.get("contact_sha256"):
                        errors.append(f"contact_sheet evidence changed after ingestion: {key}")
                except OSError:
                    errors.append(f"contact_sheet evidence changed after ingestion: {key}")
    return errors


def complete_review(target_sha: str, *, post_status: bool = False) -> dict[str, Any]:
    session = _load_session(target_sha)
    status = review_status(target_sha)
    blockers: list[str] = []
    if session.get("release") and _git("rev-parse", "HEAD") != target_sha:
        blockers.append("release review target no longer equals the checked-out HEAD")
    if session.get("release") and _git("status", "--porcelain"):
        blockers.append("release review completion requires a clean worktree")
    if status["automated_pending"]:
        blockers.append(f"{status['automated_pending']} scenes have no automated result")
    if status["automated_fail"]:
        blockers.append(f"{status['automated_fail']} scenes failed automation")
    if status["review_pending"]:
        blockers.append(f"{status['review_pending']} scenes have not been reviewed by the agent")
    if status["blocking_reviews"]:
        blockers.append(f"{len(status['blocking_reviews'])} agent reviews are blocking")
    blockers.extend(verify_session_evidence(session))
    if blockers:
        if post_status and session.get("release"):
            post_commit_status(target_sha, "failure", "; ".join(blockers))
        raise VisualReviewError("; ".join(blockers))
    evidence = {
        "schema_version": 1,
        "target_sha": target_sha,
        "release": bool(session.get("release")),
        "platforms": session["platforms"],
        "manifest_sha256": session["manifest_sha256"],
        "environments_sha256": session["environments_sha256"],
        "completed_at_epoch": int(time.time()),
        "reports": session.get("reports", {}),
        "captures": session.get("captures", {}),
        "scenes": session["scenes"],
    }
    if session.get("skipped_visual_reviews"):
        evidence["skipped_visual_reviews"] = session["skipped_visual_reviews"]
    digest = _canonical_hash(evidence)
    receipt = {**evidence, "receipt_sha256": digest}
    _write_json(receipt_path(target_sha), receipt)
    if post_status and session.get("release"):
        post_commit_status(
            target_sha,
            "success",
            f"Agent reviewed {status['scene_count']}/{status['scene_count']} scenes"
            f"{_status_suffix(session)}, receipt {digest[:16]}",
        )
    return {**status, "receipt": str(receipt_path(target_sha)), "receipt_sha256": digest}


def parse_platforms(values: list[str] | None) -> list[str]:
    if not values:
        return list(PLATFORMS)
    result: list[str] = []
    for value in values:
        result.extend(part.strip() for part in value.split(",") if part.strip())
    return result


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="action", required=True)

    start = subparsers.add_parser("start")
    start.add_argument("--target-sha", required=True)
    start.add_argument("--platform", action="append")
    start.add_argument("--release", action="store_true")
    start.add_argument("--replace", action="store_true")
    start.add_argument("--post-status", action="store_true")

    ingest = subparsers.add_parser("ingest")
    ingest.add_argument("--target-sha", required=True)
    ingest.add_argument("--platform", required=True, choices=PLATFORMS)
    ingest.add_argument("--report", required=True, type=Path)
    ingest.add_argument("--actual-dir", required=True, type=Path)

    record = subparsers.add_parser("record")
    record.add_argument("--target-sha", required=True)
    record.add_argument("--platform", required=True, choices=PLATFORMS)
    record.add_argument("--scene-id", required=True)
    record.add_argument("--verdict", required=True, choices=VERDICTS)
    record.add_argument("--notes", default="")

    status = subparsers.add_parser("status")
    status.add_argument("--target-sha", required=True)

    complete = subparsers.add_parser("complete")
    complete.add_argument("--target-sha", required=True)
    complete.add_argument("--post-status", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv or sys.argv[1:])
    try:
        if args.action == "start":
            result = start_review(
                args.target_sha,
                parse_platforms(args.platform),
                release=args.release,
                replace=args.replace,
                post_status=args.post_status,
            )
        elif args.action == "ingest":
            result = ingest_report(args.target_sha, args.platform, args.report, args.actual_dir)
        elif args.action == "record":
            result = record_reviews(
                args.target_sha,
                [{
                    "platform": args.platform,
                    "scene_id": args.scene_id,
                    "verdict": args.verdict,
                    "notes": args.notes,
                }],
            )
        elif args.action == "status":
            result = review_status(args.target_sha)
        else:
            result = complete_review(args.target_sha, post_status=args.post_status)
    except (OSError, json.JSONDecodeError, VisualReviewError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True))
        return 1
    print(json.dumps({"ok": True, "result": result}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
