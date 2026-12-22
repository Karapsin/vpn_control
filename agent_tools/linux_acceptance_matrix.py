"""Linux behavioral evidence for the native matrix. Visual review is separate."""
from __future__ import annotations

from hashlib import sha256
from pathlib import Path
import re

from . import linux_acceptance_cases as cases
from . import linux_acceptance_freeze as freeze
from . import linux_acceptance_inventory as inventory
from . import linux_acceptance_stage as stage
from . import native_acceptance_matrix as matrix
from .linux_acceptance_stage import require
from scripts.integration.linux_acceptance_common import canonical


SCHEMA = "linux-acceptance-matrix-v1"
_ROUTES = ("direct", "mcp")
_STORE = Path(".rag_index/linux-acceptance-matrix")
_PACKAGES = {family + "." + label for family in ("deb", "rpm", "arch") for label in ("base", "target")}


def _artifact_ids(frozen):
    artifacts = frozen["artifacts"]
    require(artifacts.keys() == _PACKAGES | {"tooling", "definitions", "manifest"},
            "Incomplete Linux frozen set")
    ids = []
    for slot, item in artifacts.items():
        require(re.fullmatch("[a-f0-9]{64}", item["sha256"])
                and item["artifactId"] == "sha256-" + item["sha256"], "Wrong Linux artifact")
        if slot in _PACKAGES:
            family, label = slot.split(".")
            require(item["sha256"] == frozen["families"][family][label]["sha256"],
                    "Wrong Linux package reference")
        ids.append(item["artifactId"])
    require(len(ids) == len(set(ids)), "Duplicate Linux artifact")
    return sorted(ids)


def _route(frozen, route, table, seen):
    require(type(table) is dict and table.keys() == set(cases.ALL), "Incomplete Linux route")
    checks = {}
    suite = table["S01"]
    require(type(suite) is list and len(suite) == 1, "Missing Linux desktop suite")
    host_boot = suite[0]["hostBootId"]
    for key in ("S01", "S02", *inventory.CASES):
        driver = cases.resolve(key)
        phases = cases.stages(key)
        results = table[key]
        require(type(results) is list and len(results) == len(phases), "Missing Linux phase")
        first = results[0]
        run_id = cases.uuid4(first["correlationId"])
        require(run_id not in seen, "Reused Linux case correlation")
        seen.add(run_id)
        deployment = dict(deploymentId=first["deploymentId"], sourceSha=frozen["build"]["sourceSha"],
                          hostBootId=host_boot, distribution=cases.GUESTS.get(driver.family, "host"))
        request = cases.request_for(key, run_id, route, frozen, deployment, first.get("bootId"), host_boot,
                                    classpath=suite[0] if key == "S02" else None)
        steps = []
        for phase, result in zip(phases, results):
            expected = "reboot_required" if phase == "before-reboot" else "passed"
            require(driver.contract.validate_result(result, request, phase) == result
                    and result["status"] == expected, "Unsettled Linux case")
            steps.append(dict(phase=phase, status=expected, observedBootId=result["observedBootId"],
                              evidenceSha256=result["evidenceSha256"], resultSha256=sha256(canonical(result)).hexdigest()))
        checks[key] = dict(request=request, steps=steps)
    return checks


def document(frozen: dict, results: dict, requirement_id: str) -> dict:
    """Check every phase and bind its full result and raw inventory by digest."""
    require(requirement_id in inventory.REQUIREMENTS, "Unknown Linux behavioral requirement")
    require(type(results) is dict and results.keys() == set(_ROUTES), "Both Linux routes required")
    ids = _artifact_ids(frozen)
    seen = set()
    routes = {route: _route(frozen, route, results[route], seen) for route in _ROUTES}
    coverage = {key: list(inventory.requirements(key)[requirement_id])
                for key in inventory.required_cases(requirement_id)}
    return dict(schema=SCHEMA, requirementId=requirement_id, build=frozen["build"],
                immutableArtifactIDs=ids, manifestSha256=frozen["artifacts"]["manifest"]["sha256"],
                cases=coverage, routes=routes)


def _observation(doc, reviewer):
    key = doc["requirementId"]
    shared = key == inventory.DOCUMENT
    build_id = doc["build"]["correlationId"]
    require(freeze.build._correlation(build_id), "Invalid Linux matrix build ID")
    path = _STORE / build_id / (key + ".json")
    scenarios = {name: "passed" for names in doc["cases"].values() for name in names}
    return dict(requirementId=key, platform="cross-platform" if shared else "linux",
                originalSourceSHA=doc["build"]["sourceSha"], immutableArtifactIDs=doc["immutableArtifactIDs"],
                evidencePath=path.as_posix(), evidenceHash=sha256(canonical(doc)).hexdigest(),
                environment="linux-kvm-direct-mcp", result="passed", scenarioResults=scenarios,
                missingEvidence=list(inventory.DOCUMENT_EXCLUSIONS) if shared else [],
                nextFixedCommand="collect-native-scenario" if shared else "none", reviewerAttestation=reviewer,
                evidenceScope="limited" if shared else "full-native")


def observation(repo: Path, frozen: dict, results: dict, requirement_id: str, reviewer: str) -> dict:
    """Publish one private document. Matrix admission independently re-collects it."""
    doc = document(frozen, results, requirement_id)
    item = matrix._stored_observation(_observation(doc, reviewer), matrix.load_requirements())
    path = repo / item["evidencePath"]
    freeze._directory(repo, path.parent.relative_to(repo), True)
    freeze._publish(path, canonical(doc))
    freeze._immutable(path)
    require(stage.inspect_file(path, 1024 ** 2)[0] == item["evidenceHash"], "Conflicting Linux evidence")
    return item


def validate_observation(repo: Path, item: dict) -> None:
    """Never trust a caller's digest table as proof of route execution."""
    key = item["requirementId"]
    require(key in inventory.REQUIREMENTS, "Wrong Linux requirement")
    path = Path(item["evidencePath"])
    build_id = path.parent.name
    require(freeze.build._correlation(build_id) and path == _STORE / build_id / (key + ".json"),
            "Expected Linux matrix document")
    freeze._directory(repo, path.parent)
    freeze._immutable(repo / path)
    frozen = freeze.load(repo, build_id)
    from . import linux_acceptance_sweep as sweep
    doc = document(frozen, sweep.collect_all(repo, frozen), key)
    require(canonical(item) == canonical(_observation(doc, item["reviewerAttestation"]))
            and stage.inspect_file(repo / path, 1024 ** 2)[0] == item["evidenceHash"],
            "Linux matrix record differs from the authoritative routes")


def check_conflicts(repo: Path, frozen: dict) -> None:
    """TEST-007 ledger check before dispatch. The sweep separately checks unrecorded runs."""
    ids = set(_artifact_ids(frozen))
    source = frozen["build"]["sourceSha"]
    directory = matrix._existing_directory(repo)
    if directory is None:
        return
    requirements = matrix.load_requirements()
    retracted = matrix._read_retractions(directory, requirements)
    linked = {link["receiptId"] for link in matrix._equivalences_read_only(directory, requirements, repo, source)}
    for item in matrix._records_read_only(directory, requirements):
        key = item["requirementId"]
        if key not in inventory.REQUIREMENTS:
            continue
        receipt = item["receiptId"]
        if (item["originalSourceSHA"] == source or receipt in linked
                or not ids.isdisjoint(item["immutableArtifactIDs"])):
            require(item["result"] == "passed"
                    and all(state == "passed" for state in item["scenarioResults"].values()),
                    "Prior Linux failure or unknown for " + key)
            require(receipt in retracted, "Existing Linux matrix pass for " + key)
