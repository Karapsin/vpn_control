"""Bind Android behavior and limited document coverage to verified, paired procedure results."""
from __future__ import annotations

from pathlib import Path

from . import android_acceptance_freeze as freeze
from . import native_acceptance_matrix as matrix
from . import linux_acceptance_stage as stage
from .linux_acceptance_stage import require
from scripts.android_parity_inventory import APIS, CASES, DOCUMENTS, ROUTES, VISUAL, coverage
from scripts.integration.linux_acceptance_common import canonical


STORE = Path(".rag_index/native-acceptance-evidence/android")
REQUIREMENTS = frozenset(key for api in APIS for key in coverage(api))
SCHEMA = "android-acceptance-v1"


def artifact_ids(frozen):
    keys = ("base", "prior", "target", "manifest", "inputs", "definitions", "tooling")
    result = []
    for key in keys:
        entry = frozen["artifacts"][key]
        require(entry["artifactId"] == "sha256-" + entry["sha256"], "Unexpected Android artifact identifier")
        result.append(entry["artifactId"])
    require(len(set(result)) == len(result), "Duplicate Android artifact")
    return sorted(result)


def clauses(key):
    require(key in REQUIREMENTS, "Unmapped Android requirement")
    result = {str(api): {name: list(cases) for name, cases in coverage(api)[key].items()}
              for api in APIS if key in coverage(api)}
    required = matrix.load_requirements()[key]
    require(set(required["requiredScenarios"]) == set().union(*result.values())
            and all(cases and set(cases) <= set(CASES) for mapping in result.values() for cases in mapping.values()),
            "Android clause mapping no longer matches the requirements")
    return result


def document(frozen, results, key):
    """All 220 paired results are prerequisites even for one full-native requirement."""
    mapping = clauses(key)
    require(set(results) == set(ROUTES), "Both Android routes required")
    seen, deployments, routes = set(), {}, {}
    for route in ROUTES:
        require(set(results[route]) == set(map(str, APIS)), "Both assigned Android API levels are required")
        routes[route] = {}
        for api in APIS:
            cells = results[route][str(api)]
            require(set(cells) == set(CASES), "Incomplete Android deployment")
            routes[route][str(api)] = summary = {}
            for case, row in cells.items():
                intent, evidence = row["intent"], row["evidence"]
                handle = freeze.identifier(intent["correlationId"])
                deployment = freeze.identifier(intent["deploymentId"])
                require(handle not in seen and intent["route"] == route and intent["api"] == evidence["api"] == api
                        and intent["caseId"] == evidence["caseId"] == case
                        and intent["sourceSha"] == frozen["build"]["sourceSha"]
                        and intent["buildId"] == frozen["build"]["correlationId"]
                        and intent["manifestSha256"] == frozen["artifacts"]["manifest"]["sha256"]
                        and intent["packages"] == {slot: v["sha256"] for slot, v in frozen["packages"].items()}
                        and (intent["origin"] is None) == (route == "direct")
                        and evidence["measurementsSha256"] == freeze.fingerprint(row["measurements"]),
                        "Unbound or reused Android receipt")
                seen.add(handle)
                identity = (route, api, deployment, evidence["identitySha256"])
                for name in (deployment, evidence["identitySha256"]):
                    require(deployments.setdefault(name, identity) == identity, "Deployment reused across passes")
                summary[case] = dict(correlationId=handle, deploymentId=deployment,
                                     intentSha256=freeze.fingerprint(intent), evidenceSha256=freeze.fingerprint(evidence))
    return dict(schema=SCHEMA, requirementId=key, build=frozen["build"], immutableArtifactIDs=artifact_ids(frozen),
                manifestSha256=frozen["artifacts"]["manifest"]["sha256"], coverage=mapping, routes=routes)


def _observation(doc, reviewer):
    key = doc["requirementId"]
    shared = key == DOCUMENTS
    parent = (doc["build"]["sourceSha"] if key == VISUAL else freeze.identifier(doc["build"]["correlationId"]))
    path = STORE / parent / (key + ".json")
    scenarios = {clause: "passed" for mapping in doc["coverage"].values() for clause in mapping}
    return dict(requirementId=key, platform="cross-platform" if shared else "android",
                originalSourceSHA=doc["build"]["sourceSha"], immutableArtifactIDs=doc["immutableArtifactIDs"],
                evidencePath=path.as_posix(), evidenceHash=freeze.fingerprint(doc),
                environment="pixel6-api35-local" if key == VISUAL else "android-x86-64-direct-mcp",
                result="passed", scenarioResults=scenarios,
                missingEvidence=["other-platforms"] if shared else [],
                nextFixedCommand="collect-native-scenario" if shared else "none", reviewerAttestation=reviewer,
                evidenceScope="limited" if shared else "full-native")


def publish(repo, doc, reviewer):
    item = matrix._stored_observation(_observation(doc, reviewer), matrix.load_requirements())
    path = repo / item["evidencePath"]
    freeze.store._directory(repo, path.parent.relative_to(repo), True)
    freeze.store._publish(path, canonical(doc))
    freeze.store._immutable(path)
    require(stage.inspect_file(path)[0] == item["evidenceHash"], "A different Android document already exists")
    return item


def validate_observation(repo, item):
    """The matrix never relies on a submitted summary in place of the original operations."""
    key = item["requirementId"]
    path = Path(item["evidencePath"])
    name = path.parent.name
    require(path == STORE / name / (key + ".json"), "Unbound Android matrix path")
    if key == VISUAL:
        from .android_visual_matrix import review
        require(name == item["originalSourceSHA"], "Mixed visual source")
        doc = review(repo, name)
    else:
        from . import android_acceptance_sweep as sweep
        require(key in REQUIREMENTS, "Unrelated Android requirement")
        frozen = freeze.load(repo, freeze.identifier(name))
        doc = document(frozen, sweep.collect_all(repo, frozen), key)
    freeze.store._directory(repo, path.parent)
    freeze.store._immutable(repo / path)
    require(stage.inspect_file(repo / path, 1 << 20)[0] == item["evidenceHash"]
            and canonical(_observation(doc, item["reviewerAttestation"])) == canonical(item),
            "Android matrix record differs from verified evidence")


def check_conflicts(repo, frozen):
    directory = matrix._existing_directory(repo)
    if directory is None:
        return
    requirements = matrix.load_requirements()
    withdrawn = matrix._read_retractions(directory, requirements)
    source = frozen["build"]["sourceSha"]
    linked = {row["receiptId"] for row in matrix._equivalences_read_only(directory, requirements, repo, source)}
    artifacts = set(artifact_ids(frozen))
    for row in matrix._records_read_only(directory, requirements):
        key = row["requirementId"]
        if key not in REQUIREMENTS:
            continue
        receipt = row["receiptId"]
        if key == DOCUMENTS and row["evidenceScope"] == "limited" and not row["environment"].startswith("android-"):
            continue
        if row["originalSourceSHA"] == source or receipt in linked or not artifacts.isdisjoint(row["immutableArtifactIDs"]):
            require(row["result"] == "passed" and all(v == "passed" for v in row["scenarioResults"].values()),
                    "Prior Android failure or unresolved outcome for " + key)
            require(receipt in withdrawn, "Previous Android matrix pass for " + key)


def _record_once(repo, item):
    """Resume a partial publication without replacing or duplicating receipts."""
    directory = matrix._existing_directory(repo)
    if directory is not None:
        requirements = matrix.load_requirements()
        withdrawn = matrix._read_retractions(directory, requirements)
        for row in matrix._records_read_only(directory, requirements):
            if row["evidencePath"] == item["evidencePath"]:
                receipt = row.pop("receiptId")
                require(receipt not in withdrawn and row == item, "Existing Android record conflicts with this review")
                matrix._observation(repo, item, requirements)
                return receipt
    return matrix.matrix_record(repo, item)["receiptId"]


def record(repo, build_id, reviewer):
    """Reopen every operation and the independent Pixel review before publishing the first receipt."""
    from . import android_acceptance_sweep as sweep
    from . import android_visual_matrix as visual

    frozen = freeze.load(repo, freeze.identifier(build_id), published=True)
    tools = frozen["tooling"]
    require(freeze._sdk(Path(tools["sdk"])) == tools["sdkFiles"], "Final Android SDK digest mismatch")
    results = sweep.collect_all(repo, frozen)
    docs = {key: document(frozen, results, key) for key in sorted(REQUIREMENTS)}
    docs[VISUAL] = visual.review(repo, frozen["build"]["sourceSha"], register=True)
    observations = {key: publish(repo, doc, reviewer) for key, doc in docs.items()}
    return {key: _record_once(repo, item) for key, item in observations.items()}


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--build-id", required=True)
    parser.add_argument("--reviewer", required=True)
    args = parser.parse_args()
    print(canonical(record(Path(__file__).resolve().parents[1], args.build_id, args.reviewer)).decode())
