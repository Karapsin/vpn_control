"""Request, classpath identity and receipt policy for the Ubuntu terminal opt-ins."""

from __future__ import annotations

import re

if __package__:
    from .linux_acceptance_desktop_contract import (
        digest,
        file_hash,
        read_json,
        require,
        uuid4,
        validate_bound_request,
        verify_deb_pair,
        verify_manifest,
    )
    from .linux_acceptance_suite_bundle import DEPENDENCIES
else:
    from linux_acceptance_desktop_contract import (
        digest,
        file_hash,
        read_json,
        require,
        uuid4,
        validate_bound_request,
        verify_deb_pair,
        verify_manifest,
    )
    from linux_acceptance_suite_bundle import DEPENDENCIES

CASES = ("S02",)
PAYLOAD = (
    "scripts/arch_public_update.py",
    "scripts/rpm_public_update.py",
    "scripts/fixture_environment.py",
    "scripts/macos_packaging_jdk_preflight.py",
    "scripts/prepare_desktop_update_fixture.py",
    "scripts/linux_fixture_auth.py",
    "scripts/test_linux_public_install.py",
    "scripts/integration/linux_acceptance_common.py",
    "scripts/integration/linux_acceptance_terminal.py",
    "scripts/integration/linux_acceptance_terminal_contract.py",
    "scripts/integration/linux_acceptance_suite_bundle.py",
    "scripts/integration/linux_acceptance_desktop_contract.py",
)
_RESULT = {"phase", "status", "observations", "observedBootId", "evidenceSha256"}


def validate_request(request, phase):
    validate_bound_request(request, phase, CASES, {"suiteRunId", "classpathSha256"})
    require(
        uuid4(request["suiteRunId"]) != request["correlationId"] and digest(request["classpathSha256"]),
        "Suite binding",
    )
    return request


def validate_result(result, request, phase):
    validate_request(request, phase)
    require(type(result) is dict and result.keys() == request.keys() | _RESULT, "Terminal result schema")
    require(
        validate_request({k: result[k] for k in request}, phase) == request
        and result["phase"] == phase
        and result["observedBootId"] == request["bootId"]
        and digest(result["evidenceSha256"]),
        "Terminal receipt binding",
    )
    status = result["status"]
    facts = result["observations"]
    require(type(facts) is dict and status in ("passed", "failed", "unknown"), "Terminal result")
    require(
        facts.keys() == ({"cancel", "success", "restored"} if status == "passed" else set())
        and all(value is True for value in facts.values()),
        "Terminal opt-in checks",
    )
    return result


def verify_bundle(bundle, request):
    index = bundle / "classpath.json"
    require(file_hash(index) == request["classpathSha256"], "Suite classpath digest")
    manifest = read_json(index)
    require(
        type(manifest) is dict
        and manifest.keys() == {"schemaVersion", "caseId", "route", "correlationId", "sourceSha", "files"}
        and type(manifest["schemaVersion"]) is int
        and manifest["schemaVersion"] == 1
        and manifest["caseId"] == "S01"
        and manifest["route"] == request["route"]
        and manifest["correlationId"] == request["suiteRunId"]
        and manifest["sourceSha"] == request["sourceSha"]
        and type(manifest["files"]) is dict,
        "Suite classpath identity",
    )
    files = manifest["files"]
    require(
        {p.name for p in bundle.iterdir()} == files.keys() | {"classpath.json"}
        and "probe.jar" in files
        and len(files) == len(DEPENDENCIES) + 1,
        "Classpath inventory",
    )
    for name in DEPENDENCIES:
        require(
            sum(bool(re.fullmatch(re.escape(name) + r"-\d[\d.]+\.jar", f)) for f in files) == 1,
            "Classpath dependency",
        )
    for name, expected in files.items():
        require(file_hash(bundle / name) == expected, "Changed classpath")


def verify_stage(stage, phase):
    files = verify_manifest(stage, PAYLOAD)
    request = validate_request(read_json(stage / "request.json"), phase)
    verify_deb_pair(stage, files, request)
    verify_bundle(stage / "fixture/suite", request)
    return request
