"""Register and requalify one exact published Linux acceptance build.

This covers source, mapping and artifact eligibility only. The coordinator
must also reconcile prior attempts and matrix observations before a sweep.
"""
from __future__ import annotations

from dataclasses import asdict
import hashlib
import os
from pathlib import Path
import re
import stat
import time
from uuid import uuid4

from . import linux_acceptance_cases as cases
from . import linux_acceptance_inventory as inventory
from . import linux_acceptance_stage as stage
from . import linux_package_fixture_build as build
from . import native_acceptance_matrix as matrix
from . import native_artifact_registry as registry
from .linux_acceptance_stage import require
from scripts.integration.linux_acceptance_common import canonical


_INDEX = Path(".rag_index/linux-acceptance-freezes")
_JOB = re.compile(r"\.runtime/linux-kvm-[a-zA-Z0-9]{8}/build(?:[2-9]|[1-9][0-9]+)?")
_REQUIREMENTS = "agent_tools/native_acceptance_requirements.json"
_LIMIT = 4 * 1024 ** 2


def _directory(repo: Path, relative: Path, create=False) -> Path:
    require(repo.is_absolute() and repo.resolve(strict=True) == repo, "Unsafe repository")
    path = repo
    for part in relative.parts:
        path /= part
        if create:
            path.mkdir(mode=0o700, exist_ok=True)
        info = path.lstat()
        require(info.st_uid == os.getuid() and info.st_mode == stat.S_IFDIR | 0o700,
                "Expected private Linux acceptance directory")
    return path


def _index(repo, build_id, create=False):
    require(build._correlation(build_id), "Invalid Linux build correlation")
    return _directory(repo, _INDEX / build_id, create)


def _job(repo, name):
    require(type(name) is str and _JOB.fullmatch(name), "Invalid Linux build directory")
    return _directory(repo, Path(name))


def _immutable(path):
    meta = path.lstat()
    require(meta.st_uid == os.getuid() and meta.st_mode == stat.S_IFREG | 0o400
            and meta.st_nlink == 1 and path.resolve(strict=True) == path and meta.st_size > 0,
            "Expected immutable Linux input")
    return meta


def _publish(path: Path, body: bytes) -> None:
    # Never replace an existing record, including a partial publication.
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o400)
    except FileExistsError:
        return
    with os.fdopen(fd, "wb") as dest:
        dest.write(body)
        dest.flush()
        os.fsync(fd)
    directory = os.open(path.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _artifact(repo, qualified, kind, path, digest, publish):
    meta = _immutable(path)
    identity = dict(platform="linux", artifactKind=kind, sha256=digest, size=meta.st_size,
                    sourceSha=qualified["build"]["sourceSha"], sourceFingerprint=qualified["fingerprint"])
    record = dict(identity, localPath=str(path), evidenceClass="local-verified")
    _, location = registry._normalize_registration(record)
    artifact_id = "sha256-" + digest
    if publish:
        # Matrix records refer to digests alone. Adding a second local path
        # would make both the old record and this sweep unverifiable.
        prior = registry.find_artifacts(repo, {"artifactId": artifact_id, "limit": 1})["matches"]
        require(all(item == location for row in prior for item in row["locations"]
                    if item["evidenceClass"] == "local-verified"), "Ambiguous Linux artifact location")
        registry.register_artifact(repo, record)
    proof = registry.verify_artifact_readonly(repo, artifact_id)
    require(proof["verification"] == "verified" and proof["location"] == location
            and {key: proof["artifact"][key] for key in identity} == identity
            and stage.generation(meta) == stage.generation(_immutable(path)),
            "Linux artifact registration differs")
    return dict(artifactId=artifact_id, locationId=location["locationId"], sha256=digest,
                size=meta.st_size, artifactKind=kind)


def _probe_requests(qualified, key, driver, routes):
    """Exercise the request schemas only. No invocation, reservation or receipt."""
    host = str(uuid4())
    deployment = dict(hostBootId=host, sourceSha=qualified["build"]["sourceSha"],
                      deploymentId=str(uuid4()), distribution=cases.GUESTS.get(driver.family, "host"))
    for route in routes:
        classpath = None
        if key == "S02":
            # S01 produces the actual classpath only once its route runs.
            classpath = dict(sourceSha=deployment["sourceSha"], route=route, caseId="S01", hostBootId=host,
                             status="passed", correlationId=str(uuid4()), classpathSha256="0" * 64)
        cases.request_for(key, str(uuid4()), route, qualified, deployment, str(uuid4()), host, classpath=classpath)


def _definitions(repo, tools, qualified):
    expected = tuple(f"{p}{i:02d}" for p, n in (("C", 20), ("O", 17), ("D", 12), ("I", 15))
                     for i in range(1, n + 1))
    require(inventory.CASES == expected and cases.ALL == (*expected, "S01", "S02")
            and inventory.PROCEDURES.keys() == set(expected), "Incomplete Linux procedure inventory")
    requirements = matrix.load_requirements(repo / _REQUIREMENTS)
    applicable = {key: set(row["requiredScenarios"]) for key, row in requirements.items()
                  if (row["platform"] == "linux" and key not in {"linux-visual", "linux-installed-tui"})
                  or key == inventory.DOCUMENT}
    require(applicable.keys() == set(inventory.REQUIREMENTS)
            and inventory.DOCUMENT_EXCLUSIONS == ("android-48m-heap",)
            and "android-48m-heap" in applicable[inventory.DOCUMENT], "Unexpected Linux requirements")
    applicable[inventory.DOCUMENT].remove("android-48m-heap")
    seen = {key: set() for key in applicable}
    rows = {}
    for key in cases.ALL:
        driver = cases.resolve(key)
        # A held MCP request imports into its own randomly named package.
        # All routes must bind the same source file in the checked-out tree.
        contract = Path(driver.contract.__file__).relative_to(Path(__file__).parents[1]).as_posix()
        require(contract in tools and callable(driver.contract.validate_request)
                and callable(driver.contract.validate_result), "Missing Linux validator")
        row = dict(family=driver.family, entry=driver.entry, contract=contract, payload=driver.payload,
                   phases=cases.stages(key), routes=["direct", "mcp"])
        _probe_requests(qualified, key, driver, row["routes"])
        if key in inventory.PROCEDURES:
            procedure = inventory.PROCEDURES[key]
            claims = inventory.requirements(key)
            require(claims and claims.keys() <= applicable.keys() and procedure.specification in tools
                    and procedure.reboot == (key in inventory.REBOOTS), "Unmapped Linux case")
            for requirement, clauses in claims.items():
                seen[requirement].update(clauses)
            row.update(procedure=asdict(procedure), requirements=claims)
        elif key == "S02":
            row.update(requires="S01")
        rows[key] = row
    require(seen == applicable, "Unmapped Linux acceptance clause")
    return rows


def _inputs(repo, job, qualified):
    snapshot = job / "default/snapshot.json"
    digest, raw = stage.inspect_file(snapshot, build.MAX_SNAPSHOT_BYTES, retain=True)
    require(digest == qualified["files"]["default/snapshot.json"], "Changed Linux source inventory")
    entries = stage.source_table(stage.decode(raw), qualified["build"]["sourceSha"])
    paths = {name for name in entries if name.startswith(("scripts/", "agent_tools/"))
             and not name.startswith("agent_tools/tests/")}
    paths.update(cases.audit(repo))
    paths.update(p.specification for p in inventory.PROCEDURES.values())
    paths.update({_REQUIREMENTS, "agent_docs/contracts.md", "agent_tools/linux_acceptance_freeze.py",
                  "agent_tools/linux_acceptance_cases.py", "agent_tools/linux_acceptance_inventory.py",
                  "agent_tools/linux_acceptance_stage.py", "scripts/integration/linux_acceptance_suite.py"})
    require(paths <= entries.keys(), "Missing tracked Linux tool or definition")
    tools = {name: entries[name]["sha256"] for name in sorted(paths)}
    for name, expected in tools.items():
        require(stage.inspect_file(repo / name)[0] == expected, "Changed Linux input: " + name)
    return tools, _definitions(repo, tools, qualified)


def verify_source(repo, request):
    """Repeat only interrupted reads, starting again at HEAD. Never retry a mismatch."""
    for attempt in range(3):
        try:
            return build._source_preflight(repo, request)
        except build.LinuxSourceReadInterrupted:
            if attempt == 2:
                raise
            time.sleep(.25 * (attempt + 1))


def _evaluate(repo: Path, job: Path, request: dict, publish: bool) -> dict:
    verify_source(repo, request)
    qualified = stage.qualify(repo, job, request["sourceSha"])
    require(qualified["build"] == request, "Wrong Linux fixture build")
    tools, rows = _inputs(repo, job, qualified)
    directory = _index(repo, request["correlationId"], publish)
    packages = {}
    for family in ("deb", "rpm", "arch"):
        variant = "arch" if family == "arch" else "default"
        for label in ("base", "target"):
            asset = qualified["families"][family][label]
            relative = stage.path_name(f"{variant}/packages/{label}/" + asset["name"])
            require(asset["sha256"] == qualified["files"][relative], "Unbound Linux package")
            packages[family + "." + label] = (job / relative, asset["sha256"])
    require(len({digest for _, digest in packages.values()}) == 6, "Repeated Linux package")
    generations = {path: stage.generation(_immutable(path)) for path, _ in packages.values()}
    artifacts = {key: _artifact(repo, qualified, "package", path, digest, publish)
                 for key, (path, digest) in packages.items()}
    frozen = dict(qualified, job=job.relative_to(repo).as_posix(), artifacts=artifacts)
    # The manifest binds the eight earlier records. Its own reference is
    # appended to the returned receipt only after the bytes have been verified.
    for name, data in (("tooling", {"files": tools}), ("definitions", {"cases": rows}), ("manifest", frozen)):
        if name != "manifest":
            data = dict(data, schemaVersion=1, build=request, fingerprint=qualified["fingerprint"])
        body = canonical(data)
        require(len(body) <= _LIMIT, "Oversize Linux freeze")
        path = directory / (name + ".json")
        if publish:
            _publish(path, body)
        artifacts[name] = _artifact(repo, qualified, "linux-acceptance-" + name, path,
                                    hashlib.sha256(body).hexdigest(), publish)
        generations[path] = stage.generation(_immutable(path))
    verify_source(repo, request)
    require(all(stage.generation(_immutable(path)) == expected for path, expected in generations.items()),
            "Linux artifacts changed during qualification")
    return frozen


def freeze(repo: Path, job: Path, source_sha: str) -> dict:
    """Publish six packages and three canonical records for a sealed build."""
    directory = _job(repo, job.relative_to(repo).as_posix())
    request = build._request(stage._read(directory / "request.json"))
    require(request["sourceSha"] == source_sha, "Unexpected Linux build source")
    if os.path.lexists(repo / _INDEX / request["correlationId"] / "manifest.json"):
        existing = load(repo, request["correlationId"])
        require(existing["job"] == job.relative_to(repo).as_posix() and existing["build"] == request,
                "Linux freeze already bound")
        return existing
    return _evaluate(repo, directory, request, True)


def qualify(repo: Path, frozen: dict) -> dict:
    """Independently reconstruct a receipt. Never register or repair evidence."""
    require(type(frozen) is dict, "Expected Linux freeze")
    request = build._request(frozen.get("build"))
    current = _evaluate(repo, _job(repo, frozen.get("job")), request, False)
    require(canonical(current) == canonical(frozen), "Stale or forged Linux freeze")
    return current


def load(repo: Path, build_id: str) -> dict:
    """Load by canonical build UUID and perform the same read-only checks."""
    path = _index(repo, build_id) / "manifest.json"
    _immutable(path)
    manifest = stage._read(path, _LIMIT)
    request = build._request(manifest.get("build"))
    require(request["correlationId"] == build_id, "Wrong frozen Linux build")
    return _evaluate(repo, _job(repo, manifest.get("job")), request, False)
