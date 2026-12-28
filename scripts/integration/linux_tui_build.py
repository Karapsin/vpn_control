"""Qualify the inputs for the installed Linux terminal exercises, without opening a guest.

Current application packages, the previous public release, and the same-source
test pair for the protected updater are three distinct sets. Supervisor bytes
are commitments to independent provisioning, never executable input here.
"""
from __future__ import annotations

import os
from pathlib import Path
import stat

from agent_tools import committed_source as committed
from agent_tools import linux_acceptance_stage as stage
from scripts.integration import linux_tui_package_recipe as package
from scripts.integration import linux_tui_profiles as profiles
from scripts.integration import linux_tui_update_stage as updater
from scripts.integration.linux_tui_recipe import ARCHIVE, document, need, same, sha
from scripts.integration.linux_tui_records import Records, identity


def job(repo: Path, build: str) -> Records:
    return Records(repo / ".runtime").folder("linux-tui-" + identity(build))


def _artifact(path):
    item = path.lstat()
    need(item.st_mode == stat.S_IFREG | 0o400 and item.st_uid == os.geteuid()
         and item.st_nlink == 1 and path.resolve(strict=True) == path and item.st_size > 0)
    return dict(bytes=item.st_size, sha256=stage.inspect_file(path)[0])


def _facts(folder: Path, source: str, build: str, distribution: str):
    """Reuse the actual sender's scoped build checks for each of the three target formats."""
    raw = updater.read(folder / "custody" / (distribution + ".json"))
    row = document(raw)
    ids = row["artifactIds"]
    need(same(row, dict(sourceSha=source, distribution=distribution, profile="package-update", artifactIds=ids)))
    verification = document(updater.read(folder / "pair/fixture-verification.json"))
    correlation = identity(verification["correlationId"])
    need(correlation != identity(build))
    request = updater._request(source, distribution, ids, correlation, build, 2333 if distribution == "fedora" else None)
    _, packages, _ = updater._pair(folder, request)
    result = dict(artifactIds=ids, custody=sha(raw))
    for label, version, _ in updater.g.BUILDS:
        item = updater._asset(updater._KIND[distribution], label, version, {})["fileName"]
        path = folder / "pair/packages" / label / item
        asset = _artifact(path)
        need(same(asset, dict(bytes=len(packages[label]), sha256=sha(packages[label])))
             and ids[label + "Package"] == "sha256-" + asset["sha256"])
        result[label] = dict(asset, name=item)
    return result


def _receipt(folder: Path):
    pair = folder / "pair"
    receipt = updater.read(pair / "fixture-receipt.json", 256 << 10)
    verification = updater.read(pair / "fixture-verification.json")
    launcher = updater.read(pair / "packages/base/vpn-control/bin/vpn-control", 1 << 20)
    pins = dict(receipt=sha(receipt), verification=sha(verification), launcher=sha(launcher))
    return pins, receipt, verification


def updates(folder: Path, source: str, build: str):
    assets = {dist: _facts(folder, source, build, dist) for dist in profiles.PLATFORMS}
    pins = _receipt(folder)[0]
    for key in ("fixtureReceipt", "bundleManifest"):
        values = {row["artifactIds"][key] for row in assets.values()}
        need(len(values) == 1 and (key != "fixtureReceipt" or values == {"sha256-" + pins["receipt"]}))
    need(len({row[label]["sha256"] for row in assets.values() for label in ("base", "target")}) == 6)
    return dict(assets=assets, **pins)


def updater_inputs(folder, pins, scope, guest, process, start):
    dist = guest.distribution
    row = pins["assets"][dist]
    need(guest.target == row["target"]["sha256"]
         and sha(updater.read(folder / "custody" / (dist + ".json"))) == row["custody"])
    current, receipt, verification = _receipt(folder)
    need(same(pins, dict(assets=pins["assets"], **current)))
    # Ubuntu and Arch use fixed preparation roles even on a different forwarded SSH port.
    port = guest.port if dist == "fedora" else None
    prepared = updater.build_stage(folder, source_sha=scope.source, distribution=dist, correlation_id=scope.correlation,
                                   boot=scope.boot, artifact_ids=row["artifactIds"], guest_port=port)
    return profiles.updater_inputs(scope, guest, stage=prepared, size=row["target"]["bytes"],
                                   admitted_ns=start["admitted"], observer_pid=start["observer"], process=process,
                                   launcher_sha256=pins["launcher"], receipt=receipt, verification=verification)


def _paths(files):
    inputs = {path: digest for path, digest in files.items() if path.startswith(("scripts/", "agent_tools/"))
              and not path.startswith("agent_tools/tests/")}
    for path in ("agent_docs/contracts.md", "gradle.properties"):
        inputs[path] = files[path]
    need(package._DRIVERS | {package.DRIVER, ARCHIVE} <= inputs.keys())
    return inputs


def published(repo: Path, source: str, tooling: dict):
    """Re-check the executable roots, including hidden tracked paths and ignored extras."""
    need(repo.resolve(strict=True) == repo and os.getuid() == os.geteuid() != 0)
    result = committed.require_published_tree(repo, tooling)
    need(result["head"] == result["reference"] == source, "The exact terminal driver must be published")
    need(not committed._git(repo, "status", "--porcelain", "--untracked-files=all", "--ignore-submodules=none"))
    extra = committed._git(repo, "ls-files", "-z", "--others", "--", "scripts/")
    need(all(committed._cache_file(os.fsdecode(path)) for path in extra.split(b"\0") if path))
    need(Path(__file__).resolve(strict=True) == repo / "scripts/integration/linux_tui_build.py")
    need(committed._git(repo, "rev-parse", "HEAD").strip().decode() == source)


def _tools(repo: Path, source: str, snapshot: dict):
    entries = stage.source_table(snapshot, source)
    need(snapshot["canonicalVersion"] == "2.4.0")
    tools = _paths(stage.verify_git_tree(repo, source, entries))
    published(repo, source, tools)
    for path, digest in tools.items():
        need(stage.inspect_file(repo / path)[0] == digest, "Changed terminal tool or control specification")
    return tools


def drivers(repo: Path, tooling: dict):
    files = {}
    for path in sorted(package._DRIVERS | {ARCHIVE}):
        digest, raw = stage.inspect_file(repo / path, 4 << 20, retain=True)
        need(digest == tooling[path])
        files[path] = raw
    collector = files.pop(ARCHIVE)
    return files, collector


def supervisor(case):
    return "live" if case.profile == "live-ssh" else "fedora" if case.distribution == "fedora" else "standard"


def observer(directory: Records, case):
    files = directory.folder(supervisor(case))
    need(files.inventory() == {"wrapper", "guest_check.py"})
    check = files.read("guest_check.py")
    script = files.read("wrapper")
    need(check and script)
    return dict(wrapper=sha(script), check=sha(check)), check


def _packages(repo, directory, source):
    from scripts.integration import linux_tui_assets
    return linux_tui_assets.freeze(repo, directory, source)


def qualify(repo: Path, source: str, build: str):
    """Independently derive the entire inventory, including Git blob and toolkit identities."""
    base = job(repo, build)
    directory = base.folder("updates").path
    snapshot = document(updater.read(directory / "pair/snapshot.json", 8 << 20))
    tools = _tools(repo, source, snapshot)
    pairs = updates(directory, source, build)
    current = _packages(repo, base.folder("packages").path, source)
    for distinct in ("base", "target"):
        need(not {row[distinct]["sha256"] for row in pairs["assets"].values()} &
             {row["sha256"] for row in current["assets"].values()})
    external = base.folder("supervisor")
    actors = {supervisor(case): observer(external, case)[0] for case in profiles.CASES.values()}
    need(external.inventory() == actors.keys() == {"standard", "fedora", "live"})
    fingerprint = snapshot["sourceFingerprint"]
    need(pairs["receipt"] == sha(updater.read(directory / "pair/fixture-receipt.json", 256 << 10)))
    published(repo, source, tools)
    return dict(schemaVersion=1, profile="linux-installed-tui", build=dict(correlationId=build, sourceSha=source),
                fingerprint=fingerprint, packages=current, updates=pairs, tools=tools, cases=profiles.definition(),
                supervisors=actors)


def admission(frozen: dict, case: profiles.Case):
    if case.update:
        return frozen["updates"]["assets"][case.distribution]["target"]
    return frozen["packages"]["assets"][case.family]


def package_paths(repo: Path, frozen: dict):
    base = job(repo, frozen["build"]["correlationId"]).path
    for family, relative in package._TARGETS.items():
        row = frozen["packages"]["assets"][family]
        yield family + ".package", base / "packages/current" / relative, row["sha256"]
    for dist, family in profiles.PLATFORMS.items():
        for label, version, _ in updater.g.BUILDS:
            row = frozen["updates"]["assets"][dist][label]
            need(row["name"] == updater._asset(updater._KIND[dist], label, version, {})["fileName"])
            yield family + "." + label, base / "updates/pair/packages" / label / row["name"], row["sha256"]
