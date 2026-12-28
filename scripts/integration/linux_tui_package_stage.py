"""Assemble the exact package recipe input from authenticated, immutable inventory bytes."""
from __future__ import annotations

from collections.abc import Mapping
import json
from pathlib import PurePosixPath
import re

from scripts.integration import linux_tui_package as package
from scripts.integration import linux_tui_package_recipe as recipe
from scripts.integration.linux_tui_recipe import DRIVER, canonical, need, sha
from scripts.integration.linux_tui_upload import hashes

_ARCH = frozenset(f"{side}/{name}" for side in ("base", "target")
                  for name in ("arch_install.sh", "install_arch_desktop_update.sh"))


def build(*, family: str, mode: str, source: str, base: bytes, release_manifest: bytes,
          release_checksums: bytes, target: bytes, artifact_index: bytes, package_driver: bytes,
          drivers: Mapping[str, bytes], arch_scripts: Mapping[str, bytes] | None = None) -> recipe.Inputs:
    """Freeze a package stage before a guest exists. The caller certifies both revisions."""
    need(type(family) is str and family in recipe._TARGETS and type(mode) is str
         and mode in ("fresh", "upgrade"), "Unexpected package family or mode")
    need(type(source) is str and re.fullmatch("[0-9a-f]{40}", source) and source != package.BASE_SHA,
         "Invalid candidate commit")
    need(type(artifact_index) is bytes and 0 < len(artifact_index) <= 1 << 20, "Invalid build inventory")
    need(isinstance(drivers, Mapping), "Missing driver bundle")
    drivers = dict(drivers)
    need(drivers.keys() == recipe._DRIVERS, "Incomplete driver bundle")
    published = package.package_name(family, package.BASE)
    built = recipe._TARGETS[family]
    packages = dict(base="base/" + published, target="target/" + PurePosixPath(built).name)
    files = {
        "base/SHA256SUMS.txt": release_checksums,
        "base/update-manifest.json": release_manifest,
        DRIVER: package_driver,
        **{name: drivers[name] for name in sorted(recipe._HARNESS)},
    }
    if family == "arch":
        need(isinstance(arch_scripts, Mapping) and arch_scripts.keys() == _ARCH, "Wrong Arch installer set")
        files.update({name: arch_scripts[name] for name in sorted(_ARCH)})
    else:
        need(arch_scripts is None, "Unexpected Arch installers")

    need(all(type(raw) is bytes and 0 < len(raw) <= 4 << 20 for raw in (*files.values(), *drivers.values())),
         "Invalid script or release metadata")
    driver_hashes = hashes(drivers)
    files[packages["base"]] = base
    files[packages["target"]] = target
    details = {name: dict(size=len(files[name]), sha256=digest) for name, digest in hashes(files).items()}
    recipe._release(files, family, published, details[packages["base"]])
    suffix = b"  " + built.encode("ascii")
    selected = [line for line in artifact_index.splitlines() if line.endswith(suffix)]
    need(selected == [details[packages["target"]]["sha256"].encode("ascii") + suffix],
         "Selected target differs from the build inventory")
    manifest = dict(family=family, baseVersion=package.BASE, targetVersion=package.TARGET,
                    baseSha=package.BASE_SHA, targetSha=source, packages=packages, files=details)
    files["manifest.json"] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    return recipe.Inputs(mode=mode, files=files, manifest_sha256=sha(files["manifest.json"]),
                         target_bytes=len(target), artifact_index=artifact_index,
                         artifact_index_sha256=sha(artifact_index), drivers_sha256=sha(canonical(driver_hashes)))
