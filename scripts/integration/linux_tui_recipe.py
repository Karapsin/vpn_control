"""Internal typed interface for fixed Linux TUI discovery procedures.

Recipes neither open a transport nor select the guest or source. The transport
retains each original command, outcome and body, verifies the full binding and
applies a separate decision to every phase before admitting it.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Protocol

PACK = "/opt/tui-input"
DRIVERS = "/opt/tui-drivers-a"
ARCHIVE = "scripts/integration/linux_tui_collect.py"
DRIVER = "scripts/integration/linux_tui_package.py"
HOME = "/home/vpnfixture/tui"


def need(ok: bool, reason: str = "Linux terminal evidence differs") -> None:
    if not ok:
        raise ValueError(reason)


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def canonical(value) -> bytes:
    return json.dumps(value, allow_nan=False, sort_keys=True, separators=(",", ":")).encode()


def same(left, right) -> bool:
    return canonical(left) == canonical(right)


def document(raw: bytes) -> dict:
    def unique(pairs):
        result = dict(pairs)
        need(len(result) == len(pairs))
        return result

    result = json.loads(raw, object_pairs_hook=unique)
    need(type(result) is dict)
    canonical(result)
    return result


@dataclass(frozen=True)
class Guest:
    source: str
    distribution: str  # ubuntu, arch or fedora
    family: str  # deb, arch or rpm
    deployment: str
    boot: str
    port: int
    cloud: dict
    correlation: str
    target: str  # target package SHA-256 without a prefix
    tokens: dict[str, str]  # fresh/upgrade/autostart/live/ssh/ssh-drop/update
    drivers: dict[str, bytes]  # frozen payload exactly as uploaded to DRIVERS
    collector: bytes  # frozen ARCHIVE content


@dataclass(frozen=True)
class Result:
    out: bytes
    receipt: str  # original receipt SHA-256
    path: Path  # immutable raw stdout file in private job directory


class Session(Protocol):
    def approve(self, phase: str, review: dict) -> None:
        """Show a fixed phase and its inputs for separate one-use approval."""

    def step(
        self, name: str, command: str, *, files: dict[str, bytes] | None = None,
        wire: bytes | None = None, before: str = "", execution: str | None = None,
        metadata: dict[str, bytes] | None = None, archive: dict | None = None,
        check: Callable[[bytes | Path], object] | None = None,
    ) -> Result:
        """Require success and empty stderr. Run check(path) for archives, check(raw) otherwise.

        Retain the original command, optional distinct guarded execution and
        metadata. Reject changed uploads, boot, claim, result, witness or inputs.
        Validate all file digests and response sizes before publishing a receipt.
        """
