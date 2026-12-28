"""Reproduce the observed sudo mask at the direct preparation interpreter boundary."""

from contextlib import ExitStack
import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

if sys.platform != "linux":
    reason = "The direct update bootstrap requires Linux file descriptors and POSIX modes"
    if __name__ == "__main__":
        print("SKIP", reason)
        sys.exit(0)
    raise unittest.SkipTest(reason)

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.integration import linux_tui_update_mask as mask, linux_tui_update_stage as builder
from scripts.test_linux_tui_update_stage import Pair, BOOT, CORRELATION

# The original precheck ran in a separate sudo interpreter. Reproduced on Ubuntu.
OBSERVED = 0o022
OLD_PROBE = "import os,sys;sys.exit(0 if os.geteuid()==0 and os.umask(0o077)==0o077 else 96)"
BOOTSTRAP = builder.remote._GUEST_BOOTSTRAP.replace("stderr=subprocess.DEVNULL,timeout=1800", "stderr=None")


def params(item):
    return dict(distribution=item.request["distribution"], boot=BOOT, correlation_id=CORRELATION,
                transfer_sha256=item.transfer_sha256, length=len(item.wire))


def execution_body(item):
    return mask.guarded_command(item.command, **params(item))


def probe_status(source, inherited):
    if source != OLD_PROBE:
        raise AssertionError("Unexpected legacy program")
    previous = os.umask(inherited)
    try:
        with patch.object(os, "geteuid", return_value=0):
            try:
                exec(compile(source, "<original isolated precheck>", "exec"), {})
            except SystemExit as error:
                return error.code
        raise AssertionError("precheck did not exit")
    finally:
        os.umask(previous)


class WorkerBoundary(Exception):
    """Stop before any external worker, installation, service or network."""


def unpack(item, command, root, *, inherited=OBSERVED, uid=0, ineffective=False, wire=None):
    """Run the verified bootstrap up to its worker boundary in a disposable synthetic subtree."""
    args = shlex.split(command.rstrip("\n").rsplit("\n", 1)[0])
    index = args.index("-c")
    program, *argv = args[index + 1:]
    if (program != mask.ROOT_MASK + BOOTSTRAP or
            hashlib.sha256(BOOTSTRAP.encode()).hexdigest() != mask._BOOTSTRAP_SHA256 or
            argv != [item.request["guestRole"], CORRELATION, item.transfer_sha256, str(len(item.wire))]):
        raise AssertionError("Unexpected preparation payload")
    # Relocate the guest's absolute paths and compare owners to the ordinary test user.
    # Preserve the actual umask calls, mkdir/open modes and original worker arguments.
    def local(value):
        path = Path(value)
        return root / path.relative_to("/") if path.is_absolute() else path

    program = program.replace("from pathlib import Path", "Path = local")
    program = program.replace("'/opt/vpn-control'", "local('/opt/vpn-control')")
    program = program.replace("info.st_uid!=0", "info.st_uid!=owner")
    (root / "var/lib").mkdir(parents=True)
    stream = io.BytesIO(item.wire if wire is None else wire)
    target = root / "var/lib/vpn-control-parity" / argv[0]
    observed = SimpleNamespace(status=None, worker=None, path=target, stream=stream)
    real_mask = os.umask
    owner = os.geteuid()

    def stop(args, **options):
        observed.worker = args, options
        observed.effective = real_mask(0o077)
        raise WorkerBoundary()

    previous = real_mask(inherited)
    try:
        with ExitStack() as stack:
            stack.enter_context(patch.object(sys, "stdin", SimpleNamespace(buffer=stream)))
            stack.enter_context(patch.object(sys, "argv", ["-c", *argv]))
            stack.enter_context(patch.object(os, "geteuid", return_value=uid))
            stack.enter_context(patch.object(subprocess, "run", side_effect=stop))
            if ineffective:
                stack.enter_context(patch.object(os, "umask", return_value=inherited))
            try:
                exec(compile(program, "<relocated direct preparation>", "exec"), dict(local=local, owner=owner))
            except WorkerBoundary:
                pass
            except SystemExit as error:
                observed.status = error.code
            else:
                raise AssertionError("Missing worker boundary")
    finally:
        real_mask(previous)
    return observed


class DirectMask(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        pair = Pair(self.root)
        self.samples = {d: builder.build_stage(self.root, **pair.options(d)) for d in ("ubuntu", "arch")}

    def test_sudo_022_stages_private_originals(self):
        for distro, sample in self.samples.items():
            with self.subTest(distro=distro):
                before = sample.command, sample.wire, sample.intent_fields()
                command = execution_body(sample)
                result = unpack(sample, command, self.root / distro)
                self.assertIsNone(result.status)
                self.assertEqual(result.effective, 0o077)
                stage = result.path
                self.assertEqual(result.worker, ([sys.executable, "-I", "-B",
                    str(stage / "agent_tools/linux_deb_arch_guest_prepare_remote.py"),
                    "--guest-prep", distro + "-update", CORRELATION], dict(stdout=subprocess.PIPE, stderr=None)))
                self.assertEqual((sample.command, sample.wire, sample.intent_fields()), before)
                self.assertEqual(json.loads((stage / "transfer-manifest.json").read_bytes()), sample.manifest)
                self.assertEqual(stat.S_IMODE(stage.parent.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(stage.stat().st_mode), 0o700)
                expected = {p[6:]: row for p, row in sample.manifest["files"].items() if p.startswith("guest/")}
                for path in stage.rglob("*"):
                    name = path.relative_to(stage).as_posix()
                    mode = stat.S_IMODE(path.stat().st_mode)
                    if path.is_dir():
                        self.assertEqual(mode, 0o700, name)
                    else:
                        self.assertEqual(mode, 0o400 if name.startswith("fixture/packages/target/") else 0o600, name)
                        if name != "transfer-manifest.json":
                            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), expected.pop(name)["sha256"])
                self.assertFalse(expected)

    def test_original_separate_probe_exits_96_under_observed_mask(self):
        self.assertEqual(probe_status(OLD_PROBE, OBSERVED), 96)
        self.assertEqual(probe_status(OLD_PROBE, 0o077), 0)

    def test_denies_nonroot_or_ineffective_mask_before_reading_or_writing(self):
        for distro, sample in self.samples.items():
            for kind, options in (("uid", dict(uid=1000)), ("ineffective", dict(ineffective=True))):
                with self.subTest(distro=distro, kind=kind):
                    result = unpack(sample, execution_body(sample), self.root / (distro + kind), **options)
                    self.assertEqual(result.status, 96)
                    self.assertEqual(result.stream.tell(), 0)
                    self.assertIsNone(result.worker)
                    self.assertFalse(result.path.parent.exists())

    def test_other_inherited_masks_and_invalid_transfer(self):
        for distro, sample in self.samples.items():
            guarded = execution_body(sample)
            for initial in (0, 0o027, 0o077, 0o777):
                result = unpack(sample, guarded, self.root / (distro + str(initial)), inherited=initial)
                self.assertEqual(result.effective, 0o077)
            root = self.root / ("truncated-" + distro)
            with self.assertRaisesRegex(ValueError, "transfer differs"):
                unpack(sample, guarded, root, wire=sample.wire[:-1])
            self.assertFalse((root / "var/lib/vpn-control-parity").exists())

    def test_block_drift_or_second_wrapping(self):
        for distro, sample in self.samples.items():
            original = sample.command
            args = params(sample)
            guarded = execution_body(sample)
            self.assertEqual(guarded.replace(shlex.quote(mask.ROOT_MASK + BOOTSTRAP), shlex.quote(BOOTSTRAP)),
                             original.decode())
            for wrong in (dict(distribution="fedora"), dict(boot=CORRELATION), dict(correlation_id=BOOT),
                          dict(length=True), dict(length=len(sample.wire) + 1), dict(transfer_sha256="a" * 64)):
                with self.subTest(distro=distro, changed=tuple(wrong)), self.assertRaises(ValueError):
                    mask.guarded_command(original, **(args | wrong))
            for bad in (guarded.encode(), original + b"echo extra\n", original.replace(b" -IB ", b" -B "),
                        original.replace(b"exit 96", b"exit 0"), original.replace(b"stderr=None", b"stderr=0"),
                        original.replace(b"sudo -n", b"sudo"), original.replace(b"set -euo", b"set -uo")):
                with self.assertRaises(ValueError):
                    mask.guarded_command(bad, **args)


if __name__ == "__main__":
    unittest.main()
