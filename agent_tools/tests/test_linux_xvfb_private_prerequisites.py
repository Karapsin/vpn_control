"""Routine retained Xvfb signature and package-owned XKB alias decisions."""

from collections import Counter
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import posixpath
import re
import stat
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from agent_tools.tests import red_gate


FIXTURE = Path(__file__).with_name("fixtures") / "linux_xvfb_private_prerequisites"
PROVENANCE = FIXTURE / "provenance.json"
PROVENANCE_SHA256 = "f6bf4a6c216b5039f43847e065114a1e14d23dec55392abc5834c8367ee596f2"
FPR = re.compile(r"(?:[A-F0-9]{40}|[A-F0-9]{64})")


class OwnedXkbTree:
    """Route held paths into owned temp and normalize only fixture uid/gid."""

    def __init__(self, root, data):
        self.root = root.resolve(strict=True)
        self.opened = set()
        self.O_PATH = getattr(os, "O_PATH", 1 << 25)
        self.O_DIRECTORY = os.O_DIRECTORY
        self.O_RDONLY = os.O_RDONLY
        self.O_NOFOLLOW = os.O_NOFOLLOW
        self.files = {path: row for data_row in data.values() for path, row in data_row["components"].items()}
        for name, row in sorted(self.files.items(), key=lambda item: item[0].count("/")):
            path = self.path(name)
            if path == self.root:
                continue
            mode = row["generation"][4]
            if stat.S_ISDIR(mode):
                path.mkdir(mode=stat.S_IMODE(mode), parents=True, exist_ok=True)
            elif stat.S_ISREG(mode):
                path.write_bytes(b"fixture regular file\n")
                path.chmod(stat.S_IMODE(mode))
            else:
                path.symlink_to(row["target"])

    def path(self, name):
        return self.root / name.lstrip("/")

    def metadata(self, original):
        self.assert_fixture_owner(original)
        fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
        return SimpleNamespace(**{key: getattr(original, key) for key in fields}, st_uid=0, st_gid=0)

    def assert_fixture_owner(self, st):
        if (st.st_uid, st.st_gid) != (self.root.stat().st_uid, self.root.stat().st_gid):
            raise AssertionError("fixture metadata left the owning user/group")

    def open(self, leaf, flags, *, dir_fd=None):
        if dir_fd is None:
            if leaf != "/":
                raise AssertionError("unexpected absolute fixture open")
            leaf = self.root
        if self.O_PATH & flags and not hasattr(os, "O_PATH"):
            if not stat.S_ISREG(os.stat(leaf, dir_fd=dir_fd, follow_symlinks=False).st_mode):
                raise AssertionError("portable O_PATH control is only for the known fixture regular file")
            flags = os.O_RDONLY | os.O_NOFOLLOW
        handle = os.open(leaf, flags, dir_fd=dir_fd)
        self.opened.add(handle)
        return handle

    def close(self, fd):
        os.close(fd)
        self.opened.remove(fd)

    def fstat(self, fd):
        return self.metadata(os.fstat(fd))

    def stat(self, leaf, *, dir_fd, follow_symlinks):
        if follow_symlinks:
            raise AssertionError("the fixed proof must never follow the fixture alias")
        return self.metadata(os.stat(leaf, dir_fd=dir_fd, follow_symlinks=False))

    def lstat(self, leaf):
        return self.metadata(self.path(leaf).lstat())

    def readlink(self, leaf, *, dir_fd):
        return os.readlink(leaf, dir_fd=dir_fd)

    def path_class(self):
        root = self.root
        class LogicalPath:
            def __init__(self, name):
                self.name = name
            def __eq__(self, other):
                return self.name == other.name
            def resolve(self):
                entry = root / self.name.lstrip("/")
                if entry.is_symlink():
                    target = os.readlink(entry)
                    if not target.startswith("/usr/"):
                        raise AssertionError("the legacy fixture resolves only its stock logical alias")
                    entry = root / target.lstrip("/")
                physical = entry.resolve(strict=True)
                return LogicalPath("/" + physical.relative_to(root).as_posix())
        return LogicalPath


class LinuxXvfbPrerequisiteTests(unittest.TestCase):
    def fixture(self, name):
        raw = PROVENANCE.read_bytes()
        self.assertEqual(sha256(raw).hexdigest(), PROVENANCE_SHA256)
        data = (FIXTURE / name).read_bytes()
        self.assertEqual(sha256(data).hexdigest(), json.loads(raw)["files"][name]["sha256"])
        return data

    def namespace(self, source_name, **inputs):
        exec(compile(self.fixture(source_name), source_name, "exec"), inputs)
        return inputs

    def verify(self, source, status, observations, listing=None, revoked_signer=False):
        calls = []
        listing = self.fixture("gpg-vendor-keys.projection") if listing is None else listing
        def run(parent, leaf, stage, tool, argv, **kwargs):
            calls.append(stage)
            self.assertIn("--disable-dirmngr", argv)
            if stage == "signature":
                self.assertEqual(kwargs["extra_fds"], (30, 31))
        files = {"vendor-list.stdout.private": listing, "signature.stdout.private": status}
        context = self.namespace(source, re=re, FPR=FPR, Counter=Counter, run=run,
                                 os=SimpleNamespace(mkdir=lambda *args, **kwargs: None),
                                 read_small=lambda parent, file: files[file],
                                 time=SimpleNamespace(time=lambda: observations["gpgVerificationUnixTime"]))
        anchors = context["trust_rows"](self.fixture("archlinux-trusted"))
        revoked = context["trust_rows"](self.fixture("archlinux-revoked"), revoked=True)
        if revoked_signer:
            revoked[observations["expectedSigner"]] = None
        try:
            return context["verify_signature"](None, Path("/inert"), None,
                                               SimpleNamespace(fileno=lambda: 30), SimpleNamespace(fileno=lambda: 31),
                                               anchors, revoked)
        finally:
            self.assertEqual(calls, ["vendor-import", "vendor-list", "vendor-ownertrust", "signature"])

    def test_retained_unscoped_key_expiry_accepts_only_bound_valid_signer(self):
        observations = json.loads(self.fixture("observations.json"))
        status = self.fixture("gpg-status.projection")
        before, fixed = "gpg.before.source", "gpg.fixed.source"
        if red_gate.red_required(self, PROVENANCE, *(FIXTURE / name for name in (
                before, fixed, "observations.json", "gpg-status.projection", "gpg-vendor-keys.projection",
                "archlinux-trusted", "archlinux-revoked"))):
            with self.assertRaisesRegex(ValueError, "^untrusted signature status$"):
                self.verify(before, status, observations)
        proof = self.verify(fixed, status, observations)
        self.assertEqual(proof["signingFingerprint"], observations["expectedSigner"])
        self.assertEqual(proof["primaryFingerprint"], observations["expectedPrimary"])
        self.assertEqual([proof["digestAlgorithm"], proof["signatureClass"], proof["trust"]], ["10", "00", "TRUST_FULLY"])
        for bad in (b"EXPKEYSIG", b"EXPSIG", b"REVKEYSIG", b"BADSIG", b"ERRSIG"):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "^untrusted signature status$"):
                self.verify(fixed, status + b"[GNUPG:] " + bad + b"\n", observations)
        with self.assertRaisesRegex(ValueError, "vendor-trusted"):
            self.verify(fixed, status.replace(b"TRUST_FULLY", b"TRUST_NEVER"), observations)
        with self.assertRaisesRegex(ValueError, "full signer"):
            self.verify(fixed, status.replace(b" 10 00 ", b" 2 00 "), observations)
        with self.assertRaisesRegex(ValueError, "full signer"):
            self.verify(fixed, status, observations, revoked_signer=True)
        keys = self.fixture("gpg-vendor-keys.projection")
        key_id = observations["expectedSigner"][-16:].encode()
        used_row = next(row for row in keys.splitlines() if row.startswith(b"pub:") and row.split(b":")[4] == key_id)
        fields = used_row.split(b":")
        fields[6] = b"1796362300"
        with self.assertRaisesRegex(ValueError, "used key expiry"):
            self.verify(fixed, status, observations, listing=keys.replace(used_row, b":".join(fields)))

    @unittest.skipUnless(os.name == "posix", "real owned nofollow POSIX links and descriptors")
    def test_real_owned_xkb_link_requires_exact_root_protected_target(self):
        data = json.loads(self.fixture("observations.json"))
        before, fixed = "xkb.before.source", "xkb.fixed.source"
        owners = data["owners"]
        options = {"installedPackages": {"xorg-xkbcomp": owners["xkbcomp"].split()[-1],
                                         "xkeyboard-config": owners["xkb"].split()[-1]}}
        with TemporaryDirectory(prefix="test-owned-xkb-") as owned:
            fs = OwnedXkbTree(Path(owned), data["files"])
            def load(name, wrong_owner=False):
                def query(leaf, leaf_path, pacman, label, argv):
                    self.assertEqual(argv[:3], ["--query", "--owns", "--"])
                    role = label.removesuffix("-owner")
                    self.assertEqual(owners[role].split()[0], argv[-1])
                    return "wrong package owner\n" if wrong_owner and role == "xkb" else owners[role]
                return self.namespace(name, os=fs, stat=stat, posixpath=posixpath, Path=fs.path_class(),
                                      query=query,
                                      leaf=None, leaf_path=None, pacman=None, CONFIG=options, result={})
            if red_gate.red_required(self, FIXTURE / before, FIXTURE / fixed, FIXTURE / "observations.json", PROVENANCE):
                with self.assertRaisesRegex(ValueError, "stock XKB dependency identity"):
                    load(before)
            guards = load(fixed)
            alias = guards["XKB_LOGICAL"]
            target = guards["XKB_PHYSICAL"]
            def open_expected(stack):
                rows = {path: guards["generation"](fs.lstat(path)) for path in fs.files}
                return guards["hold_xkb_inputs"](stack, {"generations": rows, "aliasTarget": target})
            with ExitStack() as stack:
                held, admitted = open_expected(stack)
                self.assertEqual(admitted["xkb"]["resolved"], target)
                self.assertEqual(set(fs.opened), set(held.values()))
                actual_link = fs.path(alias)
                original_pins = {"generations": {path: guards["generation"](fs.lstat(path))
                                                  for path in fs.files}, "aliasTarget": target}
                old_alias = actual_link.with_name("previous-fixture-link")
                actual_link.rename(old_alias)
                actual_link.symlink_to(target)
                with self.assertRaisesRegex(ValueError, "held protected stock XKB path changed"):
                    guards["check_xkb_inputs"](held, original_pins)
            self.assertFalse(fs.opened)
            with self.assertRaisesRegex(ValueError, "stock XKB dependency ownership"):
                load(fixed, wrong_owner=True)
            actual_link = fs.path(alias)
            actual_link.unlink()
            actual_link.symlink_to("/tmp/outside-owned-fixture")
            with ExitStack() as stack, self.assertRaisesRegex(ValueError, "exact stock XKB symlink changed"):
                open_expected(stack)
            self.assertFalse(fs.opened)
            actual_link.unlink()
            actual_link.symlink_to(target)
            fs.path("/usr/share").chmod(0o777)
            with ExitStack() as stack, self.assertRaisesRegex(ValueError, "held protected stock XKB path changed"):
                open_expected(stack)
            self.assertFalse(fs.opened)
