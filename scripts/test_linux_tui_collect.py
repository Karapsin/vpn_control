"""Synthetic files only. No account, guest command, launcher, installer, or network access."""
import gzip
import io
import json
import os
import sys
import tarfile
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

if sys.platform != "linux":
    reason = "The Linux collector requires POSIX file descriptors and Linux ownership checks"
    if __name__ == "__main__":
        print("SKIP", reason)
        sys.exit(0)
    raise unittest.SkipTest(reason)

if __package__:
    from .integration import linux_tui_collect as c, linux_tui_receipts as receipts
else:
    from integration import linux_tui_collect as c, linux_tui_receipts as receipts

BOOT, TOKEN, CORRELATION = (str(uuid.UUID(int=i, version=4)) for i in (1, 2, 3))
SCRIPT = c.digest(Path(c.__file__).read_bytes())
SOURCE = "1" * 40
UPDATE = dict(correlationId=CORRELATION, sourceFingerprint="3" * 64, targetSha256="4" * 64)
RUNTIME = b"synthetic executable"
INPUTS = {f"/opt/test/input-{k}": c.digest(bytes([k])) for k in range(9)}
PASS = "pass-ab_cd012"
INSTALL = "case-install-pty/pty-keyboard-install"
EVENTS = INSTALL + "/events.jsonl"


def manifest(family):
    return {"targetSha": SOURCE, "family": family}


def plan(kind="update-keyboard", family="deb", token=TOKEN):
    profile = c._profile(family, kind)
    pin = c.digest(c.canonical(INPUTS))
    options = {}
    if profile == "package":
        pin = c.digest((json.dumps(manifest(family), sort_keys=True, indent=2) + "\n").encode())
        names = receipts.receipt_names(dict(family=family, mode=kind, passName=PASS))
        options.update(pass_name=PASS)
    elif profile == "live":
        names, _ = c._live(kind)
        if kind == "live":
            options.update(runtime_bytes=len(RUNTIME), runtime_sha256=c.digest(RUNTIME))
    else:
        names, _ = c._update(kind.split("-")[1])
        options.update(update=UPDATE)
    raw = c.issue_plan(family=family, kind=kind, source_sha=SOURCE, manifest_sha256=pin, names=names,
                       boot=BOOT, token=token, **options)
    return c._validate(raw, c.digest(raw), token, BOOT, SCRIPT)


def journal(name):
    rows = []
    if not name.startswith("tui/"):
        case = name.split("/")[0].split("-")[1]
        rows.append(dict(event="guest", boot=BOOT, case=case))
        if case in ("install", "update"):
            rows.append(dict(event="update-fixture", source=UPDATE["sourceFingerprint"],
                             correlation=CORRELATION, digest=UPDATE["targetSha256"]))
        if case == "install":
            rows += [dict(event="install-binding"),
                     dict(event="native-authorized-input", identitySelected=False, time=23),
                     dict(event="protected", phase="SUCCEEDED", code="OK", job="example"),
                     dict(event="replacement", job="example")]
    rows.append(dict(event="passed"))
    return b"".join(c.canonical(row) + b"\n" for row in rows)


def fixture(name, p):
    if name.endswith("/events.jsonl"):
        return journal(name)
    if name.endswith("/inputs.json"):
        return json.dumps(INPUTS, indent=2).encode()
    if name.endswith(".lock"):
        return b"37"
    if name.endswith("/workspace.json"):
        return c.canonical(dict(resume_connection_on_launch=False, locations=[],
                                persisted_state=dict(is_vpn_running=False, profile_url="")))
    identity = dict(boot=BOOT, evidence="/home/vpnfixture/tui", manifestSha256=p["manifestSha256"])
    if name == "tui/intent.json":
        return c.canonical(dict(identity, input=manifest(p["family"]), mode=p["kind"]))
    if name == "tui/installed.json":
        return c.canonical(dict(identity, mode=p["kind"]))
    if name == f"tui/{PASS}/result.json":
        return c.canonical(dict(identity, method="all", tier="full", results=dict(pty="passed", xterm="passed")))
    if name.endswith(".exit"):
        return c.canonical(dict(rc=0))
    return b"small private test data\n"


class Collector(unittest.TestCase):
    def setUp(self):
        old = os.umask(0o077)
        self.addCleanup(os.umask, old)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.fd = os.open(self.home, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.fd)

    def stage(self, p):
        for name in p["names"]:
            if name != "verified-runtime-copies.json":
                path = self.home / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(fixture(name, p))
        for name in (p["runtime"] or {}).get("paths", []):
            path = self.home / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(RUNTIME)
            path.chmod(0o700)

    def run_case(self, p, action="seal", sha=None, check=lambda: None):
        return c._session(self.fd, p, action, sha, check)

    def roundtrip(self, p):
        self.stage(p)
        sealed = self.run_case(p)
        self.assertLess(len(sealed), 1024)
        summary = json.loads(sealed)
        self.assertEqual(c.digest(c.canonical(p)), summary["planSha256"])
        with mock.patch.object(c, "_pack", side_effect=AssertionError("Repeated source access")):
            self.assertEqual(sealed, self.run_case(p, "status"))
            self.assertEqual(sealed, self.run_case(p))
            data = self.run_case(p, "collect", summary["archiveSha256"])
            self.assertEqual(data, self.run_case(p, "collect", summary["archiveSha256"]))
        self.assertEqual(len(data), summary["bytes"])
        self.assertEqual(c.digest(data), summary["archiveSha256"])
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            self.assertEqual(archive.getnames(), p["names"])
            self.assertEqual(summary["members"], len(archive.getnames()))
            self.assertEqual(summary["rawBytes"], sum(item.size for item in archive))
            for item in archive:
                self.assertTrue(item.isreg() and not item.pax_headers and item.mode == 0o600)
                raw = archive.extractfile(item).read()
                if item.name == "verified-runtime-copies.json":
                    record = json.loads(raw)
                    self.assertEqual(record["boot"], BOOT)
                    self.assertEqual(record["count"], 21 if p["kind"] == "live" else 0)
                    self.assertEqual(record["count"], len(record["files"]))
                    for copy in record["files"]:
                        self.assertEqual(copy["mode"], 0o100700)
                        self.assertEqual(copy["sha256"], c.digest(RUNTIME))
                        self.assertNotIn(copy["path"], p["names"])
                else:
                    self.assertEqual(raw, fixture(item.name, p))
        return data

    def test_exact_finite_inventory_counts(self):
        for family, expected in (("deb", (466, 519)), ("rpm", (450, 487)), ("arch", (442, 471))):
            for kind, count in zip(("fresh", "upgrade"), expected):
                p = plan(kind, family)
                self.assertEqual(len(p["names"]), count)
                self.assertNotIn("tui/target/install.out", p["names"])
                self.assertFalse(any(x.endswith("workspace.json") for x in p["names"]))
        self.assertEqual(len(plan("autostart")["names"]), 51)
        self.assertEqual(len(plan("live")["names"]), 283)
        for method in ("keyboard", "mixed", "mouse"):
            names = plan("update-" + method)["names"]
            self.assertEqual(len(names), 40)
            self.assertFalse(any(x.startswith("case-install-") and x.endswith(".ansi") for x in names))

    def test_current_package_shape(self):
        self.roundtrip(plan("fresh"))

    def test_unicode_live_names_and_hash_only_copies(self):
        self.roundtrip(plan("autostart"))
        self.roundtrip(plan("live", token=str(uuid.UUID(int=4, version=4))))

    def test_package_plan_rejects_missing_case_and_unlisted_files(self):
        names = plan("fresh")["names"]
        event = f"tui/{PASS}/pty/pty-mixed-operations/events.jsonl"
        self.assertIn(event, names)
        for path in ("tui/target/install.out", "tui/private.key", event, "../other"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                c.issue_plan(family="deb", kind="fresh", boot=BOOT, token=TOKEN, pass_name=PASS,
                             source_sha=SOURCE, manifest_sha256=SCRIPT, names=[*names, path])
        with self.assertRaises(ValueError):
            c.issue_plan(family="deb", kind="fresh", boot=BOOT, token=TOKEN, pass_name=PASS,
                         source_sha=SOURCE, manifest_sha256=SCRIPT, names=set(names) - {event})

    def test_installer_transcript_and_unrelated_paths_are_never_transferred(self):
        p = plan()
        excluded = self.home / INSTALL / "tty-1/output.ansi"
        excluded.parent.mkdir(parents=True)
        excluded.write_bytes(b"excluded test sentinel")
        (self.home / "unrelated").mkdir()
        (self.home / "unrelated/private").write_text("excluded test sentinel")
        data = self.roundtrip(p)
        self.assertNotIn(b"excluded test sentinel", gzip.decompress(data))
        with self.assertRaises(ValueError):
            self.run_case(p, "collect", "f" * 64)

    def test_digest_alone_cannot_broaden_the_projection(self):
        p = plan()
        names = p["names"]
        for edits in (
            dict(names=names + ["/tmp/out"]), dict(names=names + ["case-install-pty/../workspace.json"]),
            dict(names=names + [INSTALL + "/tty-1/output.ansi"]), dict(names=names + [EVENTS]),
            dict(names=names[:-1]), dict(profile="live"), dict(kind="unexpected"), dict(command="ignored"),
            dict(update=UPDATE | {"correlationId": "not-an-id"}), dict(token=BOOT), dict(boot=TOKEN),
            dict(collectorSha256="0" * 64), dict(passName="../outside"),
        ):
            raw = c.canonical(p | edits)
            with self.subTest(fields=tuple(edits)), self.assertRaises(ValueError):
                c._validate(raw, c.digest(raw), TOKEN, BOOT, SCRIPT)
        raw = c.canonical(p)
        with self.assertRaises(ValueError):
            c._validate(raw, "0" * 64, TOKEN, BOOT, SCRIPT)
        raw += b"\n"
        with self.assertRaises(ValueError):
            c._validate(raw, c.digest(raw), TOKEN, BOOT, SCRIPT)
        p = plan("live")
        p["runtime"]["paths"][0] = "traffic/traffic.key"
        raw = c.canonical(p)
        with self.assertRaises(ValueError):
            c._validate(raw, c.digest(raw), TOKEN, BOOT, SCRIPT)

    def test_unrestored_credentials_or_failure_hold_the_original_token(self):
        p = plan()
        self.stage(p)
        marker = self.home / INSTALL / "private-fixture-auth"
        marker.mkdir()
        with self.assertRaises(ValueError):
            self.run_case(p)
        marker.rmdir()
        for action in ("seal", "status", "collect"):
            with self.subTest(action=action), self.assertRaises(FileNotFoundError):
                self.run_case(p, action, "0" * 64)
        marker.symlink_to("missing")
        with self.assertRaises(ValueError):
            c._pack(self.fd, p)
        marker.unlink()
        (self.home / INSTALL / "failure.txt").touch()
        with self.assertRaises(ValueError):
            c._pack(self.fd, p)

    def test_refuse_wrong_modes_links_nonregular_and_oversized_sources(self):
        p = plan()
        self.stage(p)
        source = self.home / EVENTS
        for mode in (0o644, 0o400, 0o700):
            source.chmod(mode)
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                c._pack(self.fd, p)
        source.chmod(0o600)
        other = self.home / "other"
        os.link(source, other)
        with self.assertRaises(ValueError):
            c._pack(self.fd, p)
        source.unlink()
        source.symlink_to(other)
        with self.assertRaises(ValueError):
            c._pack(self.fd, p)
        source.unlink()
        os.mkfifo(source)
        with self.assertRaises(ValueError):
            c._pack(self.fd, p)
        source.unlink()
        with source.open("wb") as stream:
            stream.truncate(65537)
        with self.assertRaises(ValueError):
            c._pack(self.fd, p)
        source.write_bytes(other.read_bytes())
        real = self.home / "renamed"
        source.parent.rename(real)
        source.parent.symlink_to(real, target_is_directory=True)
        with self.assertRaises(ValueError):
            c._pack(self.fd, p)

    def test_guest_and_package_identifiers_are_checked_before_sealing(self):
        p = plan("upgrade", "rpm")
        self.stage(p)
        for key, wrong in (("tui/intent.json", {"mode": "fresh"}),
                           ("tui/installed.json", {"manifestSha256": "0" * 64}),
                           ("tui/base/install.exit", {"rc": 1}),
                           (f"tui/{PASS}/result.json", {"boot": TOKEN})):
            path = self.home / key
            original = path.read_bytes()
            path.write_bytes(c.canonical(json.loads(original) | wrong))
            with self.subTest(name=key), self.assertRaises(ValueError):
                c._pack(self.fd, p)
            path.write_bytes(original)
        with self.assertRaises(ValueError):
            c._pack(self.fd, p | {"sourceSha": "2" * 40})

    def test_unrelated_update_and_raw_payloads_are_rejected(self):
        p = plan()
        self.stage(p)
        original = journal(EVENTS)
        for bad in (original.replace(BOOT.encode(), TOKEN.encode()),
                    original.replace(CORRELATION.encode(), TOKEN.encode()),
                    original.replace(b"SUCCEEDED", b"FAILED"),
                    original.replace(b"passed", b"failed"),
                    original.replace(b"false", b'"untrusted"'),
                    b"-----BEGIN OPENSSH PRIVATE KEY-----"):
            (self.home / EVENTS).write_bytes(bad)
            with self.assertRaises(ValueError):
                c._pack(self.fd, p)
        (self.home / EVENTS).write_bytes(original)
        with self.assertRaises(ValueError):
            c._pack(self.fd, p | {"manifestSha256": "9" * 64})
        with mock.patch.dict(c._LIMITS, {"package-update": (1024, 100)}), self.assertRaises(ValueError):
            c._pack(self.fd, p)

    def test_binary_mode_digest_and_size_are_mandatory(self):
        p = plan("live")
        self.stage(p)
        path = self.home / p["runtime"]["paths"][0]
        path.chmod(0o600)
        with self.assertRaises(ValueError):
            c._pack(self.fd, p)
        path.chmod(0o700)
        for data in (b"other", b"x" * len(RUNTIME)):
            path.write_bytes(data)
            with self.assertRaises(ValueError):
                c._pack(self.fd, p)

    def test_source_replaced_while_packing_or_after_seal(self):
        p = plan()
        self.stage(p)
        real_read = c._read

        def replace_entry():
            source = self.home / EVENTS
            changed = self.home / "new"
            changed.write_bytes(source.read_bytes())
            changed.replace(source)

        def swap(root, path, *args, **kwargs):
            result = real_read(root, path, *args, **kwargs)
            if path == EVENTS:
                replace_entry()
            return result

        with mock.patch.object(c, "_read", side_effect=swap), self.assertRaises(ValueError):
            c._pack(self.fd, p)
        summary = json.loads(self.run_case(p))
        replace_entry()
        with self.assertRaises(ValueError):
            self.run_case(p, "collect", summary["archiveSha256"])

    def test_no_partial_output_after_guest_identity_drift(self):
        p = plan()
        self.stage(p)
        guard = mock.Mock(side_effect=(None, ValueError("identity changed")))
        with self.assertRaisesRegex(ValueError, "identity changed"):
            self.run_case(p, check=guard)
        self.assertEqual(list((self.home / (".tui-collect-" + TOKEN)).iterdir()), [])

    def test_tampering_with_archive_and_rewriting_its_index_cannot_release_an_unlisted_file(self):
        p = plan()
        self.stage(p)
        summary = json.loads(self.run_case(p))
        root = self.home / (".tui-collect-" + TOKEN)
        payload = io.BytesIO()
        with gzip.GzipFile(fileobj=payload, mode="wb", mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w:", format=tarfile.USTAR_FORMAT) as stream:
                stream.addfile(tarfile.TarInfo("unexpected"))
        path = root / "private.tar.gz"
        data = payload.getvalue()
        path.write_bytes(data)
        with self.assertRaises(ValueError):
            self.run_case(p, "status")
        summary.update(archiveSha256=c.digest(data), bytes=len(data), archiveStamp=c._stamp(path.lstat()))
        (root / "seal.json").write_bytes(c.canonical(summary))
        with self.assertRaises(ValueError):
            self.run_case(p, "collect", c.digest(data))

    def test_no_guest_or_path_selection_from_arbitrary_arguments(self):
        args = ["seal", "--boot", BOOT, "--token", TOKEN, "--plan-sha256", SCRIPT]
        signed = args + ["--confirm-owned-disposable-guest"]
        denied = AssertionError("Unexpected guest")
        with mock.patch.dict(os.environ), mock.patch.object(c, "_guest", side_effect=denied):
            for argv in (args, signed + ["--home", "/tmp"], signed + ["--guest", "not-a-path"],
                         ["collect", *signed[1:]], ["run", *signed[1:]], signed + ["--token", TOKEN]):
                with self.assertRaises(ValueError):
                    c._run(argv)


if __name__ == "__main__":
    unittest.main()
