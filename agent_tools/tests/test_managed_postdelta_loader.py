"""Keep a closed preflight loader from authorizing post-delta adapter source."""
import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


FIXTURES = Path(__file__).parent / "fixtures/managed_postdelta_loader"
PROVENANCE_SHA256 = "8c59b58db1a48c08d1f41013ef6023f6ac2976d685285a15ea7146094e7890d1"
BEFORE_CALL = "validate_local_build_environment.before.source"
CURRENT_CALL = "validate_local_build_environment.fixed.source"

OWNED_DRIVER = """\
import hashlib
import json
import os
from pathlib import Path
import sys
import traceback

root = Path(sys.argv[1]).resolve()
condition = sys.argv[2]
base = root / "agent_tools"
loader_path = base / "source_module_loader.py"
env_path = base / "local_build_environment.py"
sys.path.insert(0, str(root))
from agent_tools import source_module_loader as cached
assert cached.__file__ == str(loader_path)

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def require(ok, why):
    if not ok:
        raise RuntimeError(why)

def save(name, body):
    with (root / name).open("x") as receipt:
        json.dump(body, receipt)

def visible_fds():
    result = set()
    for descriptor in range(128):
        try:
            os.fstat(descriptor)
        except OSError:
            continue
        result.add(descriptor)
    return result

expected_environment = {
    "JAVA_HOME": "/usr/lib/jvm/java-17-openjdk",
    "ANDROID_HOME": "/opt/vc-android-sdk",
    "ANDROID_SDK_ROOT": "/opt/vc-android-sdk",
    "ANDROID_USER_HOME": "/var/cache/vc-android-user",
    "GRADLE_USER_HOME": "/var/cache/vc-gradle-user",
}
os.environ.update(expected_environment)
before_sha = cached._LOADED_SHA
after_sha = digest((root / "after-loader").read_bytes())
baseline_fds = visible_fds()
closings = []
captures = {}
delta_done = False
def profile(frame, event, arg):
    filename = frame.f_code.co_filename
    name = frame.f_code.co_name
    instance = frame.f_locals.get("self")
    if filename == str(loader_path) and name == "close" and type(instance).__name__ == "SourceSession":
        if event == "call":
            held = instance.held
            captures[id(instance)] = tuple(held.fds) if held else ()
        elif event == "return":
            descriptors = captures.pop(id(instance))
            closings.append({"isolated": type(instance).__module__ == "_managed_post_delta_source_loader",
                             "ownedDescriptors": len(descriptors),
                             "closed": instance.closed and not (set(descriptors) & visible_fds()),
                             "sourceAliasesAbsent": not any(k == instance.prefix or k.startswith(instance.prefix + ".")
                                                          for k in sys.modules)})
    if (condition == "late-same-byte-replacement" and delta_done and event == "return"
            and name == "apply" and filename == str(env_path)):
        new_named_source = root / "same-bytes-new-inode"
        new_named_source.write_bytes(loader_path.read_bytes())
        os.replace(new_named_source, loader_path)
    if event == "return" and name == "validate_local_build_environment" and "fresh" in frame.f_locals:
        fresh = frame.f_locals["fresh"]
        captures["fresh"] = {"loadedSha256": fresh._LOADED_SHA,
                             "privateContextDistinct": fresh._ACTIVE is not cached._ACTIVE,
                             "privateContextClosed": fresh._ACTIVE.get() is None,
                             "normalModuleCacheUntouched": sys.modules["agent_tools.source_module_loader"] is cached,
                             "isolatedNameNotPublished": fresh.__name__ not in sys.modules}

sys.setprofile(profile)
try:
    with cached.request_scope(base):
        original = cached.adapter(base, "local_build_environment")
        assert original.apply(root, dict(os.environ)) == dict(os.environ)
    assert cached._ACTIVE.get() is None and original._session.closed
    assert visible_fds() == baseline_fds
    os.replace(root / "after-loader", loader_path)
    delta_done = True
    assert digest(loader_path.read_bytes()) == after_sha and cached._LOADED_SHA == before_sha
    pin = before_sha if condition == "wrong-loader-sha" else after_sha
    custodian = base / "native_review_source_closure.py"
    custody_sha = before_sha if condition == "wrong-custody-sha" else digest(custodian.read_bytes())
    metadata = {"paths": {"agent_tools/source_module_loader.py": pin},
                "buildEnvironmentSourceSha256": digest(env_path.read_bytes()),
                "postDeltaCustodySourceSha256": custody_sha}
    namespace = {"sys": sys, "os": os, "ROOT": root, "FINAL": metadata, "sha": digest,
                 "require": require, "save": save}
    call = root / "call.source"
    exec(compile(call.read_bytes(), str(call), "exec"), namespace)
    error = None
    try:
        if condition == "old-scope-active":
            with cached.request_scope(base):
                namespace["validate_local_build_environment"]()
        else:
            namespace["validate_local_build_environment"]()
    except (RuntimeError, ValueError) as failure:
        error = str(failure)
        traceback.print_exc()
finally:
    sys.setprofile(None)
    assert visible_fds() == baseline_fds
    assert cached._ACTIVE.get() is None and cached._LOADED_SHA == before_sha

print(json.dumps({"error": error, "oldSha256": before_sha, "namedSha256": digest(loader_path.read_bytes()),
                  "closed": closings, "fresh": captures.get("fresh"), "fdBaselineRestored": True}))
raise SystemExit(int(error is not None))
"""


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def fixture(name):
    index = (FIXTURES / "provenance.json").read_bytes()
    if digest(index) != PROVENANCE_SHA256:
        raise ValueError("postdelta_loader_provenance_digest")
    path = FIXTURES / name
    raw = path.read_bytes()
    pin = json.loads(index)["files"][name]
    if path.is_symlink() or len(raw) != pin["bytes"] or digest(raw) != pin["sha256"]:
        raise ValueError("postdelta_loader_fixture_digest")
    return raw


@unittest.skipUnless(os.name == "posix", "POSIX held managed source loader")
class ManagedPostDeltaLoaderTests(unittest.TestCase):
    def run_generation(self, source_name, condition="normal"):
        stock = json.loads(fixture("original-and-changed-stock-source.json"))
        with tempfile.TemporaryDirectory(prefix="managed-postdelta-") as folder:
            root = Path(folder).resolve()
            tools = root / "agent_tools"
            tools.mkdir()
            config = root / ".codex"
            config.mkdir(mode=0o700)
            config = config / "build-env.local.json"
            config.write_text("{}", encoding="utf-8")
            config.chmod(0o600)
            original_loader = "after-source_module_loader.py" if condition == "already-current" else "before-source_module_loader.py"
            for archive, destination in (
                (original_loader, tools / "source_module_loader.py"),
                ("after-source_module_loader.py", root / "after-loader"),
                ("unchanged-native_review_source_closure.py", tools / "native_review_source_closure.py"),
                ("unchanged-local_build_environment.py", tools / "local_build_environment.py"),
            ):
                pin = stock[archive]
                raw = gzip.decompress(base64.b64decode(pin["gzipBase64"], validate=True))
                self.assertEqual((pin["bytes"], pin["sha256"]), (len(raw), digest(raw)))
                destination.write_bytes(raw)
            (root / "call.source").write_bytes(fixture(source_name))
            driver = root / "owned_driver.py"
            driver.write_text(OWNED_DRIVER, encoding="utf-8")
            result = subprocess.run([sys.executable, "-I", "-B", str(driver), str(root), condition],
                                    cwd=root, capture_output=True, timeout=20, check=False)
            self.assertTrue(result.stdout, result.stderr.decode())
            report = json.loads(result.stdout)
            self.assertEqual(stock[original_loader]["sha256"], report["oldSha256"])
            self.assertEqual(stock["after-source_module_loader.py"]["sha256"], report["namedSha256"])
            self.assertTrue(report["fdBaselineRestored"])
            self.assertTrue(report["closed"])
            self.assertTrue(any(row["ownedDescriptors"] > 0 for row in report["closed"]))
            self.assertTrue(all(row["closed"] and row["sourceAliasesAbsent"]
                                for row in report["closed"]))
            receipt_path = root / "effective-managed-build-environment.private.json"
            receipt = json.loads(receipt_path.read_bytes()) if receipt_path.is_file() else None
        return result, report, receipt

    def test_same_process_original_cached_loader_refuses_actual_postdelta_bytes(self):
        result, report, receipt = self.run_generation(BEFORE_CALL)
        self.assertEqual(1, result.returncode)
        self.assertEqual("Artifact bytes/generation drift", report["error"])
        self.assertIn(b"ValueError: Artifact bytes/generation drift", result.stderr)
        self.assertIsNone(receipt)

    def test_fresh_held_postdelta_loader_authorizes_original_build_environment_call(self):
        result, report, receipt = self.run_generation(CURRENT_CALL)
        self.assertEqual(0, result.returncode, result.stderr.decode())
        self.assertEqual(b"", result.stderr)
        self.assertTrue(receipt["overridePresent"])
        self.assertEqual("/opt/vc-android-sdk", receipt["effective"]["ANDROID_HOME"])
        self.assertTrue(any(row["isolated"] for row in report["closed"]))
        self.assertEqual(report["namedSha256"], report["fresh"]["loadedSha256"])
        self.assertTrue(all(report["fresh"][key] for key in (
            "privateContextDistinct", "privateContextClosed", "normalModuleCacheUntouched", "isolatedNameNotPublished",
        )))

    def test_wrong_pins_and_unclosed_old_scope_refuse(self):
        for condition, reason in (
            ("wrong-loader-sha", "expected_source_bytes_changed"),
            ("wrong-custody-sha", "expected_source_bytes_changed"),
            ("old-scope-active", "managed_preflight_source_scope_still_active"),
        ):
            with self.subTest(condition=condition):
                result, report, receipt = self.run_generation(CURRENT_CALL, condition)
                self.assertEqual(1, result.returncode)
                self.assertEqual(reason, report["error"])
                self.assertIsNone(receipt)

    def test_forward_base_already_using_current_loader_still_has_a_distinct_request(self):
        result, report, receipt = self.run_generation(CURRENT_CALL, "already-current")
        self.assertEqual(0, result.returncode, result.stderr.decode())
        self.assertEqual(report["oldSha256"], report["namedSha256"])
        self.assertTrue(report["fresh"]["privateContextDistinct"])
        self.assertTrue(report["fresh"]["privateContextClosed"])
        self.assertTrue(receipt["overridePresent"])

    def test_same_byte_loader_replacement_during_actual_adapter_call_refuses(self):
        result, report, receipt = self.run_generation(CURRENT_CALL, "late-same-byte-replacement")
        self.assertEqual(1, result.returncode)
        self.assertEqual("Final file FD/name generation drift", report["error"])
        self.assertTrue(any(row["isolated"] for row in report["closed"]))
        self.assertIsNone(receipt)
