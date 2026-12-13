#!/usr/bin/env python3
"""Regression coverage for Android native-tool resolution without mutating an SDK."""
import ast
import json
import os
import pathlib
import re
import stat
import subprocess
import tempfile
import unittest
import warnings
import zipfile
from collections import deque
from hashlib import sha256
from io import BytesIO
from textwrap import dedent

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "prepare_android_native_tools.sh"


@unittest.skipUnless(os.name == "posix", "requires POSIX shell execution")
class PrepareAndroidNativeToolsTest(unittest.TestCase):
    def run_script(self, environment, script=SCRIPT):
        return subprocess.run(
            ["/bin/bash", str(script)], cwd=ROOT, text=True, capture_output=True,
            env=environment,
        )

    def configured_sdk(self, variable):
        temporary = tempfile.TemporaryDirectory(prefix="android sdk path ")
        sdk = pathlib.Path(temporary.name) / "SDK with spaces"
        tool = sdk / "cmdline-tools" / "latest" / "bin" / "sdkmanager"
        tool.parent.mkdir(parents=True)
        output = pathlib.Path(temporary.name) / "arguments.txt"
        tool.write_text("#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$SDKMANAGER_LOG\"\n")
        tool.chmod(0o755)
        return temporary, output, {
            variable: str(sdk),
            "PATH": "/usr/bin:/bin",  # deliberately excludes sdkmanager
            "SDKMANAGER_LOG": str(output),
        }

    def test_former_raw_sdkmanager_ignores_configured_sdk_when_path_lacks_tool(self):
        temporary, _, environment = self.configured_sdk("ANDROID_HOME")
        with temporary:
            legacy = pathlib.Path(temporary.name) / "former-body.sh"
            legacy.write_text('#!/bin/sh\nsdkmanager "ndk;28.2.13676358" "cmake;3.22.1"\n')
            legacy.chmod(0o755)
            result = self.run_script(environment, legacy)
            self.assertNotEqual(0, result.returncode)
            self.assertIn("sdkmanager", result.stderr)

    def test_android_home_sdkmanager_with_spaces_is_used_when_path_lacks_sdkmanager(self):
        temporary, output, environment = self.configured_sdk("ANDROID_HOME")
        with temporary:
            result = self.run_script(environment)
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertEqual(["ndk;28.2.13676358", "cmake;3.22.1"], output.read_text().splitlines())

    def test_android_sdk_root_sdkmanager_with_spaces_is_used_when_path_lacks_sdkmanager(self):
        temporary, output, environment = self.configured_sdk("ANDROID_SDK_ROOT")
        with temporary:
            result = self.run_script(environment)
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertEqual(["ndk;28.2.13676358", "cmake;3.22.1"], output.read_text().splitlines())

    def test_path_sdkmanager_is_the_fallback(self):
        with tempfile.TemporaryDirectory(prefix="android sdk path fallback ") as temporary:
            directory = pathlib.Path(temporary)
            tool = directory / "sdkmanager"
            output = directory / "arguments.txt"
            tool.write_text("#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$SDKMANAGER_LOG\"\n")
            tool.chmod(0o755)
            environment = {"PATH": f"{directory}:/usr/bin:/bin", "SDKMANAGER_LOG": str(output)}
            result = self.run_script(environment)
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertEqual(["ndk;28.2.13676358", "cmake;3.22.1"], output.read_text().splitlines())

    def test_missing_sdkmanager_has_actionable_error(self):
        with tempfile.TemporaryDirectory(prefix="android sdk missing ") as temporary:
            environment = {"ANDROID_SDK_ROOT": temporary, "PATH": "/usr/bin:/bin"}
            result = self.run_script(environment)
            self.assertNotEqual(0, result.returncode)
            self.assertIn("sdkmanager", result.stderr)
            self.assertIn("ANDROID_SDK_ROOT", result.stderr)


class AndroidSdkHarnessRegression(unittest.TestCase):
    def setUp(self):
        self.fixtures = ROOT / "scripts/tests/fixtures/android_sdk_harness"
        raw = (self.fixtures / "provenance.json").read_bytes()
        self.assertEqual('fa825e68ce3dff98b3d2d99e626bbd1ff3c7647ed2acca2194e9ed1b06a451fb', sha256(raw).hexdigest())
        provenance = json.loads(raw)
        self.pins = provenance["files"]
        self.observed = json.loads(self.fixture("observations.json"))

    def fixture(self, name):
        body = (self.fixtures / name).read_bytes()
        pin = self.pins[name]
        self.assertEqual((len(body), sha256(body).hexdigest()), (pin["bytes"], pin["sha256"]))
        return body

    def execute(self, name, **values):
        def require(condition, reason):
            if not condition:
                raise RuntimeError(reason)

        namespace = {"require": require, **values}
        exec(compile(dedent(self.fixture(name).decode()), name, "exec"), namespace)
        return namespace

    def archive_inventory(self, variant, package, entries):
        name = f"archive.{variant}.source"
        parsed = ast.parse(self.fixture(name))
        unpack = parsed.body.pop()
        self.assertEqual(unpack.name, "unpack")
        outer, = [statement for statement in unpack.body if isinstance(statement, ast.With)]
        archive, = [node for node in outer.body if isinstance(node, ast.With)]
        # Feed an actual ZIP to the saved inventory span. The fixture omits the writer.
        setup = unpack.body[:unpack.body.index(outer)]
        parser = ast.Module(body=parsed.body + setup + archive.body, type_ignores=[])
        store = BytesIO()
        with zipfile.ZipFile(store, "w") as document:
            for path, mode, body in entries:
                item = zipfile.ZipInfo(path)
                item.create_system = self.observed["flatCmakeMember"]["creatorPlatform"]
                item.external_attr = mode << 16
                item.compress_type = zipfile.ZIP_DEFLATED
                with warnings.catch_warnings():
                    warnings.filterwarnings("ignore", message="Duplicate name:")
                    document.writestr(item, body)
        data = store.getvalue()
        with zipfile.ZipFile(BytesIO(data)) as document:
            namespace = {"deque": deque, "stat": stat, "zipfile": zipfile, "document": document,
                         "spec": (package, "fixture", "", len(data), sha256(data).hexdigest()),
                         "checksum": sha256(data)}
            exec(compile(parser, name, "exec"), namespace)
        return namespace["inventory"]

    def test_publisher_flat_cmake_archive_and_wrapped_ndk_links(self):
        member = self.observed["flatCmakeMember"]
        properties = b"Pkg.Revision = 3.22.1\n"
        properties = properties.ljust(member["bytes"], b" ")
        source_properties = (member["member"], int(member["actualModeOctal"], 8), properties)
        cmake = [("bin/cmake", 0o100755, b"fixture only"), source_properties]
        with self.assertRaisesRegex(RuntimeError, "^archive_member_type$"):
            self.archive_inventory("before", "cmake", cmake)
        fixed = self.archive_inventory("fixed", "cmake", cmake)
        self.assertEqual(fixed["prefix"], "")
        self.assertEqual([item["path"] for item in fixed["members"]], ["bin/cmake", "source.properties"])
        ndk = self.archive_inventory("fixed", "ndk", [
            ("android-ndk-r28c/", 0o040755, b""),
            ("android-ndk-r28c/source.properties", 0o100644, b"Pkg.Revision = 28.2.13676358\n"),
            ("android-ndk-r28c/bin/clang", 0o100755, b"fixture only"),
            ("android-ndk-r28c/bin/clang++", 0o120777, b"clang"),
        ])
        self.assertEqual(ndk["prefix"], "android-ndk-r28c")
        compiler_link, = [item for item in ndk["members"] if item["kind"] == "link"]
        self.assertEqual(compiler_link["resolved"], "bin/clang")
        for entry, reason in (
            (("../outside", 0o100644, b""), "archive_invalid_component"),
            (("/outside", 0o100644, b""), "archive_invalid_name"),
            (("unsafe", 0o010600, b""), "archive_member_type"),
            (source_properties, "archive_duplicate_entry"),
            (("bin/tool", 0o120777, b"/outside"), "archive_invalid_name"),
            (("bin/tool", 0o120777, b"../../outside"), "archive_link_escapes_root"),
            (("bin/tool", 0o120777, b"tool"), "archive_link_cycle"),
            (("bin", 0o120777, b"source.properties"), "archive_package_shape"),
        ):
            with self.subTest(entry=entry[0]), self.assertRaisesRegex(RuntimeError, f"^{reason}$"):
                self.archive_inventory("fixed", "cmake", [*cmake, entry])

    def test_publisher_cmake_vendor_version_and_ninja(self):
        cmake = self.observed["cmakeStdout"]
        ninja = self.observed["ninjaStdout"]
        with self.assertRaisesRegex(RuntimeError, "^cmake_ninja_version_projection$"):
            self.execute("versions.before.source", cmake=cmake, ninja=ninja, re=re)
        self.execute("versions.fixed.source", cmake=cmake, ninja=ninja, re=re)
        for wrong in ("3.22.10-g37088a8", "3.22.1-g37088b8", "3.22.1"):
            with self.subTest(version=wrong), self.assertRaisesRegex(RuntimeError, "^cmake_ninja_version_projection$"):
                self.execute("versions.fixed.source", cmake=f"cmake version {wrong}\n", ninja=ninja, re=re)

    def test_exact_package_discovery_refuses_manual_staging(self):
        before = self.observed["missingMetadataDiscoveryStdout"]
        for source in ("discovery.before.source", "discovery.fixed.source"):
            with self.subTest(source=source), self.assertRaisesRegex(RuntimeError, "^stock_sdk_manager_exact_discovery_missing$"):
                self.execute(source, listed=before, result={})
        # These are the ID, revision and location fields of the actual successful stock listing.
        # The retained result did not project the description column.
        installed = self.observed["installedStockRows"]
        table = "\n".join(f"{row['id']} | {row['revision']} | | {row['location']}" for row in installed)
        namespace = self.execute("discovery.fixed.source", listed=table, result={})
        self.assertEqual(namespace["result"]["installedPackages"], installed)
        duplicate = table + "\n" + table.splitlines()[0]
        with self.assertRaisesRegex(RuntimeError, "^stock_sdk_manager_exact_discovery_missing$"):
            self.execute("discovery.fixed.source", listed=duplicate, result={})

    @unittest.skipUnless(os.name == "posix", "requires POSIX file ownership and no-follow descriptors")
    def test_classpath_pins_actual_jars_and_manifest_relative_absence(self):
        def jar(path, paths=(), marker="original bytes"):
            path.parent.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(path, "w") as out:
                manifest = "Manifest-Version: 1.0\r\n"
                if paths:
                    manifest += "Class-Path: " + " ".join(paths) + "\r\n"
                out.writestr("META-INF/MANIFEST.MF", manifest + "\r\n")
                out.writestr("fixture.txt", marker)
            path.chmod(0o600)

        with tempfile.TemporaryDirectory() as temporary:
            base = pathlib.Path(temporary).resolve()
            prefix = base / "cmdline-tools/latest"
            lib = prefix / "lib"
            launcher = prefix / "bin/sdkmanager"
            launcher.parent.mkdir(parents=True)
            launcher.write_text("fixture only\n")
            launcher.chmod(0o700)
            missing = prefix / self.observed["absentManifestRelativeJar"]
            jaxb = missing.parent / "jaxb-runtime-2.3.2.jar"
            present = lib / "actual-activation.jar"
            entry = lib / "sdkmanager-classpath.jar"
            references = [str(present.relative_to(lib)), str(jaxb.relative_to(lib))]
            jar(present)
            jar(jaxb, [missing.name])
            jar(entry, references)
            namespace = self.execute("classpath.guards.source", BASE=base, BLOCK=1024**2, BytesIO=BytesIO,
                                     os=os, Path=pathlib.Path, re=re, sha256=sha256, stat=stat, zipfile=zipfile,
                                     REG=os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            # On this isolated fixture the trusted owner is this test process, not system root.
            exec(compile(self.fixture("classpath.fixed.source"), "classpath.fixed.source", "exec"), namespace)
            namespace["SDK_TOOL_OWNER"] = os.getuid()
            fixed = namespace["pin_stock_manager"]
            protected_read = namespace["read_system_file"]
            exec(compile(self.fixture("classpath.before.source"), "classpath.before.source", "exec"), namespace)
            old = namespace["pin_stock_manager"]
            namespace["read_system_file"] = lambda path, limit: protected_read(path, limit)[0]
            with self.assertRaises(FileNotFoundError) as old_failure:
                old()
            self.assertEqual(old_failure.exception.filename, str(missing))
            namespace["read_system_file"] = protected_read
            pinned = fixed()
            self.assertEqual(pinned, fixed())
            self.assertEqual(pinned["absentLibraryReferences"], [str(missing)])
            self.assertIn(str(present), pinned["files"])
            jar(present, marker="changed bytes")
            changed = fixed()
            self.assertNotEqual(pinned["files"][str(present)], changed["files"][str(present)])
            present.chmod(0o622)
            with self.assertRaisesRegex(RuntimeError, "^stock_sdk_tool_file_shape$"):
                fixed()
            present.chmod(0o600)
            jar(missing)
            appeared = fixed()
            self.assertEqual(appeared["absentLibraryReferences"], [])
            self.assertIn(str(missing), appeared["files"])
            self.assertNotEqual(changed, appeared)
            missing.unlink()
            for unsafe, reason in (("../escape.jar", "stock_sdk_classpath_scope"),
                                   ("https://example.invalid/file.jar", "stock_sdk_classpath_entry")):
                with self.subTest(reference=unsafe), self.assertRaisesRegex(RuntimeError, f"^{reason}$"):
                    jar(entry, [unsafe])
                    fixed()
            jar(entry, references)
            missing.symlink_to(base / "missing-target.jar")
            with self.assertRaisesRegex(RuntimeError, "^stock_sdk_tool_path_alias$"):
                fixed()
            missing.unlink()
            entry.unlink()
            with self.assertRaisesRegex(RuntimeError, "^stock_sdk_classpath_entry_jar_missing$"):
                fixed()


if __name__ == "__main__":
    unittest.main()
