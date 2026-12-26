#!/usr/bin/env python3
"""Disconnected CLI smoke using a native package's public launcher, not MainKt.

Never connects, installs, changes autostart, or reads the user's workspace.
Only processes created here against new temporary workspaces are terminated.
"""
import argparse
import ctypes
from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
import time


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def envelope(result, expected_exit=0, expected_code="OK"):
    if result.returncode != expected_exit:
        # JSON failures normally have empty stderr. Retain correlation metadata
        # without exposing documents, credentials, message arguments or raw output.
        metadata = {}
        if len(result.stdout) <= 64 * 1024:
            try:
                document = json.loads(result.stdout)
                if isinstance(document, dict):
                    for key in ("schemaVersion", "controllerId", "requestId", "operationId", "code",
                                "final", "configurationRevision", "restartRequired"):
                        value = document.get(key)
                        if isinstance(value, (str, int, bool)):
                            metadata[key] = value[:256] if isinstance(value, str) else value
            except (ValueError, RecursionError):
                pass
        raise AssertionError(
            f"CLI exit {result.returncode}, expected {expected_exit}; "
            f"stdoutMetadata={json.dumps(metadata)}; stdoutCharacters={len(result.stdout)}; "
            f"stderr={result.stderr[:4096]!r}")
    require(not result.stderr.strip(), f"Unexpected CLI stderr: {result.stderr!r}")
    data = json.loads(result.stdout)
    require(isinstance(data, dict) and data.get("schemaVersion") == 1, "Invalid result envelope")
    require(data.get("code") == expected_code, f"Unexpected result code: {data.get('code')}")
    require(data.get("ok") == (expected_exit == 0), "Result success disagrees with exit code")
    return data


def stream_records(path, maximum_bytes=1024 * 1024):
    """Bound both memory and fixture output; ignore only an unfinished final line."""
    with path.open("rb") as source:
        content = source.read(maximum_bytes + 1)
    require(len(content) <= maximum_bytes, "Native stream exceeded the fixture output bound")
    return [json.loads(line.decode("utf-8", errors="strict"))
            for line in content.split(b"\n")[:-1]]


def verify_stream_records(records, identity):
    for row in records:
        require(row.get("schemaVersion") == 1 and row.get("code") == "OK" and row.get("ok") is True
                and row.get("final") is False and row.get("controllerId") == identity,
                "Stream lost its success, completion, or pinned-owner metadata")


def interrupt_test_console(pid):
    """Private subprocess entry point: attach only to a test-owned NEW console.

    The calling test retains its original console/stdio. This short-lived helper
    has no console of its own and never broadcasts to the owner's console.
    """
    if os.name != "nt" or pid <= 0:
        return 2
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    # Some Windows launch contexts still attach a console despite NO_WINDOW.
    # Detach this helper only; never change the caller's console or handles.
    kernel.FreeConsole()
    if not kernel.AttachConsole(pid):
        return 1000 + ctypes.get_last_error()
    try:
        if not kernel.SetConsoleCtrlHandler(None, True):
            return 4
        # Group zero means THIS attached console, created solely for the stream.
        if not kernel.GenerateConsoleCtrlEvent(0, 0):
            return 5
        time.sleep(0.1)
        return 0
    finally:
        kernel.FreeConsole()


def interrupt_stream(process):
    require(process.poll() is None, "Stream exited before Ctrl-C")
    if os.name == "nt":
        result = subprocess.run(
            [sys.executable, str(Path(__file__).resolve()), "--interrupt-test-console", str(process.pid)],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=10,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        require(result.returncode == 0, f"Test-console interrupt helper failed: {result.returncode}")
    else:
        process.send_signal(signal.SIGINT)
    require(process.wait(timeout=10) == 130, "Ctrl-C must stop only the stream with exit 130")


def streaming_and_qr_smoke(launcher, workspace, root, identity, invoke, environment):
    def read(*args):
        return envelope(invoke(workspace, "--json", *args))

    def wait_records(path, count, process):
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            records = stream_records(path)
            if len(records) >= count:
                verify_stream_records(records, identity)
                return records
            require(process.poll() is None, "Native stream exited before producing snapshots")
            time.sleep(0.05)
        raise AssertionError("Native stream did not produce the expected NDJSON records")

    for index, args in enumerate((("status", "--watch"), ("stats", "--watch"),
                                   ("logs", "--follow", "--limit", "0"))):
        output, error = root / f"stream-{index}.out", root / f"stream-{index}.err"
        with output.open("wb") as stdout, error.open("wb") as stderr:
            process = subprocess.Popen(
                [str(launcher), "--state-dir", str(workspace), "--json", *args],
                stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr, env=environment,
                creationflags=subprocess.CREATE_NEW_CONSOLE if os.name == "nt" else 0,
            )
            try:
                first = wait_records(output, 1, process)
                if index == 2:
                    require(not first[0]["data"]["entries"], "Follow --limit 0 replayed history")
                    # A genuine disconnected owner action produces a cursor entry.
                    read("source", "set", "current-locations")
                records = wait_records(output, 2, process)
                if index == 2:
                    ids = [entry["id"] for row in records for entry in row["data"]["entries"]]
                    require(ids and len(ids) == len(set(ids)), "Follow lost or duplicated cursor entries")
                interrupt_stream(process)
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=10)
        require(not error.read_bytes(), "JSON stream wrote stderr")
        status = read("status")
        require(status["controllerId"] == identity and status["data"]["runtimeRunning"] is False,
                "Stream cancellation stopped/replaced the owner or started a runtime")

    payload, png = root / "東京 QR input.txt", root / "東京 QR output.png"
    payload.write_text("socks://127.0.0.1:1080#PackagedQR", encoding="utf-8")
    read("locations", "add", "--input", str(payload))
    exported = read("locations", "export", "--format", "qr-png", "--output", str(png))
    require(png.read_bytes().startswith(b"\x89PNG\r\n\x1a\n") and "content" not in exported["data"],
            "QR export did not produce a PNG or echoed exported content")
    read("locations", "delete", "PackagedQR")
    read("locations", "import", "--qr-image", str(png))
    require("PackagedQR" in json.dumps(read("locations", "list")["data"]), "QR import lost the location")


def large_routing_fixture(count=56000):
    suffix = ".".join(("a" * 60, "b" * 60, "c" * 60, "example", "test"))
    rules = dict(ignore_rules=False, block_quic_udp_443=False, proxy_packages=[],
                 direct_domain_suffixes=[f"d{index:05d}.{suffix}" for index in range(count)])
    return rules, json.dumps(dict(type="vpn_control_routing_rules", version=7, rules=rules))


def verify_routing_export(path, rules, reported_bytes):
    content = path.read_bytes()
    require(len(content) == reported_bytes, "Export byte count is incorrect")
    require(json.loads(content)["rules"] == rules, "Export did not preserve routing rules")
    if os.name != "nt":
        require(stat.S_IMODE(path.stat().st_mode) == 0o600, "Export is not owner-private")
    return hashlib.sha256(content).digest()


def large_transfer_smoke(workspace, root, identity, invoke):
    """Exercise the real public command and retained-result path, without starting VPN."""
    before = envelope(invoke(workspace, "--json", "status"))
    require(before["controllerId"] == identity and before["data"]["runtimeRunning"] is False,
            "Large transfer must use the existing disconnected owner")
    rules, content = large_routing_fixture()
    source, destination = root / "large 東京 input.json", root / "large 東京 export.json"
    source.write_text(content, encoding="utf-8")
    require(source.stat().st_size > 10 * 1024 * 1024, "Large fixture is too small")
    imported = envelope(invoke(workspace, "--json", "--controller-id", identity,
        "--if-revision", str(before["configurationRevision"]), "routing", "import",
        "--input", str(source), timeout=120))
    revision = before["configurationRevision"] + 1
    require(imported["controllerId"] == identity and imported["configurationRevision"] == revision
            and imported["final"] is True, "Large import lost committed metadata")
    require(bool(imported.get("operationId")), "Large import did not retain an operation identity")
    retained = envelope(invoke(workspace, "--json", "--controller-id", identity,
        "operations", "wait", imported["operationId"], timeout=120))
    require(retained["data"] == imported["data"] and retained["configurationRevision"] == revision
            and retained["controllerId"] == identity and retained["final"] is True,
            "Retained large result changed content or metadata")
    args = ("--json", "--controller-id", identity, "routing", "export", "--output", str(destination))
    exported = envelope(invoke(workspace, *args, timeout=120))
    require(exported["controllerId"] == identity and exported["configurationRevision"] == revision
            and "content" not in exported["data"], "Export lost metadata or echoed private content")
    digest = verify_routing_export(destination, rules, exported["data"]["bytes"])
    envelope(invoke(workspace, *args, timeout=120), 1, "PERSISTENCE_FAILED")
    require(hashlib.sha256(destination.read_bytes()).digest() == digest,
            "Repeated export changed an existing destination")
    after = envelope(invoke(workspace, "--json", "status"))
    require(after["controllerId"] == identity and after["configurationRevision"] == revision
            and after["data"]["runtimeRunning"] is False, "Large transfer changed runtime or owner")


def implicit_owner_smoke(root, invoke):
    """Exercise the packaged child launcher, not only an explicitly started serve."""
    workspace = root / "implicit 東京 workspace"
    identity = None
    try:
        saved = envelope(invoke(workspace, "--json", "settings", "set", "validation.batch-size", "9"))
        identity = saved["controllerId"]
        require(bool(identity) and saved["final"] is True and saved["configurationRevision"] == 1,
                "Implicit owner did not durably complete its first command")
        status = envelope(invoke(workspace, "--json", "status"))
        require(status["controllerId"] == identity and status["data"]["runtimeRunning"] is False,
                "Implicit owner changed identity or connected unexpectedly")
        shown = envelope(invoke(workspace, "--json", "settings", "show", "validation.batch-size"))
        require(shown["data"]["validation.batch-size"] == 9 and shown["configurationRevision"] == 1,
                "Implicit owner lost the committed setting")
    finally:
        # This unique fixture directory was created only by our own launcher. Quit
        # never bootstraps an owner, including when the first command failed.
        guard = ("--controller-id", identity) if identity else ()
        stopped = invoke(workspace, "--json", *guard, "quit")
        if stopped.returncode == 2:
            envelope(stopped, 2, "UNAVAILABLE")
        else:
            result = envelope(stopped)
            require(result["final"] is True, "Implicit owner quit was not acknowledged")
            if identity:
                require(result["controllerId"] == identity, "Quit acknowledged a replacement owner")
        deadline = time.monotonic() + 10
        while (workspace / "activation.port").exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        require(not (workspace / "activation.port").exists(), "Implicit owner did not release its endpoint")


def source_mode_smoke(workspace, identity, invoke):
    """Use the public launcher for empty/remembered source modes without fetching or connecting."""
    def read(*args):
        return envelope(invoke(workspace, "--json", "--controller-id", identity, *args))

    def observe(mode, subscription_id, revision=None):
        source = read("source", "show")
        status = read("status")
        require(source["controllerId"] == status["controllerId"] == identity
                and source["final"] is True and status["final"] is True
                and source["configurationRevision"] == status["configurationRevision"]
                and status["data"]["runtimeRunning"] is False,
                "Source selection lost committed metadata or changed the disconnected owner")
        require(source["data"] == {"mode": mode, "subscriptionId": subscription_id},
                "Public source selection did not preserve the expected mode and subscription")
        if revision is not None:
            require(source["configurationRevision"] == revision,
                    "Source selection advanced or lost the expected configuration revision")
        return source["configurationRevision"]

    def select(arguments, revision, expected_revision, expected_id, human=False):
        args = ("--controller-id", identity, "--if-revision", str(revision), "source", "set", *arguments)
        result = invoke(workspace, *(() if human else ("--json",)), *args)
        if human:
            lines = result.stdout.splitlines()
            require(result.returncode == 0 and not result.stderr.strip() and lines[:1] == ["OK"]
                    and f"Controller: {identity}" in lines
                    and f"Revision: {expected_revision}" in lines and "Completion: final" in lines
                    and f"  id: {expected_id}" in lines,
                    "Human source selection did not report durable success on stdout")
        else:
            selected = envelope(result)
            require(selected["controllerId"] == identity and selected["final"] is True
                    and selected["configurationRevision"] == expected_revision
                    and selected["data"].get("id") == expected_id,
                    "JSON source selection lost its committed identity or revision")

    # A new workspace starts in subscription mode with nothing selected.
    revision = observe("subscription", "")
    require(read("subscriptions", "list")["data"]["subscriptions"] == [],
            "Source-mode smoke requires the fresh empty fixture")
    require(read("settings", "show", "refresh.policy")["data"]["refresh.policy"] == "off",
            "Source-mode smoke requires automatic subscription refresh to remain disabled")
    # Empty subscription mode must be reachable from both renderers, including a no-op retry.
    select(("subscription",), revision, revision, "subscription")
    observe("subscription", "", revision)
    select(("subscription",), revision, revision, "subscription", human=True)
    observe("subscription", "", revision)
    select(("current-locations",), revision, revision + 1, "current-locations")
    revision = observe("current-locations", None, revision + 1)
    select(("subscription",), revision, revision + 1, "subscription")
    revision = observe("subscription", "", revision + 1)
    select(("current-locations",), revision, revision + 1, "current-locations")
    revision = observe("current-locations", None, revision + 1)
    select(("subscription",), revision, revision + 1, "subscription", human=True)
    revision = observe("subscription", "", revision + 1)

    # Saving validates a dormant URL locally; no refresh or runtime operation is requested.
    saved = read("subscriptions", "add", "--source", "https://example.test/packaged-mode-only.txt",
                 "--name", "Packaged source 東京")
    subscription_id = saved["data"].get("id")
    require(isinstance(subscription_id, str) and bool(subscription_id)
            and saved["final"] is True and saved["configurationRevision"] == revision + 1,
            "Public subscription add did not durably return its fixture identity")
    revision = observe("subscription", subscription_id, revision + 1)
    for human in (False, True):
        # Explicit selection and mode-only return must retain the same opaque subscription ID.
        select(("current-locations",), revision, revision + 1, "current-locations")
        revision = observe("current-locations", None, revision + 1)
        select(("subscription", subscription_id), revision, revision + 1, subscription_id, human)
        revision = observe("subscription", subscription_id, revision + 1)
        select(("current-locations",), revision, revision + 1, "current-locations")
        revision = observe("current-locations", None, revision + 1)
        select(("subscription",), revision, revision + 1, subscription_id, human)
        revision = observe("subscription", subscription_id, revision + 1)
        select(("subscription",), revision, revision, subscription_id, human)
        observe("subscription", subscription_id, revision)

    invalid = (("source", "set", "missing"),
               ("source", "set", "subscription", subscription_id, "extra"),
               ("source", "set", "current-locations", subscription_id),
               ("source", "set", "all", subscription_id),
               ("--if-revision", str(revision), "source", "set", "subscription"))
    for args in invalid:
        envelope(invoke(workspace, "--json", *args), 1, "INVALID_ARGUMENT")
        human = invoke(workspace, *args)
        require(human.returncode == 1 and not human.stdout.strip()
                and human.stderr.startswith("INVALID_ARGUMENT"),
                "Invalid human source arguments did not fail on stderr")
        observe("subscription", subscription_id, revision)
    for guards, target, code in (
            (("--controller-id", identity, "--if-revision", str(revision - 1)), (), "CONFLICT"),
            (("--controller-id", "stale-packaged-mode-owner"), (), "CONFLICT"),
            (("--controller-id", identity, "--if-revision", str(revision)),
             ("missing-packaged-subscription",), "NOT_FOUND")):
        envelope(invoke(workspace, "--json", *guards, "source", "set", "subscription", *target), 1, code)
        observe("subscription", subscription_id, revision)

    select(("current-locations",), revision, revision + 1, "current-locations")
    revision = observe("current-locations", None, revision + 1)
    removed = read("subscriptions", "delete", subscription_id)
    require(removed["final"] is True and removed["configurationRevision"] == revision + 1
            and read("subscriptions", "list")["data"]["subscriptions"] == [],
            "Source-mode smoke did not remove its dormant fixture subscription")
    observe("current-locations", None, revision + 1)


def launcher_argument_smoke(workspace, identity, invoke):
    """Values the restarted Windows launcher used to mangle must reach the CLI as typed.

    The jpackage Windows launcher restarts itself and re-quotes its arguments without escaping
    them; main recovers the originals from the waiting parent. Without that recovery the JSON
    array arrives as [ci.test] and the empty name vanishes, so either write answers
    INVALID_ARGUMENT. macOS and Linux launchers pass arguments unchanged. Each write below
    changes the given workspace, which must not hold these values yet.
    """
    def read(*args):
        return envelope(invoke(workspace, "--json", "--controller-id", identity, *args))

    def write(revision, *args):
        changed = envelope(invoke(workspace, "--json", "--controller-id", identity,
                                  "--if-revision", str(revision), *args))
        require(changed["controllerId"] == identity and changed["final"] is True
                and changed["configurationRevision"] == revision + 1,
                "Launcher-argument write lost its owner, completion or revision")
        return changed

    revision = read("status")["configurationRevision"]
    write(revision, "routing", "set", "direct-domains", '["ci.test"]')
    require(read("routing", "show")["data"]["routing"]["rules"]["direct_domain_suffixes"] == ["ci.test"],
            "routing show did not list the JSON array value")
    before = read("subscriptions", "list")["data"]["subscriptions"]
    added = write(revision + 1, "subscriptions", "add", "--source",
                  "https://example.test/packaged-arguments.txt", "--name", "Packaged arguments 東京")
    subscription_id = added["data"].get("id")
    require(isinstance(subscription_id, str) and bool(subscription_id),
            "Subscription add did not return its fixture identity")
    # One empty value among other arguments: it clears the name.
    write(revision + 2, "subscriptions", "update", subscription_id, "--name", "")
    require(read("subscriptions", "show", subscription_id)["data"]["name"] == "",
            "An empty --name did not clear the subscription name")
    write(revision + 3, "subscriptions", "delete", subscription_id)
    require(read("subscriptions", "list")["data"]["subscriptions"] == before,
            "Launcher-argument smoke did not remove its dormant fixture subscription")


def launch_diagnostics(result):
    # Static discovery has no user document payload; retain bounded launcher
    # evidence so native failures can be diagnosed from the ordinary CI log.
    return f"exit={result.returncode}; stdout={repr(result.stdout)[:4096]}; stderr={repr(result.stderr)[:4096]}"


def require_static_launch(condition, message, launcher, environment):
    if condition:
        return
    if sys.platform == "win32":
        try:
            from windows_install_admission_diagnostic import diagnose
            java_home = environment.get("JAVA_HOME")
            if not java_home:
                raise RuntimeError("JDK 17 is required for admission diagnostics")
            report = diagnose(launcher, java_home)
        except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
            report = {"schemaVersion": 1, "diagnostic": "unavailable", "failureClass": type(error).__name__}
        print("[vpn-control] Windows admission diagnostic: " + json.dumps(report, sort_keys=True), file=sys.stderr)
    raise AssertionError(message)


@contextmanager
def linux_perf_lock(child, temporary):
    """Hold only the blocked child's new HotSpot file. Never reuse an existing PID entry."""
    import fcntl
    import pwd

    uid = os.getuid()
    user = pwd.getpwuid(uid).pw_name
    require(uid == os.geteuid() and user and "/" not in user, "Unexpected Linux test identity")
    name = f"hsperfdata_{user}"
    flags = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW
    with ExitStack() as cleanup:
        tmp = os.open(temporary, flags)
        cleanup.callback(os.close, tmp)
        parent = os.fstat(tmp)
        require(parent.st_uid in {0, uid} and (not parent.st_mode & 0o022 or parent.st_mode & stat.S_ISVTX),
                "Unsafe Linux temporary directory")
        try:
            os.mkdir(name, 0o700, dir_fd=tmp)
            created = True
        except FileExistsError:
            created = False
        directory = os.open(name, flags, dir_fd=tmp)
        cleanup.callback(os.close, directory)
        original = os.fstat(directory)
        require(original.st_uid == uid and not original.st_mode & 0o022, "Unsafe JVM performance directory")

        def remove_empty_directory():
            require(os.path.samestat(original, os.stat(name, dir_fd=tmp, follow_symlinks=False)),
                    "JVM performance directory changed")
            if not os.listdir(directory):
                os.rmdir(name, dir_fd=tmp)

        if created:
            cleanup.callback(remove_empty_directory)
        # An unreaped child retains its PID. It cannot exec the launcher before the pipe handshake.
        require(child.poll() is None, "Probe child exited before launch")
        entry = str(child.pid)
        fd = os.open(entry, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600, dir_fd=directory)
        cleanup.callback(os.close, fd)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            require(child.poll() is None, "Probe child exited before lock")
            opened = os.fstat(fd)
            require(os.path.samestat(opened, os.stat(entry, dir_fd=directory, follow_symlinks=False))
                    and opened.st_nlink == 1 and opened.st_uid == uid, "Invalid probe file")
            yield
        finally:
            held = os.fstat(fd)
            named = os.stat(entry, dir_fd=directory, follow_symlinks=False)
            require(os.path.samestat(held, named) and stat.S_ISREG(held.st_mode) and held.st_uid == uid
                    and held.st_nlink == 1 and held.st_size == 0, "Probe file replaced or modified")
            os.unlink(entry, dir_fd=directory)


def linux_locked_rejection(launcher, workspace, environment, temporary=Path("/tmp")):
    """Reproduce concurrent HotSpot startup contention before any app code can write JSON."""
    gate = ("import os,sys\n"
            "if os.read(0, 1) != b'1': sys.exit(125)\n"
            "os.execv(sys.argv[1], sys.argv[1:])")
    args = [str(launcher), "--state-dir", str(workspace), "--json", "settings", "show", "--typo"]
    with subprocess.Popen([sys.executable, "-IB", "-c", gate, *args], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment) as child:
        with linux_perf_lock(child, temporary):
            try:
                out, err = child.communicate(b"1", timeout=30)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                raise
    require(out.endswith(b"\n") and out.count(b"\n") == 1 and not err,
            "Linux launcher polluted CLI streams under JVM performance-file contention")
    return envelope(subprocess.CompletedProcess(args, child.returncode, out.decode(), err.decode()),
                    1, "INVALID_ARGUMENT")


def smoke(launcher, expected_version):
    launcher = Path(launcher).resolve(strict=True)
    require(launcher.is_file(), "Launcher must be a file")
    environment = dict(os.environ)
    for name in ("DISPLAY", "WAYLAND_DISPLAY", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS"):
        environment.pop(name, None)
    with tempfile.TemporaryDirectory(prefix="vpn-control-cli-") as temporary:
        root = Path(temporary)
        first, second = root / "東京 first workspace", root / "second space workspace"
        owners = []
        logs = []

        def invoke(workspace, *args, timeout=30):
            return subprocess.run([str(launcher), "--state-dir", str(workspace), *args],
                                  stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                  encoding="utf-8", errors="strict", timeout=timeout, env=environment)

        try:
            help_result = invoke(first, "--help")
            require_static_launch(help_result.returncode == 0 and "Usage:" in help_result.stdout and
                    not help_result.stderr.strip(), "Help must exit 0 and use stdout: " + launch_diagnostics(help_result),
                    launcher, environment)
            version = invoke(first, "--version")
            require_static_launch(version.returncode == 0 and expected_version in version.stdout and
                    not version.stderr.strip(), "Version must report the packaged product on stdout: " + launch_diagnostics(version),
                    launcher, environment)
            envelope(invoke(first, "--json", "capabilities"))
            if sys.platform.startswith("linux"):
                linux_locked_rejection(launcher, first, environment)
            else:
                envelope(invoke(first, "--json", "settings", "show", "--typo"), 1, "INVALID_ARGUMENT")
            envelope(invoke(first, "--json", "status"), 2, "UNAVAILABLE")
            require(not first.exists(), "Local/help/invalid/unavailable reads created a workspace")

            identities = []
            for workspace in (first, second):
                log = (root / f"serve-{len(owners)}.log").open("wb")
                logs.append(log)
                owner = subprocess.Popen([str(launcher), "--state-dir", str(workspace), "serve"],
                                         stdin=subprocess.DEVNULL, stdout=log, stderr=log, env=environment)
                owners.append(owner)
                deadline = time.monotonic() + 30
                while owner.poll() is None and not (workspace / "activation.port").exists() and time.monotonic() < deadline:
                    time.sleep(0.05)
                if owner.poll() is not None or not (workspace / "activation.port").exists():
                    log.flush()
                    with Path(log.name).open("rb") as output:
                        content = output.read(8192)
                    raise AssertionError(f"Serve did not become ready: exit={owner.poll()}; "
                                         f"output={content.decode('utf-8', errors='replace')!r}")
                status = envelope(invoke(workspace, "--json", "status"))
                require(status["data"]["runtimeRunning"] is False, "Fresh owner unexpectedly connected")
                require(bool(status["controllerId"]), "Owner identity is missing")
                identities.append(status["controllerId"])
            require(identities[0] != identities[1], "Workspaces share an owner")

            baseline = envelope(invoke(second, "--json", "settings", "show", "validation.batch-size"))
            saved = envelope(invoke(first, "--json", "settings", "set", "validation.batch-size", "7"))
            require(saved["configurationRevision"] == 1, "Save did not advance configuration revision")
            read = envelope(invoke(first, "--json", "settings", "show", "validation.batch-size"))
            require(read["data"]["validation.batch-size"] == 7, "Saved setting did not round trip")
            isolated = envelope(invoke(second, "--json", "settings", "show", "validation.batch-size"))
            require(isolated["data"] == baseline["data"] and isolated["configurationRevision"] == 0,
                    "Settings crossed workspace boundaries")
            # The second workspace: no later step checks its revision, and the first keeps its fresh fixture.
            launcher_argument_smoke(second, identities[1], invoke)
            settings_file = root / "設定 input.json"
            settings_file.write_text('{"validation.batch-size":8}', encoding="utf-8")
            applied = envelope(invoke(first, "--json", "settings", "apply", "--input", str(settings_file)))
            require(applied["configurationRevision"] == 2, "File input did not commit")
            for args in (("stats",), ("logs", "--limit", "0"), ("source", "show"),
                         ("settings", "languages"), ("locations", "list"), ("subscriptions", "list"),
                         ("routing", "show"), ("ssh", "key", "status"), ("updates", "status")):
                read = envelope(invoke(first, "--json", *args))
                require(read["controllerId"] == identities[0] and read["configurationRevision"] == 2
                        and read["final"] is True, "Read lost owner/revision/completion metadata")
            envelope(invoke(first, "--json", "settings", "show", "missing"), 1, "NOT_FOUND")
            # No update manifest has been checked: this fails locally, without a download or installer.
            submitted = invoke(first, "--json", "--async", "updates", "download")
            operation = json.loads(submitted.stdout)
            require(operation.get("code") in ("ACCEPTED", "NOT_FOUND", "RUNTIME_FAILED"),
                    "Unexpected no-manifest update operation result")
            envelope(submitted, 0 if operation["code"] == "ACCEPTED" else 1, operation["code"])
            operation_id = operation.get("operationId")
            require(bool(operation_id), "Async operation identity is missing")
            waited = invoke(first, "--json", "operations", "wait", operation_id)
            terminal = json.loads(waited.stdout)
            require(terminal.get("code") in ("NOT_FOUND", "RUNTIME_FAILED"), "Missing manifest must fail")
            envelope(waited, 1, terminal["code"])
            require(terminal["final"] is True, "Operation wait returned before completion")
            envelope(invoke(first, "--json", "operations", "status", operation_id), 1, terminal["code"])
            source_mode_smoke(first, identities[0], invoke)
            streaming_and_qr_smoke(launcher, first, root, identities[0], invoke, environment)
            large_transfer_smoke(first, root, identities[0], invoke)
            implicit_owner_smoke(root, invoke)
            for workspace, owner in zip((first, second), owners):
                status = envelope(invoke(workspace, "--json", "status"))
                require(status["data"]["runtimeRunning"] is False and owner.poll() is None,
                        "Disconnected serve must remain alive without a runtime")
                require((workspace / "workspace.json").is_file(), "Configuration was not persisted")
        finally:
            for owner in owners:
                if owner.poll() is None:
                    owner.terminate()
                    try:
                        owner.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        owner.kill()
                        owner.wait(timeout=10)
            for log in logs:
                log.close()
            if os.name == "nt":
                # Windows may briefly retain process/log handles after wait().
                time.sleep(0.5)
    print("[vpn-control] native public CLI disconnected smoke passed")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--interrupt-test-console":
        # Detaching the helper console invalidates its standard handles. Avoid
        # Python's exit-time flush; the parent checks this bounded exit code.
        os._exit(interrupt_test_console(int(sys.argv[2])))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--launcher", required=True)
    parser.add_argument("--expected-version", required=True)
    arguments = parser.parse_args()
    smoke(arguments.launcher, arguments.expected_version)
