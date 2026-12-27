"""Public TUI update scenarios for a disposable same-source Linux fixture.

Use separate fresh ubuntu-update and arch-update guests prepared by
linux_deb_arch_guest_prepare_remote.guest_prepare. For fedora-update use
the verified local RPM pair under fixture/packages/{base,target}/ and a
scoped rpm-only receipt. Keep the original root-owned stage under
/var/lib/vpn-control-parity/ROLE and its paced HTTPS fixture.
Stage this suite read-only with linux_acceptance_terminal_contract.PAYLOAD.
Run as vpnfixture from a retained guest-side supervisor. First exercise
cancellation and dismiss the final install confirmation by all methods.

    python3 -EBs scripts/linux_tui_acceptance.py --tier guest --guest-case update \\
      --launcher /opt/vpn-control/bin/vpn-control --guest-boot-id BOOT_UUID \\
      --update-stage /var/lib/vpn-control-parity/ROLE --target-version VERSION \\
      --target-sha256 ASSET_SHA256 --terminal xterm --method all --evidence NEW_DIRECTORY

Use the approved preparation receipt for the boot, version and asset hash.
After checking all three results, authorize exactly one destructive upgrade
on that guest.

    python3 -EBs scripts/linux_tui_acceptance.py --tier guest --guest-case install \\
      --launcher /opt/vpn-control/bin/vpn-control --guest-boot-id BOOT_UUID \\
      --update-stage /var/lib/vpn-control-parity/ROLE --target-version VERSION \\
      --target-sha256 ASSET_SHA256 --terminal pty --method keyboard --allow-install \\
      --evidence ANOTHER_DIRECTORY

Only this invocation uses the guest's private retained polkit fixture. Its
credential directory and state must never be published. Never rerun or
interrupt an admitted installation. Preserve the guest and original
evidence for reconciliation if any observation is missing.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import signal
import stat
import subprocess
import time
import uuid

from linux_tui_guest import PUBLIC, util
from linux_tui_input import visible
from linux_tui_terminal import END, Pty, RETURNED, need

STAGE = Path("/var/lib/vpn-control-parity")
PACKAGES = {"ubuntu": "deb", "arch": "arch-bundle", "fedora": "rpm"}
JOBS = Path("/var/lib/vpn-control-install-jobs")
TERMINAL_PHASES = {"SUCCEEDED", "FAILED", "CANCELLED"}


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def trusted_file(path):
    for directory in path.parents:
        info = directory.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
             "Writable or redirected fixture ancestry")
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1 and not info.st_mode & 0o022,
         "Untrusted fixture file")
    return path


def verify_pair(args, intent, receipt, public):
    base, target = receipt["builds"]
    distribution = intent["distribution"]
    role = distribution + "-update"
    kind = PACKAGES.get(distribution)
    source = intent["sourceFingerprint"]
    correlation = intent["correlationId"]
    need(kind and intent["guestRole"] == role and
         args.update_stage == STAGE / role and intent["profile"] == "package-update" and
         str(uuid.UUID(correlation)) == correlation and re.fullmatch("[0-9a-f]{64}", source),
         "Different update worker role or correlation")
    need(receipt["schemaVersion"] == 1 and receipt["testOnly"] is True and receipt["productionTrustChanged"] is False
         and (base["label"], target["label"]) == ("base", "target") and base["version"] != target["version"]
         and intent["targetVersion"] == target["version"] == args.target_version
         and source == public["sourceFingerprint"] == receipt["sourceFingerprint"] ==
         base["sourceFingerprint"] == target["sourceFingerprint"]
         and base["codeFingerprint"] == target["codeFingerprint"], "Not the approved same-source pair")
    derived = receipt["derivedFrom"]
    need(derived["scope"] == kind + "-only" and derived["sourceSha"] == intent["sourceSha"]
         and derived["derivedFromArtifactId"] == intent["fixtureReceiptArtifactId"],
         "Unexpected scoped fixture provenance")
    if kind == "rpm":
        from prepare_desktop_update_fixture import version_build

        need(re.fullmatch("[0-9a-f]{40}", intent["sourceSha"])
             and all(item.get("sourceSha") == intent["sourceSha"] for item in (receipt, base, target))
             and re.fullmatch("[0-9a-f]{64}", derived["derivedFromSha256"])
             and derived["derivedFromArtifactId"] == "sha256-" + derived["derivedFromSha256"]
             and derived["basePackageArtifactId"] != derived["targetPackageArtifactId"]
             and receipt["architecture"] == "x86_64"
             and receipt["manifest"]["buildNumber"] == target["buildNumber"] > base["buildNumber"],
             "Wrong local RPM source pair")
    for build in (base, target):
        asset, = build["assets"]
        need(asset["packageType"] == kind and asset["platform"] == "linux"
             and asset["displayVersion"] == build["version"] and asset["sizeBytes"] > 0
             and re.fullmatch(r"[a-zA-Z0-9_.-]+", asset["fileName"]) and asset["fileName"] not in (".", "..")
             and derived[build["label"] + "PackageArtifactId"] == "sha256-" + asset["sha256"],
             "Unexpected package family or identity")
        if kind == "rpm":
            need(asset["architecture"] == "x86_64" and build["buildNumber"] == version_build(build["version"])
                 and asset["fileName"] == f"vpn-control-{build['version']}-1.x86_64.rpm",
                 "Unexpected Fedora fixture package")
    manifest = receipt["manifest"]
    raw = json.dumps(manifest, separators=(",", ":")).encode()
    need(target["assets"][0]["sha256"] == intent["targetSha256"] == args.target_sha256
         and manifest["assets"] == target["assets"] and hashlib.sha256(raw).hexdigest() == public["manifestSha256"]
         and type(public["port"]) is int and 1024 <= public["port"] <= 65535, "Unexpected test transport or target")
    return base, target


def rpm_header(stage, build):
    """Verify the exact read-only package the public fixture serves."""
    from prepare_desktop_update_fixture import package_asset
    from rpm_public_update import rpm_identity

    asset, = build["assets"]
    package = trusted_file(stage / "fixture/packages" / build["label"] / asset["fileName"])
    need(not package.stat().st_mode & 0o222 and package_asset(package, "linux", "x86_64", build["version"]) == asset,
         "Staged RPM differs from the frozen package")
    header = rpm_identity(subprocess.run, str(package))
    need(header[:5] == ("vpn-control", "0", build["version"], "1", "x86_64"), "Wrong RPM identity")
    return header


def installed(public, stage, build):
    if stage == STAGE / "ubuntu-update":
        public.require_package_managed_launcher(PUBLIC)
        package = stage / (build["label"] + ".deb")
        expected = util("dpkg-deb", "-f", package, "Version").strip()
        need(util("dpkg-query", "-W", "-f=${Version} ${db:Status-Status}", "vpn-control") == expected + b" installed"
             and not util("dpkg", "--verify", "vpn-control").strip() and not util("dpkg", "--audit").strip(),
             "Installed DEB does not match the fixture")
    elif stage == STAGE / "fedora-update":
        from rpm_public_update import command, rpm_identity

        if build["label"] == "base":
            public.verify_rpm_bundle_base(PUBLIC, stage / "fixture")
            return  # The public base verifier also checks the installed image.
        owner = command(subprocess.run, ["rpm", "--query", "--file", "--queryformat", "%{NAME}\\n", str(PUBLIC)])
        need(owner.returncode == 0 and owner.stdout == "vpn-control\n"
             and rpm_identity(subprocess.run, "vpn-control") == rpm_header(stage, build),
             "Installed RPM does not match the target")
        verified = command(subprocess.run, ["rpm", "-V", "vpn-control"])
        need(verified.returncode == 0 and not verified.stdout.strip() and not verified.stderr.strip(),
             "Installed RPM verification is not clean")
    else:
        need(stage == STAGE / "arch-update", "Unexpected installation stage")
        if build["label"] == "base":
            public.verify_arch_bundle_base(PUBLIC, stage / "fixture")
    identity = public.image_identity(PUBLIC.parent.parent, build["version"])
    need(identity == {key: build[key] for key in ("codeFingerprint", "mainJar", "mainJarSha256")},
         "Installed application differs from the frozen source pair")


def setup(ws, args, public):
    stage = args.update_stage
    need(stage in {STAGE / (name + "-update") for name in PACKAGES}, "Use a prepared update stage")

    def read(name):
        return json.loads(trusted_file(stage / name).read_bytes())

    intent, receipt, fixture = (read("worker-intent.json"), read("fixture/fixture-receipt.json"),
                                read("public-fixture.json"))
    base, target = verify_pair(args, intent, receipt, fixture)
    trust = trusted_file(stage / "trust.jks")
    need(digest(trust) == intent["trustStoreSha256"] and
         digest(trusted_file(Path(public.__file__).resolve())) == intent["harnessSha256"],
         "Unrecognized fixture trust or public installer helper")
    for build in (base, target):
        if intent["distribution"] == "fedora":
            rpm_header(stage, build)
            continue
        extension = ".deb" if intent["distribution"] == "ubuntu" else ".tar.gz"
        asset, = build["assets"]
        path = trusted_file(stage / (build["label"] + extension))
        need(path.stat().st_size == asset["sizeBytes"] and digest(path) == asset["sha256"], "Staged package differs")
    installed(public, stage, base)
    no_jobs(ws)
    port = fixture["port"]
    ws.env["JAVA_TOOL_OPTIONS"] += (
        f" -Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort={port} -Dhttp.proxyHost=127.0.0.1 -Dhttp.proxyPort={port}"
        f" -Djavax.net.ssl.trustStore={trust} -Djavax.net.ssl.trustStorePassword=fixtureonly")
    ws.record("update-fixture", correlation=intent["correlationId"], source=intent["sourceFingerprint"],
              target=target["version"], digest=args.target_sha256)
    return intent["correlationId"], target


def no_jobs(ws):
    need(not JOBS.is_symlink() and (not JOBS.exists() or not any(JOBS.iterdir()))
         and not any(ws.state.glob(".install-correlation-*")), "Unexpected protected installation")


def checked(ws, p, asset):
    p.act("Check for updates", lambda f: f.find("Download update") and f.has("Completed"), timeout=90)
    state = ws.data("updates", "status")
    need(state["phase"] == "available" and state["available"] is True and state["compatible"] is True
         and state["availableVersion"] == asset["displayVersion"] and state["totalBytes"] == asset["sizeBytes"]
         and not state["installations"], "Update check reached a different target")


def in_flight(frame):
    return frame.find("Cancel") and any(re.search(r"[1-9]\d?%\s+\d+ / \d+", s.text) for s in frame.spans)


def cancel_transfer(ws, p, asset):
    started = time.monotonic()
    p.act("Download update", in_flight, timeout=90)
    state = ws.data("updates", "status")
    active, = [r for r in ws.data("operations", "list")["operations"] if not r["final"]]
    need(state["phase"] == "downloading" and 0 < state["downloadedBytes"] < state["totalBytes"] == asset["sizeBytes"]
         and state["availableVersion"] == asset["displayVersion"] and not state["installations"]
         and active["controllerId"] == ws.epoch and active["operation"] == "updates.download"
         and active["phase"] == "running" and active["cancellable"] is True, "Expected one active download")
    # The closed fixture paces 64 KiB chunks at 12 ms. Refuse an action
    # near the transition where an install control could replace Cancel.
    need(time.monotonic() - started < (asset["sizeBytes"] - 1) // 65536 * 0.006, "Missed safe cancellation window")
    # The cancelled job and its dismissal arrive in separate frames.
    # Require the final idle layout before computing the next pointer target.
    p.act("Cancel", lambda f: f.find("Check for updates") and f.has("Completed")
          and not any(f.find(label) for label in ("Cancel", "Download update", "Install update", "Dismiss update")),
          timeout=90)
    result = ws.cli("operations", "wait", active["id"], code="CANCELLED", rc=130)
    state = ws.data("updates", "status")
    need(result["operationId"] == active["id"] and state["phase"] == "idle" and not state["installations"]
         and not any((ws.state / "updates").glob("*")), "Cancellation did not settle or clean up")
    no_jobs(ws)


def ready(ws, asset):
    state = ws.data("updates", "status")
    downloaded, = (ws.state / "updates").iterdir()
    need(state["phase"] == "ready" and state["availableVersion"] == asset["displayVersion"]
         and state["downloadedBytes"] == state["totalBytes"] == asset["sizeBytes"] and not state["installations"]
         and downloaded.name == asset["fileName"] and downloaded.is_file() and not downloaded.is_symlink()
         and downloaded.stat().st_size == asset["sizeBytes"] and digest(downloaded) == asset["sha256"],
         "Downloaded package differs from the verified target")
    no_jobs(ws)


def reserve(home, correlation, root):
    """Persist admission outside --evidence. Changing its path cannot replay installation."""
    need(str(uuid.UUID(correlation)) == correlation, "Invalid correlation")
    path = home / (".vpn-control-tui-install-" + correlation)
    with path.open("x") as marker:
        marker.write(str(root) + "\n")
        marker.flush()
        os.fsync(marker.fileno())
    handle = os.open(home, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(handle)
    finally:
        os.close(handle)


def binding(ws):
    """Correlate the single pending installation before answering any native prompt."""
    row, = ws.data("updates", "status")["installations"]
    path, = ws.state.glob(".install-correlation-*.json")
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.getuid()
         and not info.st_mode & 0o077 and 0 < info.st_size <= 4096, "Untrusted installation journal")
    journal = json.loads(path.read_bytes())
    need(journal["version"] == 1 and journal["controllerId"] == ws.epoch == row["originControllerId"]
         and journal["requestId"] == row["originRequestId"] and journal["operationId"] == row["operationId"]
         and journal["jobId"] == row["jobId"] == str(uuid.UUID(row["jobId"])) and row["final"] is False
         and journal["workspaceKey"] == hashlib.sha256(str(ws.state.resolve()).encode()).hexdigest(),
         "Wrong installation request, job or workspace")
    ws.record("install-binding", **journal)
    return journal


def authorize(ws, p, public, auth):
    """Retain the original PTY through the handoff. Never capture prompt output."""
    from linux_fixture_auth import read_credential_after_prompt

    folder, correlation, account, purpose = auth
    tty = p.tty
    need(isinstance(tty.driver, Pty) and account == "vpnfixture", "Expected dedicated retained guest terminal")
    master = tty.driver.master
    selected = written = late = False
    journal = None
    deadline = time.monotonic() + 270
    ws.closing = True
    ws.native_prompt = True
    tty.screen.tail = b""
    p.act("Confirm")
    # A caller deadline cannot authorize interrupting the native handoff.
    while not RETURNED.search(tty.screen.tail):
        tty.pump(0.06)
        # A true handoff exits immediately. A subsequent paint after
        # leaving the alternate screen means the app returned to its UI.
        # Never mistake that input loop for another password prompt.
        left = tty.screen.tail.rfind(b"\033[?1049l")
        need(left < 0 or tty.screen.tail.rfind(END) < left,
             "Installation returned to the TUI. Keep original evidence and never replay.")
        if not late and time.monotonic() >= deadline:
            ws.record("install-observation-overdue", correlation=correlation)
            late = True
        if not written:
            choice = None if selected else public.terminal_authorized_identity_choice(tty.screen.tail, account)
            if choice or public.terminal_password_input_ready(tty.screen.tail, master):
                tty.screen.verify_modes(False)
                if journal is None:
                    journal = binding(ws)
                if choice:
                    need(os.write(master, choice + b"\n") == len(choice) + 1, "Incomplete identity selection")
                    selected = True
                elif public.terminal_password_input_ready(tty.screen.tail, master):
                    password = read_credential_after_prompt(credential_dir=folder, correlation=correlation,
                                                            purpose=purpose, prompt_confirmed=True)
                    try:
                        public.write_password_to_original_master(master, password.encode("utf-8"))
                    finally:
                        del password
                    written = True
                    ws.record("native-authorized-input", identitySelected=selected)
        need(tty.driver.process.poll() is None, "Original terminal lost. Preserve the guest and never replay.")
    tty.finish()
    need(written and journal is not None, "Missing correlated native authorization")
    return journal


def recover(ws, public, auth, journal):
    from linux_fixture_auth import restore

    folder, correlation, _, _ = auth
    job = journal["jobId"]
    deadline = time.monotonic() + 600
    while True:
        try:
            receipt = public.protected_receipt(job)
            if receipt["phase"] in TERMINAL_PHASES:
                break
        except FileNotFoundError:
            pass
        need(time.monotonic() < deadline, "Missing terminal receipt. Preserve original guest and do not replay.")
        time.sleep(0.5)
    ws.record("protected", job=job, phase=receipt["phase"], code=receipt.get("code"))

    def verified(candidate, expected):
        return (expected == correlation and candidate == receipt and candidate["jobId"] == job
                and candidate["phase"] in TERMINAL_PHASES)

    restore(credential_dir=folder, correlation=correlation, terminal_receipt=receipt, terminal_validator=verified)
    need(receipt["phase"] == "SUCCEEDED" and receipt["code"] == "OK", "Protected installer did not succeed")
    # Observe the replacement's own endpoint. An unpinned CLI could start
    # a new owner and mask a missing automatic restart.
    deadline = time.monotonic() + 60
    while True:
        try:
            replacement = json.loads(ws.endpoint.read_bytes())["controllerId"]
            if replacement and replacement != journal["controllerId"]:
                break
        except FileNotFoundError:
            pass
        need(time.monotonic() < deadline, "No automatic replacement owner")
        time.sleep(0.2)
    ws.epoch = replacement
    recovered = ws.cli("operations", "status", journal["operationId"])
    public.verify_recovered_install({**journal, "data": {"jobId": job}}, receipt, recovered)
    ws.record("replacement", job=job, controller=replacement, operation=journal["operationId"])


def update(ws, args):
    import test_linux_public_install as public

    correlation, target = setup(ws, args, public)
    asset, = target["assets"]
    install = args.guest_case == "install"
    if install:
        need(args.allow_install and args.terminal == "pty" and ws.backend is Pty and args.method == ws.method,
             "One retained PTY invocation required")
        reserve(Path(pwd.getpwuid(os.getuid()).pw_dir), correlation, ws.root)
        auth = public.prepare_retained_fixture_auth(ws.root, correlation)
    with ws.client() as p:
        ws.disconnected()
        p.act("Update", "Current version")
        checked(ws, p, asset)
        if not install:
            cancel_transfer(ws, p, asset)
            checked(ws, p, asset)
        p.act("Download update", lambda f: f.find("Install update") and f.has("Completed"), timeout=330)
        ready(ws, asset)
        p.act("Install update", visible("Confirm"))
        need(p.frame.find("Cancel") and p.frame.has("Installing") and p.frame.has("disconnects"),
             "Missing explicit installation warning or cancel action")
        if not install:
            p.act("Cancel", visible("Install update"), shortcut="Escape")
            ready(ws, asset)
            p.act("Dismiss update", lambda f: not f.find("Install update") and f.has("Completed"))
            state = ws.data("updates", "status")
            need(state["phase"] == "idle" and not state["installations"]
                 and not any(row["operation"] == "updates.install" for row in ws.data("operations", "list")["operations"]),
                 "Dismissal attempted an installation")
            no_jobs(ws)
            p.close("Additional settings")
            p.detached()
        else:
            previous = signal.signal(signal.SIGHUP, signal.SIG_IGN)
            try:
                journal = authorize(ws, p, public, auth)
                recover(ws, public, auth, journal)
                installed(public, args.update_stage, target)
                need(util(PUBLIC, "--version").decode().strip() == target["version"], "Wrong product version")
                ws.disconnected()
                ws.closing = False
            finally:
                signal.signal(signal.SIGHUP, previous)
        p.verify()
