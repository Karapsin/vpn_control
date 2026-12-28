"""Fixed one-shot setup for the private Fedora 44 update discovery VM only.

The coordinator ships this program by value. Any failed or interrupted submission
keeps its claim, private evidence and any live process for original-job inspection.
"""
import hashlib
import json
import os
from pathlib import Path
import platform
import pwd
import re
import socket
import ssl
import stat
import subprocess as sp
import sys
import time
import uuid

ROLE = "fedora-update"
STAGE = Path("/var/lib/vpn-control-parity") / ROLE
STATE = STAGE / "server-state"
FIXTURE = STAGE / "fixture"
SCRIPTS = STAGE / "scripts"
LAUNCHER = Path("/opt/vpn-control/bin/vpn-control")
BOOT = Path("/proc/sys/kernel/random/boot_id")
HOME = Path("/home/vpnfixture")
PUB = "scripts/test_linux_public_install.py"
SERVER = "scripts/prepare_desktop_update_fixture.py"
FILES = (PUB, SERVER, "scripts/linux_fixture_auth.py", "scripts/arch_public_update.py",
         "scripts/rpm_public_update.py", "scripts/macos_packaging_jdk_preflight.py",
         "scripts/fixture_environment.py")
BUILDS = (("base", "2.3.19", 17580), ("target", "2.4.0", 17600))
PACKAGE = {label: f"fixture/packages/{label}/vpn-control-{version}-1.x86_64.rpm"
           for label, version, _ in BUILDS}
RECEIPT = "fixture/fixture-receipt.json"
EXPECTED = {*FILES, *PACKAGE.values(), RECEIPT}
RELEASE = "disposable-desktop-fixture"
BASE_URL = "https://github.com/Karapsin/vpn_control/releases"
HASH = re.compile("[0-9a-f]{64}")
MAX_FILE = 512 * 1024**2
MAX_BUNDLE = 2 * MAX_FILE + 10 * 1024**2


def need(ok, code):
    if not ok:
        raise ValueError(code)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def unique(items):
    result = dict(items)
    need(len(result) == len(items), "duplicate_json_field")
    return result


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique)


def uuid4(value):
    return str(uuid.UUID(value, version=4)) == value


def sync_dir(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def exclusive(path, data, mode=0o400):
    need(0 < len(data) <= 1024**2, "record_size")
    fd = os.open(path, os.O_WRONLY | os.O_EXCL | os.O_CREAT | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        os.fchmod(fd, mode)
        stream.flush()
        os.fsync(fd)
    sync_dir(path.parent)


def save(path, data, public=False):
    exclusive(path, canonical(data) + b"\n", 0o444 if public else 0o400)


def read(path, limit=65536, sealed=False):
    need(path.resolve(strict=True) == path, "indirect_record")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        info = os.fstat(f.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
             and not info.st_mode & (0o222 if sealed else 0o022)
             and 0 < info.st_size <= limit, "unsafe_record")
        raw = f.read(info.st_size + 1)
        need(len(raw) == info.st_size and os.fstat(f.fileno()).st_ctime_ns == info.st_ctime_ns,
             "record_changed")
        return raw


def validate_inventory(inv):
    need(set(inv) == {"sourceSha", "sourceFingerprint", "codeFingerprint", "artifactIds",
                      "guestRole", "distribution", "profile", "files"} and
         re.fullmatch("[0-9a-f]{40}", inv["sourceSha"]) and HASH.fullmatch(inv["sourceFingerprint"])
         and HASH.fullmatch(inv["codeFingerprint"]) and inv["guestRole"] == ROLE and
         inv["distribution"] == "fedora" and inv["profile"] == "package-update", "transfer_identity")
    files, ids = inv["files"], inv["artifactIds"]
    need(set(files) == EXPECTED and set(ids) == {"fixtureReceipt", "bundleManifest", "basePackage", "targetPackage"}
         and all(re.fullmatch("sha256-[a-f0-9]{64}", s) for s in ids.values()), "transfer_members")
    for name, row in files.items():
        limit = MAX_FILE if name in PACKAGE.values() else 1024**2
        need(set(row) == {"sizeBytes", "sha256"} and type(row["sizeBytes"]) is int and
             0 < row["sizeBytes"] <= limit and HASH.fullmatch(row["sha256"]), "transfer_row")
    need(ids["basePackage"] != ids["targetPackage"] and
         all(ids[label + "Package"] == "sha256-" + files[name]["sha256"]
             for label, name in PACKAGE.items()), "transfer_artifact_ids")


def validate_receipt(receipt, inv):
    ids, sha = inv["artifactIds"], inv["sourceSha"]
    need(receipt["schemaVersion"] == 1 and receipt["testOnly"] is True and
         receipt["productionTrustChanged"] is False and receipt["architecture"] == "x86_64" and
         receipt["nativeOs"].startswith("Linux-") and len(receipt["builds"]) == 2 and
         receipt["sourceFingerprint"] == inv["sourceFingerprint"] and receipt["sourceSha"] == sha and
         receipt["derivedFrom"] == dict(scope="rpm-only", sourceSha=sha,
             derivedFromArtifactId=ids["fixtureReceipt"], derivedFromSha256=ids["fixtureReceipt"][7:],
             basePackageArtifactId=ids["basePackage"], targetPackageArtifactId=ids["targetPackage"]),
         "receipt_provenance")
    for row, (label, version, number) in zip(receipt["builds"], BUILDS):
        rel = PACKAGE[label]
        name = Path(rel).name
        need((row["label"], row["version"], row["buildNumber"]) == (label, version, number) and
             row["sourceSha"] == sha and row["sourceFingerprint"] == inv["sourceFingerprint"] and
             row["codeFingerprint"] == inv["codeFingerprint"] and HASH.fullmatch(row["mainJarSha256"]) and
             re.fullmatch(r"lib/app/desktopApp-[0-9a-f]+\.jar", row["mainJar"]) and
             row["assets"] == [dict(inv["files"][rel], fileName=name, packageType="rpm", platform="linux",
                 architecture="x86_64", displayVersion=version,
                 downloadUrl=BASE_URL + "/download/" + RELEASE + "/" + name)], "receipt_package")
    need(receipt["manifest"] == dict(assets=receipt["builds"][1]["assets"], buildNumber=BUILDS[1][2],
         releaseNotesUrl=BASE_URL + "/tag/" + RELEASE, releaseTag=RELEASE, schemaVersion=1),
         "receipt_manifest")


def receive(stream, total, expected, on_file):
    need(0 < total <= MAX_BUNDLE and HASH.fullmatch(expected), "transfer_size")
    fingerprint = hashlib.sha256()
    remaining = total

    def take(n):
        nonlocal remaining
        need(0 < n <= remaining, "transfer_bound")
        data = stream.read(n)
        need(len(data) == n, "transfer_short")
        fingerprint.update(data)
        remaining -= n
        return data

    n = int.from_bytes(take(4), "big")
    need(n <= 65536, "transfer_manifest_length")
    raw = take(n)
    inv = decode(raw)
    need(raw == canonical(inv), "transfer_canonical")
    validate_inventory(inv)
    receipt = None
    for name, row in sorted(inv["files"].items()):
        # One bounded file at a time. Never interpret a transferred filename as a path
        # until the complete set has matched the fixed allowlist above.
        data = take(row["sizeBytes"])
        need(digest(data) == row["sha256"], "transfer_digest")
        if name == RECEIPT:
            receipt = decode(data)
            validate_receipt(receipt, inv)
            need(data == canonical(receipt) + b"\n", "receipt_not_canonical")
        on_file(name, data)
        del data
    need(not remaining and not stream.read(1) and fingerprint.hexdigest() == expected, "transfer_end")
    return inv, receipt


def intent(inv, correlation, trust):
    return dict(profile="package-update", distribution="fedora", guestRole=ROLE,
                correlationId=correlation, sourceSha=inv["sourceSha"],
                sourceFingerprint=inv["sourceFingerprint"], targetVersion=BUILDS[1][1],
                targetSha256=inv["files"][PACKAGE["target"]]["sha256"],
                fixtureReceiptArtifactId=inv["artifactIds"]["fixtureReceipt"],
                trustStoreSha256=trust, harnessSha256=inv["files"][PUB]["sha256"])


def check(*args, expected=0, binary=False):
    # Only bounded read-only observations and local fixture creation. The package
    # transaction has its own durable journal and never uses an observer timeout.
    proc = sp.run(args, stdin=sp.DEVNULL, capture_output=True, timeout=90)
    need(proc.returncode == expected and len(proc.stdout) <= 65536 and len(proc.stderr) <= 65536,
         "guest_check_failed_" + Path(args[0]).name)
    return proc.stdout if binary else proc.stdout.strip()


def check_boot(boot):
    need(BOOT.read_text().strip() == boot and uuid4(boot), "boot_changed")


def identity(boot):
    need(sys.platform == "linux" and sys.flags.isolated and sys.flags.dont_write_bytecode and
         os.getuid() == os.geteuid() == 0 and os.environ.get("SUDO_USER") == "vpnfixture" and
         os.environ.get("SUDO_UID") == os.environ.get("SUDO_GID") == "1000", "guest_setup_identity")
    os.environ.clear()
    os.environ.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LANG="C.UTF-8", LC_ALL="C.UTF-8",
                      HOME="/root", USER="root", LOGNAME="root")
    os.chdir("/")
    os.umask(0o077)
    check_boot(boot)
    user = pwd.getpwnam("vpnfixture")
    os_info = platform.freedesktop_os_release()
    pci = Path("/sys/bus/pci/devices/0000:00:01.0")
    need((user.pw_uid, user.pw_gid, user.pw_dir) == (1000, 1000, str(HOME)) and
         HOME.resolve(strict=True) == HOME and HOME.stat().st_uid == 1000 and
         (os_info["ID"], os_info["VERSION_ID"], os_info["VARIANT_ID"]) == ("fedora", "44", "cloud")
         and platform.node() == Path("/etc/hostname").read_text().strip() == "vpn-install-x86"
         and platform.machine() == "x86_64" and check("systemd-detect-virt", "--vm") == b"kvm"
         and (pci / "vendor").read_text().strip() == "0x1234" and (pci / "device").read_text().strip() == "0x1111",
         "guest_platform")
    for parent in (Path("/"), Path("/var"), Path("/var/lib")):
        data = parent.lstat()
        need(stat.S_ISDIR(data.st_mode) and data.st_uid == 0 and not data.st_mode & 0o022, "guest_ancestry")
    need(not os.path.lexists(STAGE.parent) and
         all(os.access("/usr/bin/" + tool, os.X_OK) for tool in
             ("rpm", "dnf", "openssl", "keytool", "pkexec", "xterm", "Xvfb", "xdotool", "script")),
         "guest_prerequisites")


def idle(boot, fresh):
    check_boot(boot)
    occupied = {b"vpn-control", b"sing-box", b"pkexec", b"pkttyagent", b"rpm", b"rpmdb",
                b"dnf", b"dnf5", b"packagekitd", b"trayer", b"pacman", b"apt", b"apt-get", b"dpkg"}
    need(not occupied.intersection(check("ps", "-eo", "comm=").split()) and
         not check("ip", "-o", "link", "show", "type", "tun") and
         check("systemctl", "is-active", "polkit") == b"active" and Path("/dev/pts").is_dir() and
         check("passwd", "-S", "vpnfixture").split()[1:2] in ([b"L"], [b"LK"]), "guest_not_idle_or_locked")
    absent = [Path("/var/lib/vpn-control-install-jobs"), HOME / ".vpn-control-desktop",
              HOME / ".tui-package-claim.json", Path("/var/lib/pacman/db.lck")]
    if fresh:
        absent += [Path("/opt/vpn-control"), Path("/usr/bin/vpn-control"), Path("/usr/local/bin/vpn-control")]
        need(check("rpm", "-q", "--quiet", "vpn-control", expected=1) == b"", "guest_already_installed")
    need(not any(os.path.lexists(p) for p in absent), "guest_reused")
    check("rpm", "--verifydb")


def publish(name, raw):
    file = STAGE / name
    fd = os.open(file, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o400)
    with os.fdopen(fd, "wb") as out:
        out.write(raw)
        out.flush()
        os.fchmod(fd, 0o444)
        os.fsync(fd)
    sync_dir(file.parent)


def recheck(inv):
    for name, row in inv["files"].items():
        path = STAGE / name
        info = path.lstat()
        need(path.resolve(strict=True) == path and stat.S_ISREG(info.st_mode) and info.st_uid == 0 and
             stat.S_IMODE(info.st_mode) == 0o444 and info.st_nlink == 1 and info.st_size == row["sizeBytes"],
             "staged_ownership")
        with path.open("rb") as f:
            need(hashlib.file_digest(f, "sha256").hexdigest() == row["sha256"], "staged_digest")


def ticks(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    need(fields[0] not in ("Z", "X") and int(fields[19]) > 0, "inactive_process")
    return int(fields[19])


def install(inv, receipt, boot, correlation):
    sys.path.insert(0, str(SCRIPTS))
    import rpm_public_update as rpm
    need(Path(rpm.__file__) == SCRIPTS / "rpm_public_update.py", "rpm_verifier")
    for label, version, _ in BUILDS:
        row = rpm.rpm_identity(sp.run, str(STAGE / PACKAGE[label]))
        need(row[:5] == ("vpn-control", "0", version, "1", "x86_64"), "rpm_package_identity")
    package = str(STAGE / PACKAGE["base"])
    check("rpm", "--install", "--test", package)
    idle(boot, True)
    command = ["dnf", "-y", "--disablerepo=*", "--setopt=install_weak_deps=False", "install", package]
    save(STATE / "install.intent", dict(boot=boot, correlationId=correlation, argv=command,
         packageSha256=inv["files"][PACKAGE["base"]]["sha256"], admitted=time.time_ns(), replayAllowed=False))
    child = sp.Popen(command, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.STDOUT, start_new_session=True, umask=0o022)
    save(STATE / "install.pid", dict(pid=child.pid, time=time.time_ns()))
    size, head, full = 0, bytearray(), hashlib.sha256()
    while chunk := child.stdout.read(65536):
        head.extend(chunk[:max(0, 65536 - len(head))])
        size += len(chunk)
        full.update(chunk)
    rc = child.wait()
    save(STATE / "install.exit", dict(pid=child.pid, exit=rc, size=size, digest=full.hexdigest(), time=time.time_ns()))
    if head:
        exclusive(STATE / "install.log", bytes(head))
    need(rc == 0, "base_transaction_failed")
    idle(boot, False)
    proof = rpm.verify_rpm_bundle_base(LAUNCHER, FIXTURE)
    base = receipt["builds"][0]
    need(proof["version"] == base["version"] and proof["codeFingerprint"] == inv["codeFingerprint"] and
         proof["sourceSha"] == inv["sourceSha"] and proof["sourceFingerprint"] == inv["sourceFingerprint"],
         "installed_image")
    for file in (LAUNCHER, LAUNCHER.parent.parent / base["mainJar"]):
        need(file.is_file() and all(p.lstat().st_uid == 0 and not p.lstat().st_mode & 0o022
             for p in (file, *file.parents)) and file.resolve(strict=True) == file, "installed_ownership")
    save(STATE / "installed.json", proof)
    return dict(installedBaseVersion=base["version"], installedPackageSha256=inv["files"][PACKAGE["base"]]["sha256"],
                codeFingerprint=proof["codeFingerprint"], cleanPackageDatabase=True,
                xdgUtilsAbsent=None, desktopDirectoryAbsent=None)


def probe(port, cert, peer, correlation, manifest, instance):
    body = canonical(manifest)
    with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
        sock.sendall(b"CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\n")
        header = b"HTTP/1.1 200 Connection Established\r\n\r\n"
        # A TCP header can arrive in more than one read, even on loopback.
        response = bytearray()
        while len(response) < len(header):
            block = sock.recv(len(header) - len(response))
            need(block, "probe_closed")
            response.extend(block)
        need(response == header, "probe_connect")
        context = ssl.create_default_context(cafile=str(cert))
        with context.wrap_socket(sock, server_hostname="github.com") as tls:
            need(digest(tls.getpeercert(binary_form=True)) == peer, "probe_certificate")
            tls.sendall(("GET /Karapsin/vpn_control/releases/latest/download/update-manifest.json "
                         "HTTP/1.1\r\nHost: github.com\r\nX-Vpn-Control-Probe-Id: " + correlation + "\r\n\r\n").encode())
            data = bytearray()
            while block := tls.recv(65536):
                data.extend(block)
                need(len(data) <= 65536, "oversize_probe")
    need(data == b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() +
         b"\r\nConnection: close\r\n\r\n" + body, "probe_body")
    event = FIXTURE / "probe-events" / (correlation + ".json")
    deadline = time.monotonic() + 5
    while not event.exists() or event.stat().st_nlink != 1:
        need(time.monotonic() < deadline, "probe_event_missing")
        time.sleep(0.05)
    need(decode(read(event)) == dict(schemaVersion=1, correlationId=correlation, serverInstanceId=instance,
         connectAccepted=True, tlsSucceeded=True, exactManifestGet=True, manifestSha256=digest(body),
         peerCertificateSha256=peer, servedBytes=len(body)), "probe_event")


def serve(inv, receipt, boot, correlation):
    cert = STAGE / "fixture-certificate.pem"
    key = STAGE / "fixture-private-key.pem"
    trust = STAGE / "trust.jks"
    ready_file = STATE / "ready.json"
    check("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
          "-subj", "/CN=github.com", "-addext", "subjectAltName=DNS:github.com", "-keyout", key, "-out", cert)
    need(stat.S_IMODE(key.lstat().st_mode) == 0o600, "private_fixture_key")
    check("keytool", "-importcert", "-noprompt", "-alias", "vpn-control-fixture", "-file", cert,
          "-keystore", trust, "-storetype", "PKCS12", "-storepass", "fixtureonly")
    trust.chmod(0o444)
    cert.chmod(0o444)
    peer = digest(ssl.PEM_cert_to_DER_cert(read(cert).decode("ascii")))
    need(digest(check("keytool", "-exportcert", "-alias", "vpn-control-fixture", "-keystore", trust,
         "-storetype", "PKCS12", "-storepass", "fixtureonly", binary=True)) == peer,
         "test_trust_certificate")
    argv = [sys.executable, "-EBs", str(STAGE / SERVER), "serve", "--directory", str(FIXTURE),
            "--certificate", str(cert), "--private-key", str(key), "--ready-file", str(ready_file),
            "--confirm-owned-disposable-guest", "--linux-update-wait-loss"]
    check_boot(boot)
    save(STATE / "server.intent", dict(boot=boot, argvSha256=digest(canonical(argv)),
         correlationId=correlation, replayAllowed=False))
    with (STATE / "server.log").open("xb") as log:
        proc = sp.Popen(argv, stdin=sp.DEVNULL, stdout=log, stderr=sp.STDOUT, start_new_session=True, close_fds=True)
    pid = proc.pid
    save(STATE / "server.pid", dict(pid=pid, time=time.time_ns()))
    start = ticks(pid)

    def alive():
        check_boot(boot)
        need(proc.poll() is None and ticks(pid) == start and Path(f"/proc/{pid}").stat().st_uid == 0 and
             os.path.samefile(f"/proc/{pid}/exe", sys.executable) and
             Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0") == [os.fsencode(v) for v in argv] + [b""],
             "server_identity")

    limit = time.monotonic() + 45
    # The fixture publishes with link(), fsync(), unlink(). Wait through the
    # short interval when both temporary and final names reference its inode.
    while not ready_file.exists() or ready_file.lstat().st_nlink != 1:
        alive()
        need(time.monotonic() < limit, "server_ready_missing")
        time.sleep(.1)
    alive()
    raw = read(ready_file)
    ready = decode(raw)
    port, instance = ready["port"], ready["serverInstanceId"]
    manifest = receipt["manifest"]
    need(uuid4(instance) and type(port) is int and 1024 <= port <= 65535 and ready == dict(
         port=port, serverInstanceId=instance, serverPid=pid, serverProcessStartIdentity=f"linux:{boot}:{start}",
         sourceFingerprint=inv["sourceFingerprint"], fixtureReceiptSha256=inv["files"][RECEIPT]["sha256"],
         manifestSha256=digest(canonical(manifest)), peerCertificateSha256=peer, manifest=manifest),
         "server_ready_mismatch")
    probe(port, cert, peer, correlation, manifest, instance)
    idle(boot, False)
    recheck(inv)
    alive()
    need(read(ready_file) == raw, "server_ready_changed")
    public = dict(port=port, sourceFingerprint=inv["sourceFingerprint"],
                  manifestSha256=ready["manifestSha256"], readySha256=digest(raw))
    worker = intent(inv, correlation, digest(read(trust, 1024**2, sealed=True)))
    save(STAGE / "public-fixture.json", public, public=True)
    save(STAGE / "worker-intent.json", worker, public=True)
    alive()
    return dict(serverPid=pid, serverStartTicks=start, readySha256=digest(raw),
                manifestSha256=ready["manifestSha256"], certificateSha256=digest(read(cert)),
                trustStoreSha256=worker["trustStoreSha256"], publicFixtureSha256=digest(canonical(public) + b"\n"),
                serverInstanceId=instance, peerCertificateSha256=peer, port=port), digest(canonical(worker) + b"\n")


def main():
    boot, correlation, expected, length = sys.argv[1:]
    need(uuid4(correlation) and HASH.fullmatch(expected) and length.isdecimal()
         and 0 < int(length) <= MAX_BUNDLE, "bad_arguments")
    identity(boot)
    idle(boot, True)
    STAGE.parent.mkdir(mode=0o700)
    sync_dir(STAGE.parent.parent)
    STAGE.mkdir(mode=0o700)
    STATE.mkdir(mode=0o700)
    claim = dict(boot=boot, correlationId=correlation, transferSha256=expected, sizeBytes=int(length),
                 replayAllowed=False, time=time.time_ns())
    save(STATE / "claim.json", claim)
    sync_dir(STAGE)
    sync_dir(STAGE.parent)
    phase = "receive"
    try:
        for directory in (FIXTURE, FIXTURE / "packages", FIXTURE / "packages/base",
                          FIXTURE / "packages/target", SCRIPTS):
            directory.mkdir(mode=0o700)
            directory.chmod(0o755)
        inv, receipt = receive(sys.stdin.buffer, int(length), expected, publish)
        save(STAGE / "transfer-manifest.json", inv)
        recheck(inv)
        phase = "install"
        baseline = install(inv, receipt, boot, correlation)
        phase = "serve"
        fixture, worker_hash = serve(inv, receipt, boot, correlation)
        result = dict(boot=boot, correlationId=correlation, transferSha256=expected,
                      baseline=baseline, fixture=fixture, workerIntentSha256=worker_hash,
                      publicCli=dict(polkitReady=True, ptyReady=True, credentialReady=True))
        phase = "publish"
        check_boot(boot)
        STAGE.chmod(0o755)
        STAGE.parent.chmod(0o755)
        save(STATE / "prepared.json", result)
        print(canonical(result).decode(), flush=True)
    except BaseException as error:
        save(STATE / "failed.json", dict(phase=phase, error=type(error).__name__, time=time.time_ns(),
             code=str(error) if isinstance(error, ValueError) and re.fullmatch("[a-z_]{1,60}", str(error))
             else "inspect_original_receipts", replayAllowed=False))
        raise SystemExit("Fedora setup stopped in " + phase + ". Inspect original guest receipts, never resubmit.")


if __name__ == "__main__":
    main()
