"""Short-lived TLS fixtures for isolated parity emulators.

Only the CA setup and removal use the emulator's administrative shell. No
product operation is performed there. Product traffic uses Android's ordinary
trust store, with the extra CA visible only in this guest's Zygote namespace.
The host trust store and the emulator image stay unchanged.
"""
from __future__ import annotations

import datetime
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import tempfile
from contextlib import contextmanager
from typing import TYPE_CHECKING
import uuid

from scripts import android_fixture_trust as trust
from scripts.android_fixture_preflight import require_terminal_operation_history
from scripts import android_no_update_tls_preflight as tls
from scripts.android_parity import require

if TYPE_CHECKING:
    from scripts.android_parity import Device


def _check(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def _write(path: Path, data: bytes) -> None:
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as output:
        output.write(data)
        output.flush()
        os.fsync(output.fileno())


def _mint(root: Path, update: bool) -> tuple[Path, Path, Path]:
    """Mint separate server certificates for updates and controlled test endpoints."""
    # The CA signing key lives only in memory. The server key belongs to this
    # one temporary directory, outside the retained command and receipt tree.
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    _check(stat.S_IMODE(root.stat().st_mode) == 0o700 and root.stat().st_uid == os.getuid(),
           "The TLS fixture directory must be private")
    identity = uuid.uuid4().hex
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Disposable Android {identity}")])
    ca_key, key = (rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(2))
    now = datetime.datetime.now(datetime.timezone.utc)

    def certificate(name, public_key, authority):
        return (x509.CertificateBuilder().issuer_name(issuer).subject_name(name)
                .public_key(public_key).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(minutes=5))
                .not_valid_after(now + datetime.timedelta(hours=6))
                .add_extension(x509.BasicConstraints(ca=authority, path_length=0 if authority else None),
                               critical=True))

    ca = certificate(issuer, ca_key.public_key(), True).sign(ca_key, hashes.SHA256())
    common = "github.com" if update else "localhost"
    endpoints = [x509.DNSName(common)]
    if not update:
        endpoints.extend(x509.IPAddress(ipaddress.ip_address(address)) for address in
                         ("127.0.0.1", "10.0.2.2", "192.0.2.23", "192.0.2.24", "1.1.1.1", "1.0.0.1"))
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common)])
    leaf = (certificate(subject, key.public_key(), False)
            .add_extension(x509.SubjectAlternativeName(endpoints), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256()))
    ca_file, cert_file, key_file = root / "ca.pem", root / "server.pem", root / "server-key.pem"
    _write(ca_file, ca.public_bytes(serialization.Encoding.PEM))
    _write(cert_file, leaf.public_bytes(serialization.Encoding.PEM))
    _write(key_file, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
    return ca_file, cert_file, key_file


def _owned_guest(d: Device) -> str:
    _check(d.api in (29, 35) and re.fullmatch(r"emulator-[0-9]+", d.serial) and
           d.serial not in {"emulator-5682", "emulator-5684"} and
           d.avd not in {"vpn-control-parity113-api35", "vpn-control-parity116-api29"},
           "A fresh parity emulator is required")
    _check(tls.require_emulator_avd_name(d) == d.avd and
           d.shell("getprop", "ro.build.version.sdk") == str(d.api), "Emulator identity changed")
    boot = d.shell("cat", "/proc/sys/kernel/random/boot_id")
    _check(boot == str(uuid.UUID(boot)), "Cannot qualify the emulator boot")
    return boot


def require_adbd_reply(command, code, stdout, stderr):
    # A restarting guest daemon can close the control connection before the
    # client gets its reply. This permits observation only, never a retry.
    require(code == 0 or (code == 1 and stdout == b"" and
            stderr == f"adb: unable to connect for {command}: closed\n".encode()),
            "Unrecognized adbd transition result")


def verified_adbd(jobs, *, lease):
    """Check each raw root/unroot request against immediate same-target UID and boot observations."""
    waiting = []
    for job in jobs:
        argv = job["argv"]
        tail = argv[3:]
        if waiting:
            expected = waiting.pop(0)
            require(argv[:3] == target and tail == expected and job["returncode"] == 0 and
                    not job["stderr"], "Unconfirmed adbd transition")
            if tail[-1] == "id -u":
                require(job["stdout"].strip() == uid, "Wrong adbd UID after restart")
            elif tail[-1].endswith("qemu.avd_name"):
                names.add(job["stdout"].decode().strip())
            elif tail[-1] == "getprop ro.build.version.sdk":
                require(names - {""} == {binding["avd"]} and
                        job["stdout"].decode().strip() == str(binding["api"]), "Wrong emulator after restart")
            elif not waiting:
                require(job["stdout"].decode().strip() == lease["bootId"], "Guest changed during adbd restart")
        elif Path(argv[0]).name == "adb" and tail in (["root"], ["unroot"]):
            require_adbd_reply(tail[0], job["returncode"], job["stdout"], job["stderr"])
            target = argv[:3]
            binding = lease["binding"]
            require(target[1:] == ["-s", binding["serial"]], "Wrong adbd target")
            uid = b"0" if tail == ["root"] else b"2000"
            names = set()
            waiting = [["wait-for-device"], ["shell", "-T", "id -u"],
                       ["shell", "-T", "getprop ro.kernel.qemu.avd_name"],
                       ["shell", "-T", "getprop ro.boot.qemu.avd_name"],
                       ["shell", "-T", "getprop ro.build.version.sdk"],
                       ["shell", "-T", "cat /proc/sys/kernel/random/boot_id"]]
        yield job
    require(not waiting, "Missing adbd restart proof")


def _adbd(d: Device, boot: str, *, elevated: bool) -> None:
    """Wait for the expected ADB generation after changing only guest adbd."""
    _check(_owned_guest(d) == boot, "Emulator boot changed during fixture preparation")
    _check(d.shell("id", "-u") == ("2000" if elevated else "0"), "Unexpected prior guest shell UID")
    action = "root" if elevated else "unroot"
    result = d.adb_run(action, expect=(0, 1))
    require_adbd_reply(action, result.returncode, result.stdout, result.stderr)
    d.adb_run("wait-for-device", timeout=45)
    _check(d.shell("id", "-u") == ("0" if elevated else "2000") and _owned_guest(d) == boot,
           "Unexpected guest shell identity")


def _zygote(d: Device) -> tuple[str, str]:
    pid = d.shell("pidof", "zygote64")
    _check(re.fullmatch(r"[1-9][0-9]*", pid), "Expected exactly one 64-bit Zygote")
    fields = d.shell("cat", f"/proc/{pid}/stat").rsplit(")", 1)[-1].split()
    _check(len(fields) > 19 and fields[19].isdecimal(), "Zygote generation is unavailable")
    return pid, fields[19]


def _namespace_hash(d: Device, pid: str, path: str) -> str:
    fields = d.shell("nsenter", "-t", pid, "-m", "--", "sha256sum", path).split()
    _check(len(fields) == 2 and fields[1] == path, "Unexpected trust certificate path")
    return fields[0]


@contextmanager
def trusted(d: Device, *, update: bool = False):
    """Enter with an idle, stopped app. Expose a server certificate and key as paths."""
    d.verify_identity()
    boot = _owned_guest(d)
    _check(d.shell("id", "-u") == "2000", "Expected public ADB at fixture admission")
    status = d.json("status")
    _check(status["data"].get("runtimeRunning") is False and
           status["data"].get("runtimeObservation") == "stopped", "Fixture setup requires a stopped runtime")
    history = d.json("operations", "list")
    require_terminal_operation_history(history, status["controllerId"])
    d.stop_app()

    target = tls.require_ca_store_target("/apex/com.android.conscrypt/cacerts" if d.api == 35
                                         else "/system/etc/security/cacerts")
    label = tls.device_label(d, target)
    staging = "/data/local/tmp/vpn-control-ca-" + uuid.uuid4().hex
    tls.require_task_staging(staging)
    with tempfile.TemporaryDirectory(prefix="android-parity-tls-") as scratch:
        ca, leaf, key = _mint(Path(scratch), update)
        trust.require_device_time_within_certificates(int(d.shell("date", "+%s")), ca, leaf)
        entry = trust.android_ca_store_filename(ca)
        staged = trust.require_android_ca_store_entry(ca, staging, f"{staging}/{entry}")
        digest = hashlib.sha256(ca.read_bytes()).hexdigest()
        record = {"serial": d.serial, "api": d.api, "avd": d.avd, "boot": boot,
                  "staging": staging, "target": target, "entry": entry, "sha256": digest,
                  "serverSha256": hashlib.sha256(leaf.read_bytes()).hexdigest()}
        evidence = d.root / ("tls-" + uuid.uuid4().hex)
        evidence.mkdir(mode=0o700)

        def log(name, **extra):
            _write(evidence / (name + ".json"), json.dumps({**record, **extra}, sort_keys=True).encode())

        log("setup-intent")
        has_stage = attempted = mounted = False
        # None means a switch is unconfirmed. Never resubmit it during cleanup.
        elevated = None
        try:
            _adbd(d, boot, elevated=True)
            elevated = True
            pid, ticks = _zygote(d)
            record.update(zygotePid=pid, zygoteTicks=ticks)
            d.shell("mkdir", "-m", "0755", staging)
            has_stage = True
            d.shell("cp", "-a", target + "/.", staging + "/")
            d.shell("test", "!", "-e", staged)
            d.adb_run("push", str(ca), staged)
            d.shell("chmod", "0755", staging)
            d.shell("chmod", "0644", staged)
            entries = tls.relabel_staged_ca_store(d, staging, label)
            _check(staged in entries and tls.device_label(d, staged) == label, "CA relabel failed")
            trust.require_android_certificate_store_layout(
                stat.S_IMODE(ca.parent.stat().st_mode), tls.device_mode(d, staging), tls.device_mode(d, staged),
                tls.device_label(d, staging), label)
            _check(_zygote(d) == (pid, ticks), "Zygote changed before CA setup")
            log("mount-intent")
            attempted = True
            d.shell(*trust.zygote_bind_mount_argv(pid, staging, target))
            mounted = True
            _check(_namespace_hash(d, pid, f"{target}/{entry}") == digest, "CA mount digest changed")
            elevated = None
            _adbd(d, boot, elevated=False)
            elevated = False
            d.verify_identity()
            log("public-shell", uid=2000)
            yield leaf, key
        finally:
            try:
                if mounted:
                    _check(elevated is not None, "Unresolved adbd switch, preserve the mount")
                    if not elevated:
                        _adbd(d, boot, elevated=True)
                        elevated = True
                    _check(_zygote(d) == (pid, ticks) and
                           _namespace_hash(d, pid, f"{target}/{entry}") == digest,
                           "Mount ownership changed, preserve the fixture for recovery")
                    log("unmount-intent")
                    d.shell("nsenter", "-t", pid, "-m", "--", "umount", target)
                    # Android 10 supplies test as a shell builtin only.
                    d.shell("nsenter", "-t", pid, "-m", "--", "sh", "-c", 'test ! -e "$1"',
                            "verify-ca-absence", f"{target}/{entry}")
                    attempted = False
                if has_stage and not attempted:
                    d.shell("rm", "-r", staging)
                    d.shell("test", "!", "-e", staging)
                elif attempted:
                    log("retained-unknown")
            finally:
                if elevated:
                    _adbd(d, boot, elevated=False)
                d.verify_identity()
            if not attempted:
                log("trust-removed", uid=2000)
