"""Guest-only Linux update HTTPS fixture. No changes to system or application trust."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess as sp
import sys
import time
import uuid


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def save(path, value):
    with path.open("x") as stream:
        json.dump(value, stream, sort_keys=True)
        stream.flush()
        os.fsync(stream.fileno())
    fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def package_pair(root, stage, request):
    """Derive a single-family manifest without changing frozen upstream inputs."""
    family = request["family"]
    require(family in ("deb", "rpm"), "Unrecognized package family")
    fixture = stage / "fixture"
    original = fixture / "fixture-receipt.json"
    receipt = json.loads(original.read_bytes())
    base, target = receipt["builds"]
    require(receipt["testOnly"] is True and receipt["productionTrustChanged"] is False
            and receipt["manifest"]["assets"] == target["assets"]
            and base["codeFingerprint"] == target["codeFingerprint"]
            and base["version"] != target["version"], "Invalid Linux update pair")
    data = root / "update-fixture"
    data.mkdir(mode=0o700)
    for item in (receipt, base, target):
        require(item.setdefault("sourceSha", request["sourceSha"]) == request["sourceSha"]
                and item["sourceFingerprint"] == receipt["sourceFingerprint"], "Fixture source mismatch")
    for label, build in (("base", base), ("target", target)):
        asset, = [item for item in build["assets"] if item["packageType"] == family]
        name = asset["fileName"]
        require(label == build["label"] and Path(name).name == name and name.endswith("." + family)
                and asset["platform"] == "linux" and asset["displayVersion"] == build["version"]
                and asset["sha256"] == request[label + "Sha256"], "Invalid Linux asset")
        rel = Path("packages") / label / name
        source = fixture / rel
        require(source.resolve(strict=True) == source and source.is_file()
                and source.stat().st_size == asset["sizeBytes"]
                and digest(source) == asset["sha256"], "Package size or digest mismatch")
        out = data / rel
        out.parent.mkdir(mode=0o700, parents=True)
        shutil.copyfile(source, out)
        out.chmod(0o400)
        require(digest(out) == asset["sha256"], "Staged package changed")
        build["assets"] = [asset]
    receipt["manifest"]["assets"] = target["assets"]
    save(data / "fixture-receipt.json", receipt)
    save(root / "fixture-origin.json", {"original": digest(original), "derived": digest(data / "fixture-receipt.json")})
    return receipt


def close_update(root: Path, process):
    """Close only the disposable Python server owned by this invocation."""
    if process.poll() is None:
        process.terminate()
    exit_code = process.wait(timeout=10)
    (root / "fixture-key.pem").unlink(missing_ok=True)
    save(root / "server-exit.json", {"pid": process.pid, "exit": exit_code})


def prepare_update(root: Path, stage: Path, request: dict, paced=False, traffic_cert=None):
    """Return the verified server handle and per-process JVM environment."""
    import linux_rpm_fixture_server_guest as tls

    require(os.getuid() != 0 and Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            == request["bootId"], "Disposable guest identity changed")
    receipt = package_pair(root, stage, request)
    cert, key = root / "fixture.pem", root / "fixture-key.pem"
    trust, ready = root / "fixture.p12", root / "ready.json"
    scripts = stage / "source/scripts"
    server = None

    def checked(role, *args):
        with (root / (role + ".err")).open("xb") as err, (root / (role + ".out")).open("xb") as out:
            sp.run(args, stdin=sp.DEVNULL, stdout=out, stderr=err, timeout=60, check=True)
        return (root / (role + ".out")).read_text().strip()

    try:
        checked("cert", "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                "-out", cert, "-days", "2", "-subj", "/CN=github.com", "-addext", "subjectAltName=DNS:github.com")
        make = root / "MakeTrust.java"
        make.write_text(tls._MAKE_TRUST_JAVA)
        checked("trust", "java", make, cert, trust)
        if traffic_cert:
            checked("trust-traffic", "keytool", "-importcert", "-noprompt", "-alias", "traffic",
                    "-file", traffic_cert, "-keystore", trust, "-storetype", "PKCS12",
                    "-storepass", tls._probe_trust_password_property()[0].split("=", 1)[1])
        args = [sys.executable, "-EBs", scripts / "prepare_desktop_update_fixture.py", "serve",
                "--directory", root / "update-fixture", "--certificate", cert, "--private-key", key,
                "--ready-file", ready, "--confirm-owned-disposable-guest"]
        if paced:
            args.append("--linux-update-wait-loss")
        with (root / "https.out").open("xb") as out, (root / "https.err").open("xb") as err:
            server = sp.Popen(args, stdin=sp.DEVNULL, stdout=out, stderr=err, start_new_session=True)
        save(root / "https-pid.json", {"pid": server.pid, "started": time.time_ns()})
        for _ in range(300):
            if ready.exists():
                break
            require(server.poll() is None, "Fixture server exited")
            time.sleep(.1)
        info = json.loads(ready.read_bytes())
        peer = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
        manifest = hashlib.sha256(json.dumps(receipt["manifest"], sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        require(info["serverPid"] == server.pid and info["manifestSha256"] == manifest
                and info["fixtureReceiptSha256"] == digest(root / "update-fixture/fixture-receipt.json")
                and info["peerCertificateSha256"] == peer, "Unexpected fixture server identity")
        options = [f"-D{scheme}.proxy{key}={value}" for scheme in ("http", "https")
                   for key, value in (("Host", "127.0.0.1"), ("Port", info["port"]))]
        options += [f"-Djavax.net.ssl.trustStore={trust}", "-Djavax.net.ssl.trustStoreType=PKCS12",
                    *tls._probe_trust_password_property()]
        probe = root / "FixtureProbe.java"
        probe.write_text(tls._PROBE_JAVA)
        require(checked("probe", "java", *options, probe, str(uuid.uuid4()), manifest, peer) == manifest,
                "Private fixture probe failed")
        save(root / "trust.json", {"manifest": manifest, "peer": peer, "trustStore": digest(trust)})
        return server, dict(os.environ, JAVA_TOOL_OPTIONS=" ".join(options))
    except BaseException:
        if server is not None:
            close_update(root, server)
        else:
            key.unlink(missing_ok=True)
        raise
