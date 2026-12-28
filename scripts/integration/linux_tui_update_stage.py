"""Direct offline 2.3.19 -> 2.4.0 discovery adapter. No transport or admission.

Pass the approved update directory containing pair/, custody/ and pinned/.
The owner independently binds source SHA, artifact IDs, guest generation,
and command + wire hashes before any action. Never treat a transfer or a
parsed preparation result as permission to act or evidence of an update.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import io
import re
import shlex
import tarfile
from pathlib import Path

from agent_tools import linux_deb_arch_guest_prepare as prep
from agent_tools import linux_deb_arch_guest_prepare_remote as remote
from agent_tools import native_scenario_bundle as scenario


# Under -IB, import only the same reviewed guest helper whose bytes go on the wire.
_HELPER = Path(__file__).resolve().with_name("linux_tui_fedora_stage.py")
_HELPER_SHA = "bbda883381ee5ce8f9ddc16607db69b91a55da741fafb2730ac582ec22edf134"
_PROGRAM = _HELPER.read_bytes()
if _HELPER.resolve(strict=True) != _HELPER or hashlib.sha256(_PROGRAM).hexdigest() != _HELPER_SHA:
    raise ValueError("Fedora helper differs")

from scripts.integration import linux_tui_fedora_stage as g

if Path(g.__file__) != _HELPER or g.read(_HELPER) != _PROGRAM:
    raise ValueError("Fedora helper origin differs")
need, digest, canonical, decode, read = g.need, g.digest, g.canonical, g.decode, g.read
_SCENARIO = "linux-public-update-driver"
_SCRIPTS = scenario._validate_scenario(_SCENARIO)
_REMOTE = "agent_tools/linux_deb_arch_guest_prepare_remote.py"
_EXTRAS = (_REMOTE, "scripts/prepare_linux_install_vm.py", "scripts/install_arch_desktop_update.sh",
           "agent_tools/linux_deb_arch_native_driver.py", "agent_tools/linux_deb_arch_rollback.py")
_KIND = {"ubuntu": "deb", "arch": "arch-bundle", "fedora": "rpm"}


@dataclass(frozen=True, repr=False)
class Stage:
    boot: str
    command: bytes
    wire: bytes
    transfer_sha256: str
    _records: bytes  # No mutable custody or manifest references escape.

    @property
    def request(self):
        return decode(self._records)[0]

    @property
    def admission(self):
        return decode(self._records)[1]

    @property
    def manifest(self):
        return decode(self._records)[2]

    def intent_fields(self):
        """Owner supplies its observer, admitted timestamp and, for Fedora, qemu identity."""
        fields = dict(boot=self.boot, command=digest(self.command), identity=self.request,
                      transfer=self.transfer_sha256, length=len(self.wire))
        if self.request["distribution"] == "fedora":
            fields.update(admissionSha256=digest(canonical(self.admission)), replayAllowed=False)
        return fields


def _request(source, distro, ids, correlation, boot, port):
    need(type(distro) is str and distro in _KIND
         and all(isinstance(s, str) and g.uuid4(s) for s in (correlation, boot))
         and isinstance(source, str) and prep._SHA.fullmatch(source)
         and type(ids) is dict and set(ids) == prep._REQUEST_ARTIFACTS
         and all(isinstance(v, str) and prep._ARTIFACT.fullmatch(v) for v in ids.values())
         and len(set(ids.values())) == len(ids), "invalid_update_identity")
    if distro == "fedora":
        need(type(port) is int and 1024 <= port <= 65535, "invalid_fedora_port")
        return prep.Request("package-update", distro, correlation, source, dict(ids), g.ROLE, port)
    r = prep.Request.parse(dict(profile="package-update", distribution=distro, sourceSha=source,
                                correlationId=correlation, artifactIds=ids))
    need(port is None or (type(port) is int and port == r.guest_port), "fixed_role_port")
    return r


def _command(r, boot, sha, length):
    need(g.HASH.fullmatch(sha) and type(length) is int and 0 < length <= remote._MAX_TRANSFER,
         "invalid_transfer")
    if r.distribution == "fedora":
        driver = shlex.join(["sudo", "-n", "/usr/bin/python3", "-IB", "-c", _PROGRAM.decode(),
                             boot, r.correlation_id, sha, str(length)])
        body = f"""test "$(systemd-detect-virt --vm)" = kvm
test "$(id -un):$(id -u):$(id -g):$HOME" = vpnfixture:1000:1000:/home/vpnfixture
{driver}"""
    else:
        token = "stderr=subprocess.DEVNULL,timeout=1800"
        need(remote._GUEST_BOOTSTRAP.count(token) == 1, "unexpected_bootstrap")
        bootstrap = remote._GUEST_BOOTSTRAP.replace(token, "stderr=None")
        body = f"""test "$(systemd-detect-virt --vm)" = kvm && test "$(id -un)" = vpnfixture || exit 95
test ! -e /opt/vpn-control && test ! -e /var/lib/vpn-control-parity && test ! -e /var/lib/vpn-control-install-jobs || exit 96
sudo -n env DEBIAN_FRONTEND=noninteractive /usr/bin/python3 -IB -c {shlex.quote(bootstrap)} {r.guest_role} {r.correlation_id} {sha} {length}"""
    guard = f'test "$(cat /proc/sys/kernel/random/boot_id)" = {boot}'
    return f"set -euo pipefail\n{guard}\n{body}\n{guard}\n".encode()


def _row(content):
    return dict(sizeBytes=len(content), sha256=digest(content))


def _sources(root, r, fingerprint):
    pair = root / "pair"
    snapshot = decode(read(pair / "snapshot.json", 8 * 1024**2))
    table = {row["path"]: row for row in snapshot["files"]}
    need(len(table) == len(snapshot["files"]) and snapshot["sourceHead"] == r.source_sha
         and snapshot["schemaVersion"] == 1 and snapshot["canonicalVersion"] == g.BUILDS[1][1]
         and snapshot["sourceFingerprint"] == fingerprint == digest(canonical(snapshot["files"])),
         "source_snapshot")
    scripts = {}
    for rel in (*_SCRIPTS, *_EXTRAS):
        raw = read(pair / "source" / rel, 1_000_000, sealed=True)
        need(raw == read(root / "pinned" / rel, 1_000_000)
             and all(table[rel][k] == v for k, v in _row(raw).items()), "source_file")
        scripts[rel] = raw
    need(read(Path(remote.__file__).resolve(), 1_000_000) == scripts[_REMOTE], "bootstrap_source")
    bundle = dict(schemaVersion=scenario.SCHEMA_VERSION, scenarioId=_SCENARIO,
                  files=[dict(path=p, **_row(scripts[p])) for p in _SCRIPTS])
    need(r.artifact_ids["bundleManifest"] == "sha256-" + digest(scenario._canonical_bytes(bundle)),
         "public_driver_inventory")
    return scripts


def _asset(kind, label, version, row):
    name = {"deb": f"vpn-control_{version}-1_amd64.deb",
            "arch-bundle": f"vpn-control-arch-x86_64-{version}.tar.gz",
            "rpm": Path(g.PACKAGE[label]).name}[kind]
    return dict(row, fileName=name, packageType=kind, platform="linux", architecture="x86_64",
                displayVersion=version, downloadUrl=f"{g.BASE_URL}/download/{g.RELEASE}/{name}")


def _manifest(assets):
    return dict(assets=assets, buildNumber=g.BUILDS[1][2], releaseNotesUrl=g.BASE_URL + "/tag/" + g.RELEASE,
                releaseTag=g.RELEASE, schemaVersion=1)


def _pair(root, r):
    pair, ids, kind = root / "pair", r.artifact_ids, _KIND[r.distribution]
    raw = read(pair / "fixture-receipt.json", 256 * 1024)
    receipt = decode(raw)
    fp, builds = receipt["sourceFingerprint"], receipt["builds"]
    code = builds[0]["codeFingerprint"]
    plan = decode(read(pair / "build-plan.json"))
    verification = decode(read(pair / "fixture-verification.json"))
    need("sha256-" + digest(raw) == ids["fixtureReceipt"] and "derivedFrom" not in receipt
         and plan["schemaVersion"] == receipt["schemaVersion"] == 1 and g.HASH.fullmatch(code)
         and receipt["testOnly"] is plan["testOnly"] is True and plan["sourceFingerprint"] == fp
         and receipt["productionTrustChanged"] is plan["productionTrustChanged"] is False
         and receipt["architecture"] == plan["architecture"] == "x86_64"
         and plan["packageFamily"] == "default" and plan["platform"] == "linux"
         and receipt["nativeOs"].startswith("Linux-") and len(builds) == len(plan["stages"]) == 2
         and receipt["manifest"] == _manifest(builds[1]["assets"]), "original_receipt")
    scripts = _sources(root, r, fp)
    paths, selected = {}, {}
    for build, stage, (label, version, number) in zip(builds, plan["stages"], g.BUILDS):
        need((build["label"], build["version"], build["buildNumber"]) == (label, version, number)
             and build["sourceFingerprint"] == fp and build["codeFingerprint"] == code
             and stage == {k: build[k] for k in ("buildNumber", "command", "directory", "label",
                                                  "preparation", "version")}
             and decode(read(pair / f"completed-{label}.json")) == dict(schemaVersion=1, record=build)
             and build["image"] == f"packages/{label}/vpn-control"
             and re.fullmatch(r"lib/app/desktopApp-[0-9a-f]+\.jar", build["mainJar"]), "same_source_build")
        image = pair / build["image"]
        marker = dict(testOnly=True, productionTrustChanged=False, sameSourceBuild=True,
                      sourceFingerprint=fp, version=version, codeFingerprint=code,
                      mainJar=build["mainJar"], mainJarSha256=build["mainJarSha256"])
        need(decode(read(image / "TEST-ONLY-INSTALL-FIXTURE.json")) == marker
             and digest(read(image / build["mainJar"], 128 * 1024**2)) == build["mainJarSha256"],
             "fixture_marker")
        need([a["packageType"] for a in build["assets"]] == ["deb", "rpm", "arch-bundle"],
             "package_families")
        asset = prep.acceptance._asset(build, kind)
        key = label + "Package"
        row = dict(sizeBytes=asset["sizeBytes"], sha256=ids[key][7:])
        need(type(row["sizeBytes"]) is int and 0 < row["sizeBytes"] <= g.MAX_FILE
             and asset == _asset(kind, label, version, row), "package_row")
        paths[key] = pair / "packages" / label / asset["fileName"]
        selected[label] = asset
    need(g.uuid4(verification["correlationId"]) and verification == dict(
        schemaVersion=1, testOnly=True, correlationId=verification["correlationId"], sourceHead=r.source_sha,
        sourceFingerprint=fp, baseRpmSha256=builds[0]["assets"][1]["sha256"],
        targetRpmSha256=builds[1]["assets"][1]["sha256"], baseVersion=g.BUILDS[0][1],
        targetVersion=g.BUILDS[1][1], codeFingerprint=code), "pair_verification")
    # DEB/Arch archive contains two entries per package plus in-memory originals.
    need(sum(a["sizeBytes"] for a in selected.values()) <= 360 * 1024**2, "staging_memory_budget")
    if kind != "rpm":
        scoped = prep.scoped_fixture_receipt(r, raw, paths)
    else:
        # package_pair also materializes two packages on disk. Keep its scoping in memory.
        scoped = receipt
        for item in (scoped, *builds):
            need(item.setdefault("sourceSha", r.source_sha) == r.source_sha, "scoped_source")
        for build in builds:
            build["assets"] = [selected[build["label"]]]
        scoped["manifest"] = _manifest(builds[1]["assets"])
        scoped["derivedFrom"] = dict(scope="rpm-only", sourceSha=r.source_sha,
            derivedFromArtifactId=ids["fixtureReceipt"], derivedFromSha256=digest(raw),
            basePackageArtifactId=ids["basePackage"], targetPackageArtifactId=ids["targetPackage"])
    packages = {}
    for label, asset in selected.items():
        content = read(paths[label + "Package"], asset["sizeBytes"], sealed=True)
        need(_row(content) == {k: asset[k] for k in ("sha256", "sizeBytes")}, "package_bytes")
        packages[label] = content
    return scripts, packages, scoped


def _transfer(r, scripts, packages, receipt):
    # The registered transfer_bundle() enters the artifact registry lock, checks
    # Git and reads a materialized scenario. Keep its transfer format unchanged.
    base, target = receipt["builds"]
    fp, code = receipt["sourceFingerprint"], base["codeFingerprint"]
    inv = dict(sourceSha=r.source_sha, sourceFingerprint=fp, guestRole=r.guest_role,
               artifactIds=r.artifact_ids)
    if r.distribution == "fedora":
        files = {path: scripts[path] for path in g.FILES}
        files.update({rel: packages[k] for k, rel in g.PACKAGE.items()})
        files[g.RECEIPT] = canonical(receipt) + b"\n"
        inv.update(profile=r.profile, distribution=r.distribution, codeFingerprint=code,
                   files={k: _row(v) for k, v in files.items()})
        g.validate_inventory(inv)
        g.validate_receipt(receipt, inv)
        header = canonical(inv)
        wire = b"".join([len(header).to_bytes(4, "big"), header, *(files[k] for k in sorted(files))])
        sha = digest(wire)
        need(g.receive(io.BytesIO(wire), len(wire), sha, lambda *_: None) == (inv, receipt), "rpm_transfer")
        admission = dict(testOnly=True, productionTrustChanged=False, sourceSha=r.source_sha,
            originalReceiptSha256=r.artifact_ids["fixtureReceipt"][7:],
            scopedReceiptSha256=inv["files"][g.RECEIPT]["sha256"], helperSha256=_HELPER_SHA,
            manifestSha256=digest(canonical(receipt["manifest"])), targetVersion=target["version"],
            baseRpmSha256=r.artifact_ids["basePackage"][7:], targetRpmSha256=r.artifact_ids["targetPackage"][7:],
            files=len(files), sizeBytes=len(wire), transferSha256=sha)
    else:
        ext = "deb" if r.distribution == "ubuntu" else "tar.gz"
        files = {"guest/" + k: v for k, v in scripts.items() if k != "scripts/prepare_linux_install_vm.py"}
        files.update({"host/worker.py": scripts[_REMOTE], "host/fixture_environment.py": scripts["scripts/fixture_environment.py"],
                      "host/prepare_linux_install_vm.py": scripts["scripts/prepare_linux_install_vm.py"],
                      "guest/" + g.RECEIPT: remote._canonical(receipt)})
        for build in (base, target):
            label = build["label"]
            name = build["assets"][0]["fileName"]
            files[f"guest/{label}.{ext}"] = files[f"guest/fixture/packages/{label}/{name}"] = packages[label]
        inv.update(schemaVersion=1, correlationId=r.correlation_id, guestPort=r.guest_port,
                   files={k: _row(v) for k, v in files.items()})
        files["transfer-manifest.json"] = remote._canonical(inv)
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w") as archive:
            for name, raw in sorted(files.items()):
                entry = tarfile.TarInfo(name)
                entry.mode, entry.size, entry.mtime = 0o400, len(raw), 0
                archive.addfile(entry, io.BytesIO(raw))
        wire = stream.getvalue()
        fixture = dict(sourceFingerprint=fp, codeFingerprint=code, packageType=_KIND[r.distribution],
                       baseVersion=base["version"], targetVersion=target["version"])
        admission = dict(inputsVerified=True, sourceSha=r.source_sha, guestRole=r.guest_role,
                         guestPort=r.guest_port, fixture=fixture, artifactIds=r.artifact_ids,
                         nativeActionAllowed=False)
    return wire, inv, admission


def build_stage(root: Path, *, source_sha: str, distribution: str, correlation_id: str,
                boot: str, artifact_ids: dict, guest_port: int | None = None) -> Stage:
    """Read only frozen pair inputs. Return the original direct command as data, never invoke it."""
    r = _request(source_sha, distribution, artifact_ids, correlation_id, boot, guest_port)
    custody = decode(read(root / "custody" / (distribution + ".json")))
    need(custody == dict(sourceSha=source_sha, distribution=distribution, profile=r.profile,
                         artifactIds=r.artifact_ids), "artifact_custody")
    wire, inv, admission = _transfer(r, *_pair(root, r))
    if distribution != "fedora":
        need(remote.verify_transfer(wire, r.guest_role, correlation_id, source_sha, r.artifact_ids)[0]
             == inv, "tar_transfer")
    sha = digest(wire)
    return Stage(boot, _command(r, boot, sha, len(wire)), wire, sha,
                 canonical([r.public_mapping(), admission, inv]))


def _result(request, admission, inv, boot, sha, raw):
    need(type(raw) is bytes and 0 < len(raw) <= 16384, "result_size")
    data = decode(raw)
    r = _request(request["sourceSha"], request["distribution"], request["artifactIds"],
                 request["correlationId"], boot, request["guestPort"])
    rpm = r.distribution == "fedora"
    ids, fp, files = r.artifact_ids, inv["sourceFingerprint"], inv["files"]
    need(request == r.public_mapping() and inv["guestRole"] == r.guest_role
         and inv["sourceSha"] == r.source_sha and inv["artifactIds"] == ids
         and g.HASH.fullmatch(fp) and g.HASH.fullmatch(sha), "result_request")
    if rpm:
        g.validate_inventory(inv)
        code = inv["codeFingerprint"]
        need(admission["transferSha256"] == sha and admission["helperSha256"] == _HELPER_SHA
             and admission["sourceSha"] == r.source_sha and admission["testOnly"] is True
             and admission["productionTrustChanged"] is False
             and admission["originalReceiptSha256"] == ids["fixtureReceipt"][7:]
             and admission["scopedReceiptSha256"] == files[g.RECEIPT]["sha256"]
             and admission["baseRpmSha256"] == ids["basePackage"][7:]
             and admission["targetRpmSha256"] == ids["targetPackage"][7:], "rpm_admission")
    else:
        code = admission["fixture"]["codeFingerprint"]
        need(inv["correlationId"] == r.correlation_id and inv["guestPort"] == r.guest_port
             and admission["sourceSha"] == r.source_sha and admission["artifactIds"] == ids
             and admission["inputsVerified"] is True and admission["nativeActionAllowed"] is False
             and admission["fixture"] == dict(sourceFingerprint=fp, codeFingerprint=code,
                 packageType=_KIND[r.distribution], baseVersion=g.BUILDS[0][1],
                 targetVersion=g.BUILDS[1][1]), "tar_admission")
    prefix = "" if rpm else "guest/"
    filename = _asset(_KIND[r.distribution], "target", g.BUILDS[1][1], {})["fileName"]
    row = files[prefix + "fixture/packages/target/" + filename]
    target = _asset(_KIND[r.distribution], "target", g.BUILDS[1][1], row)
    manifest_sha = digest(canonical(_manifest([target])))
    need(g.HASH.fullmatch(code) and row["sha256"] == ids["targetPackage"][7:] and
         (not rpm or admission["manifestSha256"] == manifest_sha), "target_manifest")
    server = data["fixture"]
    fields = {"readySha256", "manifestSha256", "certificateSha256", "trustStoreSha256", "publicFixtureSha256"}
    if rpm:
        fields.add("peerCertificateSha256")
    need(set(server) == fields | {"serverPid", "serverStartTicks"} | ({"port", "serverInstanceId"} if rpm else set())
         and all(type(server[k]) is int and server[k] > 0 for k in ("serverPid", "serverStartTicks"))
         and all(isinstance(server[k], str) and g.HASH.fullmatch(server[k]) for k in fields)
         and server["manifestSha256"] == manifest_sha, "fixture_server")
    fixture = dict(sourceFingerprint=fp, targetVersion=g.BUILDS[1][1])
    worker = prep.worker_intent_bytes(r, fixture, server["trustStoreSha256"], files[prefix + g.PUB]["sha256"])
    baseline = dict(installedBaseVersion=g.BUILDS[0][1], installedPackageSha256=ids["basePackage"][7:],
                    codeFingerprint=code, cleanPackageDatabase=True, xdgUtilsAbsent=None, desktopDirectoryAbsent=None)
    expected = dict(baseline=baseline, fixture=server, workerIntentSha256=digest(worker),
                    publicCli=dict(polkitReady=True, ptyReady=True, credentialReady=True))
    if rpm:
        public = dict(port=server["port"], readySha256=server["readySha256"],
                      sourceFingerprint=fp, manifestSha256=manifest_sha)
        need(type(server["port"]) is int and 1024 <= server["port"] <= 65535
             and g.uuid4(server["serverInstanceId"])
             and digest(canonical(public) + b"\n") == server["publicFixtureSha256"], "public_binding")
        expected.update(boot=boot, transferSha256=sha, correlationId=r.correlation_id)
    need(canonical(data) == canonical(expected), "guest_result")
    return data


def verify_result(stage: Stage, raw: bytes) -> dict:
    """Validate original stdout. Caller must check exit, original intent and stable guest separately."""
    try:
        return _result(stage.request, stage.admission, stage.manifest, stage.boot, stage.transfer_sha256, raw)
    except (AttributeError, TypeError, KeyError, ValueError, RecursionError):
        raise ValueError("Invalid update preparation result") from None
