"""Fixed fresh and upgrade package steps for an independently admitted Linux guest."""
from __future__ import annotations

from dataclasses import dataclass, replace
import json
from pathlib import Path, PurePosixPath
import re
import shlex
from types import MappingProxyType
from typing import Mapping

from scripts.integration import linux_tui_collect as collector
from scripts.integration import linux_tui_package as package
from scripts.integration import linux_tui_receipts as receipts
from scripts.integration import linux_tui_upload as transfer
from scripts.integration.linux_acceptance_desktop_contract import PAYLOAD as DESKTOP
from scripts.integration.linux_acceptance_terminal_contract import PAYLOAD as TERMINAL
from scripts.integration.linux_tui_recipe import (
    DRIVER, DRIVERS, HOME, PACK, Guest, Result, Session, canonical, document, need, same, sha,
)

_MIB = 1024 * 1024
_HARNESS = frozenset(f"scripts/linux_tui_{name}.py" for name in receipts.MODULES)
_DRIVERS = _HARNESS.union(DESKTOP, TERMINAL, {"scripts/linux_tui_guest.py", "scripts/linux_tui_install.py"})
_TARGETS = {
    "deb": "desktopApp/build/compose/binaries/main/deb/vpn-control_2.4.0-1_amd64.deb",
    "rpm": "desktopApp/build/compose/binaries/main/rpm/vpn-control-2.4.0-1.x86_64.rpm",
    "arch": "dist/arch/vpn-control-arch-x86_64-2.4.0.tar.gz",
}
_RUNTIME = "desktopApp/src/main/resources/bin/linux-amd64/sing-box"


@dataclass(frozen=True)
class Inputs:
    """The coordinator certifies the stage and independent build and driver commitments."""
    mode: str
    files: Mapping[str, bytes]
    manifest_sha256: str
    target_bytes: int
    artifact_index: bytes
    artifact_index_sha256: str
    drivers_sha256: str

    def __post_init__(self):
        object.__setattr__(self, "files", MappingProxyType(dict(self.files)))


# The reviewed command bodies are constants. Only the exact qualified Fedora
# status can select the alternate check for its hostname warning.
_INIT = (
    'umask 077; sudo -n cloud-init status --wait; . /etc/os-release; printf "%s\\n" "$PRETTY_NAME"; '
    'df -h /; test ! -e /opt/vpn-control; test ! -e "$HOME/.vpn-control-desktop"; test -c /dev/net/tun; '
    'sudo -n true; test -z "$(ip -o link show type tun)"; command -v pkexec; systemctl is-active polkit; '
    'uname -m; id -un'
)
_FEDORA_INIT = (
    "umask 077; test ! -f boot-readiness.json; rc=0; export LC_ALL=C.UTF-8; "
    "/usr/bin/sudo -n /usr/bin/cloud-init status --long --format=json >boot-readiness.json || rc=$?; "
    """python3 -IB - "$rc" <<'PY'
from pathlib import Path
import sys,platform,json,pwd,os
r=json.loads(Path('boot-readiness.json').read_bytes())
message='Failed to set the hostname to vpn-install-x86 (vpn-install-x86)'
if r.get('errors')!=[] or r.get('status')!='done' or r['datasource']!='nocloud' or r.get('stage')!=None:raise ValueError('initialization unfinished')
issues=r['recoverable_errors']
assert sys.argv[1] in ('0','2')
if sys.argv[1]=='2':
 assert r['extended_status']=='degraded done' and list(issues)==['WARNING'] and issues['WARNING'] and set(issues['WARNING'])=={message}
else:assert sys.argv[1]=='0' and not issues
s=platform.freedesktop_os_release()
assert (s['ID'],s['VERSION_ID'],s['VARIANT_ID'])==('fedora','44','cloud')
assert (platform.node(),platform.machine(),os.getuid(),os.getgid())==('vpn-install-x86','x86_64',1000,1000)
assert Path('/etc/hostname').read_text().strip()==platform.node()
print('Original init status confirmed against current static and running hostname')
PY
"""
    'test "$(hostnamectl hostname)" = vpn-install-x86; test ! -e /opt/vpn-control; '
    'test ! -e "$HOME/.vpn-control-desktop"; test -c /dev/net/tun; sudo -n true; '
    'test -z "$(ip -o link show type tun)"; command -v pkexec keytool rpm dnf; systemctl is-active polkit; '
    'uname -m; id -un; df -h /; rpm -q --whatprovides java-headless; sudo -n rpm --verifydb; '
    'for c in vpn-control sing-box pkexec apt dpkg dnf dnf5 rpm pacman packagekitd; '
    'do if pgrep -x "$c"; then exit 78; fi; done'
)
_DEPENDENCIES = {
    "deb": (
        'umask 077; packages=(xterm xfonts-base xvfb xdotool xauth x11-utils trayer dbus-x11 libgl1-mesa-dri '
        'libayatana-appindicator3-1 libdbusmenu-gtk3-4 fonts-noto-core fonts-noto-cjk); '
        'test ! -f "$HOME/deps-plan-deps"; sudo -n env DEBIAN_FRONTEND=noninteractive apt-get -s '
        '--no-install-recommends install "${packages[@]}" >"$HOME/deps-plan-deps" 2>&1; '
        "if grep -Eq '^(Remv |Inst vpn-control )' \"$HOME/deps-plan-deps\"; then exit 78; fi; "
        'sudo -n env DEBIAN_FRONTEND=noninteractive apt-get -y --no-install-recommends install '
        '"${packages[@]}" >"$HOME/deps-out-deps" 2>&1; sudo -n dpkg --audit; '
        'command -v xterm Xvfb xdotool trayer; test -z "$(sudo -n dpkg --audit)"'
    ),
    "rpm": (
        'umask 077; packages=(xorg-x11-server-Xvfb xterm xdotool xorg-x11-fonts-misc xorg-x11-xauth '
        'util-linux-script openssh-clients); test ! -f "deps-plan-deps"; rc=0; sudo -n env LC_ALL=C '
        'dnf --assumeno install "${packages[@]}" >"deps-plan-deps" 2>&1 || rc=$?; '
        'test $rc -eq 1 || test $rc -eq 0; '
        "if grep -Ei '([Nn]o match|^[[:space:]]*[Rr]emov(e|ing|als?):|[Ee]rasing|[Dd]owngrade|vpn-control|"
        "[Ff]ailed to resolve|[Cc]onflict)' \"deps-plan-deps\"; then exit 78; fi; "
        "grep -qE 'Installing|Nothing to do' \"deps-plan-deps\"; "
        'sudo -n env LC_ALL=C dnf -y install "${packages[@]}" >"deps-out-deps" 2>&1; '
        'sudo -n rpm --verifydb; command -v xterm Xvfb xdotool ssh-keygen script; '
        """printf "%s\\n" 'dependencies verified'"""
    ),
    "arch": (
        'umask 077; test -z "$(ip -o link show type tun)"; test ! -f /var/lib/pacman/db.lck; '
        'test ! -e /opt/vpn-control; test ! -e /var/lib/vpn-control-install-jobs; '
        'if ps -C vpn-control -C sing-box -C pacman -C packagekitd -C pkexec -o comm=; then exit 78; fi; '
        'packages=(libcap desktop-file-utils hicolor-icon-theme xorg-server-xvfb xterm xorg-fonts-misc '
        'xdotool xorg-xauth xorg-xdpyinfo ttf-dejavu openssh util-linux python tar gzip gawk curl procps-ng '
        'iproute2 glibc findutils fontconfig mesa gtk3); test ! -f "deps-plan-deps"; pacman -Q >"deps-begin-deps"; '
        "sudo -n env LC_ALL=C pacman -Syu --needed --noconfirm --print --print-format '%n %v' "
        '"${packages[@]}" >"deps-plan-deps" 2>"deps-plan-errors-deps"; '
        "if grep -Ei '(^vpn-control |[Cc]onflict|[Ee]rror:|[Rr]eplac(e|ing) )' "
        '"deps-plan-deps" "deps-plan-errors-deps"; then exit 79; fi; '
        'sudo -n env LC_ALL=C pacman -Su --needed --noconfirm "${packages[@]}" >"deps-out-deps" 2>&1; '
        'sudo -n pacman -Dk; pacman -Q "${packages[@]}" >"deps-end-deps"; '
        'command -v xterm Xvfb xdotool ssh-keygen setcap getcap script; test ! -e /opt/vpn-control; '
        """test ! -f /var/lib/pacman/db.lck; printf "%s\\n" 'dependencies verified'"""
    ),
}


def _initial(guest: Guest) -> str:
    clean = dict(guestBootId=guest.boot, cloudInit="done")
    if same(guest.cloud, clean):
        return _FEDORA_INIT + '\ntest "$rc" = 0' if guest.family == "rpm" else _INIT
    digest = guest.cloud.get("cloudStatusSha256")
    need(guest.family == "rpm" and type(digest) is str and receipts.DIGEST(digest)
         and same(guest.cloud, dict(clean, hostnameWarning="fedora44-nocloud", cloudStatusSha256=digest)),
         "Unqualified guest readiness")
    return (_FEDORA_INIT + '\ntest "$rc" = 2'
            + "\nprintf '%s  boot-readiness.json\\n' " + digest + " | sha256sum --check --status -")


def _identity(guest: Guest, mode: str) -> str:
    need(type(guest.family) is str and guest.family in _TARGETS
         and package.FAMILIES[guest.family][0] == guest.distribution,
         "Wrong package distribution")
    need(type(mode) is str and mode in ("fresh", "upgrade") and mode in guest.tokens, "Missing package task")
    token = guest.tokens[mode]
    ids = (guest.deployment, guest.boot, token)
    need(all(type(v) is str and receipts.UUID(v) for v in ids) and len(set(ids)) == 3
         and list(guest.tokens.values()).count(token) == 1, "Reused package identity")
    need(type(guest.source) is str and re.fullmatch("[a-f0-9]{40}", guest.source)
         and guest.source != package.BASE_SHA and type(guest.target) is str and receipts.DIGEST(guest.target),
         "Invalid package source")
    need(package.DRIVER == DRIVER and (package.BASE, package.TARGET) == ("2.3.19", "2.4.0"),
         "Unexpected package versions")
    need(type(guest.collector) is bytes and guest.collector == Path(collector.__file__).read_bytes(),
         "Collector differs from the admitted module")
    return token


def _build(guest: Guest, inputs: Inputs) -> None:
    raw = inputs.artifact_index
    need(type(raw) is bytes and 0 < len(raw) <= _MIB and sha(raw) == inputs.artifact_index_sha256,
         "Build inventory changed")
    entries = {}
    for line in raw.decode("ascii").splitlines():
        digest, sep, name = line.partition("  ")
        need(sep and name not in entries and receipts.DIGEST(digest), "Invalid build inventory")
        entries[name] = digest
    need(entries.keys() == {*_TARGETS.values(), _RUNTIME}
         and entries[_TARGETS[guest.family]] == guest.target, "Build does not certify this package")


def _release(files, family, name, facts):
    raw = files["base/update-manifest.json"]
    manifest = document(raw)
    kind = "arch-bundle" if family == "arch" else family
    assets = manifest.get("assets")
    need(manifest.get("releaseTag") == "v" + package.BASE and type(assets) is list
         and all(type(item) is dict for item in assets), "Wrong published base release")
    matching = [item for item in assets if item.get("packageType") == kind]
    expected = dict(fileName=name, platform="linux", architecture="x86_64", displayVersion=package.BASE,
                    sha256=facts["sha256"], sizeBytes=facts["size"])
    need(len(matching) == 1 and same({k: matching[0].get(k) for k in expected}, expected),
         "Published base metadata mismatch")
    lines = files["base/SHA256SUMS.txt"].decode().splitlines()
    for asset, digest in ((name, facts["sha256"]), ("update-manifest.json", sha(raw))):
        suffix = "  " + asset
        need([line for line in lines if line.endswith(suffix)] == [digest + suffix],
             "Published base checksum mismatch")


def _stage(guest: Guest, inputs: Inputs) -> tuple[dict, dict, dict]:
    """Check exact frozen content. The coordinator separately certifies its provenance."""
    family, files = guest.family, dict(inputs.files)
    base = package.package_name(family, package.BASE)
    packages = dict(base="base/" + base, target="target/" + PurePosixPath(_TARGETS[family]).name)
    scripts = {DRIVER, *_HARNESS}
    names = set(packages.values())
    names.update(scripts | {"base/SHA256SUMS.txt", "base/update-manifest.json", "manifest.json"})
    if family == "arch":
        names.update(f"{side}/{name}" for side in packages
                     for name in ("arch_install.sh", "install_arch_desktop_update.sh"))
    need(files.keys() == names and guest.drivers.keys() == _DRIVERS, "Incomplete package stage")
    need(all(type(data) is bytes and 0 < len(data) <= 4 * _MIB for data in guest.drivers.values())
         and all(type(files[k]) is bytes and 0 < len(files[k]) <= 4 * _MIB for k in names - set(packages.values())),
         "Invalid driver or metadata size")
    stage = transfer.hashes(files)
    drivers = transfer.hashes(guest.drivers)
    need(stage["manifest.json"] == inputs.manifest_sha256
         and type(inputs.target_bytes) is int and inputs.target_bytes == len(files[packages["target"]])
         and stage[packages["target"]] == guest.target, "Wrong target or stage pin")
    need(sha(canonical(drivers)) == inputs.drivers_sha256 and files[DRIVER] == Path(package.__file__).read_bytes()
         and all(stage[path] == drivers[path] for path in _HARNESS), "Package drivers changed")

    details = {path: dict(size=len(files[path]), sha256=digest)
               for path, digest in stage.items() if path != "manifest.json"}
    _release(files, family, base, details[packages["base"]])
    manifest = dict(family=family, baseVersion=package.BASE, targetVersion=package.TARGET,
                    baseSha=package.BASE_SHA, targetSha=guest.source, packages=packages, files=details)
    need(files["manifest.json"] == (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode(),
         "Stage manifest differs from the original files")
    pins = dict(family=family, mode=inputs.mode, source=guest.source, boot=guest.boot, baseSource=package.BASE_SHA,
                baseVersion=package.BASE, targetVersion=package.TARGET, targetSha256=guest.target,
                manifestSha256=inputs.manifest_sha256)
    receipts._stage(manifest, pins)
    return stage, drivers, pins


def _commands(guest, inputs, stage, drivers):
    family = guest.family
    lock = transfer.lock_command(PACK, stage) + "\n"
    driver = PACK + "/" + DRIVER
    fresh = family != "deb"
    idle = "import runpy;runpy.run_path(" + repr(driver) + ")['idle'](fresh=" + str(fresh) + ")"
    deps = lock + shlex.join(("/usr/bin/python3", "-IBS", "-c", idle)) + "\n"
    if family == "deb":
        deps += 'test "$(dpkg-query -W -f=\'${Version}\' vpn-control)" = 2.4.0-1\n'
    elif family == "rpm":
        deps += ("rpm -qa --qf '%{NAME}\\n' >deps-existing-rpm\n"
                 "if grep -x vpn-control deps-existing-rpm; then exit 78; else test $? -eq 1; fi\n")
    commands = {"init": _initial(guest), "upload-pack": transfer.upload(PACK, stage),
                "upload-drivers-a": transfer.upload(DRIVERS, drivers), "deps": deps + _DEPENDENCIES[family]}
    for action in ("install", "preflight", "exercise"):
        args = ["/usr/bin/python3", "-IB", driver, action, "--stage", PACK, "--manifest-sha256",
                inputs.manifest_sha256, "--boot-id", guest.boot, "--evidence", HOME, "--confirm-owned-disposable-guest"]
        if action == "install":
            args.extend(["--mode", inputs.mode])
        verify = "rpm -V vpn-control\n" if family == "rpm" and action == "preflight" else ""
        commands[action] = lock + verify + shlex.join(args)
    return commands


def _response(guest, pins, name, raw):
    need(type(raw) is bytes and 0 < len(raw) <= _MIB and raw.strip(), "Missing package step output")
    if name == "install":
        labels = ["target"] if pins["mode"] == "fresh" else ["base", "target"]
        need(same(document(raw), dict(boot=guest.boot, evidence=HOME, installed=labels,
                                      manifestSha256=pins["manifestSha256"])), "Wrong installation checkpoint")
    elif name == "preflight":
        launcher = receipts.WRAPPER if guest.family == "arch" else receipts.BIN
        expected = dict(missing=dict(pty=[], xterm=[]), version=package.TARGET, launcher=launcher)
        need(same(document(raw), expected), "Wrong installed application or missing dependencies")
    elif name == "exercise":
        lines = raw.splitlines()
        need(len(lines) == 2 and same(document(lines[1]), dict(pty="passed", xterm="passed")),
             "Incomplete package exercise")
        match = re.fullmatch("Private evidence: " + HOME + r"/(pass-[a-z_0-9]{8})", lines[0].decode("ascii"))
        need(match, "Wrong exercise directory")
        return match[1]
    else:
        need(name in ("init", "deps"), "Unexpected package step")


def _record(jobs: dict, name: str, result: Result) -> bytes:
    need(type(result.out) is bytes and type(result.receipt) is str and receipts.DIGEST(result.receipt)
         and name not in jobs and result.receipt not in jobs.values(), "Missing or duplicate package receipt")
    jobs[name] = result.receipt
    return result.out


def _exercise(session, guest, inputs, stage, drivers, pins, jobs):
    commands = _commands(guest, inputs, stage, drivers)
    frozen = dict(pins, token=guest.tokens[inputs.mode], packageBytes=inputs.target_bytes,
                  stage=stage, drivers=drivers, inventory=inputs.artifact_index_sha256, collector=sha(guest.collector))
    metadata = {"package-inputs.json": canonical(frozen), "manifest.json": inputs.files["manifest.json"],
                "build-index": inputs.artifact_index}
    review = dict(inputsSha256=sha(metadata["package-inputs.json"]), targetSha256=guest.target,
                  targetBytes=inputs.target_bytes, manifestSha256=inputs.manifest_sha256,
                  driversSha256=inputs.drivers_sha256, inventorySha256=inputs.artifact_index_sha256,
                  installations=1 if inputs.mode == "fresh" else 2, cases=54)
    session.approve("package-exercise", review)
    pair = ("install", "deps") if guest.family == "deb" else ("deps", "install")
    for name in ("init", "upload-pack", "upload-drivers-a", *pair, "preflight", "exercise"):
        if name in ("upload-pack", "upload-drivers-a"):
            pack = name == "upload-pack"
            result = session.step(name, commands[name], files=dict(inputs.files if pack else guest.drivers),
                                  metadata=metadata if pack else None)
            transfer.uploaded(_record(jobs, name, result), stage if pack else drivers)
        else:
            def check(raw, step=name):
                return _response(guest, pins, step, raw)
            result = session.step(name, commands[name], check=check)
            pass_name = check(_record(jobs, name, result))
    return dict(pins, passName=pass_name)


def _seal(session, guest, token, pins, jobs):
    plan = collector.issue_plan(family=guest.family, kind=pins["mode"], token=token, boot=guest.boot,
                                source_sha=guest.source, manifest_sha256=pins["manifestSha256"],
                                pass_name=pins["passName"], names=receipts.receipt_names(pins))
    files = transfer.collector_files(guest, plan)
    checks = transfer.hashes(files)
    identity = dict(token=token, plan=sha(plan), collector=sha(guest.collector), boot=guest.boot)
    metadata = {"plan.json": plan, "package-pins.json": collector.canonical(pins),
                "collector-identity.json": collector.canonical(identity)}
    name = "upload-collect-" + token
    result = session.step(name, transfer.upload(transfer.collector_root(token), checks), files=files, metadata=metadata)
    transfer.uploaded(_record(jobs, name, result), checks)

    def validate(raw):
        return transfer.checked_seal(guest, token, plan, raw, max_bytes=4 * _MIB, max_raw=2 * _MIB)

    prefix = "collect-" + token + "-"
    result = session.step(prefix + "seal", transfer.collector_body(guest, token, plan, "seal"), check=validate)
    raw = _record(jobs, prefix + "seal", result)
    info = validate(raw)

    def unchanged(data):
        need(data == raw, "Package seal changed before collection")

    result = session.step(prefix + "status", transfer.collector_body(guest, token, plan, "status"), check=unchanged)
    unchanged(_record(jobs, prefix + "status", result))
    return plan, raw, info


def _verify(path, pins, stage, info):
    proof = receipts.verify(path, pins)
    need(proof["stageSha256"] == {k: v for k, v in stage.items() if k != "manifest.json"},
         "Exercised package stage changed")
    # Match the byte representation written by linux_tui_package.save on this boot.
    result = dict(boot=pins["boot"], evidence=HOME, manifestSha256=pins["manifestSha256"], tier="full",
                  method="all", results=dict(pty="passed", xterm="passed"))
    digest = sha((json.dumps(result, sort_keys=True) + "\n").encode())
    names = receipts.receipt_names(pins)
    need(sorted(proof["receiptSha256"]) == names
         and proof["receiptSha256"]["tui/" + pins["passName"] + "/result.json"] == digest,
         "Wrong package boot or receipt set")
    # The compact reader already bounds every member. Check the original seal's raw byte tally too.
    need(sum(map(len, receipts._read(path, pins, False).values())) == info["rawBytes"],
         "Wrong sealed package byte count")
    return proof


def run(session: Session, guest: Guest, inputs: Inputs) -> dict:
    """Consume the two approvals and eleven original package effects in order."""
    guest = replace(guest, tokens=dict(guest.tokens), drivers=dict(guest.drivers), cloud=dict(guest.cloud))
    token = _identity(guest, inputs.mode)
    _build(guest, inputs)
    stage, drivers, pins = _stage(guest, inputs)
    jobs = {}
    pins = _exercise(session, guest, inputs, stage, drivers, pins, jobs)
    plan, raw, info = _seal(session, guest, token, pins, jobs)
    review = dict(planSha256=sha(plan), sealSha256=sha(raw), archiveSha256=info["archiveSha256"],
                  bytes=info["bytes"], rawBytes=info["rawBytes"], members=info["members"])
    session.approve("package-collect", review)
    pins = dict(pins, archiveSha256=info["archiveSha256"])
    proof = verified = None

    def check(path):
        nonlocal proof, verified
        candidate = _verify(path, pins, stage, info)
        need(proof is None or (verified == path and same(proof, candidate)), "Package receipt changed on read-back")
        proof, verified = candidate, path

    name = "collect-" + token + "-collect"
    command = transfer.collector_body(guest, token, plan, "collect", info)
    result = session.step(name, command, metadata={"sealed.json": raw}, archive=info.copy(), check=check)
    archive = _record(jobs, name, result)
    need(proof is not None and verified == result.path and len(jobs) == 11 and len(archive) == info["bytes"]
         and sha(archive) == info["archiveSha256"], "Missing original package collection proof")
    return dict(proof=proof, proofSha256=sha(collector.canonical(proof)), pins=pins, seal=info, receipts=jobs)

