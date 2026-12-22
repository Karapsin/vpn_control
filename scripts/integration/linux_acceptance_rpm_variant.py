"""Supplemental RPM probes for isolated transaction failure and verbose output."""
import json
from pathlib import Path
import re

from linux_acceptance_rpm_fixture import digest, require


def spec_text(case, version, name, rootproof):
    require(case in ("I08", "I11") and re.fullmatch(r"[0-9]+[.][0-9]+[.][0-9]+", version),
            "Invalid variant scope")
    spec = f'''Name: {name}
Version: 1
Release: 1
BuildArch: noarch
Summary: Disposable transaction probe
License: MIT
'''
    if case == 'I08':
        spec += 'Conflicts: vpn-control(x86-64) = VERSIONRELEASE\n'
    spec += '''
%description
Disposable QA package
%install
mkdir -p "%{buildroot}/usr/share/%{name}"
echo disposable > "%{buildroot}/usr/share/%{name}/fixture"
%files
/usr/share/%{name}
'''
    if case == 'I11':
        spec += '''
%triggerin -p /usr/bin/python3 -- vpn-control = VERSIONRELEASE
import json, os, fcntl, stat, time
os.umask(0o077)
root = 'ROOTPROOF'
if not os.path.isdir(root+".armed"):raise SystemExit(0)
os.mkdir(root,0o700)
a,b=os.pipe()
reference=fcntl.fcntl(a,fcntl.F_GETPIPE_SZ)
os.close(a)
os.close(b)
with open(root+'/counts.jsonl','x') as f:
    for fd in (1,2):
        pipe=stat.S_ISFIFO(os.fstat(fd).st_mode)
        capacity=fcntl.fcntl(fd,fcntl.F_GETPIPE_SZ) if pipe else None
        size=max(2*1024*1024,2*(capacity or reference))
        assert size <= 8388608
        chunk=b'x'*8191+b'\\n'
        written=0
        while written<size:
            count=os.write(fd,chunk[:size-written])
            assert count>0
            written+=count
        marker=('END-FEDORA-'+str(fd)+'\\n').encode()
        assert os.write(fd,marker)==len(marker)
        print(json.dumps(dict(fd=fd,capacity=capacity,reference=reference,bytes=written,marker=marker.decode().strip(),time=time.time_ns())),file=f,flush=True)
        os.fsync(f.fileno())
'''.replace('ROOTPROOF',str(rootproof))
    return spec.replace("VERSIONRELEASE", version + "-1")


def admit(guest):
    case = guest.case
    name = "vpn-control-acceptance-" + case.lower()
    guest.run("absent", ["rpm", "-q", name], ok=(1,))
    build = guest.root / "rpm-build"
    build.mkdir()
    proof = Path("/run") / (name + "-" + guest.request["correlationId"])
    spec = build / "probe.spec"
    spec.write_text(spec_text(case, guest.receipt["builds"][1]["version"], name, proof))
    guest.run("build-probe", ["rpmbuild", "--define", "_topdir " + str(build), "-bb", spec])
    package, = build.glob("RPMS/noarch/*.rpm")
    guest.run("probe-details", ["rpm", "-qp", "--conflicts", package])
    guest.run("probe-triggers", ["rpm", "-qp", "--triggers", package])
    guest.event("variant", name=name, hash=digest(package), script=digest(spec), proof=str(proof))
    guest.run("admit-probe", ["sudo", "-n", "rpm", "-i", "--", package])
    if case == "I11":
        guest.run("proof-absent", ["sudo", "-n", "test", "!", "-e", proof])
        guest.run("arm", ["sudo", "-n", "mkdir", "-m", "700", str(proof) + ".armed"])
    guest.run("target-dryrun", ["sudo", "-n", "rpm", "-U", "--test", "--", guest.package(1)],
              ok=(1,) if case == "I08" else (0,))
    return name, proof


def close(guest, variant):
    name, path = variant
    if guest.case == "I11":
        rows = guest.run("measure", ["sudo", "-n", "cat", path / "counts.jsonl"])[1].splitlines()
        require(len(rows) == 2, "Expected both transaction output channels")
        for fd, line in enumerate(rows, 1):
            data = json.loads(line)
            require(data["fd"] == fd and data["bytes"] > (data["capacity"] or data["reference"])
                    and data["marker"] == "END-FEDORA-" + str(fd), "Incorrect trigger measurement")
        guest.run("remove-proof", ["sudo", "-n", "unlink", path / "counts.jsonl"])
        guest.run("remove-stage", ["sudo", "-n", "rmdir", path])
        guest.run("disarm", ["sudo", "-n", "rmdir", str(path) + ".armed"])
        guest.observations.update(bothChannels=True)
    guest.run("remove-probe", ["sudo", "-n", "rpm", "-e", name])
    guest.run("verify-removed", ["rpm", "-q", name], ok=(1,))
