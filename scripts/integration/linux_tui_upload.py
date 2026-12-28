"""Immutable file transfer and bounded collectors for the Linux terminal test guests."""
from __future__ import annotations

import io
import json
import re
import shlex
import tarfile
import uuid
from pathlib import PurePosixPath
from typing import BinaryIO

from scripts.integration import linux_tui_collect as collector
from scripts.integration.linux_tui_recipe import ARCHIVE, DRIVERS, PACK, Guest, document, need, sha

_SHA = re.compile(r"[0-9a-f]{64}")
_MIB = 1024 * 1024


def _member(name: str) -> str:
    need(type(name) is str and re.fullmatch(r"[a-zA-Z0-9_./-]{1,100}", name)
         and name == PurePosixPath(name).as_posix() and not name.startswith("/")
         and not {"", ".", ".."}.intersection(name.split("/")), "Unexpected staged filename")
    return name


def hashes(files: dict[str, bytes]) -> dict[str, str]:
    need(type(files) is dict and 0 < len(files) <= 128)
    need(all(type(data) is bytes and 0 < len(data) <= 384 * _MIB for data in files.values()))
    need(sum(map(len, files.values())) <= 1024 * _MIB)
    return {_member(key): sha(data) for key, data in files.items()}


def tar_stream(stream: BinaryIO, files: dict[str, bytes], checks: dict[str, str]) -> None:
    need(hashes(files) == checks)
    with tarfile.open(fileobj=stream, mode="w|", format=tarfile.USTAR_FORMAT) as tar:
        for key, data in sorted(files.items()):
            item = tarfile.TarInfo(key)
            item.size, item.mode = len(data), 0o444
            tar.addfile(item, io.BytesIO(data))


def uploaded(raw: bytes, checks: dict[str, str]) -> None:
    need(raw == "".join(f"{h}  ./{k}\n" for k, h in sorted(checks.items())).encode(),
         "The uploaded files differ from the frozen files")


def collector_root(token: str) -> str:
    need(type(token) is str and str(uuid.UUID(token, version=4)) == token)
    return "/opt/tui-collect-" + token


# Prevent activation of a changed upload. No writable directories, redirects, hardlinks or extras.
CHECK_STAGE = r'''
import hashlib,json,os,stat,sys
from pathlib import Path
root=Path(sys.argv[1])
expected=json.loads(sys.argv[2])
assert root.parent==Path("/opt") and root.resolve(strict=True)==root
for p in (Path("/"),Path("/opt")):
 s=p.lstat()
 assert stat.S_ISDIR(s.st_mode) and not s.st_mode&0o022 and s.st_uid==0
folders={root}|{p for rel in expected for p in (root/rel).parents if p.is_relative_to(root)}
assert {root,*root.rglob("*")}==folders|{root/rel for rel in expected}
for p in folders:
 s=p.lstat()
 assert s.st_uid==0 and s.st_mode==stat.S_IFDIR|0o555
for rel,digest in sorted(expected.items()):
 p=root/rel
 s=p.lstat()
 assert s.st_uid==0 and s.st_mode==stat.S_IFREG|0o444 and s.st_nlink==1 and 0<s.st_size<=384<<20
 with p.open("rb") as f: assert hashlib.file_digest(f,"sha256").hexdigest()==digest
 if sys.argv[3]=="report":print(digest+"  ./"+rel)
'''


def lock_command(remote: str, hashes: dict[str, str], report: bool = False) -> str:
    need(type(remote) is str and (remote in (PACK, DRIVERS)
         or remote == collector_root(remote.removeprefix("/opt/tui-collect-"))))
    need(type(hashes) is dict and 0 < len(hashes) <= 128
         and all(_member(k) and type(v) is str and _SHA.fullmatch(v) for k, v in hashes.items()))
    return shlex.join(("/usr/bin/python3", "-IBS", "-c", CHECK_STAGE, remote,
                       json.dumps(hashes, sort_keys=True), "report" if report else "check"))


def upload(remote: str, hashes: dict[str, str]) -> str:
    check = lock_command(remote,hashes, True)
    protect = shlex.join(("/usr/bin/python3", "-IBS", "-c",
              "from pathlib import Path;p=Path('/opt');assert p.is_dir() and p.resolve()==p "
              "and p.stat().st_uid==0 and not p.stat().st_mode&0o022"))
    return f'''{protect}
test ! -e {remote} && test ! -L {remote} || exit 96
sudo -n mkdir -m0755 {remote}
sudo -n tar -xf - --no-same-owner --no-same-permissions -C {remote}
sudo -n find {remote} -type d -exec chmod 0555 -- {{}} +
sudo -n find {remote} -type f -exec chmod 0444 -- {{}} +
{check}'''


def _plan(guest: Guest, token: str, plan: bytes) -> dict:
    need(type(plan) is bytes and len(plan) <= 65536 and token in guest.tokens.values())
    item = collector._validate(plan, sha(plan), token, guest.boot, sha(guest.collector))
    need(item["family"] == guest.family and item["sourceSha"] == guest.source)
    return item


def collector_files(guest: Guest, plan: bytes) -> dict[str, bytes]:
    _plan(guest, document(plan)["token"], plan)
    return {ARCHIVE: guest.collector, "plan.json": plan}


def collector_body(guest: Guest, token: str, plan: bytes, action: str, archive: dict | None = None) -> str:
    need(action in ("seal", "status", "collect") and (archive is not None) == (action == "collect"))
    _plan(guest, token, plan)
    remote = collector_root(token)
    argv = ["/usr/bin/python3", "-IB", remote + "/" + ARCHIVE, action, "--token", token,
            "--boot", guest.boot, "--plan-sha256", sha(plan), "--confirm-owned-disposable-guest"]
    if archive is not None:
        need(type(archive) is dict and _SHA.fullmatch(archive["archiveSha256"])
             and archive["token"] == token and archive["planSha256"] == sha(plan)
             and archive["boot"] == guest.boot and archive["state"] == "sealed")
        argv += ["--archive-sha256", archive["archiveSha256"]]
    return lock_command(remote, hashes(collector_files(guest, plan))) + "\n" + shlex.join(argv)


def checked_seal(guest: Guest, token: str, plan: bytes, raw: bytes, *, max_bytes: int, max_raw: int) -> dict:
    expected = _plan(guest, token, plan)
    need(type(raw) is bytes and 0 < len(raw) <= 1024)
    info = document(raw)
    need(info.keys() == {"state", "token", "boot", "planSha256", "archiveSha256", "bytes", "rawBytes",
                         "members", "sourceIdentitiesSha256"} and raw == collector.canonical(info) + b"\n"
         and info["state"] == "sealed" and info["token"] == token and info["boot"] == guest.boot
         and info["planSha256"] == sha(plan))
    for key in ("archiveSha256", "sourceIdentitiesSha256"):
        need(type(info[key]) is str and _SHA.fullmatch(info[key]))
    raw_cap, compressed_cap = collector._LIMITS[expected["profile"]]
    for key, cap in (("bytes", min(max_bytes, compressed_cap)), ("rawBytes", min(max_raw, raw_cap))):
        need(type(info[key]) is int and 0 < info[key] <= cap)
    need(type(info["members"]) is int and info["members"] == len(expected["names"]))
    return info
