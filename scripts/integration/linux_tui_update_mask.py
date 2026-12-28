"""Build the guarded DEB/Arch preparation command without changing its original receipt."""
from __future__ import annotations

import hashlib
import re
import shlex
import uuid

# The exact direct _GUEST_BOOTSTRAP after the reviewed stderr/timeout substitution.
_BOOTSTRAP_SHA256 = "3e0e32a88c22a0917ab11c2577d05fa26936fef59cd0cbba7a5aec560bfadad5"
# sudo may reset the shell's mask. Set it in the actual root interpreter, then
# read it back by setting the same value again. Never expose a permissive window.
ROOT_MASK = """import os,sys
if os.geteuid()!=0: sys.exit(96)
os.umask(0o077)
if os.umask(0o077)!=0o077: sys.exit(96)
"""


def guarded_command(command: bytes, *, distribution: str, boot: str, correlation_id: str,
                    transfer_sha256: str, length: int) -> str:
    """Only for the guarded execution body. Retain the original command and wire commitments."""
    if not (type(command) is bytes and 0 < len(command) <= 8192
            and type(distribution) is str and distribution in ("ubuntu", "arch")
            and all(type(value) is str and str(uuid.UUID(value, version=4)) == value
                    for value in (boot, correlation_id)) and boot != correlation_id
            and type(transfer_sha256) is str and re.fullmatch("[0-9a-f]{64}", transfer_sha256)
            and type(length) is int and 0 < length <= 3 << 30):
        raise ValueError("Invalid preparation identity")
    text = command.decode("ascii")
    guard = f'test "$(cat /proc/sys/kernel/random/boot_id)" = {boot}'
    start = (f"set -euo pipefail\n{guard}\n"
             'test "$(systemd-detect-virt --vm)" = kvm && test "$(id -un)" = vpnfixture || exit 95\n'
             "test ! -e /opt/vpn-control && test ! -e /var/lib/vpn-control-parity && "
             "test ! -e /var/lib/vpn-control-install-jobs || exit 96\n"
             "sudo -n env DEBIAN_FRONTEND=noninteractive /usr/bin/python3 -IB -c ")
    end = f" {distribution}-update {correlation_id} {transfer_sha256} {length}\n{guard}\n"
    if not (text.startswith(start) and text.endswith(end)):
        raise ValueError("Preparation command differs")
    quoted = text[len(start):-len(end)]
    program, = shlex.split(quoted)
    if shlex.quote(program) != quoted or hashlib.sha256(program.encode()).hexdigest() != _BOOTSTRAP_SHA256:
        raise ValueError("Preparation bootstrap differs")
    return start + shlex.quote(ROOT_MASK + program) + end
