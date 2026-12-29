"""Verify the independently supervised boot and retain each installed TUI operation.

This module never starts or stops a VM. The foreground supervisor remains the
owner through idle, poweroff and release. A failure leaves its original journal,
lease and partial records available for investigation.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import re
import shlex
import subprocess as sp
import time

from agent_tools import linux_acceptance_guest as guest
from scripts.integration import linux_tui_authority as host
from scripts.integration import linux_tui_guest_check as probe
from scripts.integration.linux_tui_recipe import canonical, need, same, sha
from scripts.integration.linux_tui_records import DIGEST, Records, encode, identity
from scripts.integration.linux_tui_session import Scope, _PHASES, _SSH

FAMILY = {"ubuntu": "deb", "fedora": "rpm", "arch": "arch"}
ENV = dict(PATH="/usr/bin:/bin", LC_ALL="C.UTF-8")


@dataclass(frozen=True)
class Boot:
    """Fixed commitments from the original supervisor and the checked build."""

    plan: str
    role: str
    distribution: str
    profile: str
    target: str
    size: int
    check: str
    wrapper: str
    observer: bytes


def _checked(journal, key, digest):
    raw = journal.get(key)
    need(sha(encode(raw)) == digest)
    return raw


def _validate_guest(m, expected, boot):
    dist = m["distribution"]
    need(boot != m["hostBootId"] and same(expected, dict(
        guestBootId=identity(boot), user="vpnfixture", uid=1000, gid=1000, euid=1000, egid=1000,
        home="/home/vpnfixture", variant="cloud" if dist == "fedora" else None,
        hostname="vpn-install-x86", architecture="x86_64", virtualization="kvm", distribution=dist,
        release={"ubuntu":"24.04", "fedora":"44", "arch":None}[dist], pciVendor="0x1234", pciDevice="0x1111"
    )), "Unexpected guest identity")


def _cloud(expected, ready):
    normal = dict(guestBootId=expected["guestBootId"], cloudInit="done")
    if not same(ready, normal):
        digest = ready["cloudStatusSha256"]
        need(DIGEST(digest) and expected["distribution"] == "fedora" and
             same(ready, dict(normal, hostnameWarning="fedora44-nocloud", cloudStatusSha256=digest)),
             "Unexpected initialization warning")


def checked_boot(journal: Records, root: Path, scope: Scope, boot: Boot):
    """Check all public data before deriving any path or command from it."""
    scope.anchor()
    plan = _checked(journal, "plan", boot.plan)
    m = plan["manifest"]
    need(DIGEST(boot.wrapper) and DIGEST(boot.check) and DIGEST(boot.target)
         and type(boot.size) is int and 0 < boot.size <= 384 << 20 and boot.distribution in FAMILY
         and re.fullmatch("[a-z][a-z0-9]{0,31}", boot.role)
         and boot.profile in {"fresh", "upgrade", "live-ssh", "update-keyboard", "update-mixed", "update-mouse"})
    need(same(plan, dict(wrapper=boot.wrapper, guestCheck=boot.check, manifest=m, profile=boot.profile,
                         generation=guest.private_dir(journal.path))))
    need(journal.path.name == scope.deployment and m["protocol"] == host.SCOPE and m["repo"] == str(root)
         and m["sourceSha"] == scope.source and m["distribution"] == boot.distribution and m["role"] == boot.role
         and m["deploymentId"] == scope.deployment and m["packageSha256"] == boot.target
         and m["directory"] == ".runtime/linux-kvm-" + scope.deployment[:8] + "/" + boot.role
         and type(m["sshPort"]) is int and 1024 <= m["sshPort"] <= 65535
         and same(m["packageBytes"], boot.size) and m["uid"] == os.getuid() == os.geteuid() != 0
         and m["hostAlias"] == guest.ALIAS and m["operator"] == guest.OPERATOR
         and same(m["memoryBytes"], guest.MEMORY) and same(m["headroomBytes"], 11 << 30)
         and same(m["bootstrapBytes"], 20 << 30)
         and m["imageSha256"] == guest.installer.image_spec(boot.distribution)["sha256"])
    bound = _checked(journal, "binding", scope.binding)
    member = _checked(journal, "member", bound["member"])
    registration = _checked(journal, "registration", bound["registration"])
    manifest = sha(encode(m))
    need(same(bound, dict(plan=boot.plan, member=bound["member"], registration=bound["registration"],
                          boot=scope.boot, cloud=bound["cloud"])))
    need(same(member, dict(manifest=manifest, deployment=member["deployment"])))
    expected = registration["observed"]
    need(same(registration, dict(manifest=manifest, member=bound["member"], observed=expected)))
    _validate_guest(m, expected, scope.boot)
    _cloud(expected, bound["cloud"])
    need(sha(boot.observer) == boot.check)
    decision, attempt, ready = (journal.get(x) for x in ("ask-bind", "intent-probe", "intent-ready"))
    op, issued = identity(decision["operationId"]), decision["issued"]
    need(op not in (scope.deployment, scope.boot, scope.correlation))
    _claim(journal, op, "bind", bound["member"])
    need(type(issued) is float and type(attempt["when"]) is float and type(ready["when"]) is float
         and 0 < issued <= attempt["when"] <= ready["when"] <= time.time() and attempt["when"] - issued <= 300)
    need(same(decision, dict(plan=boot.plan, phase="bind", anchor=bound["member"], review=None,
                             operationId=op, decision="--confirm-owned-readiness", issued=issued)))
    need(same(attempt, dict(plan=boot.plan, when=attempt["when"], approval=sha(encode(decision))))
         and same(ready, dict(plan=boot.plan, when=ready["when"], guest=bound["registration"])))
    for kind, body in (("probe", expected), ("ready", bound["cloud"])):
        # Reconstruct the approved supervisor's original command as data. The
        # channel itself always runs the fixed checker from this checkout.
        data = {} if kind == "probe" else dict(expected=expected)
        cmd = shlex.join(("/usr/bin/python3", "-IBS", "-c", boot.observer.decode(), kind, canonical(data).decode()))
        need(journal.read(kind + ".out") == encode(body) and not journal.read(kind + ".err", 0))
        result = journal.get(kind + "-result")
        need(same(result, dict(exit=0, command=sha(cmd.encode()))))
    return m, member["deployment"], expected, bound["cloud"]


def _arch_initialized(raw: bytes) -> bool:
    """Require a completed NoCloud boot and a running SSH service in the same serial log."""
    lines = [line for line in re.sub(rb"\x1b\[[0-9;]{0,16}m", b"", raw).splitlines() if line]
    prefix = rb"cloud-init\[([1-9]\d*)\]: Cloud-init v\. ([\d.]+) "
    starts = [(i, m.groups()) for i, line in enumerate(lines)
              if (m := re.search(prefix + rb"running 'modules:final' at ", line))]
    ends = [(i, m.groups()) for i, line in enumerate(lines)
            if (m := re.search(prefix + rb"finished at .*\. Datasource DataSourceNoCloud \[seed=/dev/sr0\]\."
                               rb" +Up \d+(?:\.\d+)? seconds$", line))]
    if len(starts) != 1 or len(ends) != 1:
        return False
    (start, first), (end, last) = starts[0], ends[0]
    # systemd writes two ordered records. The cloud-init logger and the
    # shell waiting on its socket can each flush independently of systemd.
    finished = b"[  OK  ] Finished Cloud-init: Final Stage."
    target = b"[  OK  ] Reached target Cloud-init target."
    if first != last or lines.count(finished) != 1 or lines.count(target) != 1:
        return False
    socket_done = re.compile(rb"\[ *\d+\.\d{6}\] sh\[[1-9]\d*\]: Completed socket interaction for boot stage final")
    replies = [i for i, line in enumerate(lines) if socket_done.fullmatch(line)]
    tail = min(end, lines.index(finished))
    if start >= tail or len(replies) > 1 or (replies and replies[0] <= start):
        return False
    # Only the exact optional acknowledgement can accompany the three
    # required records. An incomplete stage or another trailing event fails.
    systemd = [lines[i] for i in range(tail, len(lines)) if i != end and i not in replies]
    return systemd == [finished, target] and _arch_ssh_ready(lines, start)


def _arch_ssh_ready(lines, start):
    """The last SSH event must be a successful startup, including after an upgrade."""
    services = [i for i, line in enumerate(lines) if b"OpenSSH Daemon" in line]
    if not services or lines[services[-1]] != b"[  OK  ] Started OpenSSH Daemon.":
        return False
    service = services[-1]
    if service > start:
        return True  # The package transaction restarted sshd during cloud-final.
    # With early clock sync, sshd can already be up. Require both complete
    # startup sequences, without requiring SSH to wait for the config stage.
    def ordered(*markers):
        return (all(lines.count(marker) == 1 for marker in markers)
                and all(lines.index(a) < lines.index(b) for a, b in zip(markers, markers[1:]))
                and lines.index(markers[-1]) < start)

    return (ordered(b"         Starting OpenSSH Daemon...", lines[service],
                    b"[  OK  ] Reached target SSH Access Available.")
            and ordered(b"[  OK  ] Finished Cloud-init: Config Stage.",
                        b"         Starting Cloud-init: Final Stage..."))


def _before_binding(journal, plan, member, inventory):
    """Readiness is a prerequisite for the first probe. It grants no guest identity or approval."""
    need(not {"ask-bind.json", "intent-probe.json", "registration.json", "intent-ready.json"} & inventory,
         "Guest binding was already requested. Inspect the original observation.")
    if member["distribution"] != "arch":
        return
    root = journal.path.parents[2]
    deployment = identity(journal.path.name)
    manifest = _checked(journal, "plan", plan)["manifest"]
    role = member["role"]
    need(type(role) is str and re.fullmatch("[a-z][a-z0-9]{0,31}", role))
    directory = ".runtime/linux-kvm-" + deployment[:8] + "/" + role
    need(journal.path == root / ".rag_index/linux-tui-boots" / deployment and manifest["repo"] == str(root)
         and all(manifest[key] == member[key] == value for key, value in (
             ("deploymentId", deployment), ("distribution", "arch"), ("directory", directory), ("role", role))))
    folder = root / directory
    pins = guest.private_dir(folder)
    log = guest._inspect(folder / "serial.log", {}, "serial.log")
    need(guest.private_dir(folder) == pins and _arch_initialized(log),
         "Arch guest initialization is incomplete. Wait for cloud-init to finish and verify SSH startup.")


def _owned(journal, plan, member):
    inventory = journal.inventory()
    need(not inventory.intersection({
        "hold.json", "closure.json", "released.json", "ask-idle.json", "idle.json", "review.json",
    }), "The original session is closing or held")
    try:
        with journal.lock("foreground.json"):
            raise ValueError("The supervisor no longer owns the guest")
    except BlockingIOError:
        pass
    owner = journal.get("foreground")
    need(type(owner["pid"]) is int and owner["pid"] > 1 and same(owner, dict(plan=plan, pid=owner["pid"])))
    pid = member["qemuPid"]
    need(type(pid) is int and pid > 1)
    fields = (guest.PROC / str(pid) / "stat").read_bytes().rsplit(b") ", 1)[1].split()
    need(fields[0] not in (b"X", b"x", b"Z") and int(fields[1]) == owner["pid"]
         and int(fields[19]) == member["startTicks"], "The supervised guest changed")
    if "binding.json" not in inventory:
        _before_binding(journal, plan, member, inventory)


def _prefix(tree, port):
    return [str(guest.SSH), "-F", "/dev/null", "-T", "-o", "BatchMode=yes", "-o", "ClearAllForwardings=yes",
            "-o", "ConnectTimeout=6", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=6",
            "-o", "GlobalKnownHostsFile=/dev/null", "-o", "HostKeyAlgorithms=ssh-ed25519",
            "-o", "UpdateHostKeys=no", "-o", "ForwardAgent=no", "-o", "IdentityAgent=none",
            "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
            *guest._ssh_arguments(tree,port)[1:]]


def guard(expected):
    return shlex.join(("/usr/bin/python3", "-IBS", "-c", Path(probe.__file__).read_text(),
                      "check", canonical(dict(expected=expected)).decode()))


def _claim(journal: Records, op: str, kind: str, anchor: str, *, publish=False):
    key = "op-" + identity(op) + ".json"
    siblings = Records(journal.path.parent)
    record = encode(dict(operationId=op, kind=kind, deployment=journal.path.name, anchor=anchor))
    if publish:
        need(not siblings.contains(op))
        siblings.put(key, record)
    need(siblings.read(key) == record)


def chain(journal: Records, binding: str, jobs: list[dict]):
    """Rebuild the caller's complete claim chain, including original one-shot receipts."""
    files = journal.inventory()
    need(len(jobs) <= 512 and len({row["operation"] for row in jobs}) == len(jobs))
    need({p for p in files if p.startswith(("work-", "done-"))} ==
         {kind + job["operation"] + ".json" for job in jobs for kind in ("work-", "done-")})
    claims = []
    for index, job in enumerate(jobs):
        op = job["operation"]
        _claim(journal, op, "work", binding)
        work = encode(dict(operationId=op, binding=binding, index=index, intent=job["intent"]))
        done = encode(dict(request=sha(work), receipt=job["receipt"], exit=0))
        need(job["index"] == index and DIGEST(job["receipt"]) and DIGEST(job["intent"])
             and journal.read("work-" + op + ".json") == work and journal.read("done-" + op + ".json") == done)
        claims.append(dict(intent=sha(work), completion=sha(done), receipt=job["receipt"]))
    return claims


def _run(prefix, remote, folder, send):
    with folder.create("out") as out, folder.create("err") as err:
        proc = sp.Popen([*prefix, remote], stdin=sp.PIPE if send else sp.DEVNULL, stdout=out, stderr=err,
                        env=ENV, close_fds=True, start_new_session=True)
        try:
            if send:
                with proc.stdin as stream:
                    send(stream)
        finally:
            exit_code = proc.wait()
            folder.put("exit", str(exit_code).encode())
    need(exit_code == 0, "Original guest operation failed")


class _Channel:
    def __init__(self, prefix, guard_command):
        self.prefix = prefix
        self.guard = guard_command
        self.used = False
        self.returned = False
        self.digest = None

    def invoke(self, folder, body, send):
        need(not self.used and body.startswith(self.guard + " && ") and len(body.encode()) < 120 * 1024)
        self.used = True
        _run(self.prefix, body, folder, send)
        self.returned = True

    def complete(self, digest):
        need(self.returned and self.digest is None and DIGEST(digest))
        self.digest = digest


def approve(journal, phase, digest, op):
    """External operator decision for exactly one previously reviewed request."""
    with phase.lock("request.json"):
        request = _checked(phase, "request", digest)
        need(phase.inventory() == {"request.json"} and not journal.contains("hold.json"))
        _claim(journal, op, "approve", digest, publish=True)
        phase.put("decision.json", encode(dict(operation=op, issued=time.time_ns(), request=digest,
                                               approve=request["phase"])))


class Operator:
    """One foreground observer and a different process to approve each phase."""

    def __init__(self, root: Path, authority: Records, journal: Records, scope: Scope, boot: Boot, check_source):
        self.root, self.authority, self.journal = root, authority, journal
        self.scope, self.boot, self.check_source = scope, boot, check_source
        self.bound = checked_boot(journal, root, scope, boot)
        self.guard = guard(self.bound[2])
        self.jobs = []
        self.remaining = 0
        self.pending = None
        self.check()

    def check(self):
        self.check_source()
        journal, anchor = self.journal, self.boot.plan
        bound = checked_boot(journal, self.root, self.scope, self.boot)
        need(same(self.bound, bound))
        m, member, expected, _ = bound
        _owned(journal, anchor, member)
        need(same(host.observe(self.root, m, self.authority), member) and guard(expected) == self.guard)
        _owned(journal, anchor, member)
        return _prefix(self.root / m["directory"], m["sshPort"])

    def approve(self, phase: Records, request: str):
        need(self.pending is None and self.remaining == 0)
        self.check()
        row = _checked(phase, "request", request)
        need(row["scope"] == self.scope.anchor() and row["index"] == len(self.jobs))
        need(row["phase"] in _PHASES or _SSH(row["phase"]))
        end = time.monotonic() + 1800
        while not phase.contains("decision.json"):
            need(time.monotonic() < end, "Unanswered observer decision")
            _owned(self.journal, self.boot.plan, self.bound[1])
            time.sleep(0.5)
        for _ in range(50):
            try:
                with phase.lock("request.json"):
                    decision = phase.get("decision")
                    _claim(self.journal, decision["operation"], "approve", request)
                    self.pending = (phase, request, sha(encode(decision)))
                    self.remaining = _PHASES.get(row["phase"], 1)
                    return
            except BlockingIOError:
                time.sleep(0.1)
        raise ValueError("Unresolved operator decision")

    @contextmanager
    def issue(self, index, operation, intent):
        j, binding = self.journal, self.scope.binding
        need(self.remaining > 0 and index == len(self.jobs) < 512 and DIGEST(intent)
             and not any(job["intent"] == intent for job in self.jobs))
        with j.lock("channel.json"):
            chain(j, binding, self.jobs)
            prefix = self.check()
            if self.pending is not None:
                phase, proposal, digest = self.pending
                _checked(phase, "request", proposal)
                decision = _checked(phase, "decision", digest)
                _claim(j, decision["operation"], "approve", proposal)
                accepted = phase.get("accepted")
                need(accepted["decision"] == digest and 0 <= time.time_ns() - accepted["consumed"] <= 300 * 10**9)
                self.pending = None
            else:
                need(self.jobs, "No approved phase")
            self.remaining -= 1
            _claim(j, operation, "work", binding, publish=True)
            work = encode(dict(operationId=operation, binding=binding, index=index, intent=intent))
            key = "work-" + operation + ".json"
            j.put(key, work)
            channel = _Channel(prefix, self.guard)
            yield channel
            need(channel.digest is not None and self.check() == prefix and j.read(key) == work)
            j.put("done-" + operation + ".json",
                  encode(dict(request=sha(work), receipt=channel.digest, exit=0)))
            self.jobs.append(dict(index=index, operation=operation, intent=intent, receipt=channel.digest))
            chain(j, binding, self.jobs)
