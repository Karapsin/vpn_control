"""One fixed, separately approved Ubuntu live continuation after the fresh DEB proof.

No dispatch or recovery entry point. The direct session owns the immutable
11-step prefix, exclusive claims, phase decisions and operation receipts.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
import json
from pathlib import Path
import re
import shlex

from scripts.integration import linux_tui_collect as collector
from scripts.integration import linux_tui_live_evidence as live
from scripts.integration import linux_tui_receipts as package
from scripts.integration import linux_tui_upload as upload
from scripts.integration.linux_acceptance_desktop_contract import PAYLOAD as DESKTOP
from scripts.integration.linux_acceptance_terminal_contract import PAYLOAD as TERMINAL
from scripts.integration.linux_tui_recipe import (
    DRIVERS, HOME, Guest, Result, Session, canonical, document, need, same, sha,
)

_RUNTIME = "fdf44dd63aa9d04668f37629067aa6bd008e04b993dd3825ea829f17919af765"
_TRAFFIC = "scripts/integration/linux_acceptance_traffic.py"
_MODULES = frozenset(f"scripts/linux_tui_{mod}.py" for mod in live.MODULES)
_DRIVERS = _MODULES.union(DESKTOP, TERMINAL)
_IDLE = (
    'test -z "$(ip -o link show type tun)"; '
    'if ps -C vpn-control -C sing-box -C pkexec -C trayer -C apt -C apt-get -C rpm -C pacman '
    '-C packagekitd -o comm=; then exit 78; fi; '
)
_BEGIN = 'umask 077; test ! -e "$HOME/traffic"; test -f "$HOME/tui/installed.json"; ' + _IDLE
_STOP = (
    'umask 077; test ! -f "$HOME/traffic/stop"; test -z "$(ip -o link show type tun)"; '
    'if ps -C vpn-control -C sing-box -C pkexec -C xterm -C script -C trayer -C Xvfb -o comm=; '
    'then exit 78; fi; test -z "$(find "$HOME"/case-* -name activation.port -print -quit)"; '
)
_STATUS = (
    """test -f "$HOME/traffic/ready.json" && /usr/bin/python3 -IB - <<'PY'\n"""
    "import os,json\nfrom pathlib import Path\n"
    "w=Path('traffic');d=json.loads((w/'ready.json').read_bytes());p=Path('/proc')/str(d['pid'])\n"
    "assert not (w/'stop').exists() and p.stat().st_uid==os.getuid() "
    "and d['boot']==Path('/proc/sys/kernel/random/boot_id').read_text().strip() "
    "and int(d['start'])==int((p/'stat').read_text().rsplit(')',1)[1].split()[19])\n"
    "print({k:d[k] for k in ('boot','pid','start','url','subscription')})\nPY"
)


@dataclass(frozen=True)
class Inputs:
    """The coordinator certifies all four inputs before admitting this continuation."""

    binding: str
    fresh: bytes
    pins: bytes
    observer: bytes


@dataclass
class _Run:
    guest: Guest
    pins: dict
    observer: str
    guard: str
    request: dict
    receipts: set[str] = field(default_factory=set)

    def record(self, result: Result) -> Result:
        need(_digest(result.receipt) and result.receipt not in self.receipts, "Repeated or invalid live receipt")
        self.receipts.add(result.receipt)
        return result

    def observe(self, action: str, generation: dict | None = None) -> str:
        need(action in ("clear", "begin", "check", "stop")
             and (generation is None) == (action in ("clear", "begin")), "Unexpected traffic observation")
        return shlex.join(("/usr/bin/python3", "-IBS", "-c", self.observer, action,
                           canonical(self.request).decode(), canonical(generation).decode()))


@dataclass(frozen=True)
class _Transfer:
    path: Path
    seal: dict
    proof: dict


def _digest(value) -> bool:
    return type(value) is str and bool(live.DIGEST(value))


def _frozen(raw: bytes) -> dict:
    need(type(raw) is bytes and 0 < len(raw) <= 1 << 20, "Invalid live input length")
    data = document(raw)
    need(collector.canonical(data) == raw, "Noncanonical live input")
    return data


def _fresh(guest: Guest, proof: dict, drivers: dict) -> str:
    need(proof["family"] == "deb" and proof["mode"] == "fresh" and proof["source"] == guest.source
         and proof["targetSha256"] == guest.target and _digest(guest.target)
         and _digest(proof["manifestSha256"]) and _digest(proof["archiveSha256"]),
         "The fresh package proof belongs to another installation")
    stage = proof["stageSha256"]
    shared = {f"scripts/linux_tui_{mod}.py" for mod in package.MODULES}
    need([v for k, v in stage.items() if k.startswith("target/")] == [guest.target]
         and shared == stage.keys() & _MODULES and all(stage[path] == drivers[path] for path in shared),
         "The installed stage and live drivers differ")
    receipts = proof["receiptSha256"]
    results = [key for key in receipts if re.fullmatch(r"tui/pass-[a-z_0-9]{8}/result[.]json", key)]
    need(len(results) == 1, "Missing unique package pass")
    names = package.receipt_names(dict(family="deb", mode="fresh", passName=results[0].split("/")[1]))
    report = dict(boot=guest.boot, evidence=HOME, manifestSha256=proof["manifestSha256"],
                  tier="full", method="all", results=dict(pty="passed", xterm="passed"))
    need(sorted(receipts) == names and all(map(_digest, receipts.values()))
         and receipts[results[0]] == sha((json.dumps(report, sort_keys=True) + "\n").encode()),
         "The fresh receipt inventory or package boot differs")
    return receipts["tui/installed.json"]


def _check_pins(guest: Guest, pins: dict, proof: dict, drivers: dict) -> None:
    installed = proof["installedSha256"]
    tree = installed["target"]
    need(installed.keys() == {"target"} and len(tree) == 2 and live.BIN in tree
         and any(re.fullmatch(r"/opt/vpn-control/lib/app/desktopApp-[0-9a-f]+[.]jar", path) for path in tree)
         and all(map(_digest, tree.values())), "Invalid installed launcher or application JAR")
    manifest = tree | {f"{DRIVERS}/{path}": drivers[path] for path in _MODULES}
    need(same(pins, dict(boot=guest.boot, source=guest.source, inputSha256=manifest,
                         runtimeSha256=_RUNTIME, runtimeBytes=pins["runtimeBytes"]))
         and live.number(pins["runtimeBytes"], 1) and pins["runtimeBytes"] <= 128 << 20,
         "Live drivers, installed files or embedded runtime differ from independent pins")


def _prepare(guest: Guest, inputs: Inputs) -> _Run:
    guest = replace(guest, tokens=dict(guest.tokens), drivers=dict(guest.drivers))
    ids = [guest.boot, guest.deployment, *guest.tokens.values()]
    need((guest.distribution, guest.family) == ("ubuntu", "deb") and _digest(inputs.binding)
         and type(guest.source) is str and re.fullmatch("[0-9a-f]{40}", guest.source)
         and {"fresh", "autostart", "live"} <= guest.tokens.keys()
         and all(type(value) is str and live.UUID(value) for value in ids) and len(ids) == len(set(ids)),
         "Unexpected live guest, binding or collector identity")
    need(guest.drivers.keys() == _DRIVERS and all(type(raw) is bytes and 0 < len(raw) <= 4 << 20
                                                for raw in guest.drivers.values()), "Unexpected live driver inventory")
    drivers = upload.hashes(guest.drivers)
    proof, pins = _frozen(inputs.fresh), _frozen(inputs.pins)
    installed = _fresh(guest, proof, drivers)
    _check_pins(guest, pins, proof, drivers)
    path = Path(__file__).with_name("linux_tui_traffic_owner.py")
    need(path.resolve(strict=True) == path.absolute() and path.is_file() and 0 < path.stat().st_size <= 32768,
         "Missing fixed traffic observer")
    source = path.read_bytes()
    need(type(inputs.observer) is bytes and inputs.observer == source, "The certified traffic observer changed")
    request = dict(boot=guest.boot, binding=inputs.binding, collector=guest.tokens["live"],
                   driver=drivers[_TRAFFIC], installed=installed, owner=sha(source))
    return _Run(guest, pins, source.decode(), upload.lock_command(DRIVERS, drivers), request)


def _plan(run: _Run, part: str) -> bytes:
    guest, pins = run.guest, run.pins
    options = {} if part == "autostart" else dict(runtime_sha256=_RUNTIME, runtime_bytes=pins["runtimeBytes"])
    plan = collector.issue_plan(family="deb", kind=part, token=guest.tokens[part], boot=guest.boot,
                                source_sha=guest.source, manifest_sha256=sha(collector.canonical(pins["inputSha256"])),
                                names=live.receipt_names(part), **options)
    upload.collector_files(guest, plan)
    return plan


def _cases(session: Session, run: _Run, generation: dict | None = None) -> None:
    part = "autostart" if generation is None else "live"
    watch = run.observe("clear") if generation is None else run.observe("check", generation)
    groups = dict.fromkeys((root[:-1], case, term) for root, _, case, term, _ in live.layout(part))
    for name, case, term in groups:
        traffic = '' if case == "autostart" else '--traffic-dir "$HOME/traffic"'
        runtime = f"--runtime-sha256 {_RUNTIME}" if case == "runtime" else ""
        command = (
            f'umask 077; test ! -e "$HOME/{name}"; test ! -L "$HOME/{name}"; '
            f'test -f {DRIVERS}/scripts/linux_tui_guest.py; {_IDLE}'
            f'/usr/bin/python3 -EBs {DRIVERS}/scripts/linux_tui_acceptance.py --tier guest '
            f'--launcher {live.BIN} --guest-boot-id {run.guest.boot} --method all --terminal {term} '
            f'--guest-case {case} {traffic} {runtime} --evidence {live.HOME}{name} '
        )
        lines = "".join(f"[linux-tui] {term}-{method}-{case}\n" for method in live.METHODS)
        expected = (lines + "[linux-tui] 3 cases passed\n").encode()
        body = "\n".join((run.guard, watch, command, watch))
        run.record(session.step(name, body, check=lambda out, want=expected:
                                need(out == want, "Unexpected terminal group output")))


def _generation(raw: bytes, request: dict) -> dict:
    need(type(raw) is bytes and 0 < len(raw) <= 4096, "Invalid traffic launch record length")
    row = document(raw)
    need(row.keys() == {"root", "intent", "waiterPid", "waiterTicks", "pid", "ticks", "readySha256"}
         and canonical(row) + b"\n" == raw and row["intent"] == sha(canonical(request))
         and type(row["root"]) is list and len(row["root"]) == 2 and all(live.number(i, 1) for i in row["root"])
         and all(live.number(row[k], 2) for k in ("pid", "waiterPid", "ticks", "waiterTicks"))
         and row["pid"] != row["waiterPid"] and max(row["pid"], row["waiterPid"]) < 2**23
         and row["ticks"] >= row["waiterTicks"], "The traffic owner generation does not match the request")
    ready = dict(pid=row["pid"], socks=dict(A=28081, B=28082, slow=28083), url=live.URL,
                 subscription=live.SUB, boot=request["boot"], start=str(row["ticks"]))
    need(row["readySha256"] == sha(json.dumps(ready).encode()), "Unexpected ready record for the traffic process")
    return row


def _traffic(session: Session, run: _Run) -> dict:
    begin = run.guard + "\n" + _BEGIN + run.observe("begin")
    launch = run.record(session.step("traffic", begin, metadata={"owner-intent.json": canonical(run.request)},
                                     check=lambda out: _generation(out, run.request)))
    row = _generation(launch.out, run.request)
    check = run.observe("check", row)
    info = dict(boot=run.guest.boot, pid=row["pid"], start=str(row["ticks"]), url=live.URL, subscription=live.SUB)
    status = "\n".join((run.guard, check, _STATUS, check))
    run.record(session.step("traffic-live", status, check=lambda out:
                            need(out == (repr(info) + "\n").encode(), "Traffic process changed before live cases")))
    _cases(session, run, row)

    # A failed or ambiguous operation above must never fall through to a cleanup attempt.
    generation = {k: v for k, v in row.items() if k != "readySha256"}
    wait = dict(exit=0, bytes={"owner-out": 0, "owner-err": 0}, stopped=True, generation=sha(canonical(generation)))
    expected = canonical(dict(waited=wait, readySha256=row["readySha256"], stopSha256=sha(b""))) + b"\n"
    command = run.guard + "\n" + _STOP + run.observe("stop", row)
    stop = run.record(session.step("traffic-stop", command, check=lambda out:
                                   need(out == expected, "The original fixture did not retire cleanly")))
    return dict(boot=run.guest.boot, pid=row["pid"], ticks=row["ticks"], readySha256=row["readySha256"],
                stopReceiptSha256=stop.receipt)


def _autostart(files: dict, pins: dict, digest: str) -> dict:
    live._omitted(files["verified-runtime-copies.json"], pins, "autostart")
    proof = live._Proof(pins["boot"])
    prior = 0
    for root, folder, case, term, method in live.layout("autostart"):
        need(live.decode(files[root + "inputs.json"]) == pins["inputSha256"])
        flow = live._Flow(proof, files, folder, case, term, method)
        need(flow.start > prior)
        flow.open()
        flow.autostart()
        flow.close()
        live._workspace(flow)
        prior = flow.end
    need(proof.totals["cases"] == proof.totals["clients"] == 6)
    return dict(verifiedTransfer=digest, pending="live")


def _complete(pins: dict, first: _Transfer, fixture: dict, path: Path, digest: str) -> dict:
    archives = dict(autostart=first.proof["verifiedTransfer"], live=digest)
    checks = dict(pins, traffic=dict(pid=fixture["pid"], start=str(fixture["ticks"])), archiveSha256=archives)
    proof = live.verify(dict(autostart=first.path, live=path), checks, source=pins["source"], boot=pins["boot"])
    counts = proof["counts"]
    expected = dict(cases=21, controllers=21, clients=45, ptyCases=9, xtermCases=12, monitors=15,
                    liveTimers=12, selfProbes=15, refreshes=18, fetches=24, keyboardCases=7, mixedCases=7, mouseCases=7)
    need(all(same(counts[key], value) for key, value in expected.items())
         and sha(canonical([checks, counts])) == proof["proofSha256"])
    return proof


def _proof(path: Path, info: dict, pins: dict, first: _Transfer | None, fixture: dict) -> dict:
    part = "autostart" if first is None else "live"
    try:
        digest = info["archiveSha256"]
        files = live._read(path, part, digest, False)
        need(sum(map(len, files.values())) == info["rawBytes"])
        if first is None:
            return _autostart(files, pins, digest)
        need(sha(files["traffic/ready.json"]) == fixture["readySha256"])
        del files
        return _complete(pins, first, fixture, path, digest)
    except Exception:
        raise ValueError(f"Unverified Ubuntu {part} archive") from None


def _seal(session: Session, run: _Run, part: str, plan: bytes) -> tuple[dict, dict]:
    guest = run.guest
    token = guest.tokens[part]
    files = upload.collector_files(guest, plan)
    meta = dict(token=token, plan=sha(plan), collector=sha(guest.collector), boot=guest.boot)
    metadata = {"sealed.json": collector.canonical(meta), "pins.json": collector.canonical(run.pins), "plan.json": plan}
    body = upload.upload(upload.collector_root(token), upload.hashes(files))
    run.record(session.step("upload-collect-" + token, body, files=files, metadata=metadata))

    def checked(raw):
        return upload.checked_seal(guest, token, plan, raw, max_bytes=8 << 20, max_raw=48 << 20)

    prefix = "collect-" + token + "-"
    seal = upload.collector_body(guest, token, plan, "seal")
    receipt = run.record(session.step(prefix + "seal", seal, check=checked))
    info = checked(receipt.out)
    status = upload.collector_body(guest, token, plan, "status")
    run.record(session.step(prefix + "status", status, check=lambda out:
                            need(out == receipt.out, "The sealed live transfer changed")))
    record = dict(seal=sha(receipt.out), archive=info["archiveSha256"], bytes=info["bytes"],
                  members=info["members"], plan=info["planSha256"])
    return record, info


def _collect(session: Session, run: _Run, plan: bytes, first: _Transfer | None, fixture: dict) -> _Transfer:
    part = "autostart" if first is None else "live"
    token = run.guest.tokens[part]
    record, info = _seal(session, run, part, plan)
    session.approve(part + "-collect", dict(record))
    proofs = []

    def validate(path):
        proofs.append(collector.canonical(_proof(path, info, run.pins, first, fixture)))

    command = upload.collector_body(run.guest, token, plan, "collect", info)
    result = run.record(session.step("collect-" + token + "-collect", command, archive=info, check=validate,
                                     metadata={"transferred.json": collector.canonical(info)}))
    need(proofs and len(result.out) == info["bytes"] and sha(result.out) == info["archiveSha256"],
         "Missing or inconsistent verified transfer")
    validate(result.path)
    need(len(set(proofs)) == 1, "The retained live proof changed")
    return _Transfer(result.path, record, document(proofs[0]))


def run(session: Session, guest: Guest, inputs: Inputs) -> dict:
    """Append six autostart and twelve live effects to the same admitted fresh installation."""
    try:
        state = _prepare(guest, inputs)
        auto_plan = _plan(state, "autostart")
        live_plan = _plan(state, "live")
    except (KeyError, TypeError, AttributeError, OSError):
        raise ValueError("Incomplete Ubuntu live prerequisites") from None

    review = dict(binding=inputs.binding, inputs=sha(inputs.pins), request=sha(canonical(state.request)))
    session.approve("autostart-exercise", dict(review, previous=sha(inputs.fresh), plan=sha(auto_plan)))
    _cases(session, state)
    first = _collect(session, state, auto_plan, None, {})
    need(len(state.receipts) == 6, "Incomplete autostart prefix")

    prior = sha(collector.canonical(first.proof))
    session.approve("live-exercise", dict(review, previous=prior, plan=sha(live_plan)))
    fixture = _traffic(session, state)
    final = _collect(session, state, live_plan, first, fixture)
    need(len(state.receipts) == 18 and fixture["stopReceiptSha256"] in state.receipts,
         "Incomplete live sequence or missing owner receipt")
    fixture["liveArchiveSha256"] = final.seal["archive"]
    proofs = {"autostart": first.proof, "live-inputs": state.pins, "live": final.proof}
    return dict(proofs=proofs, fixture=fixture, seals=dict(autostart=first.seal, live=final.seal))
