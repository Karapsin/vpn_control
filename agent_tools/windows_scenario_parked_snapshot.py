"""One historical, original-only owner-parked.json read. No guest program or acceptance authority.

A consumed read, including a lost open/read/close acknowledgment, is never submitted again.
Current Windows boot, guest owner liveness, native file identity/ACL/reparse status and cleanup remain UNPROVED.
"""
from __future__ import annotations

import ast
import base64
import hashlib
import gzip
import inspect
import json
import ntpath
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import textwrap
import time
import uuid
import zlib

from . import native_scenario_execution as execution
from . import native_scenario_windows as windows
from . import ssh_program_execution_remote as carrier
from . import windows_uac_decision as uac

_EXECUTING_CODE = inspect.currentframe().f_code
MAX_FILE = 256 * 1024
MAX_REPLY = 8 * 1024 * 1024
PARENT = (".runtime", "windows-parked-snapshots")
# Additional historical scope pins, never a waiver of clean/published current observer source.
COHORT_CORRELATION = "f4971a13-b970-4e7c-a2db-f4a5a1c5a4e5"
COHORT_SOURCE = "79ed00265c90285500e874b28190427cb53d458a"
COHORT_BODY = ("0e2387026abcdfa50e4b9496fb62c3bd4cb36024ecc8592fffe29f65ec27f7ef", 1498382)
COHORT_HELPERS = "3134100a13a0e05daac2356d1ed4049486aa2683cebbd61ecdd47993756a4aff"


def need(value, reason):
    if not value:
        raise ValueError(reason)


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def private_bytes(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o600
             and info.st_nlink == 1 and 0 < info.st_size <= limit, "parked_private_file")
        raw = os.read(fd, limit + 1)
        need(len(raw) == info.st_size and _identity(os.fstat(fd)) == _identity(info) and _identity(path.lstat()) == _identity(info), "parked_private_changed")
        return raw
    finally:
        os.close(fd)


def _literal_bindings(source):
    lines = source.splitlines(True)
    need(len(lines) > 2 and lines[0].startswith("BINDINGS=") and lines[1].startswith("BODY="), "parked_original_loader")
    packed = ast.literal_eval(ast.parse(lines[0]).body[0].value)
    body = ast.literal_eval(ast.parse(lines[1]).body[0].value)
    inflater = zlib.decompressobj()
    raw = inflater.decompress(base64.b64decode(packed, validate=True), 2 * 1024 * 1024 + 1)
    need(inflater.eof and not inflater.unconsumed_tail and not inflater.unused_data and len(raw) <= 2 * 1024 * 1024,
         "parked_original_bindings")
    values = {}
    for node in ast.parse(raw).body:
        need(isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name), "parked_original_bindings")
        name = node.targets[0].id
        need(name not in values, "parked_original_bindings")
        values[name] = ast.literal_eval(node.value)
    need(set(values) == {"SPEC", "SETUP", "CONTEXT", "PLAN"}, "parked_original_bindings")
    need(type(body) is tuple and len(body) == 2 and re.fullmatch("[0-9a-f]{64}", body[0])
         and type(body[1]) is int and 0 < body[1] <= 8 * 1024 * 1024, "parked_original_body")
    return values, body


def original(root, correlation):
    need(type(correlation) is str and str(uuid.UUID(correlation)) == correlation and correlation == COHORT_CORRELATION, "parked_correlation")
    journal = root.joinpath(*windows._JOURNALS)
    record_raw = private_bytes(journal / (correlation + ".json"), 256 * 1024)
    record = json.loads(record_raw)
    execution.ScenarioExecutor(journal, None)._validate_record(record, correlation)
    need(record is not None and record["state"] in ("submitted", "unknown", "terminal"), "parked_original_not_active")
    plan = execution.ScenarioPlan.from_mapping(record["plan"])
    need(plan.scenario_id in execution.WINDOWS_SCENARIOS and plan.correlation_id == correlation, "parked_original_scenario")
    identity = execution.JobIdentity.from_mapping(record["identity"])
    need(identity.pid is not None and identity.start_ticks is not None and identity.job_id == "windows-" + correlation,
         "parked_original_identity")
    local = root.joinpath(*windows._LOCAL_STATE, correlation)
    saved = json.loads(private_bytes(local / "program.json", 2 * 1024 * 1024))
    admission = json.loads(private_bytes(local / "admission.json", 65536))
    program = saved["program"]
    carrier.durable_command(correlation, program, admission, mode="observe", wait_seconds=0)  # Pure request/source binding.
    values, body_pin = _literal_bindings(program["source"])
    body = private_bytes(local / "job-body.py", 8 * 1024 * 1024)
    need((hashlib.sha256(body).hexdigest(), len(body)) == body_pin == COHORT_BODY, "parked_original_body_changed")
    body_tree = ast.parse(body)
    frozen = next(node for node in body_tree.body if isinstance(node, ast.Assign)
                  and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "FILES_GZ")
    files = json.loads(gzip.decompress(base64.b64decode(ast.literal_eval(frozen.value), validate=True)))
    inventory = {name: {"sha256": hashlib.sha256(base64.b64decode(value, validate=True)).hexdigest(),
                        "sizeBytes": len(base64.b64decode(value, validate=True))} for name, value in files.items()}
    need(values["PLAN"].get("files") == inventory and values["PLAN"].get("scenarioId") == "windows-scoped-tun.resources-grant",
         "parked_original_inventory")
    binding = windows._binding(root, plan)
    need(all(values[key] == binding[key.lower()] for key in ("SPEC", "SETUP", "CONTEXT")), "parked_original_environment_changed")
    job = values["PLAN"]
    target = program["targetContext"]
    data = str(PurePosixPath(target["home"]) / windows._DATA_PARENT / plan.environment / correlation)
    need(saved["dataDirectory"] == data and job["dataDirectory"] == data
         and all(job[key] == value for key, value in {"operationId": correlation, "scenarioId": plan.scenario_id,
             "machine": plan.environment, "bundleHash": plan.bundle_hash}.items())
         and identity.receipt_path == data + "/scenario-receipt.json", "parked_original_plan_changed")
    context = json.loads(private_bytes(local / "uac-context.json", 8192))
    need(set(context) == windows._UAC_CONTEXT_FIELDS and type(context["ordinarySessionId"]) is int
         and context["ordinarySessionId"] > 0 and re.fullmatch(r"S-1-5-21-(?:[0-9]+-){3}[0-9]+", context["ordinarySid"])
         and re.fullmatch(r"[1-9][0-9]{0,19}", context["bootFileTimeUtc"]), "parked_original_context")
    operation_root = context["operationRoot"]
    need(type(operation_root) is str and re.fullmatch(r"C:\\Users\\[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\\AppData\\Local\\VpnControlOrdinary-" + re.escape(correlation), operation_root)
         and ntpath.normpath(operation_root) == operation_root, "parked_original_root")
    return plan, identity, values, context, body, hashlib.sha256(record_raw).hexdigest()


def _helpers(body):
    """Only exact source segments from the original hash-bound job body; never a caller's source or rebound guard."""
    source = body.decode("utf-8")
    tree = ast.parse(source)
    functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
    host = functions["_host_main"]
    start = next(i for i, node in enumerate(host.body) if isinstance(node, ast.Import))
    end = next(i for i, node in enumerate(host.body) if isinstance(node, ast.Assign)
               and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "plan")
    canonical = host.body[start:end]
    need(canonical and all(isinstance(node, (ast.Import, ast.ImportFrom, ast.Assign, ast.FunctionDef)) for node in canonical), "parked_original_helpers")
    guarded = next(node for node in host.body if isinstance(node, ast.Try)).body[:5]
    need([getattr(node, "name", None) for node in guarded] == [None, None, "vm_guard", None, "exchange"], "parked_original_helpers")
    # Preserve every canonical dependency and the complete original vm_guard/exchange/lock/RPC bodies.
    imports = [node for node in tree.body if isinstance(node, (ast.Import, ast.ImportFrom))]
    constant = next(node for node in tree.body if isinstance(node, ast.Assign)
                    and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "QGA_LOCK_WAIT_SECONDS")
    top = imports + [constant] + [functions[name] for name in ("_host_boot", "locked_exchange", "call")]
    outer = "\n".join(ast.get_source_segment(source, node) for node in top)
    inner = "\n".join(textwrap.dedent(ast.get_source_segment(source, node)) for node in canonical + guarded)
    outer += "\nimport fcntl, tempfile\nwire=partial_wire=-1\nQGA_PEER_PID=QGA_GUARD=None\n"
    need(hashlib.sha256((outer + inner).encode()).hexdigest() == COHORT_HELPERS, "parked_original_helper_source")
    return outer, inner


_REMOTE = r'''

class _WireOs:
    def __init__(self,backend,streams,limit):
        self.backend=backend;self.descriptors={stream.fileno()for stream in streams};self.limit=limit;self.overflow=False
    def __getattr__(self,name):return getattr(self.backend,name)
    def write(self,fd,raw):
        if fd not in self.descriptors:return self.backend.write(fd,raw)
        remaining=self.limit-self.backend.fstat(fd).st_size
        kept=raw[:max(0,remaining)]
        offset=0
        while offset<len(kept):
            count=self.backend.write(fd,kept[offset:]);need(count>0,'parked_wire_write');offset+=count
        if len(kept)!=len(raw):
            self.overflow=True;raise ValueError('parked_wire_bound')
        return offset


def _parked_host_witness(data,correlation,expected):
    def host_file(name):
        path=Path(data)/name
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            opening=os.fstat(fd)
            identity=lambda info:(info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid,info.st_nlink,info.st_size,info.st_mtime_ns,info.st_ctime_ns)
            need(stat.S_ISREG(opening.st_mode)and opening.st_uid==os.geteuid()and stat.S_IMODE(opening.st_mode)==0o600
                 and opening.st_nlink==1 and 0<opening.st_size<=8192,'parked_host_file')
            raw=os.read(fd,8193)
            need(len(raw)==opening.st_size and identity(os.fstat(fd))==identity(opening)
                 and identity(path.lstat())==identity(opening),'parked_host_file_changed')
            return json.loads(raw)
        finally:os.close(fd)
    status=host_file('status.json');context=host_file('uac-context.json')
    need(type(status)is dict and status.get('schemaVersion')==1 and status.get('operationId')==correlation
         and type(status.get('parkedFiles'))is list and 'owner-parked.json'in status['parkedFiles']
         and all(name in ('owner-parked.json','task-owner-parked.json')for name in status['parkedFiles']),'parked_witness_absent')
    need(context==expected,'parked_host_context_changed')
    return status

def _fixed_read(exchange, path, clock=time.monotonic, wire_guard=lambda:None, limit=None):
    handle=None;close_attempted=False;close_acknowledged=False;opened=False;parts=[];phase='open';complete=False
    deadline=min(clock()+60,limit)if limit is not None else clock()+60;calls=0
    def bounded(command,args,budget=8,closing=False):
        nonlocal calls
        limit=clock()+20 if closing else deadline
        if not closing:
            calls+=1;need(calls<=14,'parked_exchange_bound')
        remaining=limit-clock()-8  # Reserve the supported original lock's at-most8s wait as well as the RPC.
        need(remaining>0,'parked_read_deadline')
        if not closing:wire_guard()
        value=exchange(command,args,budget=min(budget,remaining))
        if command!='guest-file-open'and not closing:
            need(clock()<=limit,'parked_read_deadline');wire_guard()
        return value
    try:
        handle=bounded('guest-file-open',{'path':path,'mode':'rb'},budget=8)
        need(type(handle)is int and handle>0,'parked_handle');opened=True
        need(clock()<=deadline,'parked_read_deadline');wire_guard()
        for turn in range(2):
            raw=bytearray();phase='read-'+str(turn)
            while True:
                reply=bounded('guest-file-read',{'handle':handle,'count':min(65536,MAX_FILE+1-len(raw))},budget=20)
                need(type(reply)is dict and type(reply.get('count'))is int and type(reply.get('eof'))is bool,'parked_read_reply')
                part=base64.b64decode(reply.get('buf-b64',''),validate=True)
                need(reply['count']==len(part) and len(part)<=min(65536,MAX_FILE+1-len(raw)),'parked_read_count')
                raw.extend(part)
                if len(parts)<=turn:parts.append(b'')
                parts[turn]=bytes(raw)
                need(len(raw)<=MAX_FILE,'parked_file_bound')
                if reply['eof']is True:break
                need(bool(part),'parked_eof_absent')
            need(0<len(raw)<=MAX_FILE,'parked_file_bound')
            if turn==0:
                phase='seek';seek=bounded('guest-file-seek',{'handle':handle,'offset':0,'whence':0},budget=8)
                need(type(seek)is dict and type(seek.get('position'))is int and seek['position']==0,'parked_seek')
            else:need(parts[0]==parts[1],'parked_file_changed')
        complete=True
    except BaseException as error:
        failure=type(error).__name__
    else:failure=None
    finally:
        if opened:
            close_attempted=True;close_started=clock()
            try:
                answer=bounded('guest-file-close',{'handle':handle},budget=8,closing=True)
                need(answer is None or type(answer)is dict and answer=={},'parked_close_reply')
                close_acknowledged=True
                if clock()>close_started+20:complete=False;failure=failure or 'CloseDeadline'
            except BaseException as error:
                failure=failure or type(error).__name__;complete=False
    return {'readComplete':complete and close_acknowledged,'openAcknowledged':opened,'closeAttempted':close_attempted,
            'closeAcknowledged':close_acknowledged,'phase':phase,'errorClass':failure,
            'parts':[base64.b64encode(part).decode()for part in parts]}


def _snapshot():
    global wire,partial_wire
    result={'readComplete':False,'openAcknowledged':False,'closeAttempted':False,'closeAcknowledged':False,
            'phase':'host-guard','errorClass':None,'parts':[]}
    streams=[];wire_os=None;original_os=globals()['os'];snapshot_deadline=globals()['time'].monotonic()+60
    try:
        original_lock=globals()['locked_exchange']
        def locked_exchange(path,perform):
            return original_lock(path,perform,wait=8)  # Same held original lock/guard; tighter finite observer budget only.
        _ORIGINAL_GUARDS()
        need(type(OWNER['pid'])is int and OWNER['pid']>0 and type(OWNER['startTicks'])is int and OWNER['startTicks']>0,'parked_original_job_identity')
        status=_parked_host_witness(DATA,CORRELATION,ORIGINAL_CONTEXT)
        result['parkedWitness']=status
        result['contextMatched']=True
        for unused in range(2):
            streams.append(tempfile.TemporaryFile())
        wire,partial_wire=(stream.fileno()for stream in streams)
        wire_os=_WireOs(original_os,streams,2*1024*1024)
        globals()['os']=wire_os  # Only these diagnostic wire writes are capped; all VM guard operations delegate unchanged.
        def wire_guard():
            need(all(os.fstat(stream.fileno()).st_size<=2*1024*1024 for stream in streams),'parked_wire_bound')
        result.update(_fixed_read(exchange,ORIGINAL_CONTEXT['operationRoot']+'\\owner-parked.json',wire_guard=wire_guard,limit=snapshot_deadline))
        vm_guard()
        need(time.monotonic()<=snapshot_deadline,'parked_snapshot_deadline')
    except BaseException as error:
        result['readComplete']=False;result['errorClass']=type(error).__name__
    finally:
        wire=partial_wire=-1
        globals()['os']=original_os
        if wire_os is not None and wire_os.overflow:
            result['readComplete']=False;result['errorClass']='WireBound';result['wireTruncated']=True
        wires=[]
        for stream in streams:
            stream.seek(0);raw=stream.read(2*1024*1024+1)
            if len(raw)>2*1024*1024:result['readComplete']=False;result['errorClass']='WireBound'
            wires.append(base64.b64encode(raw).decode());stream.close()
        result['wire']=wires
    result.update(correlationId=CORRELATION,currentWindowsBootProved=False,hostJobLivenessProved=False,nativeFileIdentityProved=False,
                  guestOwnerLivenessProved=False,cleanupProved=False,acceptanceProved=False,replayAllowed=False)
    print(json.dumps(result,sort_keys=True,separators=(',',':')))
'''


def render(values, context, body, identity):
    outer, guards = _helpers(body)
    need(_REMOTE.count("        _ORIGINAL_GUARDS()\n") == 1, "parked_guard_marker")
    remote = _REMOTE.replace("        _ORIGINAL_GUARDS()\n", "".join("        " + line + "\n" for line in guards.splitlines()))
    bindings = {**values, "DATA": values["PLAN"]["dataDirectory"], "CORRELATION": values["PLAN"]["operationId"],
                "OWNER": {"pid": identity.pid, "startTicks": identity.start_ticks}, "ORIGINAL_CONTEXT": context, "MAX_FILE": MAX_FILE}
    source = ("import base64,json,os\ndef need(value,reason):\n if not value:raise ValueError(reason)\n" + outer
              + "\n".join(key + "=" + repr(value) for key, value in bindings.items()) + "\n" + remote + "\n_snapshot()\n")
    need(len(source.encode()) <= 128 * 1024, "parked_packet_bound")
    compile(source, "original parked snapshot", "exec")
    return source.encode()


def _unknown(correlation, reason):
    return {"state": "unknown", "reason": reason, "correlationId": correlation, "readComplete": False,
            "currentWindowsBootProved": False, "hostJobLivenessProved": False, "nativeFileIdentityProved": False,
            "guestOwnerLivenessProved": False, "cleanupProved": False, "acceptanceProved": False, "replayAllowed": False}


def snapshot(root, inputs):
    need(type(inputs) is dict and set(inputs) == {"correlationId"}, "parked_inputs")
    need(_EXECUTING_CODE == compile(Path(__file__).read_bytes(), str(Path(__file__)), "exec", dont_inherit=True), "parked_source_changed")
    root = Path(root).resolve(strict=True)
    plan, identity, values, context, body, journal_sha = original(root, inputs["correlationId"])
    directory = windows._private_directory(root.joinpath(*PARENT, plan.correlation_id))
    result_path = directory / "result.json"
    if result_path.exists():
        cached = json.loads(private_bytes(result_path, MAX_REPLY))
        need(cached.get("correlationId") == plan.correlation_id and cached.get("state") in ("unknown", "historical-parked-snapshot")
             and all(cached.get(key) is False for key in ("currentWindowsBootProved", "hostJobLivenessProved", "nativeFileIdentityProved",
                 "guestOwnerLivenessProved", "cleanupProved", "acceptanceProved", "replayAllowed")), "parked_cached_result")
        intent = json.loads(private_bytes(directory / "intent.json", 65536))
        need(hashlib.sha256(private_bytes(directory / "packet.py.source", 128 * 1024)).hexdigest() == intent["packetSha256"], "parked_cached_packet_changed")
        need(intent["context"] == context and intent["bodySha256"] == hashlib.sha256(body).hexdigest()
             and intent["correlationId"] == plan.correlation_id and intent["host"] == plan.host
             and intent["deploymentId"] == plan.environment and intent["jobIdentity"] == identity.as_dict(), "parked_cached_identity")
        if cached["state"] == "historical-parked-snapshot":
            raw = private_bytes(directory / "owner-parked.json", MAX_FILE)
            need(cached.get("readComplete") is True and cached.get("closeAcknowledged") is True
                 and len(raw) == cached["bytes"] and hashlib.sha256(raw).hexdigest() == cached["sha256"], "parked_cached_bytes")
        return cached
    intent_path = directory / "intent.json"
    if intent_path.exists():
        return _unknown(plan.correlation_id, "parked_original_read_unverified")
    source = render(values, context, body, identity)
    intent = {"correlationId": plan.correlation_id, "host": plan.host, "deploymentId": plan.environment,
              "journalSha256": journal_sha, "bodySha256": hashlib.sha256(body).hexdigest(),
              "packetSha256": hashlib.sha256(source).hexdigest(), "context": context, "jobIdentity": identity.as_dict(), "replayAllowed": False}
    try:
        windows._create_private(intent_path, (json.dumps(intent, sort_keys=True) + "\n").encode())
    except FileExistsError:
        return _unknown(plan.correlation_id, "parked_original_read_unverified")
    windows._create_private(directory / "packet.py.source", source)
    result = _unknown(plan.correlation_id, "parked_read_unverified")
    try:
        precontact = original(root, inputs["correlationId"])
        need((precontact[0], precontact[1], precontact[2], precontact[3], hashlib.sha256(precontact[4]).hexdigest()) ==
             (plan, identity, values, context, hashlib.sha256(body).hexdigest()), "parked_original_precontact_changed")
        done = uac._send(root, plan.host, plan.correlation_id, source, None, time.monotonic() + 240)
        windows._create_private(directory / "stdout.private", done.stdout)
        windows._create_private(directory / "stderr.private", done.stderr)
        windows._create_private(directory / "returncode", str(done.returncode).encode())
        need(done.returncode == 0 and len(done.stdout) <= MAX_REPLY, "parked_packet_failed")
        value = json.loads(done.stdout)
        windows._create_private(directory / "actual-reply.private.json", done.stdout)
        need(value.get("correlationId") == plan.correlation_id and value.get("contextMatched") is True
             and value.get("readComplete") is True and value.get("closeAcknowledged") is True
             and value.get("openAcknowledged") is True and value.get("closeAttempted") is True, "parked_read_unverified")
        need(type(value.get("parts")) is list and len(value["parts"]) == 2, "parked_raw_parts")
        raw = base64.b64decode(value["parts"][0], validate=True)
        need(0 < len(raw) <= MAX_FILE and raw == base64.b64decode(value["parts"][1], validate=True), "parked_raw_changed")
        closing = original(root, inputs["correlationId"])
        need((closing[0], closing[1], closing[2], closing[3], hashlib.sha256(closing[4]).hexdigest()) ==
             (plan, identity, values, context, hashlib.sha256(body).hexdigest()), "parked_original_closing_changed")
        need(_EXECUTING_CODE == compile(Path(__file__).read_bytes(), str(Path(__file__)), "exec", dont_inherit=True), "parked_source_changed")
        park = json.loads(raw)
        need(type(park) is dict and set(park) == {"schemaVersion", "operationId", "state", "reason", "errorClass", "failure", "children", "originalNamespaceRetained", "replayAllowed"}
             and type(park.get("children")) is list and len(park["children"]) <= 4096 and park.get("schemaVersion") == 1 and park.get("operationId") == plan.correlation_id
             and park.get("state") == "unknown" and park.get("originalNamespaceRetained") is True
             and park.get("replayAllowed") is False and type(park.get("reason")) is str
             and re.fullmatch("[a-z0-9-]{1,160}", park["reason"]), "parked_file_identity")
        windows._create_private(directory / "owner-parked.json", raw)
        result.update(state="historical-parked-snapshot", reason="original_park_bytes_retained", bytes=len(raw),
                      sha256=hashlib.sha256(raw).hexdigest(), parkReason=park["reason"], readComplete=True, closeAcknowledged=True)
    except subprocess.TimeoutExpired as error:
        for name, raw in (("timeout.stdout.private", error.stdout), ("timeout.stderr.private", error.stderr)):
            if isinstance(raw, bytes):
                windows._create_private(directory / name, raw)
    except Exception:
        pass  # A consumed read is UNKNOWN forever; no fallback or second contact.
    windows._create_private(result_path, (json.dumps(result, sort_keys=True) + "\n").encode())
    return result
