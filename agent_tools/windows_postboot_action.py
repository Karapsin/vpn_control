"""Whole ordinary postboot action and the helpers the preboot action shares; no import-time effects.

The at-logon GUI, its controller and runtime are retained native actors, never
fabricated Child objects. The GUI and its controller, the GUI's own vpn-control.exe
--headless-controller --state-dir <workspace>, each run their own JVM unless their
launcher relaunched into one child of the same image (own_jvm). Their known OFF/QUIT
retirement is an explicit test boundary. A refusal with no effect pending is a known
failure; only a live or uncertain effect parks the owner.
"""
from pathlib import Path, PureWindowsPath
import hashlib
import json
import math
import time


import ctypes as _off_ctypes
import hashlib as _off_hashlib
import json as _off_json
import math as _off_math
from pathlib import PureWindowsPath as _OffWindowsPath

_OFF_BOUND = 64 * 1024 * 1024
_OFF_INVALID = (None, -1, (1 << 64) - 1)
_OFF_NAMES = (("primary", "workspace.json"), ("recovery", "workspace-recovery.json"))
_OFF_EPOCH_MILLIS = 11644473600000


def _off_need(value, reason):
    if not value:
        raise ValueError(reason)


def _off_last_error():
    # Immediately after a failed CreateFileW; Native uses WinDLL(use_last_error=True).
    return _off_ctypes.get_last_error()


def _off_primitive(value):
    return not isinstance(value, (dict, list))


def _off_workspace_shape(root):
    """Readability-shape projection of the actual Kotlin decodeWorkspace accesses.

    This is an admissibility projection, not an unreadability oracle: Kotlin skips
    some fallback fields conditionally. A false result must refuse the observation,
    never fall back to an older candidate. Unknown fields are ignored by the loader.
    This is not a new product decoder.
    """
    def scalars(obj, keys):
        return all(key not in obj or _off_primitive(obj[key]) for key in keys.split())

    def arrays(obj, keys):
        return all(key not in obj or (type(obj[key]) is list and all(_off_primitive(v) for v in obj[key]))
                   for key in keys.split())

    def maps(obj, keys):
        return all(key not in obj or (type(obj[key]) is dict and all(_off_primitive(v) for v in obj[key].values()))
                   for key in keys.split())

    if not scalars(root, "resume_connection_on_launch"):
        return False
    if "persisted_state" in root and type(root["persisted_state"]) is not dict:
        return False
    persisted = root.get("persisted_state", {})
    for key in ("validation_settings", "routing_rules", "home_ssh_route"):
        if key in persisted and type(persisted[key]) is not dict:
            return False
    if not scalars(persisted, """app_language subscription_hwid profile_url active_subscription_id
        profile_source_mode app_mode subscription_refresh_policy find_best_after_subscription_refresh
        subscription_refresh_custom_hours dns_mode custom_dns_endpoint custom_dns legacy_custom_dns_address
        use_custom_dns selected_profile_name selected_profile_server selected_profile_raw_link
        selected_profile_json selected_profile_source_url last_benchmark_summary runtime_config_json
        status_message is_vpn_running session_stats_enabled live_traffic_stats_enabled profile_totals_enabled
        latency_history_enabled connection_log_enabled connection_test_tools_enabled session_started_at_epoch_millis
        session_stopped_at_epoch_millis session_start_rx_bytes session_start_tx_bytes successful_starts
        successful_stops profile_traffic_totals_json latency_history_json connection_log_json"""):
        return False
    if not arrays(persisted, "profile_history saved_locations current_locations"):
        return False
    if not maps(persisted, "profile_history_names location_benchmark_details"):
        return False
    validation = persisted.get("validation_settings", {})
    if not scalars(validation, "test_url secondary_url primary_url batch_size subscription_refresh_concurrency retry_count active_verification_window_size"):
        return False
    routing = persisted.get("routing_rules", {})
    if not scalars(routing, "ignore_rules block_quic_udp_443") or not arrays(routing, "proxy_packages bypass_packages direct_domain_suffixes"):
        return False
    ssh = persisted.get("home_ssh_route", {})
    if not scalars(ssh, "enabled host port user relay_port credential_version") or not arrays(ssh, "host_keys"):
        return False
    for container, key, scalar_keys, array_keys in (
        (persisted, "subscriptions", "id url custom_name last_refreshed_at_epoch_millis last_refresh_status", "cached_locations"),
        (root, "locations", "index source_url raw_link name server details benchmark_detail auto_selectable is_valid is_selected", ""),
    ):
        if key not in container:
            continue
        if type(container[key]) is not list:
            return False
        # Kotlin mapNotNull skips non-object records, including arrays.
        for item in container[key]:
            if type(item) is dict and (not scalars(item, scalar_keys) or not arrays(item, array_keys)):
                return False
    # StatsCodec catches the inner array parse only. Accesses in its subsequent
    # map can still throw, so a primitive outer string alone is not readability.
    for key, scalar_keys in (
        ("profile_traffic_totals_json", "profile_key profile_name source_url rx_bytes tx_bytes last_updated_at_epoch_millis"),
        ("latency_history_json", "id profile_name detail primary_status secondary_status primary_total_ms secondary_total_ms created_at_epoch_millis"),
        ("connection_log_json", "id message created_at_epoch_millis"),
    ):
        value = persisted.get(key)
        if value is None or value == "" or type(value) is not str:
            continue  # Primitive content cannot become an array; parse is caught.
        def unique(pairs):
            result = {}
            for field, item in pairs:
                if field in result:
                    raise ValueError("ambiguous-stats")
                result[field] = item
            return result
        def constant(_):
            raise ValueError("ambiguous-stats")
        try:
            values = _off_json.loads(value, object_pairs_hook=unique, parse_constant=constant)
        except (ValueError, RecursionError):
            return False
        if type(values) is list and any(type(item) is dict and not scalars(item, scalar_keys) for item in values):
            return False
    return True


def _off_decode_candidate(raw):
    """Finite proven-unreadable/readable shapes; ambiguous JSON refuses the oracle."""
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeError:
        return "unreadable", "invalid-utf8", None, False, None, None
    # BOM acceptance and duplicate-key semantics are not guessed across parsers.
    _off_need(not text.startswith("\ufeff"), "off-intent-decoder-ambiguity")
    def unique(pairs):
        result = {}
        for key, value in pairs:
            _off_need(key not in result, "off-intent-decoder-ambiguity")
            result[key] = value
        return result
    def constant(_):
        raise ValueError("off-intent-decoder-ambiguity")
    try:
        root = _off_json.loads(text, object_pairs_hook=unique, parse_constant=constant)
    except _off_json.JSONDecodeError:
        # Do not infer Kotlin parser behavior from Python syntax rejection.
        raise ValueError("off-intent-decoder-ambiguity") from None
    except (ValueError, RecursionError):
        raise ValueError("off-intent-decoder-ambiguity") from None
    if type(root) is not dict:
        return "unreadable", "workspace-root-not-object", None, False, None, None
    if "format" in root and (type(root["format"]) is not int or root["format"] != 1):
        return "unreadable", "unsupported-format", None, False, None, None
    # Infinite float conversion can differ from Kotlin's retained primitive text.
    def finite(value):
        if type(value) is float:
            return _off_math.isfinite(value)
        if type(value) is list:
            return all(finite(v) for v in value)
        if type(value) is dict:
            return all(finite(v) for v in value.values())
        return True
    try:
        _off_need(finite(root), "off-intent-decoder-ambiguity")
    except RecursionError:
        raise ValueError("off-intent-decoder-ambiguity") from None
    persisted = root.get("persisted_state", {})
    # Conservative admission: no shape mismatch becomes an unreadability claim.
    # Conditional accesses and embedded codecs must never manufacture fallback.
    _off_need(_off_workspace_shape(root), "off-intent-decoder-ambiguity")
    def boolean(value, default=False):
        if value is True or value == "true":
            return True
        if value is False or value == "false":
            return False
        return default
    if "is_vpn_running" not in persisted:
        persisted_running, persisted_source = False, "missing-default"
    elif type(persisted["is_vpn_running"]) is bool:
        persisted_running, persisted_source = persisted["is_vpn_running"], "boolean"
    elif persisted["is_vpn_running"] in ("true", "false"):
        persisted_running = persisted["is_vpn_running"] == "true"
        persisted_source = "boolean-string"
    else:
        # Kotlin falls back for other primitive values, but that is not an
        # unambiguous owned-fixture persisted OFF record.
        raise ValueError("off-intent-decoder-ambiguity")
    resume = boolean(root.get("resume_connection_on_launch"), persisted_running)
    explicit_false = root.get("resume_connection_on_launch") is False
    return "readable", "supported-loader-shape", resume, explicit_false, persisted_running, persisted_source


def observe_off_intent(owner, workspace, prefix):
    """Observe the current newest-readable persisted flag without changing product state.

    Both filenames and the workspace directory are held and reopened, and present
    bytes are re-read. Uncertain IO, content/name races, ambiguous decoding, missing
    candidates, or a selected flag not explicitly Boolean false cannot establish OFF.
    """
    workspace = str(workspace)
    _off_need(workspace == owner.request["workspace"] and str(_OffWindowsPath(workspace)) == workspace
              and _OffWindowsPath(workspace).is_absolute(), "off-intent-owned-workspace")
    _off_need(type(prefix) is str and 0 < len(prefix) <= 100, "off-intent-event-prefix")
    owner.guard()
    held = []
    if not hasattr(owner, "postboot_workspace_handles"):
        owner.postboot_workspace_handles = []
    if not hasattr(owner, "postboot_workspace_close_generations"):
        owner.postboot_workspace_close_generations = []
    registry = owner.postboot_workspace_handles
    generations = owner.postboot_workspace_close_generations
    evidence = {"schemaVersion": 2, "workspace": workspace, "opens": [], "reads": [], "candidates": []}

    def close(handle):
        generation = next((row for row in held if row["handle"] == handle), None)
        _off_need(generation is not None and not generation["closeAttempted"],
                  "off-intent-observer-close-replay-refused")
        # Burn this owned generation before entering the OS. A false return or
        # exception never grants a retry, even when the OS may have closed it.
        generation["closeAttempted"] = True
        generation["outcome"] = "unknown"
        _off_need(bool(owner.native.k.CloseHandle(handle)), "off-intent-observer-close-unknown")
        generation["closed"] = True
        generation["outcome"] = "closed"
        registry.remove(handle)
        held.remove(generation)

    def opened(path, *, absent=False):
        handle = owner.native.k.CreateFileW(path, 0x80020000, 7, None, 3, 0x02200000, None)
        error = _off_last_error() if handle in _OFF_INVALID else None
        evidence["opens"].append({"name": "directory" if path == workspace else _OffWindowsPath(path).name,
                                  "opened": handle not in _OFF_INVALID, "openError": error})
        if handle in _OFF_INVALID:
            _off_need(absent and error in (2, 3), "off-intent-native-open-unavailable")
            return None, error
        # Known successful close removes the active record. Numeric reuse is a
        # new generation with its own fresh attempt state, not an integer set.
        generation = {"generation": len(generations) + 1, "handle": handle,
                      "closeAttempted": False, "closed": False, "outcome": "not-attempted"}
        generations.append(generation)
        held.append(generation)
        registry.append(handle)
        return handle, None

    def file_record(handle, label):
        before = owner.native.identity(handle)
        read_evidence = {"label": label, "nativeIdentity": before}
        evidence["reads"].append(read_evidence)
        _off_need(type(before) is dict and type(before.get("sizeBytes")) is int
                  and 0 <= before["sizeBytes"] <= _OFF_BOUND, "off-intent-workspace-bound")
        ticks = before.get("lastWriteFileTime")
        _off_need(type(ticks) is str and ticks.isascii() and ticks.isdecimal()
                  and str(int(ticks)) == ticks and 0 <= int(ticks) < 1 << 64, "off-intent-native-modified-time")
        raw = bytearray()
        try:
            for block in owner.native.read_blocks(handle):
                raw.extend(block)
                _off_need(len(raw) <= _OFF_BOUND, "off-intent-workspace-bound")
            _off_need(len(raw) == before["sizeBytes"] and owner.native.identity(handle) == before,
                      "off-intent-held-file-changed")
            record = {"sizeBytes": len(raw), "sha256": _off_hashlib.sha256(raw).hexdigest(),
                      "nativeIdentity": before, "lastWriteMillis": int(ticks) // 10000 - _OFF_EPOCH_MILLIS}
            read_evidence.update(sizeBytes=record["sizeBytes"], sha256=record["sha256"])
            return record, bytes(raw)
        finally:
            raw[:] = b"\0" * len(raw)

    result = None
    try:
        directory, _ = opened(workspace)
        directory_identity = owner.native.identity(directory, directory=True)
        evidence["workspaceNativeIdentity"] = directory_identity
        _off_need(owner.native.security(directory)["ownerSid"] == owner.request["context"]["ordinarySid"],
                  "off-intent-workspace-owner")
        rows, originals, decodes = evidence["candidates"], {}, {}
        for name, leaf in _OFF_NAMES:
            handle, error = opened(str(_OffWindowsPath(workspace) / leaf), absent=True)
            if handle is None:
                rows.append({"name": name, "state": "absent", "nativeAbsence": {"openError": error, "reobserved": False}})
                continue
            record, raw = file_record(handle, name + "-initial")
            state, reason, resume, explicit_false, persisted_running, persisted_source = _off_decode_candidate(raw)
            rows.append({"name": name, "state": state, **record, "readabilityReason": reason})
            originals[name] = (handle, record)
            decodes[name] = (resume, explicit_false, persisted_running, persisted_source)
            del raw
        # Reopen both exact names. A handle to old bytes does not prove that a name
        # still names them, and a once-absent recovery may have been published.
        for row, (_, leaf) in zip(rows, _OFF_NAMES):
            probe, error = opened(str(_OffWindowsPath(workspace) / leaf), absent=True)
            if row["state"] == "absent":
                _off_need(probe is None, "off-intent-candidate-name-changed")
                row["nativeAbsence"]["reobserved"] = True
            else:
                _off_need(probe is not None, "off-intent-candidate-name-changed")
                again, raw = file_record(probe, row["name"] + "-reobserved")
                _off_need(again == originals[row["name"]][1], "off-intent-candidate-name-changed")
                del raw
                close(probe)
                _off_need(owner.native.identity(originals[row["name"]][0]) == row["nativeIdentity"],
                          "off-intent-held-file-changed")
        directory_probe, _ = opened(workspace)
        _off_need(owner.native.identity(directory_probe, directory=True) == directory_identity
                  == owner.native.identity(directory, directory=True), "off-intent-workspace-name-changed")
        close(directory_probe)
        readable = [row for row in rows if row["state"] == "readable"]
        _off_need(bool(readable), "off-intent-no-readable-candidate")
        # Python's stable sort retains primary first on millisecond ties, exactly
        # as listOf(primary,recovery).sortedByDescending in the Kotlin loader.
        selected = sorted(readable, key=lambda row: row["lastWriteMillis"], reverse=True)[0]
        resume, explicit_false, persisted_running, persisted_source = decodes[selected["name"]]
        evidence.update(selectedCandidate=selected["name"], selectedDecodedResumeConnectionOnLaunch=resume,
                        selectedExplicitBooleanFalse=explicit_false,
                        selectedPersistedIsVpnRunning=persisted_running,
                        selectedPersistedIsVpnRunningSource=persisted_source)
        _off_need(resume is False and explicit_false, "off-intent-selected-not-explicit-false")
        _off_need(persisted_running is False, "off-intent-persisted-running-not-false")
        owner.guard()
        selected_evidence = {key: selected[key] for key in
                            ("name", "sizeBytes", "sha256", "nativeIdentity", "lastWriteMillis")}
        selected_evidence.update(resumeConnectionOnLaunch=False, persistedIsVpnRunning=False,
                                 persistedIsVpnRunningSource=persisted_source)
        result = {"schemaVersion": 2, "workspace": workspace, "resumeConnectionOnLaunch": False,
                  "persistedIsVpnRunning": False, "selectedCandidate": selected_evidence, "candidates": rows}
    except BaseException as error:
        reason = str(error)
        if not (0 < len(reason) <= 100 and all(c in "abcdefghijklmnopqrstuvwxyz0123456789-" for c in reason)):
            reason = "off-intent-observation-unavailable"
        owner.event(prefix + "-observation-refused", {**evidence, "reason": reason,
                    "offIntentClaimed": False, "cleanupPending": True})
        raise
    finally:
        close_failed = False
        for generation in tuple(reversed(held)):
            if generation["closeAttempted"]:
                close_failed = close_failed or not generation["closed"]
                continue
            try:
                close(generation["handle"])
            except BaseException:
                close_failed = True
        if close_failed:
            # Retain failed handles in the owner registry; never certify cleanup.
            owner.park("off-intent-observer-close-unknown-no-replay")
    owner.guard()
    owner.event(prefix, result)
    return result


def need(ok,code):
    if not ok:raise ValueError(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def wire(value):return (json.dumps(value,sort_keys=True,separators=(',',':'))+'\n').encode()


def public(owner,workspace,identity,*args,codes=('OK',),exits=(0,),final=True):
    owner.guard();before=len(owner.children)
    tail=['--json']+(['--controller-id',identity] if identity is not None else [])+list(args)
    value=owner.invoke(workspace,*tail)
    need(len(owner.children)==before+1,'one-original-public-child')
    child=owner.children[-1]
    need(child.owner is owner and child.terminal is not None and child.terminal['eof']=={'stdout':True,'stderr':True}
         and tuple(child.argv)==(owner.request['cliPath'],'--state-dir',str(workspace),*tail), 'original-public-child-custody')
    need(value.returncode in exits and value.stderr=='' and len(value.stdout.encode())<=1024*1024,'postboot-public-known-terminal')
    body=json.loads(value.stdout)
    need(body.get('schemaVersion')==1 and body.get('code') in codes and body.get('final') is final
         and body.get('ok') is (value.returncode==0) and (body.get('code')=='UNAVAILABLE' or (type(body.get('controllerId'))is str and body['controllerId']))
         and type(body.get('requestId'))is str and body['requestId'] and (identity is None or body['controllerId']==identity),
         'postboot-public-original-envelope')
    owner.guard();return body,child


def version_probe(owner,workspace):
    """--help and --version of the installed CLI under this ordinary token: what an installed-package claim needs."""
    for argv,text in ((['--help'],'Usage:'),(['--version'],owner.request['productVersion'])):
        value=owner.invoke(workspace,*argv)
        need(value.returncode==0 and value.stderr=='' and text in value.stdout,'static-public-launcher-probe')


def held_json(lease,path):
    def unique(pairs):
        value={}
        for key,item in pairs:
            need(key not in value,'duplicate-whole-postboot-input-key');value[key]=item
        return value
    return json.loads(lease.read(path),object_pairs_hook=unique)


def effect(owner,label):
    """An effect whose outcome is not yet observed: a failure while one is pending parks, never returns."""
    need(getattr(owner,'reboot_effect',None) is None,'one-pending-reboot-effect')
    owner.reboot_effect=label


def observed(owner):
    owner.reboot_effect=None


def traffic_input(owner,lease,source_roles):
    traffic=held_json(lease,lease.config['trafficInputPath'])
    need(type(traffic)is dict and set(traffic)=={'schemaVersion','mixedPort','expectedBodyHex','sampleCount','intervalSeconds','ioTimeoutSeconds'}
         and traffic['schemaVersion']==1 and traffic['mixedPort'] is None
         and type(traffic['sampleCount'])is int and 4<=traffic['sampleCount']<=16
         and all(type(traffic[k])in(int,float) and math.isfinite(traffic[k]) and low<=traffic[k]<=high
            for k,low,high in [('intervalSeconds',.02,.5),('ioTimeoutSeconds',.1,5)]),
         'closed-finite-pinned-traffic-input-before-actual-port-override')
    need(bytes.fromhex(traffic['expectedBodyHex'])==source_roles.UPSTREAM_TOKEN.encode('ascii'),'same-owned-upstream-fixture-body')
    return traffic


def start_upstream(owner,lease,source_roles,label):
    """The in-guest SOCKS upstream on its fixed loopback port; it is this owner's child and stops before finish."""
    traffic_input(owner,lease,source_roles)
    ready=owner.root/('upstream-'+label+'.ready')
    need(not ready.exists(),'fresh-owned-upstream-ready-file')
    child=owner.child('owned-upstream-'+label,[owner.request['pythonRuntime']['interpreterPath'],'-I','-B',lease.paths['upstreamFixture'],
        '--port',str(source_roles.UPSTREAM_PORT),'--token',source_roles.UPSTREAM_TOKEN,'--ready-file',str(ready)])
    until=time.monotonic()+30
    while not ready.exists():
        need(child.process.poll() is None,'owned-upstream-ended-before-ready')
        if time.monotonic()>=until:owner.park('owned-upstream-readiness-unknown-no-replay')
        time.sleep(.1)
    time.sleep(.2)
    need(ready.read_text(encoding='utf-8').strip()==str(source_roles.UPSTREAM_PORT) and child.process.poll() is None,'owned-upstream-fixed-port')
    owner.event('owned-upstream-ready',{'child':child.ordinal,'pid':child.pid,'port':source_roles.UPSTREAM_PORT})
    return child


def stop_upstream(owner,child):
    """Exactly one original Popen termination of the owned upstream, journaled first."""
    need(child.owner is owner and child.terminal is None and child.process.poll() is None,'live-original-owned-upstream')
    owner.event('owned-upstream-stop-intent',{'child':child.ordinal,'pid':child.pid,'birthFileTimeUtc':child.birth,'replayAllowed':False})
    effect(owner,'owned-upstream-stop')
    child.process.terminate()
    until=time.monotonic()+15
    while child.observe() is None:
        if time.monotonic()>=until:owner.park('owned-upstream-stop-unknown-no-replay')
        time.sleep(.05)
    observed(owner)
    owner.event('owned-upstream-stopped',child.terminal)
    return child.terminal


def end_upstream(owner,child):
    """After a known refusal: stop the owned upstream that still runs, or collect the end it already reached."""
    if child is None or child.terminal is not None:return
    if child.process.poll() is None:stop_upstream(owner,child)
    else:child.wait()


class Actor:
    def __init__(self,owner,native,expected,role):
        self.owner,self.native,self.expected,self.role=owner,native,dict(expected),role
        self.process=None;self.closed=False
        if not hasattr(owner,'postboot_actor_leases'):owner.postboot_actor_leases=[]
        owner.postboot_actor_leases.append(self)
        owner.guard();self.process=native.open_process(expected['pid'],0x101000)
        self.live()
    def live(self):
        self.owner.guard();need(not self.closed and self.process is not None,'retained-original-startup-actor')
        actual=self.process.describe();e=self.expected;ctx=self.owner.request['context']
        need(self.process.wait()==258 and actual['creationFileTime']==e['creationFileTime']
             and actual['image'].casefold()==e['image'].casefold() and actual['sha256']==e['sha256']
             and actual['token']['sid']==ctx['ordinarySid']==e['sid']
             and actual['token']['sessionId']==ctx['ordinarySessionId']==e['sessionId']
             and actual['token']['elevated']==0,'actual-startup-generation-image-token')
        return actual
    def await_exit(self,label,seconds=30,*,until=None,refusal=None):
        """Wait on the retained handle. At the bound a pending effect parks; with refusal, the caller has already
        observed its effect, so a generation still running is journaled and refused as a known failure."""
        need(not self.closed and self.process is not None,'original-startup-exit-handle')
        until=time.monotonic()+seconds if until is None else until
        while self.process.wait()==258:
            self.owner.guard()
            if time.monotonic()>=until:
                if refusal is None:self.owner.park('postboot-original-'+self.role+'-exit-unknown-no-replay')
                self.owner.event(refusal,{'actor':self.expected,'role':self.role,'replayAllowed':False})
                raise ValueError(refusal)
            time.sleep(.05)
        times=self.process.times();need(self.process.wait()==0 and times['creationFileTime']==self.expected['creationFileTime'],
            'positive-original-startup-handle-exit')
        result={'actor':self.expected,'times':times,'originalHandleSignaled':True,'pidReopened':False,'childEofClaimed':False}
        self.owner.event(label,result);self.process.__exit__(None,None,None);self.closed=True
        return result


class Endpoint:
    """Private endpoint observer: export only port/controller ID, never token."""
    def __init__(self,owner,workspace,leaf,actor,branches,lease):
        need(leaf in {'activation.port','frontend.port'},'fixed-product-endpoint-role')
        self.owner,self.actor,self.handle=owner,actor,None
        if not hasattr(owner,'postboot_endpoint_leases'):owner.postboot_endpoint_leases=[]
        owner.postboot_endpoint_leases.append(self)
        self.path=str(PureWindowsPath(workspace)/leaf)
        self.handle=owner.native.k.CreateFileW(self.path,0x80020000,7,None,3,0x02200000,None)
        need(self.handle not in (None,-1,(1<<64)-1),'original-product-private-endpoint-open')
        opening=owner.native.identity(self.handle);security=owner.native.security(self.handle)
        need(security['ownerSid']==owner.request['context']['ordinarySid'] and opening['sizeBytes']<=4096,
            'ordinary-bounded-private-product-endpoint')
        raw=bytearray()
        try:
            for block in owner.native.read_blocks(self.handle):raw.extend(block);need(len(raw)<=4096,'private-endpoint-read-bound')
            value=json.loads(raw);need(value['schemaVersion']==1 and type(value['controllerId'])is str
                and type(value['port'])is int and 1<=value['port']<=65535,'actual-product-endpoint-schema')
            self.public={'controllerId':value['controllerId'],'port':value['port']}
            value.pop('token',None);value.clear()
        finally:raw[:]=b'\0'*len(raw)
        need(owner.native.identity(self.handle)==opening,'original-private-endpoint-native-closing')
        query={'powerShellPath':lease.paths['powerShell'],'listenerScriptPath':lease.paths['listenerScript']}
        rows=branches.listeners(owner,query,actor.expected)
        need(any(row['pid']==actor.expected['pid'] and row['port']==self.public['port'] and row['address'] in {'127.0.0.1','::1'}
            for row in rows),'private-endpoint-port-original-actor-generation')
        actor.live();owner.event('postboot-original-endpoint-bound',{'leaf':leaf,'actor':actor.expected,
            'public':self.public,'nativeIdentity':opening,'tokenExportedOrHashed':False})
    def close_after_known_actor_exit(self):
        need(self.actor.closed and self.handle is not None,'known-original-endpoint-owner-exit-before-observer-close')
        need(bool(self.owner.native.k.CloseHandle(self.handle)),'original-private-endpoint-observer-close');self.handle=None


def census(owner,lease,label):
    """One read-only native census of GUI, CLI and runtime processes in the ordinary session."""
    workspace=owner.request['workspace'];roles=lease.paths;ctx=owner.request['context']
    collector=owner.child(label,[roles['powerShell'],'-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass',
        '-File',roles['startupCollector'],'-GuiPath',roles['gui'],'-CliPath',owner.request['cliPath'],'-Workspace',workspace,
        '-ExpectedSession',str(ctx['ordinarySessionId'])])
    value=collector.completed();need(value.returncode==0 and value.stderr=='' and len(value.stdout.encode())<=262144,'startup-census-original-terminal')
    record=json.loads(value.stdout)
    need(record['schemaVersion']==1 and record['collector']=='prequery-native-startup-census' and record['pid']==collector.pid
         and str(record['creationFileTime'])==str(collector.birth) and record['sessionId']==ctx['ordinarySessionId'],
         'same-original-startup-census-source-child')
    rows=record['rows'];need(type(rows)is list and len(rows)<=128,'finite-native-startup-census')
    return record,rows,collector


def born_children(rows,parent,image):
    """A parent PID outlives its process: only a census row born at or after its parent is that parent's child."""
    return [row for row in rows if row['parentPid']==parent['pid'] and row['image'].casefold()==image.casefold()
            and int(row['creationFileTime'])>=int(parent['creationFileTime'])]


def own_jvm(rows,launcher,image,code):
    """The process that runs a launcher's JVM: its one relaunch, or the launcher itself.

    jpackage relaunches a launcher only while PATH lacks <image>\\app, into one same-image child with the
    launcher's own argv (3576 to 1068 in f56f4a4c); a launcher whose PATH holds it runs its JVM in place, as
    the query CLI's controller did there. Other same-image children, such as the controller a GUI that did not
    relaunch starts, are no relaunch. capture_proxy_actors follows the same rule.
    """
    relaunched=[row for row in born_children(rows,launcher,image) if row['argv']==launcher['argv']]
    need(len(relaunched)<=1,code)
    return relaunched[0] if relaunched else launcher


def product_tree(owner,lease,rows,running,*,root_parent=None):
    """The product's own start: the GUI, the controller its JVM started, and the runtime.

    The autostart GUI launcher's parent is no product process. It and the controller its JVM starts with the
    real owner argv each run their own JVM unless they relaunched (own_jvm), and only a launcher that relaunched
    adds a guiLauncher or controllerLauncher role beside its gui or controller. Natively recorded, in f56f4a4c:
    an owner-started GUI that relaunched and a CLI-started controller that did not. Inferred, not recorded: the
    shapes of the GUI the autostart task starts and of the controller that GUI starts through the same
    DesktopHeadlessController.startForCliCommand, so every combination is taken. Every product image in the
    census belongs to this one tree, nothing else.
    """
    workspace=owner.request['workspace'];roles=lease.paths;ctx=owner.request['context']
    gui=roles['gui'];runtime_image=str(PureWindowsPath(workspace)/'runtime'/'tools'/'sing-box.exe')
    same=lambda row,image:row['image'].casefold()==image.casefold()
    launchers=[row for row in rows if same(row,gui) and row['argv']==[gui,'--autostart','--state-dir',workspace]
               and not any(other['pid']==row['parentPid'] for other in rows)]
    need(len(launchers)==1 and (root_parent is None or launchers[0]['parentPid']==root_parent),'one-actual-autostart-gui-launcher')
    jvm=own_jvm(rows,launchers[0],gui,'one-gui-jvm-child')
    controllers=[row for row in born_children(rows,jvm,gui) if row['argv']==[gui,'--headless-controller','--state-dir',workspace]]
    need(len(controllers)==1,'one-gui-started-controller-launcher')
    controller=own_jvm(rows,controllers[0],gui,'one-controller-jvm-child')
    runtimes=born_children(rows,controller,runtime_image)
    need(len(runtimes)==(1 if running else 0),'reconnect-or-off-native-runtime-census')
    tree={'gui':jvm,'controller':controller}
    if jvm is not launchers[0]:tree['guiLauncher']=launchers[0]
    if controller is not controllers[0]:tree['controllerLauncher']=controllers[0]
    if runtimes:tree['runtime']=runtimes[0]
    need({row['pid'] for row in tree.values()}=={row['pid'] for row in rows if same(row,gui) or same(row,runtime_image)},
         'every-product-process-in-the-one-autostart-tree')
    actors={}
    for role,row in tree.items():
        image=runtime_image if role=='runtime' else gui
        digest=lease.runtime_sha256() if role=='runtime' else lease.pins['gui'].record['sha256']
        need(row['sessionId']==ctx['ordinarySessionId'] and row['creationFileTime']>int(ctx['bootFileTimeUtc']),'actual-product-start-this-boot')
        actors[role]={'pid':row['pid'],'parentPid':row['parentPid'],'creationFileTime':row['creationFileTime'],'image':image,
                      'sha256':digest,'sid':ctx['ordinarySid'],'sessionId':ctx['ordinarySessionId']}
    return actors


def retained(owner,native,actors):
    """Hold each GUI, controller and runtime JVM generation: image hash, token and session checked live."""
    held={}
    for role in ('guiLauncher','gui','controllerLauncher','controller','runtime'):
        if role in actors:
            held[role]=Actor(owner,native,{key:actors[role][key] for key in ('pid','creationFileTime','image','sha256','sid','sessionId')},role)
    return held


def startup_before_query(owner,lease,observer,lifecycle,running):
    need(not any(child.label=='public-cli' for child in owner.children),'autostart-native-observation-before-first-public-query')
    record,rows,collector=census(owner,lease,'postboot-startup-native-census')
    native=observer.WindowsNative();actors=product_tree(owner,lease,rows,running)
    held=retained(owner,native,actors)
    windows=lifecycle.GuiWindows();before_windows=windows.windows(held['gui'].expected['pid'])
    owner.event('postboot-startup-prequery-native-observed',{'census':record,'censusChild':collector.ordinal,
        'actors':actors,'windows':before_windows,'actorCustody':'retained-native-handles-not-Child','firstPublicQueryHasNotRun':True})
    return held,actors,native,windows


def verify_gui(owner,workspace,identity,gui,windows):
    for command,visible in [('show',True),('hide',False),('show',True)]:
        gui.live();body,child=public(owner,workspace,identity,'gui',command)
        until=time.monotonic()+30
        while True:
            gui.live();records=windows.windows(gui.expected['pid']);main=[r for r in records if r['width']>=500 and r['height']>=300]
            if (visible and len([r for r in main if r['visible']])==1) or (not visible and main and not any(r['visible'] for r in main)):break
            if time.monotonic()>=until:owner.park('postboot-original-gui-visibility-unknown')
            time.sleep(.05)
        owner.event('postboot-startup-gui-'+command+'-observed',{'actor':gui.expected,'windows':records,'publicChild':child.ordinal,
            'trayIconExistenceProven':False})


def traffic(owner,lease,lifecycle,branches,actor,label,source_roles):
    workspace=owner.request['workspace'];config=str(PureWindowsPath(workspace)/'runtime-config.json')
    port=lifecycle.product_traffic_port(config,source_roles.UPSTREAM_PORT)
    query={'powerShellPath':lease.paths['powerShell'],'listenerScriptPath':lease.paths['listenerScript']}
    bound=branches.listeners(owner,query,actor)
    need({'address':'127.0.0.1','port':port,'pid':actor['pid']} in bound,'postboot-product-listener-original-runtime')
    child=owner.child('postboot-traffic-'+label,[owner.request['pythonRuntime']['interpreterPath'],'-I','-B',lease.paths['trafficWorker'],
        '--input',lease.config['trafficInputPath'],'--mixed-port',str(port)])
    output=child.completed();need(output.returncode==0 and output.stderr=='','postboot-traffic-original-terminal')
    rows=branches.probe_stream(output.stdout,port)
    closing=branches.listeners(owner,query,actor)
    need({'address':'127.0.0.1','port':port,'pid':actor['pid']} in closing,'postboot-traffic-closing-listener-runtime-generation')
    owner.event('postboot-'+label+'-traffic-observed',{'child':child.ordinal,'runtimeActor':actor,'mixedPort':port,
        'sampleCount':len(rows)-1,'continuousUnsampledLossProven':False})
    return rows


def durable_off(owner,workspace,identity,prefix):
    effect(owner,prefix+'-off')
    off,_=public(owner,workspace,identity,'off');closing,_=public(owner,workspace,identity,'status')
    observed(owner)
    need(closing['data']['runtimeRunning'] is False and all(closing['data'][k] is None for k in
        ('runtimeId','runtimeStartedAt','activeLocationId','activeMode')) and closing['restartRequired'] is False,
        'postboot-explicit-off-state')
    # Read both mutable loader candidates, without another product mutation.
    intent=observe_off_intent(owner,workspace,prefix+'-persisted')
    owner.event(prefix,{'off':off,'closing':closing,'persistedIntent':intent})
    return off,closing,intent



def quit_and_wait(owner,workspace,identity,leases,label):
    current,_=public(owner,workspace,identity,'status');need(current['data']['runtimeRunning'] is False,'disconnected-before-known-public-quit')
    owner.event(label+'-quit-intent',{'controllerId':identity,'replayAllowed':False})
    effect(owner,label+'-quit')
    result,_=public(owner,workspace,identity,'quit')
    for actor in leases:actor.await_exit(label+'-'+actor.role+'-exit-observed')
    observed(owner)
    owner.event(label+'-known-retirement',{'quit':result,'allOriginalNativeActorsSignaled':True,'childEofClaimed':False})


def discover(owner,workspace,serve=None):
    until=time.monotonic()+30
    while True:
        if serve is not None:need(serve.process.poll() is None,'new-original-serve-ended-before-discovery')
        body,child=public(owner,workspace,None,'status',codes=('OK','UNAVAILABLE'),exits=(0,2))
        if body['code']=='OK':return body,child
        if time.monotonic()>=until:owner.park('postboot-public-discovery-unknown-no-replay')
        time.sleep(.1)


def run_postboot(owner,config,source_roles):
    try:return _run_postboot(owner,config,source_roles)
    except BaseException as error:
        # Startup actors have separate custody from Owner.children. A refusal before any
        # effect, or after each one's outcome was observed, is a known failure: this
        # operation is still never run again. Only an effect still pending parks; a known
        # refusal stops the owned upstream it started, so the owner can finish.
        if getattr(owner,'reboot_effect',None) is not None:
            owner.postboot_whole_action['stage']='unknown-no-replay'
            owner.park('original-whole-postboot-effect-unknown-no-replay',error)
        try:end_upstream(owner,getattr(owner,'postboot_upstream',None))
        except BaseException as closing:
            owner.postboot_whole_action['stage']='unknown-no-replay'
            owner.park('original-whole-postboot-refusal-cleanup-unknown-no-replay',closing)
        raise


def _run_postboot(owner,config,source_roles):
    need(not hasattr(owner,'postboot_whole_action'),'one-original-whole-postboot-action')
    owner.postboot_whole_action={'stage':'binding','result':None};owner.reboot_effect=None
    lease=source_roles.SourceLease(owner,config);lease.persistent_workspace();need(config['phase']=='postboot-final','fixed-postboot-final-phase')
    auto,life,branches,observer=[lease.module(key) for key in ('autostart','lifecycle','runtime','observer')]
    checkpoint_record=held_json(lease,config['checkpointPath'])
    need(checkpoint_record.get('schemaVersion')==1 and checkpoint_record.get('kind')=='reboot-checkpoint','original-preboot-checkpoint-event-input')
    checkpoint=checkpoint_record['value'];ctx=owner.request['context'];workspace=owner.request['workspace']
    scenario=config['scenario'];running=scenario=='reconnect'
    need(checkpoint_record['operationId']==checkpoint['operationId'] and checkpoint['scenario']==scenario
         and checkpoint['workspace']==workspace and checkpoint['machineGuid'].casefold()==ctx['machineGuid'].casefold()
         and checkpoint['ordinarySid']==ctx['ordinarySid'] and int(ctx['bootFileTimeUtc'])>int(checkpoint['oldBootFileTimeUtc']),
         'same-original-reboot-checkpoint-new-native-owner')
    need(checkpoint.get('schemaVersion')==(4 if scenario=='explicit-off' else 3),'original-reboot-checkpoint-schema')
    held,actors,native,windows=startup_before_query(owner,lease,observer,life,running)
    version_probe(owner,workspace)
    snapshot=auto.collect(owner,config['autostartInputs'])
    need(int(snapshot['task']['lastRunFileTimeUtc'])>=int(ctx['bootFileTimeUtc']),'actual-autostart-task-ran-this-boot')
    endpoints=[Endpoint(owner,workspace,'activation.port',held['controller'],branches,lease),
        Endpoint(owner,workspace,'frontend.port',held['gui'],branches,lease)]
    first,status_child=discover(owner,workspace)
    need(first['controllerId']==endpoints[0].public['controllerId'],'measured-public-controller-native-listener-join')
    identity=first['controllerId'];state={'workspace':workspace,'identity':identity}
    location=auto.location_name(owner,state,first)
    gui={**held['gui'].expected,'elevated':0}
    off_configuration=None
    if scenario=='explicit-off':
        intent=observe_off_intent(owner,workspace,'postboot-startup-off-intent-observed')
        off_configuration=auto.selected_configuration(owner,state,first)
        off_configuration.update(resumeConnectionOnLaunch=intent['resumeConnectionOnLaunch'],persistedIntent=intent)
    join=auto.qualify_new_boot(checkpoint,snapshot,owner.request,first,gui,location,off_configuration)
    owner.event('whole-postboot-startup-observed',{'join':join,'snapshot':snapshot,'statusChild':status_child.ordinal,
        'status':first,'nativeActors':actors,'autostartTaskHistoryAndTrayMembershipComplete':False})
    verify_gui(owner,workspace,identity,held['gui'],windows)
    if running:
        upstream=owner.postboot_upstream=start_upstream(owner,lease,source_roles,'postboot')
        held['runtime'].live();traffic(owner,lease,life,branches,held['runtime'].expected,'startup',source_roles)
        durable_off(owner,workspace,identity,'postboot-startup-explicit-off-observed')
        held['runtime'].await_exit('postboot-startup-runtime-exit-observed')
        stop_upstream(owner,upstream)
    else:
        for _ in range(2):
            current,_=public(owner,workspace,identity,'status');need(current['data']['runtimeRunning'] is False,'postboot-off-query-never-reconnects')
    auto.closing_off(owner,state,config['autostartInputs'])
    quit_and_wait(owner,workspace,identity,[held[role] for role in ('gui','guiLauncher','controller','controllerLauncher') if role in held],
                  'postboot-startup')
    for endpoint in endpoints:endpoint.close_after_known_actor_exit()
    lease.guard()
    need(all(child.terminal is not None for child in owner.children),'whole-postboot-all-original-children-terminal')
    owner.postboot_whole_action.update(stage='ready-for-owner-finish',result={'startupJoin':join,
        'startupRetiredWithNativeHandleExit':True,'autostartClosedOff':True,'nativeAcceptanceComplete':False})
    owner.event('whole-postboot-action-ready-for-finish',owner.postboot_whole_action['result'])
    return 0


def query_then_gui(owner,lease,source_roles,auto,life,branches,observer,state):
    """A config query with no owner starts a transient one that never connects; a GUI then restores intent once.

    Rebootless: the remembered on-intent comes from this owner's own serve, retired by a graceful quit.
    status never starts an owner (DesktopCli noStartupOperations), so a config query starts it.
    """
    workspace,identity,serve=state['workspace'],state['identity'],state['serve'];ws=str(workspace)
    gui_path=lease.paths['gui']
    public(owner,workspace,identity,'on');on,_=public(owner,workspace,identity,'status')
    need(on['data']['runtimeRunning'] is True and on['data']['activeMode']=='proxy-only','query-first-intent-connected')
    effect(owner,'query-first-serve-quit')
    public(owner,workspace,identity,'quit');terminal=serve.wait()
    observed(owner)
    need(terminal['exitCode']==0 and not (Path(ws)/'activation.port').exists(),'query-first-graceful-quit-keeps-intent')
    public(owner,workspace,None,'status',codes=('UNAVAILABLE',),exits=(2,))
    effect(owner,'query-first-transient-owner')
    listed,_=public(owner,workspace,None,'locations','list')
    observed(owner)
    transient=listed['controllerId'];need(transient!=identity,'query-started-a-new-transient-owner')
    first,_=public(owner,workspace,transient,'status');need(first['data']['runtimeRunning'] is False,'query-started-owner-never-connects')
    second,_=public(owner,workspace,transient,'status');need(second['data']['runtimeRunning'] is False,'repeated-query-never-connects')
    gui=owner.child('query-first-gui',[gui_path,'--state-dir',ws])
    state['live']=(gui,transient)  # A known refusal from here quits the transient controller, which ends this GUI.
    until=time.monotonic()+60
    while True:
        need(gui.process.poll() is None,'query-first-gui-ended')
        current,_=public(owner,workspace,transient,'status')
        if current['data']['runtimeRunning'] is True:break
        if time.monotonic()>=until:owner.park('query-first-gui-intent-unresolved-no-replay')
        time.sleep(.5)
    need(current['data']['activeMode']=='proxy-only' and current['controllerId']==transient,'gui-restores-intent-on-the-query-owner')
    _,rows,_=census(owner,lease,'query-first-census')
    same=lambda row,image:row['image'].casefold()==image.casefold()
    controllers=[row for row in rows if same(row,gui_path) and row['argv']==[gui_path,'--headless-controller','--state-dir',ws]]
    # A launcher and its same-image JVM child may share the argv: the launcher is the one whose parent is neither.
    controllers=[row for row in controllers if not any(other['pid']==row['parentPid'] for other in controllers)]
    need(len(controllers)==1,'one-query-started-controller')
    jvm=own_jvm(rows,controllers[0],gui_path,'one-query-controller-jvm')
    runtime_image=str(PureWindowsPath(ws)/'runtime'/'tools'/'sing-box.exe')
    runtimes=born_children(rows,jvm,runtime_image);need(len(runtimes)==1,'one-reconnected-runtime')
    ctx=owner.request['context'];row=runtimes[0];native=observer.WindowsNative()
    actor={'pid':row['pid'],'creationFileTime':row['creationFileTime'],'image':runtime_image,'sha256':lease.runtime_sha256(),
           'sid':ctx['ordinarySid'],'sessionId':ctx['ordinarySessionId']}
    runtime=Actor(owner,native,actor,'runtime')
    # Every other product generation of this census is held from here, the controller included: the product ends its
    # controller only after the GUI acknowledged the quit, so the GUI child's end alone never closes the operation.
    held=[Actor(owner,native,{'pid':row['pid'],'creationFileTime':row['creationFileTime'],'image':gui_path,
                              'sha256':lease.pins['gui'].record['sha256'],'sid':ctx['ordinarySid'],'sessionId':ctx['ordinarySessionId']},
                'controller' if row is jvm else 'controllerLauncher' if row is controllers[0] else 'gui')
          for row in rows if same(row,gui_path) and row['pid']!=gui.pid]
    traffic(owner,lease,life,branches,actor,'query-first',source_roles)
    durable_off(owner,workspace,transient,'query-first-explicit-off-observed')
    runtime.await_exit('query-first-runtime-exit-observed')
    effect(owner,'query-first-quit')
    public(owner,workspace,transient,'quit');closing=gui.wait()
    observed(owner)
    need(closing['exitCode']==0,'query-first-gui-known-exit')
    # The quit's reply and the GUI child's end are observed, so a held generation still running at the bound is a
    # known failure that names it, never a park; the closing census runs only once every one has ended.
    until=time.monotonic()+60
    for generation in held:
        generation.await_exit('query-first-'+generation.role+'-exit-observed',until=until,refusal='query-first-product-exit-timeout')
    _,after,_=census(owner,lease,'query-first-closing-census')
    need(not any(same(row,gui_path) or same(row,runtime_image) for row in after),'query-first-product-fully-retired')
    result={'queryControllerId':transient,'originalControllerId':identity,'queryConnected':False,'guiRestoredIntentOnce':True,
            'nativeAcceptanceComplete':False}
    owner.event('query-owner-gui-reconnect-observed',result)
    return result
