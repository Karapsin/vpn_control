"""Finite private Windows config/recovery/sibling cases; no import-time effects.

Only the already admitted ordinary Owner may run these isolated proxy fixtures.
All installed/source/runtime/native inputs must be bound. No TUN, input bridge,
SYSTEM wrapper, autostart, host VPN or VM control is performed by this module.
"""
from __future__ import annotations
import ctypes
from ctypes import wintypes as W
import hashlib
import json
import ntpath
import os
from pathlib import Path
import re
import socket
import time
import uuid

MAX_CONFIG=8*1024*1024
SIBLING_EXIT=0xE0421002


def require(value,reason):
    if not value:raise AssertionError(reason)


def encoded(value):return (json.dumps(value,sort_keys=True,separators=(',',':'))+'\n').encode()


def read_json(path):
    with Path(path).open('rb') as stream:raw=stream.read(MAX_CONFIG+1)
    require(0<len(raw)<=MAX_CONFIG,'owned-runtime-config-bound')
    return json.loads(raw),raw


def custom_config(socks_port,variant):
    require(type(socks_port) is int and 1<=socks_port<=65535
            and variant in {'custom','large','prepare-failure','commit-readiness-failure','sibling'},
            'finite-custom-config-variant')
    domains=[f'owned-{index:05d}.never-resolve.invalid' for index in range(4096 if variant=='large' else 2)]
    inbounds=[]
    if variant=='prepare-failure':
        inbounds=[{'type':'owned-unsupported-inbound','tag':'owned-invalid-preparation'}]
    elif variant=='commit-readiness-failure':
        # Actual owned fixture keeps this listener bound. Product preflight only
        # checks its separately allocated management port; sing-box check must
        # independently succeed while this collision remains held before test.
        inbounds=[{'type':'mixed','tag':'owned-conflict','listen':'127.0.0.1','listen_port':socks_port}]
    return {'log':{'level':'error'},'inbounds':inbounds,
        'outbounds':[{'type':'socks','tag':'owned-upstream','server':'127.0.0.1','server_port':socks_port,'version':'5'}],
        'route':{'rules':[{'domain_suffix':domains,'action':'route','outbound':'owned-upstream'}],
                 'final':'owned-upstream'}}


def profile_document(config,name):
    require(name in {'Owned CUSTOM','Owned large CUSTOM','Owned prepare failure','Owned commit failure'},
            'finite-custom-profile-name')
    return {'type':'custom','remarks':name,'custom_config_json':json.dumps(config,separators=(',',':'))}


def custom_semantics(original,actual):
    """Only the product's allowed management/direct-probe transformations pass."""
    for key,value in original.items():
        if key not in {'inbounds','outbounds','route'}:require(actual.get(key)==value,'custom-top-level-meaning-changed')
    require(set(actual)==set(original),'custom-unknown-top-level-added-or-removed')
    old_in,old_out=original['inbounds'],original['outbounds']
    require(actual['inbounds'][:len(old_in)]==old_in and len(actual['inbounds'])==len(old_in)+1,
            'custom-original-inbounds-changed')
    management=actual['inbounds'][-1]
    require(set(management)=={'type','tag','listen','listen_port'} and management['type']=='mixed'
            and management['tag']=='vpn-control-management' and management['listen']=='127.0.0.1'
            and type(management['listen_port']) is int and 1<=management['listen_port']<=65535,
            'custom-management-inbound-not-owned-loopback')
    require(actual['outbounds'][:len(old_out)]==old_out
            and actual['outbounds'][len(old_out):] in ([],[{'type':'direct','tag':'vpn-control-direct-probe'}]),
            'custom-original-outbounds-changed')
    route=actual['route'];old_route=original['route'];old_rules=old_route['rules']
    for key,value in old_route.items():
        if key!='rules':require(route.get(key)==value,'custom-original-route-field-changed')
    require(set(route)-set(old_route)<= {'auto_detect_interface'}
            and ('auto_detect_interface' not in route or route['auto_detect_interface'] is True)
            and route['rules'][-len(old_rules):]==old_rules,
            'custom-original-route-rules-changed')
    prefix=route['rules'][:-len(old_rules)]
    require(len(prefix)>=2 and prefix[0]=={'inbound':'vpn-control-management','action':'sniff','timeout':'1s'}
            and prefix[1]=={'inbound':'vpn-control-management','action':'route','outbound':old_route['final']},
            'custom-management-route-prefix-changed')
    for rule in prefix[2:]:
        require(rule.get('outbound')=='vpn-control-direct-probe' and rule.get('action')=='route'
                and (set(rule)=={'process_name','action','outbound'} and rule['process_name']==[
                    'vpn-control-probe-sing-box','vpn-control-probe-sing-box.exe']
                or set(rule)=={'process_path','action','outbound'} and type(rule['process_path']) is list
                    and len(rule['process_path'])==1 and type(rule['process_path'][0]) is str
                    and ntpath.basename(rule['process_path'][0])=='vpn-control-probe-sing-box.exe'),
                'custom-unrecognized-direct-probe-transformation')
    return management['listen_port']


class FixtureFile:
    """Large immutable self-created fixture; never a product runtime/config pin."""
    def __init__(self,owner,path,digest):
        self.owner,self.path,self.digest,self.handle=owner,path,digest,None
        if not hasattr(owner,'runtime_case_fixture_files'):owner.runtime_case_fixture_files=[]
        owner.runtime_case_fixture_files.append(self)
        self.handle=owner.native.k.CreateFileW(str(path),0x80020000,1,None,3,0x02200000,None)
        require(self.handle!=ctypes.c_void_p(-1).value,'owned-large-fixture-open')
        self.identity=owner.native.identity(self.handle);self.security=owner.native.security(self.handle)
        require(self.security['ownerSid']==owner.request['context']['ordinarySid'],'owned-large-fixture-principal')
        self.current()
    def current(self):
        owner=self.owner;owner.guard();require(self.handle is not None,'owned-large-fixture-closed')
        native=owner.native;digest=hashlib.sha256();total=0
        for block in native.read_blocks(self.handle):
            total+=len(block);require(total<=MAX_CONFIG,'owned-large-fixture-byte-bound');digest.update(block)
        require(native.identity(self.handle)==self.identity and native.security(self.handle)==self.security
                and total==self.identity['sizeBytes'] and digest.hexdigest()==self.digest,'owned-large-fixture-original-generation')
        named=native.k.CreateFileW(str(self.path),0x20080,1,None,3,0x02200000,None)
        require(named!=ctypes.c_void_p(-1).value,'owned-large-fixture-named-open')
        try:require(native.identity(named)==self.identity and native.security(named)==self.security,'owned-large-fixture-named-generation')
        finally:require(bool(native.k.CloseHandle(named)),'owned-large-fixture-named-close')
    def close(self):
        self.current();require(bool(self.owner.native.k.CloseHandle(self.handle)),'owned-large-fixture-close');self.handle=None


def publish_fixture(owner,leaf,raw):
    require(os.name=='nt' and re.fullmatch(r'owned-[a-z0-9-]+\.json',leaf)
            and type(raw) is bytes and 0<len(raw)<=MAX_CONFIG,'owned-large-fixture-publication-scope')
    owner.guard();path=owner.root/leaf;require(not path.exists(),'owned-fixture-never-overwrite')
    temporary=owner.root/('owned-write-'+uuid.uuid4().hex+'.tmp')
    with temporary.open('xb',buffering=0) as stream:
        offset=0
        while offset<len(raw):
            count=stream.write(raw[offset:]);require(count is not None and count>0,'owned-large-fixture-write');offset+=count
        os.fsync(stream.fileno())
    owner.event('owned-config-file-publication-intent',{'path':str(path),'sizeBytes':len(raw),
        'sha256':hashlib.sha256(raw).hexdigest(),'replayAllowed':False})
    os.rename(temporary,path) # Windows atomic, refuses an existing destination.
    lease=FixtureFile(owner,path,hashlib.sha256(raw).hexdigest())
    return path,lease


def inputs_guard(owner,state,inputs):
    fields={'schemaVersion','fixtureRuntimeToolPath','runtimeSha256','listenerScriptPath','powerShellPath',
        'trafficWorkerPath','trafficInputPath','installedAdmissionArtifactId','ordinaryContextArtifactId'}
    require(type(inputs) is dict and set(inputs)==fields and inputs['schemaVersion']==1
            and all(value is not None for value in inputs.values()),'runtime-branch-native-inputs-pending')
    require(str(state['workspace'])==owner.request['workspace'] and state['serve'] in owner.children
            and state['serve'].process.poll() is None,'runtime-branch-original-serve-scope')
    for key in ('fixtureRuntimeToolPath','listenerScriptPath','powerShellPath','trafficWorkerPath','trafficInputPath'):
        require(str(Path(inputs[key])).casefold() in owner.by_path,'runtime-branch-initial-held-program-input')
    require(owner.by_path[str(Path(inputs['fixtureRuntimeToolPath'])).casefold()].record['sha256']
            ==inputs['runtimeSha256']==state['inputs']['runtimeSha256']
            and ntpath.basename(inputs['fixtureRuntimeToolPath']).casefold()=='sing-box.exe',
            'owned-runtime-tool-to-installed-bundled-hash')
    require(owner.raw_limit>=MAX_CONFIG,'runtime-branch-full-large-result-capture-required')
    fixture=state['fixture']
    require(fixture in owner.children and fixture.label=='owned-runtime-fixture'
            and tuple(fixture.argv)==(owner.request['pythonRuntime']['interpreterPath'],'-I','-B',
                state['inputs']['fixtureWorkerPath'],'--input',str(owner.root/'runtime-fixture-input.json'))
            and fixture.process.poll() is None and fixture.pid==fixture.process.pid
            and owner.native.birth(int(fixture.process._handle))==fixture.birth,
            'original-owned-fixture-process-handle')
    traffic,_=read_json(inputs['trafficInputPath'])
    require(traffic['expectedBodyHex']==state['inputs']['fixtureBody'].encode().hex(),
            'actual-owned-fixture-to-sampler-body-join')
    owner.guard()


def guarded(owner,state,runtime,*tail):
    before=runtime.result(owner,state['workspace'],state['identity'],'status')
    result=runtime.result(owner,state['workspace'],state['identity'],'--if-revision',str(before['configurationRevision']),*tail)
    require(result['configurationRevision']==before['configurationRevision']+1,'owned-profile-mutation-one-revision')
    return result


def probe_stream(raw,port):
    require(type(raw) is str and raw.endswith('\n'),'runtime-branch-full-traffic-stream')
    rows=[json.loads(line) for line in raw.splitlines()]
    require(len(rows)>=5 and rows[-1].get('kind')=='terminal'
            and rows[-1].get('allSamplesSucceeded') is True
            and rows[-1].get('sampleCount')==len(rows)-1
            and [row.get('ordinal') for row in rows[:-1]]==list(range(len(rows)-1))
            and all(row.get('kind')=='sample' and row.get('succeeded') is True
                    and row.get('mixedPort')==port for row in rows[:-1]),
            'runtime-branch-complete-successful-traffic')
    return rows


def probe(owner,state,inputs,port,label,actor):
    require(type(port) is int and 1<=port<=65535 and port!=state['ready']['advertisedSocksPort'],'distinct-product-traffic-role')
    bound=listeners(owner,inputs,actor)
    require(any(row=={'address':'127.0.0.1','port':port,'pid':actor['pid']} for row in bound),
            'traffic-port-not-owned-by-exact-runtime-generation')
    child=owner.child('runtime-branch-traffic-'+label,[owner.request['pythonRuntime']['interpreterPath'],'-I','-B',
        inputs['trafficWorkerPath'],'--input',inputs['trafficInputPath'],'--mixed-port',str(port)])
    output=child.completed();require(output.returncode==0 and output.stderr=='','runtime-branch-actual-traffic-terminal')
    rows=probe_stream(output.stdout,port)
    closing=listeners(owner,inputs,actor)
    require(any(row=={'address':'127.0.0.1','port':port,'pid':actor['pid']} for row in closing),
            'traffic-closing-port-not-owned-by-exact-runtime-generation')
    owner.event('runtime-branch-traffic-observed',{'label':label,'child':child.ordinal,'port':port,
        'sampleCount':len(rows)-1,'zeroUnsampledLossClaimed':False})
    return rows


def current_actor(owner,state,inputs,runtime,observer):
    native=observer.WindowsNative()
    return runtime.capture_proxy_actors(owner,state['serve'],native,state['inputs']['runtimeImagePath'],inputs['runtimeSha256'])


def config_case(owner,state,inputs,runtime,cases,observer,variant):
    """Actual generated/CUSTOM/large import, pending change, restart and traffic."""
    inputs_guard(owner,state,inputs)
    require(variant in {'generated','custom','large'},'finite-configuration-case')
    before=runtime.result(owner,state['workspace'],state['identity'],'status');opening=cases.active(before)
    require(opening['activeMode']=='proxy-only','owned-proxy-config-case-only')
    old_actor=current_actor(owner,state,inputs,runtime,observer)['runtime']
    old_config=cases.LiveConfig(owner,state['workspace'],str(state['workspace']/'runtime-config.json'))
    if variant=='generated':
        name='Owned generated';document={'type':'socks','remarks':name,'server':'127.0.0.1',
            'server_port':state['ready']['advertisedSocksPort']}
        original=None
    else:
        name='Owned large CUSTOM' if variant=='large' else 'Owned CUSTOM'
        original=custom_config(state['ready']['advertisedSocksPort'],variant)
        document=profile_document(original,name)
    raw=encoded(document);require(variant!='large' or len(raw)>60000,'large-fixture-must-exceed-inline-limit')
    path,lease=publish_fixture(owner,'owned-profile-'+variant+'.json',raw)
    guarded(owner,state,runtime,'locations','add','--input',str(path))
    shown=runtime.result(owner,state['workspace'],state['identity'],'locations','show',name)
    decoded=json.loads(shown['data']['configuration'])
    if original is not None:require(decoded==original,'custom-public-configuration-readback')
    else:require(decoded['server']=='127.0.0.1' and decoded['server_port']==state['ready']['advertisedSocksPort'],
                 'generated-public-profile-readback')
    guarded(owner,state,runtime,'locations','select',name)
    pending=runtime.result(owner,state['workspace'],state['identity'],'status')
    require(cases.active(pending)==opening and pending['restartRequired'] is True
            and old_config.snapshot()==old_config.initial,'config-commit-implicitly-replaced-active-a')
    cases.exact_actor(observer.WindowsNative(),old_actor,elevated=False)
    old_config.close() # Intentional restart owns config replacement/deletion.
    runtime.result(owner,state['workspace'],state['identity'],'restart')
    after=runtime.result(owner,state['workspace'],state['identity'],'status')
    require(after['data']['runtimeRunning'] is True and after['data']['activeMode']=='proxy-only'
            and after['data']['activeLocationId']==after['data']['selectedLocationId'] and after['restartRequired'] is False,
            'config-explicit-restart-not-committed')
    actual,actual_raw=read_json(state['workspace']/'runtime-config.json')
    if original is not None:
        port=custom_semantics(original,actual)
        expected_probe=[{'process_name':['vpn-control-probe-sing-box','vpn-control-probe-sing-box.exe'],
            'action':'route','outbound':'vpn-control-direct-probe'},
            {'process_path':[str(state['workspace']/'validation'/'vpn-control-probe-sing-box.exe')],
             'action':'route','outbound':'vpn-control-direct-probe'}]
        require(actual['route']['rules'][2:-len(original['route']['rules'])]==expected_probe,
                'custom-probe-bypass-not-owned-validation-path')
    else:port=cases.product_traffic_port(str(state['workspace']/'runtime-config.json'),state['ready']['advertisedSocksPort'])
    actors=current_actor(owner,state,inputs,runtime,observer);state['actors']=actors
    samples=probe(owner,state,inputs,port,variant,actors['runtime']);lease.current()
    owner.event('runtime-configuration-case-observed',{'variant':variant,'before':before,'pending':pending,'after':after,
        'inputBytes':len(raw),'actualRuntimeConfigBytes':len(actual_raw),'actualRuntimeConfigSha256':hashlib.sha256(actual_raw).hexdigest(),
        'actors':actors,'trafficSamples':len(samples)-1,'tunAcceptanceProven':False})
    return {'before':before,'pending':pending,'after':after,'input':path,'actors':actors}


def failure_oracle(branch,before,after,old_config,new_config,old_actor,new_actor):
    keys=('runtimeRunning','activeLocationId','activeMode')
    require(all(after['data'][key]==before['data'][key] for key in keys) and after['restartRequired'] is True,
            'failed-b-did-not-preserve-active-a-and-pending-b')
    require(old_config==new_config,'failed-b-changed-active-a-config')
    if branch=='prepare-failure':
        require(all(after['data'][key]==before['data'][key] for key in ('runtimeId','runtimeStartedAt'))
                and old_actor==new_actor,'preparation-failure-replaced-original-a')
    else:
        require(after['data']['runtimeId']!=before['data']['runtimeId']
                and (old_actor['pid'],old_actor['creationFileTime'])!=(new_actor['pid'],new_actor['creationFileTime']),
                'post-prepare-recovery-not-actually-observed')


def failure_case(owner,state,inputs,runtime,cases,observer,branch):
    """Preflight failure versus real commit/readiness failure and A recovery.

    This is proxy-only. It does not substitute for privileged helper commit or
    mutable resource recovery. No fault hook modifies product code.
    """
    inputs_guard(owner,state,inputs)
    require(branch in {'prepare-failure','commit-readiness-failure'},'finite-failure-branch')
    before=runtime.result(owner,state['workspace'],state['identity'],'status')
    require(before['data']['runtimeRunning'] is True and before['data']['activeMode']=='proxy-only',
            'failure-case-active-proxy-a')
    original_config=cases.LiveConfig(owner,state['workspace'],str(state['workspace']/'runtime-config.json'))
    before_json,before_raw=read_json(state['workspace']/'runtime-config.json')
    require(hashlib.sha256(before_raw).hexdigest()==original_config.initial['sha256'],
            'active-a-beforeimage-to-original-native-config')
    beforeimage,beforelease=publish_fixture(owner,'owned-active-a-'+branch+'.json',before_raw)
    old_actor=current_actor(owner,state,inputs,runtime,observer)['runtime']
    config=custom_config(state['ready']['advertisedSocksPort'],branch)
    path,configlease=publish_fixture(owner,'owned-fault-config-'+branch+'.json',encoded(config))
    # This actual finite check runs while the ORIGINAL fixture listener is held.
    # Success for collision proves the input passed syntax preflight; failure
    # for unsupported inbound establishes the preparation branch before action.
    original_fixture_listener(owner,state,inputs)
    check=owner.child('owned-singbox-check-'+branch,[inputs['fixtureRuntimeToolPath'],'check','-c',str(path)]).completed()
    original_fixture_listener(owner,state,inputs)
    require((check.returncode==0)==(branch=='commit-readiness-failure'), 'actual-check-did-not-admit-intended-fault-branch')
    name='Owned prepare failure' if branch=='prepare-failure' else 'Owned commit failure'
    profile,profilelease=publish_fixture(owner,'owned-fault-profile-'+branch+'.json',encoded(profile_document(config,name)))
    guarded(owner,state,runtime,'locations','add','--input',str(profile));guarded(owner,state,runtime,'locations','select',name)
    pending=runtime.result(owner,state['workspace'],state['identity'],'status')
    require(cases.active(pending)==cases.active(before) and pending['restartRequired'] is True,
            'fault-fixture-selection-mutated-a-before-restart')
    require(original_config.snapshot()==original_config.initial,'pending-fault-b-mutated-active-a-config')
    if branch=='commit-readiness-failure':original_config.close()
    accepted=runtime.result(owner,state['workspace'],state['identity'],'--async','restart',final=False,codes=('ACCEPTED',))
    terminal=runtime.finish_operation(owner,state,accepted,{'RUNTIME_FAILED'})
    after=runtime.result(owner,state['workspace'],state['identity'],'status')
    actual,new_raw=read_json(state['workspace']/'runtime-config.json')
    if branch=='prepare-failure':
        require(original_config.snapshot()==original_config.initial,'prepare-failure-replaced-native-active-a-config')
        original_config.close()
    actors=current_actor(owner,state,inputs,runtime,observer)
    failure_oracle(branch,before,after,before_json,actual,old_actor,actors['runtime'])
    if branch=='commit-readiness-failure':
        log_path=state['workspace']/'runtime'/'runtime-sing-box.log'
        with log_path.open('rb') as stream:failure_log=stream.read(MAX_CONFIG+1)
        require(len(failure_log)<=MAX_CONFIG and b'owned-conflict' in failure_log.lower()
                and b'bind' in failure_log.lower()
                and str(state['ready']['advertisedSocksPort']).encode() in failure_log,
                'actual-candidate-conflict-log-required-for-readiness-branch')
        publish_fixture(owner,'owned-commit-readiness-failure-log.json',failure_log)
        gone=observer.observe_exit([old_actor],observer.WindowsNative())
        require(gone[0]['originalAbsent'] is True,'old-a-child-not-proven-retired-before-recovery')
    state['actors']=actors
    port=cases.product_traffic_port(str(state['workspace']/'runtime-config.json'),state['ready']['advertisedSocksPort']) \
        if any(row.get('tag')=='mixed-in' for row in actual['inbounds']) else next(
            row['listen_port'] for row in actual['inbounds'] if row.get('tag')=='vpn-control-management')
    probe(owner,state,inputs,port,branch+'-after',actors['runtime'])
    for lease in (beforelease,configlease,profilelease):lease.current()
    owner.event('runtime-failure-branch-observed',{'branch':branch,'before':before,'pending':pending,'accepted':accepted,
        'terminal':terminal,'after':after,'beforeimagePath':str(beforeimage),'oldActor':old_actor,'actors':actors,
        'actualCheckExitCode':check.returncode,'fixtureListenerMustRemainOriginal':state['fixture'].ordinal,
        'privilegedCommitRecoveryProven':False})
    return {'before':before,'after':after,'terminal':terminal,'actors':actors}


def listeners(owner,inputs,actor):
    """Fixed read-only native listener query, retained original query child."""
    output=owner.child('owned-runtime-listeners',[inputs['powerShellPath'],'-NoProfile','-NonInteractive',
        '-ExecutionPolicy','Bypass','-File',inputs['listenerScriptPath'],'-TargetPid',str(actor['pid']),
        '-CreationFileTime',str(actor['creationFileTime'])]).completed()
    require(output.returncode==0 and output.stderr=='' and len(output.stdout.encode())<=131072,
            'original-listener-query-terminal')
    value=json.loads(output.stdout)
    require(value['schemaVersion']==1 and value['pid']==actor['pid']
            and int(value['creationFileTime'])==actor['creationFileTime'],'exact-runtime-listener-generation')
    return value['listeners']


def original_fixture_listener(owner,state,inputs):
    fixture=state['fixture']
    require(fixture in owner.children and fixture.process.poll() is None
            and owner.native.birth(int(fixture.process._handle))==fixture.birth,
            'original-owned-fixture-live-at-check')
    actor={'pid':fixture.pid,'creationFileTime':int(fixture.birth)}
    port=state['ready']['advertisedSocksPort']
    require(any(row=={'address':'127.0.0.1','port':port,'pid':fixture.pid}
                for row in listeners(owner,inputs,actor)),
            'original-owned-fixture-listener-not-held-at-check')
    return actor


def census(owner,observer,expected):
    """Read-only whole matching-name census; errors/foreign actors never mean absent.

    It stops no process. Two enumeration edges and retained original handles
    reject a changing census. SYSTEM may be needed for a different-admin actor;
    ordinary access denial is a truthful failure, not a completeness receipt.
    """
    owner.guard();native=observer.WindowsNative();held=[];rows=[]
    if not hasattr(owner,'runtime_case_censuses'):owner.runtime_case_censuses=[]
    custody={'held':held,'records':rows,'closed':False};owner.runtime_case_censuses.append(custody)
    names={'vpn-control.exe','vpn-control-cli.exe','sing-box.exe','vpn-control-vpn-broker.exe'}
    opening=native.processes();require(len(opening)<=32768,'machine-census-count-bound')
    selected=[row for row in opening if row['name'].casefold() in names]
    require(len(selected)<=128,'matching-runtime-census-bound')
    for entry in selected:
        process=native.open_process(entry['pid'],0x101000);held.append(process)
        actual=process.describe();require(process.wait()==258,'machine-census-actor-ended')
        record={'pid':entry['pid'],'parentPid':entry['parentPid'],**actual};rows.append(record)
    closing=native.processes()
    require({row['pid'] for row in selected}=={row['pid'] for row in closing if row['name'].casefold() in names},
            'machine-census-enumeration-changed')
    matches=[]
    for role,actor in expected.items():
        found=[row for row in rows if row['pid']==actor['pid'] and row['creationFileTime']==actor['creationFileTime']]
        require(len(found)==1,'machine-census-missing-or-reused-'+role)
        observer.require_identity(found[0],actor)
        require(found[0]['token']['sessionId']==actor['sessionId'],'machine-census-session-'+role)
        matches.append(found[0]['pid'])
    require(len(matches)==len(set(matches)) and set(matches)=={row['pid'] for row in rows},
            'machine-census-unexpected-or-duplicate-actor')
    for process in held:require(process.wait()==258,'machine-census-original-handle-ended-at-close')
    owner.guard()
    result={'rows':rows,'expectedRoles':{key:dict(value) for key,value in expected.items()},
        'matchingNameSet':sorted(names),'twoEdgesStable':True,'readOnly':True,'noUnrelatedProcessStopped':True}
    owner.event('exact-runtime-census-observed',result)
    for process in reversed(held):process.__exit__(None,None,None)
    custody['closed']=True
    return result


def actor_of_child(owner,child,inputs,observer):
    require(child in owner.children and child.label=='owned-sibling-proxy-runtime'
            and tuple(child.argv)==(inputs['fixtureRuntimeToolPath'],'run','-c',str(owner.root/'owned-sibling-config.json'))
            and child.process.poll() is None and child.pid==child.process.pid
            and owner.native.birth(int(child.process._handle))==child.birth,'original-sibling-process-handle')
    expected={'pid':child.pid,'creationFileTime':int(child.birth),'image':inputs['fixtureRuntimeToolPath'],
        'sha256':inputs['runtimeSha256'],'sid':owner.request['context']['ordinarySid'],
        'sessionId':owner.request['context']['ordinarySessionId']}
    native=observer.WindowsNative()
    with native.open_process(child.pid,0x101000) as process:
        actual=process.describe();observer.require_identity(actual,expected)
        require(process.wait()==258 and actual['token']['elevated']==0
                and actual['token']['sessionId']==expected['sessionId'],'original-sibling-not-live-or-ordinary')
    return expected


def start_sibling(owner,state,inputs,runtime,observer):
    """One actual own loopback proxy sibling, never a second VPN owner."""
    inputs_guard(owner,state,inputs)
    require(not hasattr(owner,'runtime_case_sibling'),'one-owned-sibling-attempt')
    sibling={'child':None,'socket':None,'stopAttempted':False};owner.runtime_case_sibling=sibling
    reservation=socket.socket(socket.AF_INET,socket.SOCK_STREAM);sibling['socket']=reservation
    reservation.bind(('127.0.0.1',0));port=reservation.getsockname()[1]
    config=custom_config(state['ready']['advertisedSocksPort'],'sibling')
    config['inbounds']=[{'type':'mixed','tag':'owned-sibling','listen':'127.0.0.1','listen_port':port}]
    path,lease=publish_fixture(owner,'owned-sibling-config.json',encoded(config));sibling.update(port=port,configLease=lease)
    check=owner.child('owned-sibling-config-check',[inputs['fixtureRuntimeToolPath'],'check','-c',str(path)]).completed()
    require(check.returncode==0,'owned-sibling-valid-config-required')
    owner.event('owned-sibling-port-transfer-intent',{'port':port,'closedRole':'loopback-proxy-test-sibling',
        'reservationToChildRaceIsObservedNotReplayed':True,'replayAllowed':False})
    reservation.close();sibling['socket']=None
    child=owner.child('owned-sibling-proxy-runtime',[inputs['fixtureRuntimeToolPath'],'run','-c',str(path)]);sibling['child']=child
    actor=actor_of_child(owner,child,inputs,observer);deadline=time.monotonic()+30
    while True:
        require(child.process.poll() is None,'original-sibling-ended-before-readiness')
        ports=listeners(owner,inputs,actor)
        if any(row=={'address':'127.0.0.1','port':port,'pid':actor['pid']} for row in ports):break
        if time.monotonic()>=deadline:owner.park('owned-sibling-readiness-unknown-no-replay')
        time.sleep(.1)
    sibling['actor']=actor;probe(owner,state,inputs,port,'sibling-opening',actor)
    return sibling


def owner_roles(actual):
    """The serve launcher and, when it relaunched itself, the JVM that runs the product: both are its image."""
    roles={'owner':actual['owner']}
    if actual['jvm']['pid']!=actual['owner']['pid']:roles['ownerJvm']=actual['jvm']
    return roles


def off_with_sibling_survivor(owner,state,inputs,runtime,cases,observer,sibling,gui_actor=None):
    inputs_guard(owner,state,inputs)
    require(sibling is owner.runtime_case_sibling and not sibling['stopAttempted'],'original-owned-sibling-role')
    actual=current_actor(owner,state,inputs,runtime,observer);sibling_actor=actor_of_child(owner,sibling['child'],inputs,observer)
    expected={**owner_roles(actual),'productRuntime':actual['runtime'],'siblingRuntime':sibling_actor}
    if gui_actor is not None:expected['gui']=gui_actor
    opening=census(owner,observer,expected)
    original=OriginalRuntimeExit(owner,observer,actual['runtime'])
    runtime.result(owner,state['workspace'],state['identity'],'off')
    after=runtime.result(owner,state['workspace'],state['identity'],'status')
    require(after['data']['runtimeRunning'] is False,'public-off-did-not-stop-product-runtime')
    gone=original.after_public_off()
    survivor=actor_of_child(owner,sibling['child'],inputs,observer)
    require(survivor==sibling_actor,'off-replaced-owned-sibling-generation')
    probe(owner,state,inputs,sibling['port'],'sibling-after-product-off',survivor)
    expected.pop('productRuntime');closing=census(owner,observer,expected)
    owner.event('exact-product-off-sibling-survives',{'openingCensus':opening,'closingCensus':closing,
        'originalRuntimeExit':gone,'after':after,'originalSibling':survivor,'broadStopPerformed':False})
    return {'opening':opening,'closing':closing,'after':after}


def before_scoped_off(owner,state,inputs,observer,sibling,lease):
    """Only the ordinary owned sibling is read here; elevated originals stay with the SYSTEM collector."""
    inputs_guard(owner,state,inputs)
    require(sibling is owner.runtime_case_sibling and not sibling['stopAttempted']
            and any(lease is current for current in owner.tun_operation_leases) and lease['state'] is state
            and lease['inputs']['variant']=='sibling-grant' and lease['finished']
            and lease.get('nativeReady') is not None and not lease.get('offRequested')
            and 'siblingOffWitness' not in lease,'scoped-off-original-sibling-window')
    actor=actor_of_child(owner,sibling['child'],inputs,observer)
    require(actor==sibling['actor'],'scoped-off-opening-sibling-generation')
    lease['siblingOffWitness']={'actor':dict(actor),'survivalObserved':False}
    owner.event('scoped-tun-sibling-before-off',{'productOperation':lease['accepted'],'originalSibling':actor,
        'ordinaryOwnedFixtureOnly':True,'replayAllowed':False})
    return actor


def after_scoped_off(owner,state,inputs,runtime,observer,sibling,lease):
    """A same-generation live sibling and real traffic after the collector proved both scoped originals exited."""
    inputs_guard(owner,state,inputs)
    witness=lease.get('siblingOffWitness')
    require(sibling is owner.runtime_case_sibling and not sibling['stopAttempted']
            and any(lease is current for current in owner.tun_operation_leases) and lease['state'] is state
            and lease['inputs']['variant']=='sibling-grant' and lease.get('offRequested') is True
            and lease.get('offFinished') is True
            and type(lease.get('offRequestedFileTime')) is int and isinstance(witness,dict)
            and witness.get('survivalObserved') is False,'scoped-off-sibling-original-witness')
    status=runtime.result(owner,state['workspace'],state['identity'],'status')
    require(status['data']['runtimeRunning'] is False,'scoped-off-product-still-running')
    survivor=actor_of_child(owner,sibling['child'],inputs,observer)
    require(survivor==witness['actor']==sibling['actor'],'scoped-off-replaced-owned-sibling-generation')
    samples=probe(owner,state,inputs,sibling['port'],'sibling-after-scoped-off',survivor)
    require(actor_of_child(owner,sibling['child'],inputs,observer)==survivor,'scoped-off-sibling-changed-after-traffic')
    witness['survivalObserved']=True
    owner.event('scoped-tun-exact-off-sibling-survives',{'productOperation':lease['accepted'],
        'offRequestedFileTime':lease['offRequestedFileTime'],'originalSibling':survivor,
        'sampleCount':len(samples)-1,'siblingSurvivalObserved':True,'broadStopPerformed':False,
        'originalSiblingCleanupStillRequired':True,'replayAllowed':False})
    return survivor


def close_sibling(owner,state,inputs,runtime,observer,sibling):
    """Explicit known test closure of only the original owned sibling handle."""
    require(sibling is owner.runtime_case_sibling and not sibling['stopAttempted'],'sibling-cleanup-original-once')
    status=runtime.result(owner,state['workspace'],state['identity'],'status')
    require(status['data']['runtimeRunning'] is False,'product-off-before-sibling-fixture-cleanup')
    actor_of_child(owner,sibling['child'],inputs,observer)
    sibling['stopAttempted']=True
    owner.event('owned-sibling-exact-cleanup-intent',{'actor':sibling['actor'],'exitCode':SIBLING_EXIT,
        'originalHandleOnly':True,'replayAllowed':False})
    terminate=ctypes.WinDLL('kernel32',use_last_error=True).TerminateProcess
    terminate.argtypes,terminate.restype=(W.HANDLE,W.UINT),W.BOOL
    if not terminate(int(sibling['child'].process._handle),SIBLING_EXIT):owner.park('owned-sibling-cleanup-unknown-no-replay')
    terminal=sibling['child'].wait()
    require(terminal['exitCode']==SIBLING_EXIT and all(terminal['eof'].values()),'original-sibling-terminal-full-eof')
    sibling['configLease'].close()
    owner.event('owned-sibling-exact-cleanup-terminal',{'terminal':terminal,'productStillOff':True})
    return terminal


class OriginalRuntimeExit:
    """Read-only original product runtime handle spanning explicit public OFF."""
    def __init__(self,owner,observer,expected):
        self.owner,self.expected,self.process,self.closed=owner,expected,None,False
        if not hasattr(owner,'runtime_case_exit_custodies'):owner.runtime_case_exit_custodies=[]
        owner.runtime_case_exit_custodies.append(self)
        owner.guard();native=observer.WindowsNative()
        self.process=native.open_process(expected['pid'],0x101000)
        actual=self.process.describe();observer.require_identity(actual,expected)
        require(self.process.wait()==258 and actual['token']['elevated']==0
                and actual['token']['sessionId']==expected['sessionId'],'original-runtime-off-custody-not-ordinary-live')
    def after_public_off(self):
        self.owner.guard();require(not self.closed and self.process is not None,'original-runtime-off-custody-required')
        times=self.process.times()
        require(times['creationFileTime']==self.expected['creationFileTime'] and self.process.wait()==0,
                'original-runtime-handle-not-signaled-after-public-off')
        result={'pid':self.expected['pid'],'creationFileTime':self.expected['creationFileTime'],
            'originalHandleSignaled':True,'times':times,'pidReopened':False}
        self.owner.event('original-runtime-exact-off-observed',result)
        self.process.__exit__(None,None,None);self.closed=True
        return result


def close_fixture_files_after_off(owner,state,runtime):
    """Known closure only; keep all owned config/log beforeimages on disk."""
    status=runtime.result(owner,state['workspace'],state['identity'],'status')
    require(status['data']['runtimeRunning'] is False,'product-off-before-config-fixture-custody-close')
    sibling=getattr(owner,'runtime_case_sibling',None)
    if sibling is not None:
        require(sibling['child'] is not None and sibling['child'].terminal is not None
                and all(sibling['child'].terminal['eof'].values()),'original-sibling-terminal-before-config-close')
    closed=0
    for lease in reversed(getattr(owner,'runtime_case_fixture_files',[])):
        if lease.handle is not None:lease.close();closed+=1
    owner.event('runtime-config-fixture-custody-closed',{'closedOriginalHandles':closed,'beforeimagesPreserved':True,
        'productOwnerFixtureEndpointCleanupStillRequired':True})
    return closed
