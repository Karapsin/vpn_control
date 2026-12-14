"""Fixed identities for the active-TUN Find Best row.

These pure helpers grant no runtime or input authority. The coordinator must
join a phase binding to the protected original scenario journal before use.
"""
from __future__ import annotations
import hashlib
import json
from uuid import UUID, uuid5

SCENARIO_ID = 'windows-scoped-tun.find-best-active-tun'
PHASES = ('seed', 'find-best')
_NAMESPACE = UUID('403294b2-c11d-4a58-93f8-083c165dbf3f')


def canonical(value):
    if type(value) is not str:
        raise ValueError('active-tun-canonical-correlation')
    try:
        parsed=UUID(value)
    except ValueError:
        raise ValueError('active-tun-canonical-correlation') from None
    if str(parsed)!=value or parsed.int==0:
        raise ValueError('active-tun-canonical-correlation')
    return value


def phase_correlation(parent, phase):
    canonical(parent)
    if phase not in PHASES:
        raise ValueError('active-tun-fixed-phase')
    return str(uuid5(_NAMESPACE,parent+':'+phase))


def plan_digest(plan):
    if (type(plan) is not dict or plan.get('scenarioId')!=SCENARIO_ID
            or type(plan.get('host')) is not str or not plan['host']
            or type(plan.get('artifactIds')) is not dict
            or set(plan['artifactIds'])!={'bundleManifest','scenarioInput','targetPackage'}):
        raise ValueError('active-tun-parent-plan')
    canonical(plan.get('correlationId'));canonical(plan.get('environment'))
    return hashlib.sha256(json.dumps(plan,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()


def phase_binding(plan, phase):
    digest=plan_digest(plan)
    return {'schemaVersion':1,'scenarioId':SCENARIO_ID,
            'parentCorrelationId':plan['correlationId'],'phase':phase,
            'correlationId':phase_correlation(plan['correlationId'],phase),
            'host':plan['host'],'environment':plan['environment'],'parentPlanSha256':digest}


def validate_phase_binding(value, plan, presented_correlation):
    if type(value) is not dict:
        raise ValueError('active-tun-phase-binding')
    expected=phase_binding(plan,value.get('phase'))
    if value!=expected or canonical(presented_correlation)!=expected['correlationId']:
        raise ValueError('active-tun-phase-binding')
    return expected


# Coordinator-only durable aliases. Each public input still names one explicit
# phase correlation; repeated inputs never move automatically to another prompt.
_GROUP = 'windows-active-tun-phases'


def _directory(root, create):
    import os, stat
    from pathlib import Path
    current=Path(root).resolve(strict=True)
    if not create and not os.path.lexists(current/'.rag_index'/_GROUP):return None
    for leaf in ('.rag_index',_GROUP):
        child=current/leaf
        if create:
            try:os.mkdir(child,0o700)
            except FileExistsError:pass
        if not child.exists():return None
        value=child.lstat()
        if not stat.S_ISDIR(value.st_mode) or stat.S_IMODE(value.st_mode)!=0o700 or value.st_uid!=os.getuid():
            raise ValueError('active-tun-phase-directory')
        current=child
    return current


def read_phase_binding(root, correlation):
    from . import private_inventory_lock as private
    canonical(correlation);directory=_directory(root,False)
    if directory is None:return None
    try:
        with private.Directory(directory) as parent, private.Snapshot(parent,correlation+'.json') as held:
            raw=held.body
            if not 0<len(raw)<=4096:raise ValueError('active-tun-phase-file')
            def unique(pairs):
                result={}
                for key,item in pairs:
                    if key in result:raise ValueError('active-tun-phase-duplicate-field')
                    result[key]=item
                return result
            result=json.loads(raw,object_pairs_hook=unique)
            if type(result)is not dict:raise ValueError('active-tun-phase-binding')
            held.guard();parent.guard()
            return result
    except FileNotFoundError:return None


def create_phase_bindings(root, plan):
    """Create only the two exact aliases before this row can submit a job."""
    import os
    from . import private_inventory_lock as private
    directory=_directory(root,True);results={}
    with private.Directory(directory) as parent:
        for phase in PHASES:
            value=phase_binding(plan,phase);leaf=value['correlationId']+'.json'
            raw=(json.dumps(value,sort_keys=True,separators=(',',':'))+'\n').encode()
            parent.guard()
            try:fd=os.open(leaf,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=parent.fd)
            except FileExistsError:
                if read_phase_binding(root,value['correlationId'])!=value:
                    raise ValueError('active-tun-phase-original-conflict')
            else:
                try:
                    view=memoryview(raw)
                    while view:
                        written=os.write(fd,view)
                        if written<=0:raise OSError('phase alias write made no progress')
                        view=view[written:]
                    os.fsync(fd)
                finally:os.close(fd)
            parent.guard();results[phase]=value
        os.fsync(parent.fd);parent.guard()
    return results


def require(value, reason):
    if not value:
        raise AssertionError(reason)


def endpoints(value, operation):
    """The fixed loopback host fixture's published endpoints, never caller URLs."""
    import re
    fields={'schemaVersion','operationId','guestHost','seedPort','aPort','bPort','httpsPort',
            'trafficUrl','witnessPath','caughtSha256','directSha256','aDelaySeconds','hostBind'}
    require(type(value) is dict and set(value)==fields and value['schemaVersion']==1
        and value['operationId']==canonical(operation) and value['guestHost']=='10.0.2.2'
        and value['hostBind']=='127.0.0.1' and value['aDelaySeconds']==2.0,
        'active-tun-fixed-network-binding')
    ports=[value[key] for key in ('seedPort','aPort','bPort','httpsPort')]
    require(all(type(port) is int and 1<=port<=65535 for port in ports) and len(set(ports))==4,
        'active-tun-distinct-listeners')
    require(value['trafficUrl']=='https://localhost:'+str(value['httpsPort'])+'/traffic/'+operation
        and value['witnessPath']=='/witness/'+operation
        and value['caughtSha256']==hashlib.sha256(('active-tun-seed-'+operation).encode()).hexdigest()
        and value['directSha256']==hashlib.sha256(('active-tun-direct-'+operation).encode()).hexdigest(),
        'active-tun-fixed-network-tokens')
    return {'operationId':operation,'host':value['guestHost'],'aPort':value['aPort'],
            'bPort':value['bPort'],'trafficUrl':value['trafficUrl']}


def wait_record(owner, lease, receipts, stage):
    """Read only this seed collector's create-only protected publication."""
    import time
    require(stage in {'seed-ready','seed-retired'},'active-tun-seed-record-stage')
    root=receipts.canonical_path(lease['inputs']['programData'])/('tun-seed-evidence-'+owner.request['operationId'])
    path=str(root/(stage+'.json'))
    if stage=='seed-ready':
        require(not getattr(owner,'tun_seed_collector_requested',False),'active-tun-seed-collector-once')
        owner.tun_seed_collector_requested=True
        serve=lease['state']['serve']
        owner.event('update-native-observation-needed',{'stage':'tun-seed','jobId':None,
            'productOperationId':lease['accepted']['operationId'],'originRequestId':lease['accepted']['requestId'],
            'controllerId':lease['state']['identity'],'serve':{'pid':serve.pid,'birthFileTimeUtc':serve.birth},
            'ordinaryTaskOperationId':owner.request['operationId'],'evidenceFile':path,
            'collectorSourceSha256':lease['seedCollectorSourceSha256'],'resubmitAllowed':False})
    else:
        require(getattr(owner,'tun_seed_collector_requested',False),'active-tun-seed-retirement-without-collector')
    while True:
        owner.guard()
        try:
            held=receipts.FileObservation(owner,path)
        except OSError as error:
            if getattr(error,'winerror',None) not in {2,3,32}:raise
            time.sleep(.2);continue
        try:
            parent=receipts.FileObservation(owner,str(root),directory=True)
            try:receipts.machine_security(parent.opening['security'],True)
            finally:parent.close()
            receipts.machine_security(held.opening['security'],False)
            raw=held.read(262144)
        finally:held.close()
        return {'path':path,'sha256':hashlib.sha256(raw).hexdigest(),'sizeBytes':len(raw)}


def seed_record(owner, lease, file_record, receipts, stage):
    """Join the wrapper and unchanged native identity, without relabeling OFF."""
    expected='seed-ready' if stage=='ready' else 'seed-retired'
    require(stage in {'ready','retired'} and type(file_record) is dict
        and set(file_record)=={'path','sha256','sizeBytes'}
        and type(file_record['sizeBytes']) is int and 0<file_record['sizeBytes']<=262144,
        'active-tun-seed-record-bound')
    destination=receipts.canonical_path(lease['inputs']['programData'])/('tun-seed-evidence-'+owner.request['operationId'])/(expected+'.json')
    require(receipts.canonical_path(file_record['path'])==destination,'active-tun-seed-record-destination')
    held=receipts.FileObservation(owner,file_record['path'])
    try:
        receipts.machine_security(held.opening['security'],False)
        raw=held.read(262144)
        require(len(raw)==file_record['sizeBytes'] and hashlib.sha256(raw).hexdigest()==file_record['sha256'],
            'active-tun-seed-record-generation')
        value=json.loads(raw)
    finally:held.close()
    require(value['schemaVersion']==1 and value['stage']==expected
        and value['ordinaryTaskOperationId']==owner.request['operationId']
        and value['sourceSha']==lease['sourceSha']
        and value['collectorSourceSha256']==lease['seedCollectorSourceSha256'],
        'active-tun-seed-wrapper-join')
    native=value['native'] if stage=='ready' else value['nativeIdentity']
    require(native['schemaVersion']==1 and native['stage']=='ready'
        and native['ordinaryTaskOperationId']==owner.request['operationId']
        and native['productOperationId']==lease['accepted']['operationId']
        and native['originRequestId']==lease['accepted']['requestId']
        and native['controllerId']==lease['state']['identity']
        and native['collectorSourceSha256']==lease['inputs']['collectorSourceSha256']
        and native['sourceSha']==lease['sourceSha']
        and native['context']=={'bootIdentifier':owner.request['context']['bootIdentifier'],
            'ordinarySid':owner.request['context']['ordinarySid'],
            'ordinarySessionId':owner.request['context']['ordinarySessionId'],
            'approvingAdminSid':lease['inputs']['expectedApprovingAdminSid'],
            'workspace':str(lease['state']['workspace']),'programData':lease['inputs']['programData']},
        'active-tun-seed-native-join')
    if stage=='retired':
        require(value.get('complete') is True and value.get('explicitOffProven') is False
            and value.get('replacementOperationJoinStillRequired') is True,
            'active-tun-seed-retirement-not-off')
    return native if stage=='ready' else value


def _ip_tables():
    """Read actual Windows IP helper rows, without changing any route."""
    import ctypes
    import os
    import socket
    require(os.name=='nt','active-tun-windows-route-witness')
    tables={}
    for name,width in (('GetIpAddrTable',24),('GetIpForwardTable',56)):
        function=getattr(ctypes.windll.iphlpapi,name);size=ctypes.c_ulong(0)
        require(function(None,ctypes.byref(size),False) in {0,122},'active-tun-route-table-size')
        for _ in range(4):
            buffer=ctypes.create_string_buffer(size.value+4096);size=ctypes.c_ulong(len(buffer))
            result=function(buffer,ctypes.byref(size),False)
            if result!=122:break
        require(result==0,'active-tun-route-table-read')
        count=int.from_bytes(buffer.raw[:4],'little')
        require(4+count*width<=len(buffer.raw),'active-tun-route-table-bound')
        tables[name]=[buffer.raw[4+i*width:4+(i+1)*width] for i in range(count)]
    return tables


def route_snapshot():
    import socket
    tables=_ip_tables()
    return {'tunAddresses':sorted(row.hex() for row in tables['GetIpAddrTable']
            if row[:4]==socket.inet_aton('172.19.250.1')),
            'hostRoutes':sorted(row.hex() for row in tables['GetIpForwardTable']
            if row[:4]==socket.inet_aton('10.0.2.2') and row[4:8]==b'\xff'*4)}


def route_witness():
    """The real host /32 must use the observed TUN interface index."""
    import socket
    tables=_ip_tables()
    addresses=[row for row in tables['GetIpAddrTable'] if row[:4]==socket.inet_aton('172.19.250.1')]
    require(len(addresses)==1,'active-tun-one-real-tun-address')
    index=int.from_bytes(addresses[0][4:8],'little')
    routes=[row for row in tables['GetIpForwardTable']
            if row[:4]==socket.inet_aton('10.0.2.2') and row[4:8]==b'\xff'*4
            and int.from_bytes(row[16:20],'little')==index]
    require(len(routes)==1,'active-tun-specific-host-route-not-on-tun')
    return {'tunAddress':'172.19.250.1','interfaceIndex':index,'destination':'10.0.2.2/32',
            'addressRowHex':addresses[0].hex(),'routeRowHex':routes[0].hex(),'readOnly':True}


def caught_witness(owner, network, *, expected='seed'):
    """One ordinary worker request; direct probe separation is proved separately."""
    import http.client
    require(expected in {'seed','direct'},'active-tun-witness-phase')
    owner.guard()
    connection=http.client.HTTPConnection(network['guestHost'],network['bPort'],timeout=10)
    try:
        connection.request('GET',network['witnessPath'],headers={'Connection':'close'})
        reply=connection.getresponse();raw=reply.read(4097)
        require(reply.status==200 and 0<len(raw)<=4096
            and hashlib.sha256(raw).hexdigest()==network['caughtSha256' if expected=='seed' else 'directSha256'],
            'active-tun-ordinary-request-was-not-caught')
    finally:connection.close()
    owner.guard()
    result={'host':network['guestHost'],'port':network['bPort'],'path':network['witnessPath'],
            'bodySha256':hashlib.sha256(raw).hexdigest(),'ordinaryWorker':True,'throughProxyArgument':False}
    owner.event('active-tun-ordinary-request-caught' if expected=='seed' else 'active-tun-direct-endpoint-baseline',result)
    return result


def run_stages(owner, state, inputs, runtime, cases, observer, tun, branches, network_module, receipts, handoff):
    """Fixed seed/replacement sequence; caller owns B's final OFF and close hold."""
    from pathlib import Path
    extra=inputs['activeTun'];network=extra['network'];operation=owner.request['operationId']
    endpoints(network,operation)
    before_routes=route_snapshot()
    require(not before_routes['tunAddresses'],'active-tun-preexisting-tun-address')
    workspace,identity=state['workspace'],state['identity']
    caught_witness(owner,network,expected='direct')

    def status():
        return runtime.result(owner,workspace,identity,'status')

    def guarded(*tail):
        before=status()
        return runtime.result(owner,workspace,identity,'--if-revision',str(before['configurationRevision']),*tail)

    # Both candidates must be compared. A slow first candidate cannot be
    # accepted before the independently fast B is measured in the same window.
    guarded('settings','set','validation.batch-size','2')
    guarded('settings','set','validation.active-verification-window-size','2')
    guarded('locations','select','Owned A');a_id=status()['data']['selectedLocationId']
    guarded('locations','select','Owned B');b_id=status()['data']['selectedLocationId']
    require(a_id!=b_id,'active-tun-two-distinct-candidates')
    before=status()
    require(before['data']['activeMode']=='proxy-only' and before['data']['runtimeRunning'] is True,
        'active-tun-baseline-vpn-must-be-off')
    baseline_accepted=runtime.result(owner,workspace,identity,'--async','find-best',final=False,codes=('ACCEPTED',))
    baseline_terminal=runtime.finish_operation(owner,state,baseline_accepted,{'OK'},seconds=300)
    baseline=status()
    require(baseline['data']['activeLocationId']==baseline['data']['selectedLocationId']==b_id
        and baseline['data']['activeMode']=='proxy-only','active-tun-baseline-must-select-fast-b')
    owner.event('active-tun-off-baseline',{'accepted':baseline_accepted,'terminal':baseline_terminal,
        'status':baseline,'aLocationId':a_id,'bLocationId':b_id,'hostLedgerStillRequired':True})
    state['actors']=runtime.capture_proxy_actors(owner,state['serve'],observer.WindowsNative(),
        state['inputs']['runtimeImagePath'],state['inputs']['runtimeSha256'])

    def document(_owner,_state,_branches):
        original=network_module.seed_config(operation,network['seedPort'])
        raw=_branches.encoded(_branches.profile_document(original,'Owned CUSTOM'))
        path,_=_branches.publish_fixture(_owner,'owned-active-tun-seed.json',raw)
        return {'name':'Owned CUSTOM','path':str(path),'original':original,
                'sizeBytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}

    seed_inputs={key:value for key,value in inputs['tun'].items() if key not in tun.SAMPLER_FIELDS}
    seed_inputs.update(variant='custom-grant',pendingLocation='Owned CUSTOM',
        uacDecisionId=tun.decision_id(phase_correlation(operation,'seed')))
    seed=tun.begin(owner,state,seed_inputs,runtime,cases,observer,branches=branches,
        active_seed={'correlationId':phase_correlation(operation,'seed'),'document':document})
    seed.update(activeTunSeed=True,sourceSha=inputs['sourceSha'],activeTunBeforeRoutes=before_routes,
        seedCollectorSourceSha256=extra['seedCollectorSourceSha256'])
    outcome=tun.finish(owner,seed,runtime,cases,observer,receipts=receipts,
        handoff=lambda lease,stage:wait_record(owner,lease,receipts,'seed-ready'),ready_reader=seed_record)
    if outcome.get('cancelled') is True:
        # finish proved a final known cancellation with the original proxy intact. Return its lease so the
        # existing driver can OFF that proxy, census, quit, and retire its unused final-collector hold.
        require(seed.get('nativeReady') is None and seed.get('finished') is True
            and seed.get('knownEnd')=='CANCELLED' and outcome['terminal'].get('code')=='CANCELLED'
            and outcome['terminal'].get('final') is True and tun.settled(seed)
            and not getattr(owner,'tun_seed_collector_requested',False)
            and not getattr(owner,'tun_collector_requested',False),'active-tun-cancelled-seed-not-settled')
        seed['activeTunSeedCancelledKnown']=True
        owner.event('active-tun-seed-cancelled-known',{'terminal':outcome['terminal'],
            'noTunReady':True,'proxyOffAndCensusStillRequired':True,'replayAllowed':False})
        return seed,outcome
    require(seed.get('nativeReady') is not None and outcome['terminal']['code']=='OK','active-tun-seed-not-ready')
    native_seed=seed['nativeReady']
    raw=Path(seed_inputs['runtimeConfigPath']).read_bytes()
    require(hashlib.sha256(raw).hexdigest()==native_seed['observations']['configuration']['sha256'],
        'active-tun-seed-configuration-generation')
    actual=json.loads(raw)
    branches.custom_semantics(seed['document']['original'],actual)
    original_rules=seed['document']['original']['route']['rules']
    expected=[{'process_name':['vpn-control-probe-sing-box','vpn-control-probe-sing-box.exe'],
               'action':'route','outbound':'vpn-control-direct-probe'},
              {'process_path':[str(Path(workspace)/'validation'/'vpn-control-probe-sing-box.exe')],
               'action':'route','outbound':'vpn-control-direct-probe'}]
    require(actual['route']['rules'][2:-len(original_rules)]==expected,
        'active-tun-only-trusted-direct-probe-exemptions')
    routes=route_witness()
    before_witness=status()
    caught=caught_witness(owner,network)
    direct=runtime.result(owner,workspace,identity,'locations','benchmark','Owned B')
    after_witness=status()
    require(all(before_witness['data'][key]==after_witness['data'][key]
                for key in ('runtimeId','runtimeStartedAt','activeLocationId','activeMode'))
        and after_witness['data']['activeMode']=='vpn'
        and hashlib.sha256(Path(seed_inputs['runtimeConfigPath']).read_bytes()).hexdigest()
            ==native_seed['observations']['configuration']['sha256'],
        'active-tun-witness-changed-active-seed')
    owner.event('active-tun-direct-probe-witness',{'benchmark':direct,'caught':caught,'routes':routes,
        'status':after_witness,'sameNonloopbackEndpoint':True,'hostLedgerStillRequired':True})
    lease,outcome=_replace_seed(owner,state,inputs,runtime,cases,observer,tun,receipts,handoff,
                         seed,native_seed,a_id,b_id)
    lease['activeTunBeforeRoutes']=before_routes
    return lease,outcome


def _replace_seed(owner,state,inputs,runtime,cases,observer,tun,receipts,handoff,seed,native_seed,a_id,b_id):
    from pathlib import Path
    workspace,identity=state['workspace'],state['identity']
    initial=cases.LiveConfig(owner,workspace,seed['inputs']['runtimeConfigPath'])
    before=runtime.result(owner,workspace,identity,'status')
    runtime.result(owner,workspace,identity,'--if-revision',str(before['configurationRevision']),
                   'locations','select','Owned B')
    pending=runtime.result(owner,workspace,identity,'status')
    require(before['data']['activeLocationId'] not in {a_id,b_id}
        and all(pending['data'][key]==before['data'][key]
                for key in ('runtimeId','runtimeStartedAt','activeLocationId','activeMode'))
        and initial.snapshot()==initial.initial,'active-tun-pending-selection-mutated-seed')
    desktop=tun.interactive_desktop(owner,observer)
    initial.close()
    owner.tun_operation_requested=True
    accepted=runtime.result(owner,workspace,identity,'--async','find-best',final=False,codes=('ACCEPTED',))
    accepted_time=tun.guest_filetime()
    require(accepted['operationId']!=seed['accepted']['operationId'],
        'active-tun-distinct-original-product-operations')
    lease={'state':state,'inputs':inputs['tun'],'before':before,'pending':pending,'accepted':accepted,
        'activeConfig':initial,'baseline':seed['baseline'],'candidateBaseline':tun.candidates(state),
        'finished':False,'sourceSha':inputs['sourceSha'],'replacementAcceptedFileTime':accepted_time}
    owner.tun_operation_leases.append(lease)
    owner.event('active-tun-find-best-awaiting-input',{'accepted':accepted,'variant':'find-best-active-tun',
        'ordinarySid':owner.request['context']['ordinarySid'],
        'ordinarySessionId':owner.request['context']['ordinarySessionId'],
        'expectedApprovingAdminSid':inputs['tun']['expectedApprovingAdminSid'],
        'uacDecisionId':inputs['tun']['uacDecisionId'],'ownerActor':state['actors']['owner'],
        'originalServeChild':state['serve'].ordinal,'interactiveDesktop':desktop,
        'seedProductOperationId':seed['accepted']['operationId'],'seedReady':native_seed,
        'replacementAcceptedFileTime':accepted_time,'inputNotPerformedByThisAdapter':True,'replayAllowed':False})
    terminal=runtime.finish_operation(owner,state,accepted,{'OK'},seconds=300)
    final=runtime.result(owner,workspace,identity,'status')
    ready=tun.read_native_record(owner,lease,handoff(lease,'ready'),receipts,'ready')
    require(final['data']['runtimeRunning'] is True and final['data']['activeMode']=='vpn'
        and final['data']['activeLocationId']==final['data']['selectedLocationId']==b_id
        and final['restartRequired'] is False
        and ready['observations']['configuration']['sha256']!=native_seed['observations']['configuration']['sha256'],
        'active-tun-final-fast-b-not-committed')
    retired=seed_record(owner,seed,wait_record(owner,seed,receipts,'seed-retired'),receipts,'retired')
    rows=retired['originalProcesses']
    require(len(rows)==2 and {row['role'] for row in rows}=={'helperActor','runtimeActor'}
        and all(row['originalHandleSignaled'] is True
            and row['pid']==native_seed['observations'][row['role']]['pid']
            and row['creationFileTime']==native_seed['observations'][row['role']]['creationFileTime']
            and row['times']['creationFileTime']==row['creationFileTime']
            and type(row['times']['exitFileTime']) is int and row['times']['exitFileTime']>accepted_time for row in rows)
        and retired['terminalAudit'] is None
        and native_seed['observations']['stage'].get('terminalAuditExpected') is None,
        'active-tun-original-seed-retirement-not-proven')
    require(not {(row['pid'],row['creationFileTime']) for row in rows}
        & {(ready['observations'][role]['pid'],ready['observations'][role]['creationFileTime'])
           for role in ('helperActor','runtimeActor')},'active-tun-replacement-reused-seed-generation')
    lease.update(finished=True,nativeReady=ready,seedRetired=retired,seedReady=native_seed)
    owner.event('active-tun-find-best-replaced-seed',{'accepted':accepted,'terminal':terminal,'status':final,
        'seedRetired':retired,'replacementReady':ready,'baselineWinner':b_id,'activeTunWinner':b_id,
        'explicitOffStillRequired':True,'hostLedgerStillRequired':True})
    return lease,{'terminal':terminal,'status':final,'nativeRecord':ready}


def after_off(owner, lease):
    cancelled=lease.get('activeTunSeedCancelledKnown') is True
    if cancelled:
        require(lease.get('activeTunSeed') is True and lease.get('finished') is True
            and lease.get('knownEnd')=='CANCELLED' and lease.get('nativeReady') is None
            and lease.get('inputs',{}).get('variant')=='custom-grant'
            and not getattr(owner,'tun_seed_collector_requested',False)
            and not getattr(owner,'tun_collector_requested',False),'active-tun-cancelled-seed-not-settled')
    require(lease.get('closed') is True and (lease.get('offFinished') is True or cancelled),
        'active-tun-exact-off-before-route-closure')
    current=route_snapshot()
    require(current==lease['activeTunBeforeRoutes'],'active-tun-owned-route-not-restored')
    owner.event('active-tun-cancelled-seed-routes-restored' if cancelled else 'active-tun-exact-routes-restored',
        {'before':lease['activeTunBeforeRoutes'],'after':current,'readOnly':True,'productOffOnly':True})
    return current
