"""Closed data contract for the two frozen read-only SYSTEM collectors.

No import action or native capability. Real native admissions remain external.
"""
from __future__ import annotations
import hashlib
import json
import base64
from pathlib import PureWindowsPath
import re
import uuid

FIXED = {
    'holdProtocol': '94e1c2349e232d856a2504b9de78f59d0b9f5c2d1a18d3d08faa3f3837a7e176',
    'taskGuard': '313fc2eab198cd47a6977a273cebd7109908fb191e0f27c807e138043310c7f3',
    'nativeBridge': '88ad6bbbf8b309bb641017d035bdf6688d37ac5d6e506bcffd4122203850a955',
    'native': 'ee28050bd0e33166956cc4f4ac68ca10cc89c30c01ae93468379895fee268a18',
    'receipts': '4d4f0539c0ba312abf42b3e25a3189aa9cc91c2c111e779a14c759bd6749aeb8',
    'observer': '6d08edf9e57b09e98ce80d414b2ac12da4f39eb82e27cd2a3f06d9f900e04dcb',
}
COLLECTORS = {
    'update': '900b0b571e5445f5679dad4dd6152373833949a99fe7fc2a746d975fd4419a74',
    'tun': 'f7cbf95f69ecb67394468faf63bed92aea685074afe56bfb07cdfb0c66192707',
    'tun-seed': 'e8379c1048a448a732e498ec8d888566e43e090fa944996090c5f6b4a8090c2b',
}
TUN_AUDIT_SHA='fbe87ba9679b4388c11afeebd84d606727c7bb726fb1cf1b36bcdea78a891904'
TASK_OWNER_SHA='ba9afe8db7e35b18c380327534a884f3e284a11ff5f7bffb660685dc4dca86b6'
CALLER_HOLD_SHA='4b13078bccba426e4f67faa182d9d537ecce63dda134ac39b0e31b674b7388c2'
PYTHON_REQUIRED = {'python.exe','python313.dll','Lib/os.py','Lib/subprocess.py',
                   'Lib/threading.py','Lib/json/__init__.py','Lib/ctypes/__init__.py','DLLs/_ctypes.pyd'}


def require(value, reason):
    if not value:
        raise ValueError(reason)


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False)+'\n').encode('utf-8')


def guid(value):
    require(type(value) is str and str(uuid.UUID(value)) == value and uuid.UUID(value).int != 0,
            'collector-canonical-guid')
    return value


def path(value):
    require(type(value) is str and 0 < len(value) <= 1000 and not any(ord(c)<32 for c in value),
            'collector-path-type')
    p=PureWindowsPath(value)
    require(len(p.drive)==2 and p.drive[1]==':' and p.root=='\\' and str(p)==value
            and all(x not in {'.','..'} and ':' not in x and not x.endswith(('.', ' ')) for x in p.parts[1:]),
            'collector-canonical-drive-path')
    return p


def sha(value):
    require(type(value) is str and re.fullmatch('[0-9a-f]{64}',value), 'collector-source-sha256')
    return value


def pin(value, directory=False):
    fields={'path','nativeIdentity','security'}| (set() if directory else {'sha256'})
    require(type(value) is dict and set(value)==fields, 'collector-pin-schema')
    p=path(value['path']); i=value['nativeIdentity']
    names={'volumeSerial','fileIndex','attributes'} | (set() if directory else
        {'sizeBytes','links','creationFileTime','lastWriteFileTime'})
    require(type(i) is dict and set(i)==names, 'collector-pin-native-schema')
    for k,v in i.items():
        require((type(v) is str and re.fullmatch('[0-9]{1,19}',v)) if k in
            {'creationFileTime','lastWriteFileTime'} else type(v) is int and v>=0, 'collector-pin-native-type')
    require(not i['attributes']&0x400 and bool(i['attributes']&0x10)==directory,
            'collector-reparse-or-type')
    if not directory:
        require(i['links']==1, 'collector-file-hardlink');sha(value['sha256'])
    s=value['security']
    require(type(s) is dict and set(s)=={'ownerSid','sddl'} and type(s['ownerSid']) is str
            and type(s['sddl']) is str and 0<len(s['sddl'])<=16384, 'collector-exact-security')
    return p


def validate(request, private_hashes, guest_context=None):
    fields={'schemaVersion','operationId','ordinaryTaskOperationId','scope','operationRoot','requestPath',
        'context','pythonRuntime','filePins','directoryPins','treePins','modules','collectorRequest','rawStreamLimitBytes','ordinaryTask','closeHold'}
    require(type(request) is dict and set(request)==fields and type(request['schemaVersion']) is int
            and request['schemaVersion']==1 and request['scope'] in COLLECTORS, 'collector-closed-request-schema')
    guid(request['operationId']);guid(request['ordinaryTaskOperationId'])
    root=path(request['operationRoot'])
    require(root.name=='system-collector-'+request['operationId'] and
            path(request['requestPath'])==root/'collector-request.json', 'collector-operation-path')
    c=request['context'];cf={'bootIdentifier','bootFileTimeUtc','machineGuid','hardwareUuid',
                            'ordinarySid','ordinarySessionId','systemSessionId'}
    require(type(c) is dict and set(c)==cf and c['systemSessionId']==0 and type(c['systemSessionId']) is int,
            'collector-system-zero-context')
    for key in ('bootIdentifier','machineGuid','hardwareUuid'):guid(c[key])
    require(type(c['ordinarySid']) is str and re.fullmatch(r'S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+',c['ordinarySid'])
            and type(c['ordinarySessionId']) is int and c['ordinarySessionId']>0
            and type(c['bootFileTimeUtc']) is str and re.fullmatch('[1-9][0-9]{16,19}',c['bootFileTimeUtc']),
            'collector-actual-ordinary-boot-context')
    if guest_context is not None:
        require(guest_context['ordinarySid']==c['ordinarySid'] and path(guest_context['sourceWorkspace'])==root.parent
                and guest_context['boot']=={'lastBootUpTimeFileTimeUtc':c['bootFileTimeUtc'],
                    'machineGuid':c['machineGuid'],'hardwareUuid':c['hardwareUuid']}, 'collector-guest-context-join')
    require(type(private_hashes) is dict and set(private_hashes)=={'contract','worker'},'collector-private-source-roles')
    expected={**FIXED,**{k:sha(v) for k,v in private_hashes.items()},'collector':COLLECTORS[request['scope']]}
    if request['scope'] in {'tun','tun-seed'}:expected['audit']=TUN_AUDIT_SHA
    if request['scope']=='tun-seed':expected['nativeCollector']=COLLECTORS['tun']
    modules=request['modules']
    require(type(modules) is dict and set(modules)==set(expected), 'collector-fixed-source-roles')
    module_paths=set()
    for role,record in modules.items():
        require(type(record) is dict and set(record)=={'path','sha256'} and record['sha256']==expected[role],
                'collector-exact-source-'+role)
        p=path(record['path']);require(str(p).casefold() not in module_paths,'collector-source-alias')
        module_paths.add(str(p).casefold())
    require(type(request['filePins']) is list and 1<=len(request['filePins'])<=4096
            and type(request['directoryPins']) is list and 1<=len(request['directoryPins'])<=1024,
            'collector-pin-capacity')
    files={str(pin(p)).casefold():p for p in request['filePins']}
    dirs={str(pin(p,True)).casefold():p for p in request['directoryPins']}
    require(len(files)==len(request['filePins']) and len(dirs)==len(request['directoryPins']), 'collector-pin-alias')
    require(str(root).casefold() in dirs, 'collector-operation-directory-pin')
    root_policy(dirs[str(root).casefold()]['security'],c['ordinarySid'])
    task=ordinary_task(request['ordinaryTask'],c)
    task_paths=set()
    for role in ('ownerSourcePin','workerSourcePin','bootstrapRequestPin','workerRequestPin'):
        rec=task[role];key=rec['path'].casefold();task_paths.add(key)
        require(files.get(key)==rec,'collector-original-task-held-input-'+role)
    hold=request['closeHold']
    require(request['scope']!='tun-seed' or hold is None,'collector-seed-has-no-final-off-hold')
    if hold is not None:
        require(type(hold) is dict and set(hold)=={'schemaVersion','callerSourcePin','holdReadyPath','releasePath','scope','stage','sourceSha'}
            and type(hold['schemaVersion']) is int and hold['schemaVersion']==1,'collector-close-hold-schema')
        caller=hold['callerSourcePin'];pin(caller);key=caller['path'].casefold();task_paths.add(key)
        require(files.get(key)==caller and caller['sha256']==CALLER_HOLD_SHA
            and path(modules['holdProtocol']['path'])==path(caller['path']).with_name('hold_protocol.py'),
            'collector-caller-source-held')
        require(hold['scope']==request['scope'] and hold['sourceSha']==request['collectorRequest']['sourceSha']
            and path(hold['releasePath'])==root/'close-release.json'
            and path(hold['holdReadyPath'])==path(task['workerRequestPin']['path']).parent/('collector-hold-'+request['operationId']+'.ready.json')
            and ((request['scope']=='update' and hold['stage']==request['collectorRequest']['stage']
                and hold['stage'] in {'terminal-actors','returned-cleanup'}) or (request['scope']=='tun' and hold['stage']=='off')),
            'collector-fixed-final-hold-role')
    cr=request['collectorRequest']
    protected=(request['scope']=='update' and cr.get('stage')=='terminal-actors'
        and cr.get('faultBinding',{}).get('kind')=='protected-storage-rejected')
    require(not (request['scope']=='tun' or cr.get('stage')=='returned-cleanup' or protected)
        or hold is not None,'collector-final-stage-caller-hold-required')
    for p in [root,path(request['requestPath']),*[path(v['path']) for v in files.values()]]:
        require(all(str(a).casefold() in dirs for a in p.parents),'collector-complete-ancestry')
    for role,record in modules.items():
        require(record['path'].casefold() in files and files[record['path'].casefold()]['sha256']==expected[role],
                'collector-held-module-'+role)
    runtime=request['pythonRuntime']
    require(type(runtime) is dict and set(runtime)=={'root','interpreterPath','version','architecture'}
            and runtime['version']=='3.13.15' and runtime['architecture']=='amd64'
            and path(runtime['interpreterPath'])==path(runtime['root'])/'python.exe', 'collector-python-runtime')
    trees=request['treePins']
    require(type(trees) is list and len(trees)==1 and type(trees[0]) is dict
            and set(trees[0])=={'role','root','files'} and trees[0]['role']=='python-runtime'
            and path(trees[0]['root'])==path(runtime['root']) and type(trees[0]['files']) is list
            and 1<=len(trees[0]['files'])<=4096, 'collector-only-complete-python-tree')
    names=trees[0]['files'];seen=set();runtime_paths=set()
    for name in names:
        require(type(name) is str and name and '\\' not in name and not name.startswith('/')
                and all(x not in {'','.','..'} and ':' not in x and not x.endswith(('.', ' ')) for x in name.split('/'))
                and name.casefold() not in seen, 'collector-python-relative-file')
        seen.add(name.casefold());p=path(str(path(runtime['root'])/PureWindowsPath(name)))
        require(str(p).casefold() in files,'collector-python-file-pin');runtime_paths.add(str(p).casefold())
    require(PYTHON_REQUIRED<=set(names) and set(files)==module_paths|runtime_paths|task_paths,
            'collector-no-extra-file-or-missing-python-inputs')
    require(not module_paths&runtime_paths,'collector-sources-disjoint-from-python')
    require(type(request['rawStreamLimitBytes']) is int and 4096<=request['rawStreamLimitBytes']<=2*1024*1024,
            'collector-complete-raw-bound')
    r=request['collectorRequest']
    require(type(r) is dict and r.get('schemaVersion')==1
            and r.get('ordinaryTaskOperationId')==request['ordinaryTaskOperationId']
            and r.get('collectorSourceSha256')==expected['collector']
            and r.get('context',{}).get('bootIdentifier')==c['bootIdentifier']
            and r['context'].get('ordinarySid')==c['ordinarySid']
            and r['context'].get('ordinarySessionId')==c['ordinarySessionId'], 'collector-request-origin-join')
    if request['scope']=='update':
        require(set(r)=={'schemaVersion','stage','ordinaryTaskOperationId','sourceSha','collectorSourceSha256',
            'context','jobId','productOperationId','actors','fileInputs','faultBinding','programData','evidenceRoot',
            'ordinaryWorkerPid','ordinaryWorkerBirth','expectedHelperSha256'}
            and r.get('stage') in {'before-install','authorization','terminal-actors','returned-cleanup','fault-ready'},
                'collector-finite-updater-stage')
    elif request['scope']=='tun-seed':
        require(set(r)=={'schemaVersion','ordinaryTaskOperationId','sourceSha','collectorSourceSha256','context','nativeRequest'}
            and type(r['nativeRequest']) is dict, 'collector-finite-tun-seed-request')
        original=r['nativeRequest']
        require(set(original)=={'schemaVersion','ordinaryTaskOperationId','productOperationId','originRequestId','controllerId',
            'collectorSourceSha256','sourceSha','context','ownerActor','guiActor','helperActor','runtimeActor',
            'helperImagePath','helperImageSha256','runtimeImagePath','runtimeImageSha256','configuration'}
            and original['ordinaryTaskOperationId']==r['ordinaryTaskOperationId']
            and original['sourceSha']==r['sourceSha'] and original['context']==r['context']
            and original['collectorSourceSha256']==COLLECTORS['tun'], 'collector-seed-native-request-join')
    else:
        fields={'schemaVersion','ordinaryTaskOperationId','productOperationId','originRequestId','controllerId',
            'collectorSourceSha256','sourceSha','context','ownerActor','guiActor','helperActor','runtimeActor',
            'helperImagePath','helperImageSha256','runtimeImagePath','runtimeImageSha256','configuration'}
        require(set(r)==fields or (set(r)==fields|{'scopeObservation'} and type(r['scopeObservation']) is dict),
            'collector-finite-tun-request')
    require(len(encoded(request))<=4*1024*1024,'collector-request-byte-bound')
    return request


def request_digest(request):
    return hashlib.sha256(encoded(request)).hexdigest()


# A collector root is created by the publisher's CreateDirectory with a protected security descriptor, which reads back
# O:SYD:P natively (every system-collector-* root of 723417ea, 2026-11-17); a DACL set later through SetSecurityInfo
# reads back PAI. AI only records that form of write: both are SYSTEM-owned, protected from every inherited ACE and
# carry exactly these three explicit ACEs, so they grant the same. Any other control, owner or ACE stays refused.
ROOT_FORMS=('P','PAI')


def root_sddls(ordinary_sid):
    return tuple('O:SYD:'+form+'(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;'+ordinary_sid+')' for form in ROOT_FORMS)


def root_policy(security, ordinary_sid):
    require(type(security) is dict and security.get('ownerSid')=='S-1-5-18' and set(security)=={'ownerSid','sddl'}
            and security['sddl'] in root_sddls(ordinary_sid),'collector-machine-writer-operation-root-policy')


def file_policy(security, ordinary_sid):
    # The form a request file reads back natively: the publisher protects it with SetAccessControl, which marks the
    # DACL auto-inherited (O:SYD:PAI on every native worker-request.json pin). SYSTEM owner, protected DACL, these three
    # explicit ACEs and no inherited one.
    expected='O:SYD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;'+ordinary_sid+')'
    require(security=={'ownerSid':'S-1-5-18','sddl':expected},'collector-machine-writer-file-policy')


def task_argv(task):
    owner=task['ownerActor']['image'];worker=task['workerActor']['image']
    b=task['bootstrapRequestPin'];w=task['workerRequestPin']
    return {'owner':[owner,'-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',
        task['ownerSourcePin']['path'],'-RequestPath',b['path'],'-RequestSha256',b['sha256'],
        '-RequestPinBase64',base64.b64encode(encoded(b)).decode()],
      'worker':[worker,'-I','-S','-B',task['workerSourcePin']['path'],'--request',w['path'],
        '--request-sha256',w['sha256'],'--request-pin-base64',base64.b64encode(encoded(w)).decode()]}


def ordinary_task(task, context):
    require(type(task) is dict and set(task)=={'ownerActor','workerActor','ownerSourcePin','workerSourcePin',
        'bootstrapRequestPin','workerRequestPin','ownerArgv','workerArgv'},'collector-original-task-schema')
    for role in ('ownerActor','workerActor'):
        a=task[role]
        require(type(a) is dict and set(a)=={'pid','creationFileTime','image','sha256','sid','sessionId'}
            and type(a['pid']) is int and a['pid']>0 and type(a['creationFileTime']) is int and a['creationFileTime']>0
            and a['sid']==context['ordinarySid'] and a['sessionId']==context['ordinarySessionId'],
            'collector-original-ordinary-'+role)
        path(a['image']);sha(a['sha256'])
    require(task['ownerActor']['pid']!=task['workerActor']['pid']
        and task['ownerActor']['image']==r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe',
        'collector-original-task-ps-engine')
    for role in ('ownerSourcePin','workerSourcePin','bootstrapRequestPin','workerRequestPin'):pin(task[role])
    require(task['ownerSourcePin']['sha256']==TASK_OWNER_SHA,
            'collector-canonical-original-task-owner-source')
    expected=task_argv(task)
    require(task['ownerArgv']==expected['owner'] and task['workerArgv']==expected['worker'],
            'collector-exact-original-task-argv')
    return task


def task_documents(request, bootstrap_raw, worker_raw):
    task=ordinary_task(request['ordinaryTask'],request['context'])
    values=[]
    for raw,role in ((bootstrap_raw,'bootstrapRequestPin'),(worker_raw,'workerRequestPin')):
        require(type(raw) is bytes and 0<len(raw)<=4*1024*1024
            and len(raw)==task[role]['nativeIdentity']['sizeBytes']
            and hashlib.sha256(raw).hexdigest()==task[role]['sha256'],'collector-original-task-request-bytes')
        v=json.loads(raw);c=v.get('context',{})
        require(v.get('schemaVersion')==1 and v.get('operationId')==request['ordinaryTaskOperationId']
            and c.get('ordinarySid')==request['context']['ordinarySid']
            and c.get('ordinarySessionId')==request['context']['ordinarySessionId']
            and c.get('bootIdentifier')==request['context']['bootIdentifier']
            and c.get('machineGuid')==request['context']['machineGuid'], 'collector-original-task-request-context')
        values.append(v)
    b,w=values;boot=b.get('bootstrap',{})
    require(b['operationRoot']==w['operationRoot'] and path(task['bootstrapRequestPin']['path']).parent==path(b['operationRoot'])
        and path(task['workerRequestPin']['path']).parent==path(w['operationRoot'])
        and w.get('workspace')==request['collectorRequest']['context'].get('workspace'),
        'collector-original-task-workspace-request-join')
    require(boot.get('mode')=='python-worker' and boot.get('pythonPath')==task['workerActor']['image']
        and boot.get('workerPath')==task['workerSourcePin']['path']
        and boot.get('workerRequestPath')==task['workerRequestPin']['path']
        and boot.get('workerRequestSha256')==task['workerRequestPin']['sha256']
        and base64.b64decode(boot.get('workerRequestPinBase64',''),validate=True)==encoded(task['workerRequestPin']),
        'collector-original-task-bootstrap-worker-join')
    require(all(task[k] in b.get('filePins',[]) for k in ('ownerSourcePin','workerSourcePin','workerRequestPin'))
        and task['workerSourcePin'] in w.get('filePins',[])
        and w.get('pythonRuntime',{}).get('interpreterPath')==task['workerActor']['image'],
        'collector-original-task-source-pins')
    if request['closeHold'] is not None:
        require(request['closeHold']['callerSourcePin'] in w.get('filePins',[])
            and any(x.get('sha256')==FIXED['holdProtocol'] for x in w.get('filePins',[])),
            'collector-caller-hold-original-worker-inputs')
    return values
