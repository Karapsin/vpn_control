"""Direct Windows disk restart admission for a positively ended host boot.

This planner does not issue VM or guest actions. Its proof can only be used by
the fixed host owner after matching the held deployment and current census.
"""
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import PurePosixPath
import re
import stat
import sys
from uuid import UUID

from . import readiness_windows_lifecycle as lifecycle
from .native_vm_spec import FreshWindowsVmSpec


def _need(value, reason):
    if not value:
        raise ValueError(reason)


def _uuid(value):
    try:
        return type(value) is str and str(UUID(value)) == value
    except ValueError:
        return False


def _digest(value):
    return type(value) is str and re.fullmatch('[a-f0-9]{64}', value) is not None


def _pin(value, size):
    return type(value) is list and len(value) == size and all(type(item) is int and item >= 0 for item in value)


def _pack(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')


@dataclass(frozen=True)
class EndedHostStart:
    operation_id: str
    machine: str
    old_boot: str
    current_boot: str
    proof_sha256: str
    topology: lifecycle.ExistingStartPlan


def plan_ended_host_start(original, current, operation_id):
    """Join authenticated historical receipts to a fresh privileged observation.

    The original is loaded from the owned deployment. The current record is
    produced by the fixed witness, with complete all-writer visibility. Public
    inputs never contain either proof. Do not pass a read-only partial census.
    """
    _need(type(original) is dict and type(current) is dict and _uuid(operation_id), 'epoch_recovery_shape')
    spec = FreshWindowsVmSpec.parse(original['spec'])
    _need(type(original['uid']) is int and original['uid'] > 0 and
          original['provider'] == 'raw-qemu-windows' and original['ownedRunningBeforeEndedEpoch'] is True
          and original['intentionalStop'] is False, 'epoch_recovery_original_unqualified')
    _need(_digest(original['intentSha256']) and _digest(original['hostMachineSha256'])
          and current['originalIntentSha256'] == original['intentSha256']
          and current['hostMachineSha256'] == original['hostMachineSha256']
          and current['uid'] == original['uid'] and type(current['uid']) is int
          and current['deploymentId'] == spec.deployment_id
          and current['operationId'] == operation_id
          and current['host'] == spec.host, 'epoch_recovery_identity_changed')
    old, new = original['hostBootId'], current['hostBootId']
    _need(_uuid(old) and _uuid(new) and old != new and current['originalHostBootId'] == old,
          'epoch_recovery_host_not_ended')
    _need(current['state'] == 'ended-host-writer-census' and current['readOnly'] is True
          and current['completeWriterVisibility'] is True and current['completeEndpointVisibility'] is True
          and current['originalActorsAbsent'] is True and current['rootWriters'] == []
          and current['priorRecoveryUnresolved'] is False and current['intentionalStop'] is False,
          'epoch_recovery_writer_or_intent_unresolved')
    owner = original['uid']
    root = original['rootIdentity']
    _need(_pin(root, 5) and root[2:4] == [stat.S_IFDIR | 0o700, owner]
          and current['rootIdentity'] == root, 'epoch_recovery_root_changed')
    _need(set(original['mutable']) == set(current['mutable']) == {'disk.qcow2', 'uefi-vars.fd'},
          'epoch_recovery_mutable_shape')
    for name, pin in current['mutable'].items():
        _need(_pin(pin, 9) and _pin(original['mutable'][name], 5)
              and pin[:5] == original['mutable'][name] and pin[2:4] == [stat.S_IFREG | 0o600, owner]
              and pin[5] == 1 and pin[6] > 0, 'epoch_recovery_mutable_changed')
    _need(current['backing'] == original['backing'] and current['backingVerified'] is True
          and current['virtualDiskSize'] == spec.disk_gib * 1024**3, 'epoch_recovery_backing_unqualified')
    actor = original['tpmActor']
    argv = actor['argv']
    _need(set(actor) == {'pid', 'startTicks', 'argv', 'commandSha256', 'executableGeneration'}
          and all(type(actor[key]) is int and actor[key] > 0 for key in ('pid', 'startTicks'))
          and _pin(actor['executableGeneration'], 9) and type(argv) is list and 2 < len(argv) <= 256
          and all(type(word) is str and '\0' not in word and len(word.encode()) <= 8192 for word in argv)
          and argv.count('--tpmstate') == 1 and argv.count('--ctrl') == 1
          and argv[argv.index('--tpmstate') + 1:argv.index('--tpmstate') + 2] == ['dir=' + spec.root + '/tpm']
          and argv[argv.index('--ctrl') + 1:argv.index('--ctrl') + 2] ==
              ['type=unixio,path=' + spec.root + '/swtpm.sock']
          and sha256(b'\0'.join(word.encode() for word in argv) + b'\0').hexdigest() == actor['commandSha256']
          and current['originalTpmActorSha256'] == sha256(_pack(actor)).hexdigest(), 'epoch_recovery_tpm_lineage_changed')
    tpm = current['tpm']
    _need(_pin(tpm['identity'], 5) and tpm['identity'][2:4] == [stat.S_IFDIR | 0o700, owner]
          and 0 < len(tpm['files']) <= 128, 'epoch_recovery_tpm_changed')
    for name, pin in tpm['files'].items():
        _need(type(name) is str and name not in ('', '.', '..') and PurePosixPath(name).name == name
              and _pin(pin, 9) and stat.S_ISREG(pin[2]) and not pin[2] & 0o077
              and pin[3] == owner and pin[5] == 1, 'epoch_recovery_tpm_changed')
    _need(current['vncPort'] == spec.vnc_port and current['vncListenerAbsent'] is True
          and set(current['endpoints']) == {'swtpm.sock', 'qga.sock', 'qmp.sock'},
          'epoch_recovery_endpoint_shape')
    for endpoint in current['endpoints'].values():
        if endpoint is not None:
            pin = endpoint['generation']
            _need(_pin(pin, 9) and stat.S_ISSOCK(pin[2]) and pin[3] == owner and pin[5] == 1
                  and endpoint['kernelListenerAbsent'] is True, 'epoch_recovery_endpoint_occupied')
    executables = current['executables']
    _need(set(executables) == {'qemu', 'swtpm'}, 'epoch_recovery_executable_shape')
    for name, row in executables.items():
        pin = row['generation']
        _need(row['path'] == {'qemu': '/usr/bin/qemu-system-x86_64', 'swtpm': '/usr/bin/swtpm'}[name]
              and _pin(pin, 9) and stat.S_ISREG(pin[2]) and pin[2] & 0o111 and not pin[2] & 0o022
              and pin[3] == 0 and pin[5] >= 1 and pin[6] > 0 and _digest(row['sha256']),
              'epoch_recovery_executable_changed')
    _need(current['firmwareCode']['asset'] == spec.as_dict()['assets']['firmwareCode']
          and _pin(current['firmwareCode']['generation'], 9), 'epoch_recovery_firmware_changed')
    digest = sha256(_pack({'original': original, 'current': current})).hexdigest()
    topology = lifecycle._raw_disk_topology(spec, executables, digest)
    return EndedHostStart(operation_id, spec.deployment_id, old, new, digest, topology)


GROUP = 'windows-vm-epoch-recoveries'
PREFIX = 'windows-vm-epoch-recovery-'
PHASE_INPUTS = {
    'preflight': {'deploymentId','operationId','previousHostOperationId','credentialFile'},
    'start': {'deploymentId','operationId','credentialFile'},
    'status': {'deploymentId','operationId'},
    'collect': {'deploymentId','operationId'},
    'reconcile': {'deploymentId','operationId','credentialFile'},
    'observe': {'deploymentId','operationId','observationId'},
    'register': {'deploymentId','operationId','observationId','fixtureId'},
    'capture-login': {'deploymentId','operationId','observationId','qualificationId'},
    'login-frame': {'deploymentId','operationId','observationId','qualificationId','frame'},
    'review-login': {'deploymentId','operationId','observationId','qualificationId','lockscreenFrame','passwordFrame'},
    'check-reboot': {'deploymentId','operationId','observationId','qualificationId','credentialFile'},
    'qualify-wake': {'deploymentId','operationId','observationId','qualificationId'},
}


def validate_request(phase, inputs):
    from . import readiness_fixture_registry as registry
    fields=PHASE_INPUTS.get(phase,frozenset())
    optional=({'qualificationIds'} if phase=='register' else
              {'observationId','qualificationId'} if phase=='status' else
              {'previousFixtureId','previousSecuredSetup'} if phase=='observe' else set())
    _need(bool(fields) and type(inputs) is dict and fields<=set(inputs)<=fields|optional,
          'epoch_recovery_request_shape')
    if phase=='status':
        _need(('observationId' in inputs)==('qualificationId' in inputs),'epoch_recovery_qualification_status_identity')
    if phase=='observe':
        _need(('previousFixtureId' in inputs)!=('previousSecuredSetup' in inputs),
              'epoch_recovery_previous_account_proof_required')
        if 'previousSecuredSetup' in inputs:
            _setup_correlations(inputs['previousSecuredSetup'])
    transferred=inputs.get('qualificationIds',[])
    _need(type(transferred) is list and len(transferred)<=3 and all(_uuid(item) for item in transferred)
          and len(set(transferred))==len(transferred),'epoch_recovery_qualification_ids')
    for field in ('frame','lockscreenFrame','passwordFrame'):
        if field in inputs:
            _need(type(inputs[field]) is int and 0<=inputs[field]<32,'epoch_recovery_profile_frame')
    if phase=='review-login':
        _need(inputs['lockscreenFrame']!=inputs['passwordFrame'],'epoch_recovery_profile_frames_distinct')
    identities = [value for key,value in inputs.items() if key.endswith('Id') and 'Fixture' not in key and key != 'fixtureId']
    _need(all(_uuid(value) for value in identities) and len(set(identities)) == len(identities),
          'epoch_recovery_request_identity')
    if 'credentialFile' in inputs:
        value = inputs['credentialFile']
        _need(type(value) is str and 0 < len(value) <= 4096 and not any(ch in value for ch in ('\0','\r','\n')),
              'epoch_recovery_credential_locator')
    for name in ('fixtureId','previousFixtureId'):
        if name in inputs:
            registry._id(inputs[name])


def _load(path):
    from . import readiness_fixture_registry as registry
    return registry._json(path)[0]


def _save(path, value):
    from . import readiness_windows
    readiness_windows._save(path,value)


def _group(root):
    return root/'.rag_index'/GROUP


def _program_intent(root, operation):
    from . import ssh_program_execution as owner
    directory = root/'.rag_index/ssh-program-execution'/operation
    # Stock saved programs may exceed the small fixture-descriptor bound.
    # Reuse the stock held schema reader without exposing the original body.
    with owner._holding() as held:
        value = owner._read(directory,'intent.json',held)
        held.finish()
        held.final_identity_pass()
        return value


def _older_host(root, spec, historical_operation, boot):
    from . import ssh_program_execution as owner
    directory = root/'.rag_index/ssh-program-execution'/historical_operation
    identity = {'operationId':historical_operation}
    terminal = owner.collect(root,spec.host,identity)
    _need(terminal['state']=='terminal' and terminal['exitCode']==0
          and terminal['capture']['eof']=={'stdout':True,'stderr':True},'epoch_recovery_historical_terminal_unproved')
    intent = _program_intent(root,historical_operation)
    native = _load(directory/'remote-admission.json')
    target = intent['request']['program']['targetContext']
    binding = native['binding']
    # The native preparation fingerprints the normalized program, whereas
    # the coordinator fingerprints its containing host+operation request.
    # The stock observe renderer verifies the native digest and schema.
    owner.remote.durable_command(historical_operation,intent['request']['program'],native,mode='observe')
    retained = _load(directory/'remote-terminal.json')
    remote_terminal = retained['terminal']
    program = owner.remote.validate(intent['request']['program'])
    wrapped = "import sys\nsys.argv="+repr(["-c",*program["args"]])+"\n"+owner.remote.command(program)[4]
    _need(terminal['requestSha256']==intent['requestSha256']
          and native['operationId']==intent['operationId']==retained['operationId']
              ==remote_terminal['operationId']==historical_operation
          and binding==retained['binding']==remote_terminal['binding']
          and terminal['remoteOwner']==retained['owner']==remote_terminal['owner']
          and remote_terminal['programSha256']==_sha(wrapped.encode())
          and terminal['exitCode']==remote_terminal['exitCode']==0
          and all(remote_terminal[name]['sha256']==terminal['streams'][name]['retainedSha256']
                  for name in ('stdout','stderr'))
          and remote_terminal['streamsClosed'] is True
          and intent['request']['host']==spec.host and target['kind']=='ssh'
          and target['bootId']==binding['boot']==boot and _digest(terminal['sourceSha256'])
          and type(target['uid']) is int and target['uid']>0 and binding['account']==str(target['uid'])
          and type(binding['machine']) is str and re.fullmatch('[a-f0-9]{32}',binding['machine']),
          'epoch_recovery_historical_host_unproved')
    return target,sha256(binding['machine'].encode()).hexdigest()


def _legacy(root, machine, historical_operation):
    from . import readiness_windows_registration as registration
    from . import windows_vm_image as image
    binding, _, pin = registration.original_binding(root,machine)
    spec = FreshWindowsVmSpec.parse(binding['spec'])
    previous = binding['context']['hostBootId']
    expected_image = binding['context']['image']
    image.validate_context_image(expected_image)
    boot = _load(root/'.runtime/windows-vm-credentials'/machine/'boot-result.private.json')
    released = _load(root/'.rag_index/windows-vm-deploy-releases'/(machine+'.released.json'))
    _need(boot['deploymentId']==machine and boot['state']=='booted-observed' and boot['qemuStatus']=='running'
          and released['deploymentId']==machine and released['state']=='released'
          and released['proof']=='ended-host-epoch' and released['reservationHostBootId']==previous,
          'epoch_recovery_legacy_running_or_release_unproved')
    target,host_machine = _older_host(root,spec,historical_operation,previous)
    return spec,{'spec':binding['spec'],'setup':binding['setup'],'image':expected_image,'previousBoot':previous,
                 'currentBoot':released['observedHostBootId'],'oldLocalIntentSha256':pin['sha256'],
                 'hostMachineTextSha256':host_machine,'uid':target['uid'],'principal':target['principal'],
                 'home':target['home'],'originalActors':{name:boot[name] for name in ('qemu','swtpm')}}


def _source(context,name):
    from pathlib import Path
    # Snapshot the tracked non-module leaf through the same native source session
    # as the stock sender before compiling a remote program from those bytes.
    path = Path(__file__).with_name(name)
    _need(context is not None and context.directory.resolve()==path.parent.resolve(),
          'epoch_recovery_held_source_required')
    expected = (sha256(path.read_bytes()).hexdigest() if context.expected_sources is None
                else context.expected_sources.get(str(path)))
    _need(_digest(expected),'epoch_recovery_reviewed_source_missing')
    raw = context.held.read(str(path),expected,max_bytes=1024*1024)
    context.guard()
    return raw.decode()


def _readonly(root, spec, operation, source, route):
    import subprocess
    from uuid import uuid4
    from . import readiness_windows as windows
    from . import ssh_transport as transport
    from . import windows_vm_deploy as deploy
    compile(source,'<owned Windows epoch observation>','exec')
    samples = windows._directory(_group(root)/'host-observations')
    directory = samples/(operation+'-'+uuid4().hex)
    directory.mkdir(mode=0o700)
    _save(directory/'request.json',{'operationId':operation,'deploymentId':spec.deployment_id,
          'sourceSha256':_sha(source.encode()),'readOnly':True})
    _save(directory/'source.private',source.encode())
    with deploy.direct.Guard(root,host=spec.host) as authority:
        command = ['python3','-I','-B','-c','exec('+repr(source)+')']
        argv = transport.build_ssh_argv(authority.config,spec.host,35,command=command)
        route.revalidate()
        authority.guard()
        result = transport.run_ssh(argv,input=b'',stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=35,cwd=root)
        out,err = result.stdout,result.stderr
        retained = max(len(out),len(err))<=65536
        if retained:
            _save(directory/'stdout.private',out)
            _save(directory/'stderr.private',err)
        _save(directory/'terminal.json',{'returnCode':result.returncode,'stdoutBytes':len(out),
              'stderrBytes':len(err),'stdoutSha256':_sha(out),'stderrSha256':_sha(err),
              'retentionComplete':retained})
        _need(result.returncode==0 and not result.stderr and 0<len(result.stdout)<=65536,
              'epoch_recovery_readonly_observation_unproved')
        route.revalidate()
        authority.guard()
        value = json.loads(result.stdout,object_pairs_hook=transport._reject_duplicate_keys)
        _need(type(value) is dict,'epoch_recovery_readonly_observation_unproved')
        return value


def _known_owners(root, spec, census):
    from . import readiness_resources as resources
    rows = census['vms']
    _need(census['inventoryComplete'] is True and type(rows) is list and len(rows)<=64,
          'epoch_recovery_current_census_unproved')
    if not rows:
        return [],[]
    from . import ssh_program_execution as owner
    from . import readiness_windows_registration as registration
    group = root/'.rag_index/readiness-resources'
    candidates = {}
    live = {(row['pid'],row['startTicks']) for row in rows}
    # A successfully closed, same-epoch original and a committed stock
    # running reservation are required, including pre-existing direct owners.
    if group.exists():
        resources.environments._require_private(group,directory=True)
        with __import__('os').scandir(group) as entries:
            for ordinal,entry in enumerate(entries):
                _need(ordinal < 256, 'epoch_recovery_registry_bound')
                if not _uuid(entry.name) or not entry.is_dir(follow_symlinks=False):
                    continue
                journal = resources.readiness.RecoveryJournal(group/entry.name)
                with resources.readiness.private.Directory(group/entry.name) as directory:
                    journal.directory = directory
                    running = journal.lookup('running')
                    if running is None or running.get('hostBootId')!=census['hostBootId']:
                        continue
                    actor = running['actor']
                    key = actor['pid'],actor['startTicks']
                    if key not in live:
                        continue
                    prepared = journal.lookup('prepared')
                    directory.guard()
                old,_,_ = registration.original_binding(root,prepared['machineUuid'])
                other = FreshWindowsVmSpec.parse(old['spec'])
                _need(other.host==spec.host and key not in candidates,'epoch_recovery_duplicate_or_foreign_owner')
                terminal = owner.collect(root,other.host,{'operationId':entry.name})
                saved = _native_result(root,other,entry.name,terminal)
                _need(saved is not None and saved['state']=='vm-running-observed'
                      and saved['currentHostBoot']==census['hostBootId']
                      and {field:saved['qemu'][field] for field in ('pid','startTicks')}==actor,
                      'epoch_recovery_known_original_incomplete')
                launch = _owner_storage_original(root,entry.name,other,saved)
                candidates[key] = {**saved,'host':other.host,'spec':other.as_dict(),'launch':launch}
    actual, storage = [], []
    for row in rows:
        key = row['pid'],row['startTicks']
        _need(key in candidates,'epoch_recovery_foreign_running_vm')
        saved = candidates[key]
        _need(row['commandSha256']==saved['qemu']['commandSha256'] and row['uid']==saved['launch']['uid']
              and saved['deploymentId']!=spec.deployment_id,'epoch_recovery_running_owner_changed')
        actor = {'pid':key[0],'startTicks':key[1]}
        capacity = _existing_capacity(root,FreshWindowsVmSpec.parse(saved['spec']),saved['operationId'],None)
        _need(capacity.running_binding(actor,census['hostBootId']),'epoch_recovery_running_reservation_unproved')
        actual.append(dict(actor,uid=row['uid'],commandSha256=row['commandSha256']))
        launch = saved['launch']
        storage.append(dict(actor,uid=row['uid'],commandSha256=row['commandSha256'],
                            storageId=saved['stockStorageClaim'],root=saved['spec']['root'],
                            rootIdentity=launch['rootIdentity'],mutable=launch['mutable'],
                            backingGeneration=launch['backingGeneration']))
    return sorted(actual,key=lambda row:row['pid']),storage


def _owner_storage_original(root,operation,spec,native):
    import ast
    from . import ssh_program_execution as owner
    request = _program_intent(root,operation)['request']['program']
    terminal = owner.collect(root,spec.host,{'operationId':operation})
    text = request['source']
    _need(terminal['state']=='terminal' and terminal['exitCode']==0
          and terminal['sourceSha256']==_sha(text.encode()),'epoch_recovery_running_original_source_unproved')
    first = ast.parse(text).body[0]
    _need(type(first) is ast.Assign and len(first.targets)==1 and type(first.targets[0]) is ast.Name
          and first.targets[0].id=='START_CFG','epoch_recovery_original_launch_config_unproved')
    cfg = ast.literal_eval(first.value)
    _need(cfg['operationId']==operation and cfg['spec']==spec.as_dict()
          and cfg['currentBoot']==native['currentHostBoot'] and cfg['originalBoot']==native['previousHostBoot']
          and cfg['uid']==request['targetContext']['uid']
          and _pin(cfg['rootIdentity'],5) and _pin(cfg['backingGeneration'],9)
          and set(cfg['mutable'])=={'disk.qcow2','uefi-vars.fd'}
          and all(_pin(pin,9) for pin in cfg['mutable'].values()),
          'epoch_recovery_running_original_storage_unproved')
    return {key:cfg[key] for key in ('uid','rootIdentity','mutable','backingGeneration')}


def _observe_idle(root, spec, operation, expected, credential, route, source_context, *, census=None):
    from . import readiness_resources as resources
    source = _render_observation(expected,source_context)
    observed = _readonly(root,spec,operation,source,route)
    if census is None:
        census = resources.observe(root,resources.ResourceTarget(operation,spec.host,spec.root),credential)
    fixture = observed['fixture']
    _need(observed['state']=='observed-owned-existing-disk' and observed['readOnly'] is True
          and observed['replayAllowed'] is False and observed['deploymentId']==spec.deployment_id
          and observed['uid']==expected['uid'] and observed['hostBootId']==expected['currentBoot']==census['hostBootId']
          and census['deploymentId']==operation and census['inventoryComplete'] is True,
          'epoch_recovery_current_epoch_unproved')
    actors,storage = _known_owners(root,spec,census)
    backing = observed['backing']
    original = {'spec':expected['spec'],'uid':expected['uid'],'provider':'raw-qemu-windows',
                'ownedRunningBeforeEndedEpoch':True,'intentionalStop':False,
                'intentSha256':fixture['intent']['sha256'],'hostMachineSha256':observed['hostMachineSha256'],
                'hostBootId':expected['previousBoot'],'rootIdentity':fixture['rootIdentity'],
                'mutable':fixture['lineage'],'backing':expected['image'],'tpmActor':fixture['actors']['swtpm']}
    current = {'originalIntentSha256':fixture['intent']['sha256'],'hostMachineSha256':observed['hostMachineSha256'],
               'uid':observed['uid'],'deploymentId':spec.deployment_id,'operationId':operation,'host':spec.host,
               'hostBootId':census['hostBootId'],'originalHostBootId':expected['previousBoot'],
               'state':'ended-host-writer-census','readOnly':True,'completeWriterVisibility':True,
               'completeEndpointVisibility':True,'originalActorsAbsent':True,'rootWriters':[],
               'priorRecoveryUnresolved':False,'intentionalStop':False,'rootIdentity':fixture['rootIdentity'],
               'mutable':fixture['mutable'],'backing':backing['image'],'backingVerified':backing['stockReadonlyInfo'],
               'virtualDiskSize':backing['sizeBytes'],'originalTpmActorSha256':sha256(_pack(original['tpmActor'])).hexdigest(),
               'tpm':fixture['tpm'],'vncPort':spec.vnc_port,'vncListenerAbsent':True,'endpoints':fixture['endpoints'],
               'executables':observed['executables'],'firmwareCode':observed['firmwareCode']}
    return observed,plan_ended_host_start(original,current,operation),actors,storage


def _existing_capacity(root, spec, operation, credential):
    import time
    from . import readiness_resources as resources
    target = resources.ResourceTarget(operation,spec.host,spec.root)
    return resources.ResourceAdmission(root,target,spec.deployment_id,operation,
        root/'.rag_index/readiness-resources'/operation,credential or '',time.monotonic()+150)


def _native_result(root, spec, operation, terminal):
    from . import readiness_fixture_registry as registry
    if terminal['state']!='terminal':
        return None
    directory = root/'.rag_index/ssh-program-execution'/operation
    stdout, pin = registry._body(directory/'stdout.private')
    retained = terminal['streams']['stdout']
    _need(_sha(stdout)==pin['sha256']==retained['retainedSha256']
          and len(stdout)==retained['bytes']==retained['receivedBytes'],'epoch_recovery_stdout_unproved')
    row = json.loads(stdout)
    _need(type(row) is dict and row['operationId']==operation and row['deploymentId']==spec.deployment_id
          and row['replayAllowed'] is False,'epoch_recovery_native_result_unproved')
    if terminal['exitCode']==0:
        _need(row['state']=='vm-running-observed' and row['guestReady'] is False
              and row['stockStorageClaim']=='windows-'+spec.deployment_id
              and row['stockStorageWriterPid']==row['qemu']['pid'],'epoch_recovery_native_host_result_unproved')
    return row


def _sha(raw):
    return sha256(raw).hexdigest()


def _worker_body(source_context):
    import inspect
    from . import windows_vm_resources as facts
    fixed = 'from pathlib import Path\nimport shutil,types\n'
    fixed += inspect.getsource(lifecycle._start_capacity)+'\n'
    fixed += inspect.getsource(lifecycle._storage_vm_coverage)+'\n'
    fixed += inspect.getsource(facts.measurement)+'\nresource_measurement=measurement\n'
    fixed += _storage_source()
    return fixed+_source(source_context,'windows_vm_epoch_recovery_worker.py.source')


def _render_worker(cfg, body):
    source = 'START_CFG='+repr(cfg)+'\n'+body
    compile(source,'<owned Windows epoch start>','exec')
    return source


def _storage_source():
    import inspect
    from scripts import native_fixture_storage as storage
    return ('import types\nSTORAGE=types.ModuleType("stock_storage_policy")\n'
            +'exec(compile('+repr(inspect.getsource(storage))+',"<stock-storage-policy>","exec"),STORAGE.__dict__)\n')


def _render_observation(expected,source_context):
    import ast
    native = _source(source_context,'windows_vm_epoch_recovery_worker.py.source')
    lines = native.splitlines(keepends=True)
    fixed = {'need','bounded_read','find_named_endpoints','prove_tpm_lock_absent'}
    functions = '\n'.join(''.join(lines[node.lineno-1:node.end_lineno]) for node in ast.parse(native).body
                          if isinstance(node,ast.FunctionDef) and node.name in fixed)
    return 'EXPECTED='+repr(expected)+'\n'+functions+'\n'+_storage_source()+_source(source_context,'windows_vm_epoch_recovery_observation.py.source')


def _start_config(spec, plan, expected, observed, admitted, actors, storage_owners):
    fixture = observed['fixture']
    backing = observed['backing']
    return {'spec':spec.as_dict(),'uid':expected['uid'],'operationId':plan.operation_id,
            'currentBoot':plan.current_boot,'originalBoot':plan.old_boot,
            'hostMachineSha256':observed['hostMachineSha256'],'homeIdentity':observed['homeIdentity'],
            'rootIdentity':fixture['rootIdentity'],'originalIntentGeneration':fixture['intent']['generation'],
            'originalIntentSha256':fixture['intent']['sha256'],'mutable':fixture['mutable'],'tpm':fixture['tpm'],
            'executables':observed['executables'],'firmware':observed['firmwareCode'],'capacity':admitted,
            'sourceProofSha256':plan.proof_sha256,'backingPath':backing['directory']+'/disk.qcow2',
            'backingGeneration':backing['members']['disk.qcow2'],
            'endpoints':{name:None if row is None else row['generation'] for name,row in fixture['endpoints'].items()},
            'qemuArgv':list(plan.topology.qemu_argv),'tpmArgv':list(plan.topology.tpm_argv),
            'validatedRunningActors':actors,'validatedStorageOwners':storage_owners}


def _transfer(operation, expected, source):
    return {'operationId':operation,'program':{'language':'python3','source':source,'args':[],
        'cwd':expected['home'],'targetContext':{'kind':'ssh','uid':expected['uid'],
        'principal':expected['principal'],'home':expected['home'],'bootId':expected['currentBoot']}}}


def _same_observation(before, after):
    _need(before==after,'epoch_recovery_fixed_preflight_changed')


def _start(root, spec, operation, expected, before, credential, route, directory, deadline, source_context):
    import os
    from . import readiness_resources as resources
    from . import ssh_program_execution as owner
    canonical = root/'.rag_index/ssh-program-execution'/operation
    _need(not os.path.lexists(canonical),'epoch_recovery_original_already_exists')
    # Warm the actual stock carrier/source session before final sampling.
    observed,plan,actors,storage_owners = _observe_idle(root,spec,operation,expected,credential,route,source_context)
    _same_observation(before,observed)
    body = _worker_body(source_context)
    preview = _transfer(operation,expected,_render_worker({},body))
    _need(owner.admit_start(root,spec.host,preview).get('ok') is True,'epoch_recovery_stock_carrier_refused')
    source_context.guard()
    directory.mkdir(mode=0o700)
    _save(directory/'intent.json',{'spec':spec.as_dict(),'operationId':operation,'expected':expected,
                                   'observation':observed,'proofSha256':plan.proof_sha256,'replayAllowed':False})
    try:
        capacity = resources.prepare_start(root,host=spec.host,machine_uuid=spec.deployment_id,fixture_root=spec.root,
            credential_file=credential,requested_memory_bytes=spec.memory_mib*1024**2,
            headroom_bytes=spec.as_dict()['headroomMiB']*1024**2,deadline=deadline,operation_id=operation)
        route.revalidate()
        _need(capacity.mark_submitting(),'epoch_recovery_original_resource_already_consumed')
        snapshot = capacity.submission_snapshot()
        _need(snapshot['hostBootId']==expected['currentBoot'],'epoch_recovery_resource_epoch_changed')
        final_actors = [{key:row[key] for key in ('pid','startTicks','uid','commandSha256')}
                        for row in snapshot['census']['vms']]
        _need(snapshot['census']['inventoryComplete'] is True and
              sorted(final_actors,key=lambda row:row['pid'])==actors,'epoch_recovery_current_owner_census_changed')
        cfg = _start_config(spec,plan,expected,observed,snapshot,actors,storage_owners)
        transfer = _transfer(operation,expected,_render_worker(cfg,body))
        _save(directory/'submission.json',{'operationId':operation,'cfg':cfg,
            'sourceSha256':_sha(transfer['program']['source'].encode()),'replayAllowed':False})
        route.revalidate()
        result = owner.start(root,spec.host,transfer,source_context=source_context,durable=True,
                             deadline=deadline,wait_for_owner=True)
    except (OSError,ValueError,KeyError,TypeError):
        # A consumed claim or incomplete durable submit is UNKNOWN; retain the
        # local fence and re-observe the original only.
        if os.path.lexists(canonical):
            result = owner.status(root,spec.host,{'operationId':operation})
        else:
            return _public(spec,operation,'unknown','original_submission_unproved')
    return _public(spec,operation,result['state'],result.get('reason'))


def _public(spec,operation,state,reason=None,**fields):
    row = {'state':state,'deploymentId':spec.deployment_id,'operationId':operation,
           'replayAllowed':False,**fields}
    if reason:
        row['reason'] = reason
    return row


def _close_no_launch(root, spec, operation, state, submitted, terminal, native, credential, route, source_context):
    from . import native_environment as environments
    from . import readiness_resources as resources
    _need(terminal['exitCode']==1 and terminal['sourceSha256']==submitted['sourceSha256']
          and terminal['streams']['stderr']['receivedBytes']==terminal['streams']['stderr']['bytes']==0
          and native=={'state':'capacity-refused-before-vm-start','operationId':operation,
                       'deploymentId':spec.deployment_id,'hostBootId':state['expected']['currentBoot'],
                       'sourceProofSha256':state['proofSha256'],'nativeMutationStarted':False,'replayAllowed':False},
          'epoch_recovery_original_no_launch_unproved')
    # The fixed preflight also requires no native owner leaf, no selected storage
    # claim, no new mutable/TPM generations and no live selected endpoints.
    observed,_,_,_ = _observe_idle(root,spec,operation,state['expected'],credential,route,source_context)
    _same_observation(state['observation'],observed)
    authorization = {'hostBootId':observed['hostBootId'],'operationId':operation,
        'submissionSha256':submitted['sourceSha256'],'observationSha256':_sha(_pack(observed)),
        'terminalSha256':_sha(_pack(terminal))}
    capacity = _existing_capacity(root,spec,operation,credential)
    with capacity._existing_journal() as journal:
        prepared = capacity._prepared(journal)
        consumed = journal.lookup('submitting')
        expected = submitted['cfg']['capacity']
        _need(consumed is not None and consumed['state']=='UNKNOWN' and consumed['attempt']==1
              and consumed['recoveryId'] is None and consumed['dispatchDigest'] is None
              and consumed['operationId']==operation and prepared['hostBootId']==expected['hostBootId']
              and journal.lookup('running') is None and journal.lookup('unsubmitted:1') is None
              and all(consumed[key]==expected[key] for key in ('hostBootId','census','inventorySha256','pending','resourceAliases'))
              and all(prepared[key]==expected[key] for key in ('requestedMemoryBytes','headroomBytes')),
              'epoch_recovery_original_resource_claim_changed')
        identity = prepared['reservation']['identity']
        released = journal.lookup('released')
        prior = journal.lookup('epoch-no-launch-release-authorized')
        result = _public(spec,operation,'prestart-capacity-released',nativeActionAllowed=False)
        _need(prior in (None,authorization),'epoch_recovery_original_release_proof_changed')
        if released is not None:
            _need(prior==authorization and released==result,'epoch_recovery_original_release_changed')
            return result
        present = False
        with environments._LockedState(root) as inventory:
            rows = [row for row in inventory.state['reservations'] if row['id']==identity['reservationId']]
            if rows:
                _need(len(rows)==1 and environments._identity(rows[0])==identity
                      and rows[0]['allocationState']=='pending' and rows[0].get('activeJob') in ('unknown','absent')
                      and (rows[0].get('activeJob')!='absent' or prior==authorization)
                      and rows[0]['requestedMemoryBytes']==expected['requestedMemoryBytes'],
                      'epoch_recovery_original_pending_capacity_changed')
                journal.record('epoch-no-launch-release-authorized',authorization)
                rows[0].update(activeJob='absent',activeJobEvidence=resources._receipt(identity,'complete'),
                               observationMaximumAgeMs=60_000)
                inventory.save()
                present = True
            else:
                _need(prior==authorization,'epoch_recovery_release_unproved')
        if present:
            stock = environments.release_environment(root,identity)
            _need(stock['state']=='released' and stock['identity']==identity,'epoch_recovery_stock_release_unproved')
        journal.record('released',result)
        return result


def _collect(root, spec, operation, directory, credential, terminal):
    import os
    if terminal['state']!='terminal':
        return _public(spec,operation,terminal['state'],terminal.get('reason'))
    if terminal['exitCode']!=0:
        return _public(spec,operation,'terminal-failed',programExit=terminal['exitCode'])
    state = _load(directory/'intent.json')
    submission = _load(directory/'submission.json')
    native = _native_result(root,spec,operation,terminal)
    _need(native['currentHostBoot']==state['expected']['currentBoot']
          and native['previousHostBoot']==state['expected']['previousBoot']
          and terminal['sourceSha256']==submission['sourceSha256'],'epoch_recovery_current_native_result_changed')
    running = dict(native,host=spec.host,spec=spec.as_dict(),uid=state['expected']['uid'])
    actor = {key:native['qemu'][key] for key in ('pid','startTicks')}
    capacity = _existing_capacity(root,spec,operation,credential)
    if not capacity.running_binding(actor,native['currentHostBoot']):
        result = capacity.mark_running(actor)
        _need(result.get('state') in ('reserved','running') or capacity.running_binding(actor,native['currentHostBoot']),
              'epoch_recovery_running_claim_unproved')
    if os.path.lexists(directory/'running.json'):
        _need(_load(directory/'running.json')==running,'epoch_recovery_running_record_changed')
    else:
        try:
            _save(directory/'running.json',running)
        except FileExistsError:
            _need(_load(directory/'running.json')==running,'epoch_recovery_running_record_changed')
    return _public(spec,operation,'vm-running-observed',guestReady=False,hostBoot=native['currentHostBoot'])


def _earlier_attempts(root, spec, operation, current_boot):
    import os
    with os.scandir(_group(root)) as entries:
        for ordinal,entry in enumerate(entries):
            _need(ordinal<256,'epoch_recovery_registry_bound')
            if entry.name==operation or not _uuid(entry.name) or not entry.is_dir(follow_symlinks=False):
                continue
            previous = _group(root)/entry.name
            if not os.path.lexists(previous/'intent.json'):
                # Completion of a create-only directory publication is not yet
                # known. Keep a conservative hold during an incomplete write.
                _need(False,'epoch_recovery_prior_intent_publication_incomplete')
            state = _load(previous/'intent.json')
            if state['spec']['deploymentId']!=spec.deployment_id or state['expected']['currentBoot']!=current_boot:
                continue
            capacity = _existing_capacity(root,spec,entry.name,None)
            with capacity._existing_journal() as journal:
                closing = journal.lookup('released')
                _need(type(closing) is dict and closing.get('state')=='prestart-capacity-released'
                      and closing.get('operationId')==entry.name,
                      'epoch_recovery_original_attempt_unresolved')


def validate_running_result(row,spec,current_boot):
    fields = {'state','deploymentId','operationId','previousHostBoot','currentHostBoot','qemu','swtpm',
              'stockStorageClaim','stockStorageWriterPid','guestReady','replayAllowed'}
    _need(type(row) is dict and set(row)==fields and row['state']=='vm-running-observed'
          and row['deploymentId']==spec.deployment_id and _uuid(row['operationId'])
          and _uuid(row['previousHostBoot']) and _uuid(current_boot)
          and row['previousHostBoot']!=current_boot==row['currentHostBoot']
          and row['stockStorageClaim']=='windows-'+spec.deployment_id
          and row['guestReady'] is False and row['replayAllowed'] is False,'epoch_recovery_running_schema')
    for actor in (row['qemu'],row['swtpm']):
        _need(type(actor) is dict and set(actor)=={'pid','startTicks','commandSha256'}
              and all(type(actor[key]) is int and actor[key]>0 for key in ('pid','startTicks'))
              and _digest(actor['commandSha256']),'epoch_recovery_running_actor_schema')
    _need(type(row['stockStorageWriterPid']) is int and row['stockStorageWriterPid']==row['qemu']['pid']
          and row['qemu']['pid']!=row['swtpm']['pid'],'epoch_recovery_running_storage_schema')
    return row


def _registered_host_result(root,spec,operation):
    from . import ssh_program_execution as owner
    terminal = owner.collect(root,spec.host,{'operationId':operation})
    _need(terminal['state']=='terminal' and terminal['exitCode']==0,'epoch_recovery_original_host_not_closed')
    native = _native_result(root,spec,operation,terminal)
    validate_running_result(native,spec,native['currentHostBoot'])
    _need(_existing_capacity(root,spec,operation,None).running_binding(
          {key:native['qemu'][key] for key in ('pid','startTicks')},native['currentHostBoot']),
          'epoch_recovery_running_claim_unproved')
    return native


def _setup_correlations(value):
    _need(type(value)is dict and set(value)=={'secureCorrelationId','qualificationCorrelationId'}
          and all(type(item)is str and re.fullmatch('[a-f0-9]{32}',item) for item in value.values())
          and len(set(value.values()))==2,'epoch_recovery_secured_setup_reference_invalid')
    return value


def _stock_setup_record(root,spec,legacy,correlation,modes):
    import ast
    from . import readiness_fixture_registry as registry
    from . import windows_vm_deploy_remote as producer
    directory=root/'.runtime/windows-vm-deploy'/correlation
    raw,caller=registry._body(directory/'caller.py')
    request,request_pin=registry._json(directory/'request.json')
    closing,closing_pin=registry._json(directory/'closing.json')
    output,output_pin=registry._json(directory/'native-result.json')
    _need(set(request)=={'spec','mode','correlationId','callerSha256'} and request['spec']==legacy['spec']
          and request['mode'] in modes and request['correlationId']==correlation
          and request['callerSha256']==caller['sha256']
          and closing=={'sourceClosing':True,'correlationId':correlation},
          'epoch_recovery_secured_setup_stock_sources_unproved')
    expected={'SPEC':legacy['spec'],'SETUP':legacy['setup'],'CONTEXT':legacy['context'],'MODE':request['mode']}
    fields={}
    for node in ast.parse(raw).body:
        if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
            name=node.targets[0].id
            if name in (*expected,'OPERATION_ID'):
                _need(name not in fields,'epoch_recovery_stock_setup_duplicate_binding')
                fields[name]=ast.literal_eval(node.value)
    _need(set(fields)==set(expected)|{'OPERATION_ID'} and _uuid(fields['OPERATION_ID'])
          and all(fields[name]==literal for name,literal in expected.items()),
          'epoch_recovery_old_stock_setup_caller_changed')
    capture=output['capture']
    _need(set(output)=={'capture','correlationId','result','state'} and output['state']=='observed'
          and type(output['correlationId'])is str and re.fullmatch('[a-f0-9]{32}',output['correlationId'])
          and type(capture['returnCode'])is int and capture['returnCode']==0 and capture['complete'] is True
          and capture['eof']=={'stdout':True,'tty':True},'epoch_recovery_old_stock_setup_capture_unproved')
    native=producer.validate_result(spec,request['mode'],output['result'])
    _need(native['operationId']==fields['OPERATION_ID'] and native['deploymentId']==spec.deployment_id,
          'epoch_recovery_old_stock_setup_original_changed')
    return native,{'caller':caller,'request':request_pin,'closing':closing_pin,'native':output_pin}


def _previous_account(root,spec,previous):
    from . import readiness_windows_registration as registration
    if type(previous)is str:
        sid,legacy,pin=_legacy_alias(root,spec,previous)
        return sid,legacy,{'legacyIntent':pin}
    corrs=_setup_correlations(previous)
    legacy,_,intent_pin=registration.original_binding(root,spec.deployment_id)
    secured,secure_pins=_stock_setup_record(root,spec,legacy,corrs['secureCorrelationId'],{'secure','secure-status'})
    qualified,qualify_pins=_stock_setup_record(root,spec,legacy,corrs['qualificationCorrelationId'],{'qualify-status'})
    _need(secured['state']=='secured-observed' and secured['setupSecured'] is True
          and qualified['state']=='setup-observed' and qualified['setupReady'] is True
          and secured['operationId']!=qualified['operationId']
          and secure_pins['closing']['generation'][7]<qualify_pins['native']['generation'][7],
          'epoch_recovery_old_post_secure_qualification_unproved')
    user=qualified['result']['user']
    _need(type(user['name'])is str and user['name'].casefold()==legacy['setup']['user'].casefold()
          and user['enabled'] is True and user['isAdministrator'] is False and user['isUsersMember'] is True
          and type(user['sid'])is str and re.fullmatch(r'S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+',user['sid']),
          'epoch_recovery_old_stock_ordinary_principal_unproved')
    return user['sid'],legacy,{'legacyIntent':intent_pin,'secure':secure_pins,'qualification':qualify_pins}


def _legacy_alias(root, spec, alias):
    from . import readiness_fixture_registry as registry
    from . import readiness_windows_registration as registration
    previous = _load(root/'.rag_index/readiness-fixtures'/(registry._id(alias)+'.json'))
    legacy, path, pin = registration.original_binding(root,spec.deployment_id)
    _need(previous.get('provider')=='raw-qemu-windows' and previous.get('schemaVersion')==1
          and previous.get('fixtureId')==alias and previous.get('binding')==legacy
          and previous.get('originalIntent')==path and previous.get('originalIntentPin')==pin,
          'epoch_recovery_previous_registration_unproved')
    return previous['expectedSid'],legacy,pin


def _current_binding(legacy,native):
    _need(legacy['context']['hostBootId']==native['previousHostBoot'],'epoch_recovery_registration_epoch_unproved')
    return {**legacy,'context':{**legacy['context'],'hostBootId':native['currentHostBoot'],'epochRecovery':native}}


_EXECUTING_SOURCE = sys._getframe().f_code


def _recovered_observation_sources():
    from pathlib import Path
    from . import readiness_fixture_registry as registry
    from . import readiness_windows as windows
    path=Path(__file__).absolute()
    raw,pin=registry._body(path,private_file=False)
    _need(_EXECUTING_SOURCE==compile(raw,str(path),'exec',dont_inherit=True,optimize=sys.flags.optimize),
          'epoch_recovery_observation_source_changed')
    return {**windows._source_pins(),str(path):pin}


def _guest_facts(value, native, observation, sid, binding):
    from . import readiness_windows_guest as guest
    actor = value['actor']
    _need(value['state']=='observed' and value['hostBoot']==native['currentHostBoot']
          and value['provider']=='raw-qemu-windows' and value['machine']==native['deploymentId']
          and value['operationId']==observation and value['guest']=='running' and value['guestAgent'] is True
          and {key:actor[key] for key in ('pid','startTicks','commandSha256')}==native['qemu'],
          'epoch_recovery_live_guest_unproved')
    facts = guest.validate_session(value['sessionFacts'],sid,binding['setup']['user'],native['deploymentId'])
    _need(facts['ordinary_session'] in ('signed_out','locked','ready') and facts['competingSessions'] is False,
          'epoch_recovery_current_guest_session_unproved')
    return facts


def _guest_observe(root,spec,operation,observation,previous_account,deadline):
    from . import readiness_windows as windows
    sid, legacy, original_pins = _previous_account(root,spec,previous_account)
    native = _registered_host_result(root,spec,operation)
    binding = _current_binding(legacy,native)
    backend = windows.WindowsBackend(root,binding,sid)
    value,_ = backend._run_once('observe',observation,deadline)
    facts = _guest_facts(value,native,observation,sid,binding)
    evidence = {'schemaVersion':1,'scope':{'operationId':operation,'observationId':observation,'deploymentId':spec.deployment_id},
                'previousAccountPins':original_pins,'previousAccount':previous_account,'binding':binding,
                'hostNativeResult':native,'expectedSid':sid,'currentFacts':facts,'stockObservation':value,
                'sources':_recovered_observation_sources()}
    observations = _group(root)/'observations'
    windows._directory(observations)
    _save(observations/(observation+'.json'),evidence)
    return facts


def _guest_record(root,spec,operation,observation):
    from . import readiness_fixture_registry as registry
    from . import readiness_windows as windows
    path = _group(root)/'observations'/(observation+'.json')
    value,pin = registry._json(path)
    sid,legacy,old_pins = _previous_account(root,spec,value['previousAccount'])
    current = _registered_host_result(root,spec,operation)
    facts = _guest_facts(value['stockObservation'],current,observation,sid,value['binding'])
    _need(value['schemaVersion']==1 and value['scope']=={'operationId':operation,'observationId':observation,
          'deploymentId':spec.deployment_id} and value['sources']==_recovered_observation_sources()
          and value['hostNativeResult']==current and value['binding']==_current_binding(legacy,current)
          and old_pins==value['previousAccountPins'] and sid==value['expectedSid'] and facts==value['currentFacts']
          and facts['competingSessions'] is False,'epoch_recovery_guest_observation_changed')
    return value,pin


def _qualification_scope(spec,operation,observation,reference):
    return {'deploymentId':spec.deployment_id,'operationId':operation,'observationId':observation,
            'qualificationId':reference}


def _qualification_directory(root,reference,*,create=False):
    from . import readiness_windows as windows
    path=_group(root)/'qualifications'/reference
    if create:
        windows._directory(path.parent)
        path.mkdir(mode=0o700)
    return path


def _qualification_status(root,spec,operation,observation,reference):
    import os
    _,pin=_guest_record(root,spec,operation,observation)
    directory=_qualification_directory(root,reference)
    if not os.path.lexists(directory):
        return _public(spec,operation,'not-started',qualificationId=reference)
    scope=_qualification_scope(spec,operation,observation,reference)
    if os.path.lexists(directory/'qualified.json'):
        capabilities,_,_,_=_qualified_alias(root,spec,operation,observation,[reference],pin)
        return _public(spec,operation,'current-qualification-observed',qualificationId=reference,
                       capability=next(iter(capabilities)))
    if os.path.lexists(directory/'capture.json'):
        _,_,_,native=_retained_capture(root,spec,operation,observation,reference)
        return _public(spec,operation,'profile-frames-retained',qualificationId=reference,
                       frameCount=native['result']['login']['frames'])
    for leaf in ('capture-intent.json','wake-intent.json'):
        if os.path.lexists(directory/leaf):
            row=_load(directory/leaf)
            _need(row['scope']==scope and row['observationPin']==pin and row['replayAllowed'] is False,
                  'epoch_recovery_qualification_original_scope_changed')
            return _public(spec,operation,'unknown','original_qualification_outcome_unproved',qualificationId=reference)
    return _public(spec,operation,'unknown','original_qualification_publication_unproved',qualificationId=reference)


def _new_login_capture(root,spec,operation,observation,reference,deadline):
    from . import readiness_windows as windows
    from . import readiness_windows_login as login
    from . import readiness_windows_registration as registration
    value,pin=_guest_record(root,spec,operation,observation)
    binding=value['binding'];sid=value['expectedSid']
    backend=windows.WindowsBackend(root,binding,sid)
    fresh,_=backend._run_once('observe',reference,deadline)
    current=_guest_facts(fresh,value['hostNativeResult'],reference,sid,binding)
    _need(current==value['currentFacts'] and current['ordinary_session'] in ('signed_out','locked'),
          'epoch_recovery_login_capture_session_changed')
    scope=_qualification_scope(spec,operation,observation,reference)
    directory=_qualification_directory(root,reference,create=True)
    _save(directory/'capture-intent.json',{'scope':scope,'observationPin':pin,'currentFacts':current,
                                           'noCredentialInput':True,'replayAllowed':False})
    reviewed=registration.login_enrollment_packet(root,binding,'login-field-capture',reference,expected_sid=sid,
                                                  expected=login.expected_from_facts(fresh))
    same=_guest_facts(reviewed,value['hostNativeResult'],reference,sid,binding)
    result=reviewed['login']
    _need(same==current and result['state']=='field-capture-observed' and result['operationId']==reference
          and result['replayAllowed'] is False and type(result['frames']) is int and 1<=result['frames']<=32,
          'epoch_recovery_original_login_capture_unproved')
    _save(directory/'capture.json',{'scope':scope,'observationPin':pin,'result':reviewed})
    return _public(spec,operation,'profile-frames-retained',qualificationId=reference,frameCount=result['frames'])


def _retained_capture(root,spec,operation,observation,reference):
    value,pin=_guest_record(root,spec,operation,observation)
    directory=_qualification_directory(root,reference)
    scope=_qualification_scope(spec,operation,observation,reference)
    intent=_load(directory/'capture-intent.json')
    native=_load(directory/'capture.json')
    _need(intent['scope']==native['scope']==scope and intent['observationPin']==native['observationPin']==pin
          and intent['noCredentialInput'] is True and intent['replayAllowed'] is False
          and native['result']['login']['state']=='field-capture-observed','epoch_recovery_profile_capture_changed')
    return value,pin,directory,native


def _saved_login_frame(root,spec,operation,observation,reference,index):
    import base64
    import zlib
    from uuid import uuid4
    from . import readiness_windows_login as login
    from . import readiness_windows_registration as registration
    value,pin,directory,native=_retained_capture(root,spec,operation,observation,reference)
    _need(index<native['result']['login']['frames'],'epoch_recovery_profile_frame_outside_capture')
    identifier=str(uuid4())
    response=registration.login_enrollment_packet(root,value['binding'],'login-original-screens',identifier,
            expected_sid=value['expectedSid'],original=reference,frame=index)
    observed=response['login']
    _need(response['state']=='observed' and response['operationId']==identifier
          and response['actor']==native['result']['actor'] and response['hostBoot']==native['result']['hostBoot']
          and observed['state']=='original-precredential-screens' and observed['originalOperationId']==reference
          and observed['originalCredentialIntentAbsent'] is True and len(observed['frames'])==1,
          'epoch_recovery_original_profile_frame_unproved')
    frame=observed['frames'][0]
    _need(type(frame) is dict and set(frame)=={'name','screenZlib'}
          and re.fullmatch('login-'+reference+r'-[a-f0-9]{16}\.ppm',frame['name']),
          'epoch_recovery_original_profile_frame_identity')
    raw=base64.b64decode(frame['screenZlib'],validate=True)
    decoder=zlib.decompressobj()
    pixels=decoder.decompress(raw,16*1024**2+1)
    _need(len(pixels)<=16*1024**2 and decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail,
          'epoch_recovery_profile_frame_bound')
    login.ppm(pixels)
    file=directory/('frame-'+str(index)+'.ppm')
    _save(file,pixels)
    _save(directory/('frame-'+str(index)+'.json'),{'scope':native['scope'],'observationPin':pin,
          'sha256':_sha(pixels),'bytes':len(pixels),'originalNativeName':frame['name'],'observationId':identifier})
    return _public(spec,operation,'profile-frame-observed',qualificationId=reference,frame=index,privateFrame=str(file))


def _review_login_profile(root,spec,operation,observation,reference,lockscreen,password,source_context):
    from . import readiness_windows_registration as registration
    value,pin,directory,native=_retained_capture(root,spec,operation,observation,reference)
    raw=[]
    for index in (lockscreen,password):
        receipt=_load(directory/('frame-'+str(index)+'.json'))
        _need(receipt['scope']==native['scope'] and receipt['observationPin']==pin
              and type(receipt['bytes']) is int and 0<receipt['bytes']<=16*1024**2,
              'epoch_recovery_reviewed_profile_frame_changed')
        file=directory/('frame-'+str(index)+'.ppm')
        pixels=source_context.held.read(str(file),receipt['sha256'],max_bytes=16*1024**2)
        _need(len(pixels)==receipt['bytes'],'epoch_recovery_reviewed_profile_frame_changed')
        raw.append(pixels)
    source_context.guard()
    _need(raw[0]!=raw[1],'epoch_recovery_reviewed_profile_frames_identical')
    state=value['currentFacts']['ordinary_session']
    _save(directory/'qualified.json',{'scope':native['scope'],'observationPin':pin,'kind':'login',
          'profiles':{state:registration.reviewed_profile(*raw)},'credentialFile':None})
    return _public(spec,operation,'current-login-profile-reviewed',qualificationId=reference,ordinarySession=state)


def _qualify_display_wake(root,spec,operation,observation,reference,deadline):
    from uuid import uuid5
    from . import readiness
    from . import readiness_windows as windows
    value,pin=_guest_record(root,spec,operation,observation)
    native=value['hostNativeResult'];sid=value['expectedSid'];binding=value['binding']
    backend=windows.WindowsBackend(root,binding,sid)
    requirements=readiness.Requirements(frozenset({'interactive_desktop'}))
    before=backend.observe(requirements,deadline)
    fresh=backend.last_facts
    before_guest=_guest_facts(fresh,native,fresh['operationId'],sid,binding)
    _need(before.display=='sleeping' and before_guest==value['currentFacts'],'epoch_recovery_wake_context_changed')
    directory=_qualification_directory(root,reference,create=True)
    scope=_qualification_scope(spec,operation,observation,reference)
    recovery_id=_sha(_pack(scope))
    original=str(uuid5(UUID(spec.deployment_id),recovery_id))
    _save(directory/'wake-intent.json',{'scope':scope,'observationPin':pin,'recoveryId':recovery_id,
            'originalOperationId':original,'before':fresh,'replayAllowed':False})
    reply,_=backend._run_once('wake_display',original,deadline,expected=fresh,recovery_id=recovery_id)
    _need(reply['state']=='submitted' and reply['operationId']==original and reply['wakeInputSubmitted'] is True
          and reply['hostBoot']==native['currentHostBoot'] and reply['actor']==fresh['actor'],
          'epoch_recovery_wake_original_unproved')
    _save(directory/'wake-original.json',reply)
    after=backend.observe(requirements,deadline)
    _need(after.display=='ready' and (after.boot,after.account,after.session)==(before.boot,before.account,before.session),
          'epoch_recovery_wake_readback_unproved')
    _save(directory/'qualified.json',{'scope':scope,'observationPin':pin,'kind':'wake_display',
            'profiles':None,'credentialFile':None,'originalOperationId':original})
    return _public(spec,operation,'current-display-wake-observed',qualificationId=reference)


def _reboot_observation(root,spec,operation,observation,reference,credential,deadline):
    from . import readiness_fixture_registry as registry
    from . import readiness_windows as windows
    value,pin=_guest_record(root,spec,operation,observation)
    registry._under(credential,root/'.runtime')
    backend=windows.WindowsBackend(root,value['binding'],value['expectedSid'],
        capabilities=frozenset({'reboot'}),credential_file=credential,credential_metadata_only=True)
    from . import readiness
    requirements=readiness.Requirements(frozenset({'ordinary_session','interactive_desktop'}))
    snapshot=backend.observe(requirements,deadline)
    try:
        _need(snapshot.ordinary_session=='ready' and snapshot.display=='ready'
              and snapshot.idle_visibility==readiness.IDLE_VISIBILITY and not snapshot.idle_blockers,
              'epoch_recovery_current_idle_unproved')
        proof=backend.reservation_proof
        _need(proof is not None,'epoch_recovery_current_reservation_unproved')
        proof.guard()
        scope=_qualification_scope(spec,operation,observation,reference)
        directory=_qualification_directory(root,reference,create=True)
        _save(directory/'qualified.json',{'scope':scope,'observationPin':pin,'kind':'reboot',
              'profiles':None,'credentialFile':str(credential),'credentialGeneration':list(backend.credential_pin),
              'reservation':proof.as_dict(),'idleVisibility':sorted(snapshot.idle_visibility)})
    finally:
        if backend.reservation_proof is not None:
            backend.reservation_proof.close()
    return _public(spec,operation,'current-reboot-prerequisites-observed',qualificationId=reference)


def _qualified_alias(root,spec,operation,observation,references,observation_pin):
    from . import readiness_windows as windows
    from . import readiness_fixture_registry as registry
    from . import readiness_windows_login as login
    capabilities=set()
    profiles=credential=None
    proofs=[]
    for item in references:
        path=_qualification_directory(root,item)/'qualified.json'
        record,pin=registry._json(path)
        _need(record['scope']==_qualification_scope(spec,operation,observation,item)
              and record['observationPin']==observation_pin and record['kind'] in ('login','reboot','wake_display')
              and record['kind'] not in capabilities,'epoch_recovery_alias_qualification_changed')
        if record['kind']=='login':
            profiles={state:login.validate_profile(profile) for state,profile in record['profiles'].items()}
            _need(set(profiles) in ({'locked'},{'signed_out'}),'epoch_recovery_alias_profile_scope')
        elif record['kind']=='reboot':
            credential=registry._under(record['credentialFile'],root/'.runtime')
            _need(list(windows.managed_admission.credential_metadata(str(credential)))==record['credentialGeneration'],
                  'epoch_recovery_alias_credential_changed')
        capabilities.add(record['kind'])
        proofs.append({'qualificationId':item,'pin':pin})
    return frozenset(capabilities),profiles,None if credential is None else str(credential),proofs


def _register(root,spec,operation,observation,alias,qualification_ids=()):
    from . import readiness_windows as windows
    from . import readiness_fixture_registry as registry
    _,observation_pin = _guest_record(root,spec,operation,observation)
    _,_,_,proofs=_qualified_alias(root,spec,operation,observation,qualification_ids,observation_pin)
    directory = windows._directory(root/'.rag_index/readiness-fixtures')
    record = {'schemaVersion':3,'provider':'raw-qemu-windows','fixtureId':alias,
              'deploymentId':spec.deployment_id,'operationId':operation,'observationId':observation,
              'observationPin':observation_pin,'qualifications':proofs}
    _save(directory/(alias+'.json'),record)
    try:
        registry.registered_fixture(root,alias)
    except (OSError,ValueError,KeyError,TypeError):
        # An immutable registration may already have been published. Keep it
        # quarantined by its own validation and never replace that alias.
        return _public(spec,operation,'registration-unproved',fixtureId=alias)
    return _public(spec,operation,'observation-registered',fixtureId=alias)


def load_registration(root,fixture_id,descriptor,descriptor_pin):
    from pathlib import Path
    from . import readiness_windows as windows
    from . import readiness_fixture_registry as registry
    from . import readiness_windows_registration as registration
    root = Path(root).resolve(strict=True)
    fields = {'schemaVersion','provider','fixtureId','deploymentId','operationId','observationId','observationPin','qualifications'}
    _need(type(descriptor) is dict and set(descriptor)==fields and type(descriptor['schemaVersion']) is int
          and descriptor['schemaVersion']==3 and descriptor['provider']=='raw-qemu-windows'
          and descriptor['fixtureId']==registry._id(fixture_id)
          and all(_uuid(descriptor[key]) for key in ('deploymentId','operationId','observationId')),
          'epoch_recovery_registration_schema')
    binding,_,_ = registration.original_binding(root,descriptor['deploymentId'])
    spec = FreshWindowsVmSpec.parse(binding['spec'])
    def guard():
        saved,pin = registry._json(root/'.rag_index/readiness-fixtures'/(fixture_id+'.json'))
        value,observation_pin = _guest_record(root,spec,descriptor['operationId'],descriptor['observationId'])
        _need(saved==descriptor and pin==descriptor_pin and observation_pin==descriptor['observationPin'],
              'epoch_recovery_registered_observation_changed')
        return value
    value=guard()
    proofs=descriptor['qualifications']
    _need(type(proofs)is list and len(proofs)<=3 and all(type(proof)is dict and set(proof)=={'qualificationId','pin'}
          and _uuid(proof['qualificationId']) for proof in proofs),'epoch_recovery_qualification_schema')
    identifiers=[item['qualificationId'] for item in proofs]
    capabilities,profiles,credential,confirmed=_qualified_alias(root,spec,descriptor['operationId'],
        descriptor['observationId'],identifiers,descriptor['observationPin'])
    _need(confirmed==proofs,'epoch_recovery_qualification_pin_changed')
    def qualified_guard():
        guard()
        _need(_qualified_alias(root,spec,descriptor['operationId'],descriptor['observationId'],identifiers,
              descriptor['observationPin'])[3]==proofs,'epoch_recovery_qualification_pin_changed')
    backend = windows.WindowsBackend(root,value['binding'],value['expectedSid'],guard=qualified_guard,
        capabilities=capabilities,login_profiles=profiles,credential_file=credential,credential_metadata_only=True,
        login_credential=str(root/'.runtime/windows-vm-credentials'/spec.deployment_id/'user.secret') if profiles else None)
    digest = _sha(_pack([backend.target,backend.machine,descriptor['operationId']]))
    return windows.RegisteredWindowsFixture(backend.target,backend.machine,
        windows.WindowsAdapter('raw-qemu-windows',backend.target,backend.machine,backend),
        root/'.rag_index/readiness-targets'/digest)


def workflow(root, phase, inputs, *, source_context=None):
    import os
    from pathlib import Path
    import time
    from . import readiness
    from . import readiness_windows_registration as registration
    from . import readiness_windows as windows
    from . import ssh_program_execution as owner
    from . import ssh_transport as transport

    validate_request(phase,inputs)
    root = Path(root).resolve(strict=True)
    operation = inputs['operationId']
    original,_,_ = registration.original_binding(root,inputs['deploymentId'])
    spec = FreshWindowsVmSpec.parse(original['spec'])
    directory = _group(root)/operation
    identity = {'operationId':operation}
    credential = inputs.get('credentialFile')
    if phase=='status' and 'qualificationId' in inputs:
        return _qualification_status(root,spec,operation,inputs['observationId'],inputs['qualificationId'])
    if phase in {'status','collect'}:
        if not os.path.lexists(directory/'intent.json'):
            _registered_host_result(root,spec,operation)
        else:
            saved = _load(directory/'intent.json')
            _need(saved['operationId']==operation and saved['spec']==spec.as_dict(),
                  'epoch_recovery_original_identity_changed')
    if phase == 'status':
        result = owner.status(root,spec.host,identity)
        return _public(spec,operation,result['state'],result.get('reason'),programExit=result.get('exitCode'))
    if phase == 'collect':
        result = owner.collect(root,spec.host,identity)
        if result['state']=='terminal' and result['exitCode']==0:
            _registered_host_result(root,spec,operation)
            return _public(spec,operation,'vm-running-observed',guestReady=False)
        return _public(spec,operation,result['state'],result.get('reason'),programExit=result.get('exitCode'))
    if phase == 'register':
        return _register(root,spec,operation,inputs['observationId'],inputs['fixtureId'],inputs.get('qualificationIds',[]))
    _need(source_context is not None and source_context.directory.resolve()==Path(__file__).parent.resolve(),
          'epoch_recovery_held_source_required')
    source_context.guard()
    deadline = time.monotonic()+175
    if phase in {'capture-login','login-frame','review-login','check-reboot','qualify-wake'}:
        observation,reference=inputs['observationId'],inputs['qualificationId']
        if phase in {'capture-login','qualify-wake','check-reboot'} and os.path.lexists(
                _qualification_directory(root,reference)):
            return _qualification_status(root,spec,operation,observation,reference)
        if phase=='capture-login':
            return _new_login_capture(root,spec,operation,observation,reference,deadline)
        if phase=='login-frame':
            return _saved_login_frame(root,spec,operation,observation,reference,inputs['frame'])
        if phase=='review-login':
            return _review_login_profile(root,spec,operation,observation,reference,
                                         inputs['lockscreenFrame'],inputs['passwordFrame'],source_context)
        if phase=='qualify-wake':
            return _qualify_display_wake(root,spec,operation,observation,reference,deadline)
        return _reboot_observation(root,spec,operation,observation,reference,credential,deadline)
    if phase == 'observe':
        previous=inputs.get('previousFixtureId',inputs.get('previousSecuredSetup'))
        facts = _guest_observe(root,spec,operation,inputs['observationId'],previous,deadline)
        return _public(spec,operation,'current-guest-session-observed',facts=facts,observationId=inputs['observationId'])
    if phase in {'preflight','start'}:
        windows._directory(_group(root))
    preflight_path = _group(root)/(operation+'.preflight.json')
    if phase == 'start' and os.path.lexists(directory):
        return _public(spec,operation,'unknown','original_exists_use_status')
    requirements = readiness.Requirements(frozenset({'transport'}),frozenset({'reconnect'}))
    with transport.admitted_transport(root,spec.host,operation,deadline=deadline,requirements=requirements) as route:
        route.revalidate()
        if phase == 'preflight':
            _,expected = _legacy(root,spec.deployment_id,inputs['previousHostOperationId'])
            observed,_,_,_ = _observe_idle(root,spec,operation,expected,credential,route,source_context)
            _save(preflight_path,{'operationId':operation,'deploymentId':spec.deployment_id,'expected':expected,
                  'hostOperationId':inputs['previousHostOperationId'],'observation':observed})
            return _public(spec,operation,'preflight-observed',hostBoot=expected['currentBoot'])
        if phase == 'start':
            preflight = _load(preflight_path)
            _,expected = _legacy(root,spec.deployment_id,preflight['hostOperationId'])
            _need(preflight['expected']==expected and preflight['operationId']==operation
                  and preflight['deploymentId']==spec.deployment_id,'epoch_recovery_preflight_identity')
            fenced = windows._directory(_group(root)/('lock-'+spec.deployment_id))
            with readiness.RecoveryJournal(fenced).locked(deadline=deadline):
                _earlier_attempts(root,spec,operation,expected['currentBoot'])
                return _start(root,spec,operation,expected,preflight['observation'],credential,route,directory,deadline,source_context)
        state = _load(directory/'intent.json')
        submitted = _load(directory/'submission.json')
        _need(state['operationId']==submitted['operationId']==operation and state['spec']==spec.as_dict(),
              'epoch_recovery_original_identity_changed')
        terminal = owner.reconcile(root,spec.host,identity,source_context=source_context,observe_only=True)
        if terminal['state']=='terminal' and terminal['exitCode']==1:
            native = _native_result(root,spec,operation,terminal)
            return _close_no_launch(root,spec,operation,state,submitted,terminal,native,credential,route,source_context)
        return _collect(root,spec,operation,directory,credential,terminal)
