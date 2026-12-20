"""Finite Windows QMP/libvirt packets; source never contains protected inputs."""
import ast
import inspect
import json
import re
from pathlib import PurePosixPath
from urllib.parse import quote
from uuid import UUID

from . import windows_vm_instance as instance
from . import windows_vm_deploy_remote as deployment
from . import readiness_windows_guest as guest
from .native_vm_spec import FreshWindowsVmSpec
from .windows_vm_unattend import parse_setup

_EXECUTING_CODE=inspect.currentframe().f_code


def _main():
    _CANONICAL_INSTANCE_DEFINITIONS()
    import base64,fcntl
    from xml.etree import ElementTree as ET
    global wire,partial_wire,QGA_PEER_PID,QGA_GUARD
    lock=None;connection=None;domain=None;manager=None;socket_pin=None
    def epoch():
        require(pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()==CONTEXT['hostBootId'],'instance_host_epoch')
        instance_intent();closing()
    def actor():
        if PROVIDER=='raw-qemu-windows':
            row=read('qemu-started.json')
            try:process(row)
            except FileNotFoundError:return None
            except ValueError as error:
                if str(error)=='instance_process_dead':return None
                raise
            process(read('swtpm-started.json'));return row
        candidates=[]
        for path in pathlib.Path('/proc').iterdir():
            if not path.name.isdigit():continue
            try:
                if path.stat().st_uid!=os.geteuid():continue
                raw=(path/'cmdline').read_bytes();words=raw.split(b'\0')
                if b'-uuid' not in words:continue
                index=words.index(b'-uuid')
                if index+1>=len(words) or words[index+1].decode('ascii','ignore')!=SPEC['deploymentId']:continue
                pid=int(path.name);start=birth(pid)
                row={'pid':pid,'startTicks':start,'argv':[os.fsdecode(v) for v in words if v],
                     'commandSha256':hashlib.sha256(raw).hexdigest(),'executableGeneration':list(generation(os.stat(path/'exe')))}
                process(row);candidates.append(row)
            except FileNotFoundError:continue
        require(len(candidates)==1,'instance_libvirt_actor_unknown');row=candidates[0]
        owns(row['pid'],root/'disk.qcow2');owns(row['pid'],root/'uefi-vars.fd');return row
    def vm_guard():
        epoch()
        if PROVIDER=='libvirt-windows':
            require(connection.getURI()==URI and domain.UUIDString()==SPEC['deploymentId'] and domain.name()==DOMAIN,'instance_libvirt_identity')
            xml=domain.XMLDesc(libvirt.VIR_DOMAIN_XML_INACTIVE).encode()
            require(hashlib.sha256(xml).hexdigest()==XML_SHA,'instance_libvirt_xml_changed')
            tree=ET.fromstring(xml);sources=tree.findall("devices/disk[@device='disk']/source")
            require(len(sources)==1 and sources[0].get('file')==str(root/'disk.qcow2') and tree.findtext('os/nvram')==str(root/'uefi-vars.fd'),'instance_libvirt_artifacts')
            process(manager)
            actual=os.lstat(SOCKET_PATH)
            require(stat.S_ISSOCK(actual.st_mode) and actual.st_uid==os.geteuid() and not actual.st_mode&0o077 and structure(actual)==socket_pin,'instance_libvirt_socket_changed')
        if current_actor is not None:
            process(current_actor)
            if PROVIDER=='raw-qemu-windows':
                owns(current_actor['pid'],root/'qmp.sock',True)
                mutable=read('mutable-artifacts.json')
                require(set(mutable)=={'disk.qcow2','uefi-vars.fd'},'instance_mutable_receipt')
                for name,pin in mutable.items():
                    require(pin==list(structure(private(root/name))),'instance_mutable_changed')
                    owns(current_actor['pid'],root/name)
                tpm=read('swtpm-started.json');process(tpm);owns(tpm['pid'],root/'swtpm.sock',True)
    def monitor(command,arguments=None):
        vm_guard()
        if PROVIDER=='raw-qemu-windows':return qmp(command,arguments)
        request={'execute':command}
        if arguments is not None:request['arguments']=arguments
        raw=libvirt_qemu.qemuMonitorCommand(domain,json.dumps(request,separators=(',',':')),0)
        require(type(raw)is str and 0<len(raw.encode())<=65536,'instance_monitor_reply')
        value=json.loads(raw);require(type(value)is dict and 'return'in value and 'error'not in value,'instance_monitor_reply')
        vm_guard();return value['return']
    def machine_state():
        vm_guard()
        if PROVIDER=='raw-qemu-windows':
            if current_actor is None:return 'stopped'
            require(qmp('query-uuid')['UUID'].lower()==SPEC['deploymentId'],'instance_machine')
            return qmp('query-status')['status']
        value=domain.state()[0]
        return {1:'running',2:'booting',3:'paused',4:'shutdown',5:'stopped',6:'unhealthy',7:'suspended'}.get(value,'unknown')
    def rpc(command,arguments):
        vm_guard()
        if PROVIDER=='raw-qemu-windows':
            global QGA_PEER_PID,QGA_GUARD
            QGA_PEER_PID=current_actor['pid'];owns(QGA_PEER_PID,root/'qga.sock',True);named=os.lstat(root/'qga.sock')
            def guarded():
                vm_guard();require(os.lstat(root/'qga.sock').st_ino==named.st_ino,'instance_qga_changed')
            QGA_GUARD=guarded
            value=call(str(root/'qga.sock'),command,arguments,_deadline=time.monotonic()+8)
        else:
            request=json.dumps({'execute':command,'arguments':arguments},separators=(',',':'))
            require(len(request.encode())<=262144,'instance_guest_request_bound')
            try:raw=libvirt_qemu.qemuAgentCommand(domain,request,8,0)
            except libvirt.libvirtError:raise ValueError()from None
            require(type(raw)is str and 0<len(raw.encode())<=262144,'instance_guest_reply_bound')
            answer=json.loads(raw);require(type(answer)is dict and 'return'in answer and 'error'not in answer,'instance_guest_reply')
            value=answer['return']
        vm_guard();return value
    def read_guest_terminal(name):
        # QGA's bounded base64 envelope is larger than ordinary metadata.
        # Hold the exact private file generation across the entire read.
        path=root/name;named=private(path)
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            info=os.fstat(fd)
            require(generation(info)==generation(named),'instance_receipt_changed')
            require(0<info.st_size<=262144,'instance_guest_reply_bound')
            raw=os.read(fd,262145)
            require(len(raw)==info.st_size and generation(os.fstat(fd))==generation(info)
                    and generation(os.lstat(path))==generation(info),'instance_receipt_changed')
            return json.loads(raw)
        finally:os.close(fd)
    def script(label,source,original=None):
        operation=OPERATION if original is None else original['operationId']
        source_sha=hashlib.sha256(source.encode()).hexdigest()if original is None else original['sourceSha256']
        require(re.fullmatch(r'[a-z][a-z0-9-]{0,79}',label)is not None,'instance_guest_label')
        prefix='readiness-'+operation+'-'+label
        intent_name=prefix+'.intent.json';ack_name=prefix+'.ack.json';terminal_name=prefix+'.terminal.json'
        # These fixed public programs never receive protected stdin. Login and
        # unknown extension modes cannot archive unvalidated controller output.
        retain_public=MODE in {'observe','idle-inventory','reboot','resume','wake_display',
                              'lease-acquire','lease-status','lease-cancel','lease-enroll','lease-enrollment-status',
                              'job-enroll','job-namespace-status','job-start','job-status','job-inventory','sleep-capability','update-policy'}
        observed_name=prefix+'.observed-terminal.json'
        if not os.path.lexists(root/intent_name):
            if original is not None:return {'state':'unsubmitted','reason':'original_admission_absent','replayAllowed':False}
            # New controllers correlate the retained result to this exact request.
            # A QGA PID alone is reusable after an agent/guest restart.
            lines=source.rstrip().splitlines();output=[i for i,line in enumerate(lines)if line.lstrip().startswith('[Console]::WriteLine(')]
            require(output==[len(lines)-1]and lines[-1].startswith('[Console]::WriteLine(')and lines[-1].endswith(')'),'instance_guest_output_program')
            lines[-1]='$VcRaw='+lines[-1][len('[Console]::WriteLine('):-1]
            frame={'schemaVersion':1,'operationId':operation,'label':label,'sourceSha256':source_sha}
            framed='\n'.join(lines)+"\n$VcBody=($VcRaw|ConvertFrom-Json)\n$VcOwner=Get-Process -Id $PID\n"
            framed+="$VcFrame=('"+json.dumps(frame,separators=(',',':'))+"'|ConvertFrom-Json)\n"
            framed+="$VcFrame|Add-Member -NotePropertyName owner -NotePropertyValue (@{pid=$PID;birth=$VcOwner.StartTime.ToFileTimeUtc().ToString()})\n$VcFrame|Add-Member -NotePropertyName result -NotePropertyValue $VcBody\n[Console]::WriteLine(($VcFrame|ConvertTo-Json -Depth 24 -Compress))\n"
            save(intent_name,{'operationId':operation,'label':label,'sourceSha256':source_sha,
                              'hostBoot':CONTEXT['hostBootId'],'actor':current_actor,'replayAllowed':False,'controllerIdentity':frame})
            vm_guard()
            ack=rpc('guest-exec',{'path':'powershell.exe','arg':['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-Command',"$s=[Console]::In.ReadToEnd(); & ([ScriptBlock]::Create($s))"],
                                  'input-data':base64.b64encode(framed.encode()).decode(),'capture-output':True})
            require(type(ack)is dict and set(ack)=={'pid'} and type(ack['pid'])is int and ack['pid']>0,'instance_guest_exec_ack')
            save(ack_name,{'operationId':operation,'label':label,'ack':ack,'replayAllowed':False})
        intent=read(intent_name)
        retain_public=retain_public and type(intent.get('controllerIdentity'))is dict
        require(intent['operationId']==operation and intent['label']==label and intent['sourceSha256']==source_sha
                and intent['hostBoot']==CONTEXT['hostBootId'] and intent['actor']==current_actor,'instance_original_guest_request')
        # Lost admission acknowledgement is never permission to guest-exec again.
        require(os.path.lexists(root/ack_name),'instance_original_guest_ack_unknown')
        ack=read(ack_name);require(ack['operationId']==operation and ack['label']==label and ack['replayAllowed']is False,'instance_guest_exec_ack')
        if os.path.lexists(root/terminal_name):terminal=read_guest_terminal(terminal_name)
        elif retain_public and os.path.lexists(root/observed_name):terminal=read_guest_terminal(observed_name)
        else:
            require(type(intent.get('controllerIdentity'))is dict,'instance_legacy_guest_job_unresolved')
            deadline=time.monotonic()+35
            while True:
                terminal=rpc('guest-exec-status',ack['ack'])
                if terminal.get('exited')is True:break
                require(time.monotonic()<deadline,'instance_original_guest_pending');time.sleep(.2)
            # Validate correlation before admitting the terminal receipt.
        require(type(terminal)is dict and len((json.dumps(terminal,sort_keys=True)+'\n').encode())<=262144,'instance_guest_reply_bound')
        if retain_public and not os.path.lexists(root/observed_name):save(observed_name,terminal)
        elif not retain_public and terminal.get('exited')is True and not os.path.lexists(root/observed_name):
            save(observed_name,{key:terminal[key]for key in ('exited','exitcode','signal')if key in terminal})
        require(terminal.get('exited')is True and type(terminal.get('exitcode'))is int and terminal['exitcode']==0 and not terminal.get('out-truncated',False)
                and not terminal.get('err-truncated',False)
                and all(type(terminal[key])is bool for key in ('out-truncated','err-truncated')if key in terminal),'instance_guest_program_failed')
        out=base64.b64decode(terminal.get('out-data',''),validate=True);err=base64.b64decode(terminal.get('err-data',''),validate=True)
        require(not err and 0<len(out)<=65536,'instance_guest_output_bound');value=json.loads(out.decode('utf-8-sig'))
        require(type(value)is dict,'instance_guest_output')
        frame=intent.get('controllerIdentity')
        if frame is not None:
            require(type(frame)is dict and type(frame.get('schemaVersion'))is int and set(frame)=={'schemaVersion','operationId','label','sourceSha256'}
                    and frame=={'schemaVersion':1,'operationId':operation,'label':label,'sourceSha256':source_sha},'instance_guest_controller_identity')
            require(set(value)==set(frame)|{'owner','result'}and type(value.get('schemaVersion'))is int and all(value.get(k)==v for k,v in frame.items())
                    and type(value['owner'])is dict and set(value['owner'])=={'pid','birth'}
                    and type(value['owner']['pid'])is int and value['owner']['pid']==ack['ack']['pid']
                    and type(value['owner']['birth'])is str and re.fullmatch(r'[1-9][0-9]{0,19}',value['owner']['birth'])is not None
                    and int(value['owner']['birth'])<2**64 and type(value['result'])is dict,'instance_guest_controller_identity')
            value=value['result']
        if not os.path.lexists(root/terminal_name):save(terminal_name,terminal)
        vm_guard();return value
    def host_work():
        """Finite original guest/lifecycle receipts; absence never means idle."""
        names=[path.name for path in root.iterdir()]
        require(len(names)<=8192,'instance_work_inventory_bound')
        unresolved=[];terminal_count=0;visibility_complete=True
        # The nested durable HOST namespace is independent of these flat
        # controller receipts. Until the source-owned complete inventory is
        # wired, its presence cannot be interpreted as empty or idle.
        if os.path.lexists(root/'lifecycle-jobs'):
            visibility_complete=False
            unresolved.append({'receipt':'lifecycle-jobs','reason':'lifecycle_host_work_visibility_missing'})
        creator_root=root.parent/'.cache/vpn-control-fixture-creators'/SPEC['deploymentId']
        creator_present=os.path.lexists(creator_root)or os.path.lexists(root/'managed-create-host-original.json')
        if creator_present or CREATOR_ENROLLED:
            try:
                require(CREATOR_ENROLLED and creator_present,'instance_creator_visibility')
                creator_work=_creator_host_work()
                require(type(creator_work)is dict and creator_work.get('machine')==SPEC['deploymentId']
                        and creator_work.get('visibilityComplete')is True and type(creator_work.get('jobs'))is list
                        and len(creator_work['jobs'])<=4096 and type(creator_work.get('idle'))is bool
                        and creator_work['idle']is(not creator_work['jobs']),'instance_creator_visibility')
                require(not os.path.lexists(root/'managed-create-host-original.json')or bool(creator_work['jobs']),
                        'instance_creator_visibility')
                for row in creator_work['jobs']:
                    require(type(row)is dict and set(row)=={'operationId','status','bootstrapState'}
                            and type(row['operationId'])is str and re.fullmatch('[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',row['operationId'])is not None
                            and row['bootstrapState']=='unresolved'and type(row['status'])is dict,'instance_creator_visibility')
                    unresolved.append({'receipt':'creator-'+row['operationId'],'reason':'creator_bootstrap_unresolved'})
            except (OSError,ValueError,KeyError,TypeError):
                visibility_complete=False
                unresolved.append({'receipt':'creator-namespace','reason':'creator_work_visibility_missing'})
        for proof in ORIGINAL_HOST_PHASES:
            if proof['intentName']not in names:
                unresolved.append({'receipt':proof['intentName'],'reason':'original_lifecycle_unresolved'})
        identifier='[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}'
        # These fixed programs only read. Their lost reply never leaves an effect
        # behind, so a guest agent that stopped tracking one, with its pid absent
        # from this same complete census, closes it. Effectful labels stay open.
        read_only=r'readiness-'+identifier+r'-(?:session|interactive|display|wake-admission|sleep-capability|lease-status|idle|(?:job-namespace-status|job-status|job-inventory)-[0-9a-f]{16}|(?:login-session|login-account|login-admission|login-after)-[0-9a-f]{12})'
        collections=[8]
        def setup_qualification(prefix):
            """The deployment's setup qualification (windows_vm_guest.READ_SETUP) only reads too.

            Its name carries no label, so only its exact retained source proves which
            program ran: this deployment's accounts, its own operation, the reviewed
            text. Any other program under that name stays open.
            """
            operation=prefix.removeprefix('qualification-')
            if operation==prefix or re.fullmatch(identifier,operation)is None:return False
            intent=read(prefix+'.intent.json');leaf=prefix+'.ps1';info=private(root/leaf)
            fd=os.open(root/leaf,os.O_RDONLY|os.O_NOFOLLOW)
            try:
                raw=os.read(fd,65537)
                if len(raw)!=info.st_size or generation(os.fstat(fd))!=generation(info):return False
            finally:os.close(fd)
            head=("$ProgressPreference='SilentlyContinue'\n$ExpectedUser="+repr(SETUP['user'])+"\n$ExpectedAdministrator="+repr(SETUP['administrator'])
                  +"\n$OperationId="+repr(operation)+"\n").encode()
            return (intent.get('operationId')==operation and intent.get('readOnly')is True
                    and intent.get('powerShellSha256')==hashlib.sha256(raw).hexdigest()and raw.startswith(head)
                    and hashlib.sha256(raw[len(head):]).hexdigest()=='9ca4ce27b2eef2574d547391465450e5c97a8a4ce27b184778f5c6e704d4c575')
        def only_reads(prefix):return re.fullmatch(read_only,prefix)is not None or setup_qualification(prefix)
        def guest_ended(value):
            return type(value)is dict and value.get('exited')is True and (type(value.get('exitcode'))is int or type(value.get('signal'))is int)
        def retained_guest_terminal(prefix):
            for suffix in ('.terminal.json','.observed-terminal.json'):
                if os.path.lexists(root/(prefix+suffix)):return read_guest_terminal(prefix+suffix)
            return None
        def desktop_probe_closed(prefix,operation,label):
            # A foreground probe starts an interactive scheduled task. The
            # observed exit alone cannot prove that the task was removed.
            import base64,json
            parent=read('direct-guest-'+operation+'.intent.json')
            if parent!={'operationId':operation,'label':'desktop-settle','replayAllowed':False} or parent['replayAllowed']is not False:return False
            intent=read(prefix+'.intent.json');ack=read(prefix+'.ack.json')
            if type(intent)is not dict or type(ack)is not dict:return False
            if any(row.get('operationId')!=operation or row.get('label')!=label or row.get('replayAllowed')is not False
                   for row in (intent,ack)):return False
            pid=ack['ack']['pid'];source=intent['sourceSha256']
            if type(pid)is not int or pid<=0 or not re.fullmatch('[0-9a-f]{64}',source):return False
            frame=dict(schemaVersion=1,operationId=operation,label=label,sourceSha256=source)
            if intent['controllerIdentity']!=frame or type(intent['controllerIdentity']['schemaVersion'])is not int:return False
            terminal=read_guest_terminal(prefix+'.terminal.json')
            if not guest_ended(terminal) or terminal.get('exitcode')!=0 or 'signal'in terminal:return False
            if terminal.get('out-truncated',False)is not False or terminal.get('err-truncated',False)is not False or terminal.get('err-data'):return False
            observed=read_guest_terminal(prefix+'.observed-terminal.json')
            if not guest_ended(observed) or observed!={'exited':True,'exitcode':0}:return False
            value=json.loads(base64.b64decode(terminal['out-data'],validate=True).decode('utf-8-sig'))
            if type(value)is not dict or set(value)!=set(frame)|{'owner','result'}:return False
            if type(value['schemaVersion'])is not int or any(value[k]!=v for k,v in frame.items()):return False
            owner=value['owner'];probe=value['result']
            return (type(owner)is dict and type(owner['pid'])is int and owner['pid']==pid
                    and re.fullmatch('[1-9][0-9]{0,19}',owner['birth']) and int(owner['birth'])<2**64
                    and type(probe)is dict and probe.get('cleaned')is True)
        def read_only_closed(prefix,ack):
            """Collect once through the original pid; absence alone proves nothing."""
            if not only_reads(prefix):return False
            closed=prefix+'.orphan-closed.json';pid=ack['ack']['pid']
            if os.path.lexists(root/closed):
                value=read(closed);return value.get('pid')==pid and value.get('replayAllowed')is False
            rows=(result.get('idleFacts')or{}).get('processes')
            if type(rows)is not list or collections[0]<=0:return False
            collections[0]-=1
            # A refused guard or lost transport proves nothing about this program.
            try:terminal=rpc('guest-exec-status',ack['ack'])
            except OSError:return False
            except ValueError as error:
                if str(error):return False
                terminal=None
            if terminal is not None:
                if not guest_ended(terminal):return False
                # A qualification's owner reads only its own terminal receipt: retain the
                # collected one under that name, as its owner would, so its status still answers.
                save(prefix+('.terminal.json'if prefix.startswith('qualification-')else'.observed-terminal.json'),terminal);return True
            if any(type(row)is not dict or row.get('pid')==pid and row.get('name')=='powershell.exe' for row in rows):return False
            save(closed,{'pid':pid,'state':'guest-agent-no-longer-tracks-absent-read-only-program','replayAllowed':False})
            return True
        def read_only_unacknowledged(prefix):
            """A lost guest-exec reply: this census's own later request proves it is over.

            Only for this packet's own programs, written under the root lock it holds. The
            deploy packet saves a qualification's intent and source before its guest-exec
            without that lock, so an unacknowledged one may not have started yet: it stays open.
            """
            if re.fullmatch(read_only,prefix)is None:return False
            closed=prefix+'.orphan-closed.json'
            if os.path.lexists(root/closed):return read(closed).get('pid')is None and read(closed).get('replayAllowed')is False
            rows=(result.get('idleFacts')or{}).get('processes')
            if type(rows)is not list or any(type(row)is not dict or row.get('name')=='powershell.exe' and row.get('self')is not True for row in rows):return False
            save(closed,{'pid':None,'state':'unacknowledged-read-only-program-not-running','replayAllowed':False})
            return True
        def inspection_closed(prefix):
            """A frame capture: no input footprint, this actor, the exact retained PNG."""
            operation=prefix.removeprefix('inspection-');intent=read(prefix+'.intent.json')
            require(set(intent)=={'schemaVersion','operationId','probe','before'}and type(intent['schemaVersion'])is int and intent['schemaVersion']==1
                    and intent['operationId']==operation and intent['probe']is False and type(intent['before'])is dict
                    and intent['before'].get('qemu')=={'pid':current_actor['pid'],'startTicks':current_actor['startTicks']},'instance_original_work_pending')
            for marker in ('.input-started.json','.input-complete.json'):
                require(not os.path.lexists(root/(prefix+marker)),'instance_original_work_pending')
            done=read(prefix+'.result.json');leaf='setup-frame-'+operation.replace('-','')+'.png'
            require(set(done)=={'frame','bytes','sha256'}and done['frame']==leaf and type(done['bytes'])is int and 0<done['bytes']<=3*1024**2
                    and type(done['sha256'])is str and re.fullmatch('[0-9a-f]{64}',done['sha256'])is not None,'instance_original_work_pending')
            info=private(root/leaf);require(info.st_size==done['bytes'],'instance_original_work_pending')
            fd=os.open(root/leaf,os.O_RDONLY|os.O_NOFOLLOW)
            try:
                raw=os.read(fd,3*1024**2+1)
                require(generation(os.fstat(fd))==generation(info),'instance_original_work_pending')
            finally:os.close(fd)
            require(len(raw)==done['bytes']and hashlib.sha256(raw).hexdigest()==done['sha256']and raw.startswith(b'\x89PNG\r\n\x1a\n'),'instance_original_work_pending')
        def login_receipt_closed(name,prefix):
            """Protected sign-in has one owner; an open credential never closes here."""
            if re.fullmatch(r'login-(?:test-lock|field-capture|screen-pin)-'+identifier,prefix):
                return read(prefix+'.terminal.json').get('replayAllowed')is False
            owner=re.fullmatch(r'login-owner-('+identifier+r')(?:-credential-continuation)?',prefix)
            prepared=re.fullmatch(r'login-preparation-('+identifier+r')-(?:wake|dismiss)',prefix)
            credential=re.fullmatch(r'login-credential-('+identifier+r')',prefix)
            if owner:
                packet=read(prefix+'.terminal.json').get('packet');operation=owner[1]
                require(type(packet)is dict and packet.get('operationId')==operation,'instance_original_work_pending')
                submitted=os.path.lexists(root/('login-credential-'+operation+'.intent.json'))
                if packet.get('state')=='blocked':return not submitted or os.path.lexists(root/('login-credential-'+operation+'.terminal.json'))
                return packet.get('state')=='owner-terminal'and (packet.get('loginState')=='ready'or os.path.lexists(root/('login-credential-'+operation+'.terminal.json')))
            if credential:return read(prefix+'.terminal.json').get('state')=='ready'
            if prepared:
                operation=prepared[1]
                if os.path.lexists(root/(prefix+'.terminal.json')):return read(prefix+'.terminal.json').get('state')=='ready-observed'
                packet=read('login-owner-'+operation+'.terminal.json').get('packet')
                return packet.get('state')=='blocked'and not os.path.lexists(root/('login-credential-'+operation+'.intent.json'))
            return False
        guest_prefix=r'(?:qualification-[0-9a-f-]{36}|direct-guest-[0-9a-f-]{36}|readiness-[0-9a-f-]{36}-(?:session|interactive|display|wake-admission|sleep-capability|update-policy|lease-acquire|lease-status|lease-cancel|lease-enroll|idle|(?:job-enroll|job-namespace-status|job-start|job-status|job-inventory)-[0-9a-f]{16}|(?:login-session|login-account|login-admission|login-after|login-screen-pin)-[0-9a-f]{12}))'
        for name in names:
            if not name.endswith('.intent.json'):continue
            prefix=name.removesuffix('.intent.json')
            accepted=[proof for proof in ORIGINAL_HOST_PHASES if proof['intentName']==name]
            if accepted:
                try:
                    require(len(accepted)==1,'instance_original_work_pending')
                    proof=accepted[0]
                    _original_phase_terminal(read(name),read(proof['resultName']),proof)
                    terminal_count+=1
                except (OSError,ValueError,KeyError,TypeError):
                    unresolved.append({'receipt':name,'reason':'original_lifecycle_unresolved'})
                continue
            # Initial probe and one per Escape (windows_desktop_settle.ESC_LIMIT).
            probe=re.fullmatch(r'readiness-('+identifier+r')-(desktop-probe-[123])',prefix)
            if probe:
                try:
                    require(desktop_probe_closed(prefix,*probe.groups()),'instance_original_work_pending')
                    terminal_count+=1
                except (OSError,ValueError,KeyError,TypeError):
                    unresolved.append({'receipt':name,'reason':'original_guest_work_unresolved'})
            elif re.fullmatch(guest_prefix,prefix):
                try:
                    intent=read(name);operation=intent.get('operationId')
                    if os.path.lexists(root/(prefix+'.ack.json')):
                        ack=read(prefix+'.ack.json')
                        require(ack.get('operationId')==operation and ack.get('replayAllowed')is False
                                and type(ack.get('ack'))is dict and type(ack['ack'].get('pid'))is int,'instance_original_work_pending')
                        terminal=retained_guest_terminal(prefix)
                        if terminal is None:require(read_only_closed(prefix,ack),'instance_original_work_pending')
                        else:require(guest_ended(terminal),'instance_original_work_pending')
                    else:require(read_only_unacknowledged(prefix),'instance_original_work_pending')
                    terminal_count+=1
                except (OSError,ValueError,KeyError,TypeError):unresolved.append({'receipt':name,'reason':'original_guest_work_unresolved'})
            elif re.fullmatch(r'fixture-update-policy-'+identifier,prefix):
                try:
                    done=read(prefix+'.terminal.json')
                    require(done.get('state')in {'update-policy-applied','update-policy-unverified'}and done.get('replayAllowed')is False,'instance_original_work_pending')
                    terminal_count+=1
                except (OSError,ValueError,KeyError,TypeError):unresolved.append({'receipt':name,'reason':'original_fixture_policy_unresolved'})
            elif re.fullmatch(r'inspection-'+identifier,prefix):
                try:inspection_closed(prefix);terminal_count+=1
                except (OSError,ValueError,KeyError,TypeError):unresolved.append({'receipt':name,'reason':'original_inspection_unresolved'})
            elif prefix.startswith('login-'):
                try:
                    require(login_receipt_closed(name,prefix),'instance_original_work_pending');terminal_count+=1
                except (OSError,ValueError,KeyError,TypeError,AttributeError):unresolved.append({'receipt':name,'reason':'original_login_work_unresolved'})
            elif re.fullmatch(r'readiness-recovery-[0-9a-f]{64}',prefix):
                try:
                    intent=read(name);done=read(prefix+'.result.json')
                    require(done.get('state')=='submitted'and done.get('operationId')==intent.get('operationId'),'instance_original_work_pending')
                except (OSError,ValueError,KeyError,TypeError):unresolved.append({'receipt':name,'reason':'original_lifecycle_unresolved'})
            elif re.fullmatch(r'direct-(?:pause-resume|resume)-[0-9a-f-]{36}',prefix):
                try:
                    intent=read(name);done=read('direct-pause-resume-'+intent['operationId']+'.result.json')
                    require(done.get('operationId')==intent['operationId']and done.get('sameQemuOwner')is True
                            and done.get('agentRecovered')is True and done.get('after',{}).get('status')=='running','instance_original_work_pending')
                except (OSError,ValueError,KeyError,TypeError):unresolved.append({'receipt':name,'reason':'original_lifecycle_unresolved'})
            elif name in {'libvirt-start.intent.json','libvirt-define.intent.json','migration-graceful-stop.intent.json','migration-tpm-stop.intent.json'}:
                try:
                    mapped={'libvirt-start.intent.json':'libvirt-start.result.json','libvirt-define.intent.json':'libvirt-defined.result.json',
                            'migration-graceful-stop.intent.json':'migration-graceful-stop.result.json','migration-tpm-stop.intent.json':'migration-graceful-stop.result.json'}
                    done=read(mapped[name])
                    if name.startswith('migration-'):require(done.get('qemuPositiveAbsence')is True and done.get('tpmPositiveAbsence')is True,'instance_original_work_pending')
                    elif name=='libvirt-start.intent.json':require(done.get('state')=='running'and done.get('samePersistedArtifacts')is True,'instance_original_work_pending')
                    else:require(done.get('state')=='defined','instance_original_work_pending')
                except (OSError,ValueError,KeyError,TypeError):unresolved.append({'receipt':name,'reason':'original_lifecycle_unresolved'})
            else:unresolved.append({'receipt':name,'reason':'unclassified_original_intent'})
        if os.path.lexists(root/'stop-intent.json')and not os.path.lexists(root/'stop-result.json'):
            unresolved.append({'receipt':'stop-intent.json','reason':'original_lifecycle_unresolved'})
        if os.path.lexists(root/'secure-intent.json'):
            try:
                original=read('secure-intent.json');ack=read('secure-ack.json');terminal=read('secure-terminal.json')
                require(original.get('operationId')==ack.get('operationId')and terminal.get('exited')is True
                        and type(terminal.get('exitcode'))is int,'instance_original_work_pending')
                terminal_count+=1
            except (OSError,ValueError,KeyError,TypeError):unresolved.append({'receipt':'secure-intent.json','reason':'original_credential_phase_unresolved'})
        return {'visibilityComplete':visibility_complete,'terminalCount':terminal_count,'unresolved':unresolved}
    try:
        epoch();chain()
        lock=os.open(root/'intent.json',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK);limit=time.monotonic()+5
        while True:
            try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB);break
            except BlockingIOError:require(time.monotonic()<limit,'instance_operator_busy');time.sleep(.05)
        if PROVIDER=='libvirt-windows':
            import libvirt,libvirt_qemu
            libvirt.registerErrorHandler(lambda *_:None,None)
            connection=libvirt.open(URI);require(connection is not None,'instance_libvirt_connection')
            peer_rows=set()
            for name in os.listdir('/proc/self/fd'):
                try:
                    if not os.readlink('/proc/self/fd/'+name).startswith('socket:'):continue
                    with socket.fromfd(int(name),socket.AF_UNIX,socket.SOCK_STREAM) as channel:
                        if channel.getpeername()!=SOCKET_PATH:continue
                        peer_rows.add(struct.unpack('3i',channel.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12)))
                except OSError:continue
            require(len(peer_rows)==1,'instance_libvirt_peer')
            peer=next(iter(peer_rows));require(peer[1]==os.geteuid(),'instance_libvirt_peer')
            path=pathlib.Path('/proc',str(peer[0]));binary=os.stat(path/'exe')
            require(os.path.realpath(path/'exe')=='/usr/bin/virtqemud' and binary.st_uid==0 and not binary.st_mode&0o022,'instance_libvirt_manager_binary')
            raw=(path/'cmdline').read_bytes();manager={'pid':peer[0],'startTicks':birth(peer[0]),'argv':[os.fsdecode(v) for v in raw.split(b'\0')if v],
                'commandSha256':hashlib.sha256(raw).hexdigest(),'executableGeneration':list(generation(binary))}
            process(manager);actual=os.lstat(SOCKET_PATH)
            require(os.path.realpath(SOCKET_PATH)==SOCKET_PATH and stat.S_ISSOCK(actual.st_mode) and actual.st_uid==os.geteuid() and not actual.st_mode&0o077,'instance_libvirt_socket_owner')
            socket_pin=structure(actual)
            domain=connection.lookupByUUIDString(SPEC['deploymentId']);current_actor=actor() if domain.isActive() else None
        else:current_actor=actor()
        if PROVIDER=='raw-qemu-windows':
            suffix='readiness-'+OPERATION+'-'+MODE+'-'+os.urandom(8).hex()
            wire=os.open(root/(suffix+'.wire'),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            partial_wire=os.open(root/(suffix+'.partial-wire'),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        state=machine_state()
        result={'state':'observed','operationId':OPERATION,'provider':PROVIDER,'machine':SPEC['deploymentId'],
                'hostBoot':CONTEXT['hostBootId'],'guest':state,'actor':current_actor,
                'controlConnection':('libvirt:'+str(manager['pid'])+':'+str(manager['startTicks'])+':'+str(socket_pin[1]) if manager else 'qmp:'+str(os.lstat(root/'qmp.sock').st_ino)),'sessionFacts':None,'displayFacts':None,'guestAgent':False,'idleFacts':None,'hostWork':None}
        if MODE=='resume':
            require(state in {'paused','suspended'},'instance_recovery_state_changed')
            require(EXPECTED.get('actor')==current_actor and EXPECTED.get('hostBoot')==CONTEXT['hostBootId'],'instance_recovery_identity_changed')
            vm_guard();save('readiness-recovery-'+RECOVERY_ID+'.intent.json',{'action':'resume','recoveryId':RECOVERY_ID,'operationId':OPERATION,'before':result,'replayAllowed':False})
            if PROVIDER=='raw-qemu-windows':qmp('system_wakeup'if state=='suspended'else'cont')
            elif state=='suspended':domain.pMWakeup(0)
            else:domain.resume()
            vm_guard();result['guest']=machine_state();result['state']='submitted'
            save('readiness-recovery-'+RECOVERY_ID+'.result.json',result)
        elif MODE=='wake_display':
            require(state=='running' and EXPECTED.get('actor')==current_actor and EXPECTED.get('controlConnection')==result['controlConnection'],'instance_recovery_identity_changed')
            before=EXPECTED.get('sessionFacts');require(type(before)is dict,'instance_recovery_session_missing')
            fresh=script('wake-admission',SESSION_SCRIPT)
            signed_out=not fresh['session']['User'] and not before['session']['User'] and fresh['tokenSid']is None
            require(fresh['machine'].lower()==SPEC['deploymentId'] and fresh['boot']==before['boot'] and fresh['console']==before['console']
                    and fresh['expectedSid']==before['expectedSid'] and fresh['ordinary']is True and fresh['session']['Logon']==before['session']['Logon']
                    and (signed_out or fresh['tokenSid']==before['expectedSid'] and fresh['session']['State']==0 and fresh['session']['Flags']in {0,1}),'instance_recovery_session_changed')
            mice=monitor('query-mice');require(type(mice)is list and len(mice)<=16,'instance_mouse_unrecognized')
            selected=[mouse for mouse in mice if type(mouse)is dict and mouse.get('current')is True]
            require(len(selected)==1 and type(selected[0].get('absolute'))is bool,'instance_mouse_unrecognized')
            absolute=selected[0]['absolute'];events=([{'type':'abs','data':{'axis':'x','value':16384}},{'type':'abs','data':{'axis':'y','value':16384}}]if absolute else[{'type':'rel','data':{'axis':'x','value':1}}])
            vm_guard();save('readiness-recovery-'+RECOVERY_ID+'.intent.json',{'action':'wake_display','recoveryId':RECOVERY_ID,'operationId':OPERATION,'boot':fresh['boot'],'account':fresh['expectedSid'],'session':str(fresh['console'])+':'+str(fresh['session']['Logon']),'before':result,'replayAllowed':False})
            monitor('input-send-event',{'events':events})
            result.update(state='submitted',wakeInputSubmitted=True,sessionFacts=fresh)
            save('readiness-recovery-'+RECOVERY_ID+'.result.json',result)
        elif MODE in {'observe','idle-inventory','reboot'}:
            if state=='running':
                try:rpc('guest-ping',{});result['guestAgent']=True
                except Exception:result['guest']='booting'
                if result['guestAgent']:
                    if INTERACTIVE_SCRIPT:
                        probe=script('interactive',INTERACTIVE_SCRIPT)
                        require(set(probe)==({'sessionFacts','displayFacts','idleFacts'}if IDLE_SCRIPT else{'sessionFacts','displayFacts'}),'instance_interactive_reply')
                        result.update(probe)
                    elif IDLE_SCRIPT:
                        result['idleFacts']=script('idle',IDLE_SCRIPT)
                        result['sessionFacts']=result['idleFacts']['sessionFacts']
                    else:result['sessionFacts']=script('session',SESSION_SCRIPT)
                    if IDLE_SCRIPT:result['hostWork']=host_work()
            if MODE=='reboot':
                require(result['guestAgent']and EXPECTED.get('actor')==current_actor and EXPECTED.get('hostBoot')==CONTEXT['hostBootId'],'instance_reboot_identity_changed')
                before=EXPECTED.get('sessionFacts');fresh=result['sessionFacts'];idle=result['idleFacts'];work=result['hostWork']
                require(type(before)is dict and fresh['machine'].lower()==SPEC['deploymentId']and fresh['boot']==before['boot']
                        and fresh['expectedSid']==before['expectedSid']and fresh['ordinary']is True
                        and fresh['console']==before['console']and all(fresh['session'][k]==before['session'][k]for k in ('SessionId','State','Flags','Logon','LastInput')),
                        'instance_reboot_session_changed')
                require(idle.get('visibilityComplete')is True and idle.get('blockers')==[]and all(idle.get('lifecycle',{}).values())
                        and idle.get('leaseFacts',{}).get('visibilityComplete')is True and idle['leaseFacts']['blockers']==[]
                        and idle.get('jobFacts',{}).get('visibilityComplete')is True and idle['jobFacts']['blockers']==[]
                        and all(row.get('self')is True or row.get('knownSystem')is True for row in idle['processes'])
                        and work['visibilityComplete']is True and work['unresolved']==[],'instance_positive_idle_required')
                require(type(RESERVATION)is dict and RESERVATION.get('visibilityComplete')is True and RESERVATION.get('blockers')==[]
                        and RESERVATION.get('machine')==SPEC['deploymentId']and RESERVATION.get('hostBoot')==CONTEXT['hostBootId']
                        and RESERVATION.get('actor')=={key:current_actor[key]for key in ('pid','startTicks')},'instance_reservation_visibility_missing')
                vm_guard();save('readiness-recovery-'+RECOVERY_ID+'.intent.json',{'action':'reboot','recoveryId':RECOVERY_ID,'operationId':OPERATION,'before':result,'reservation':RESERVATION,'replayAllowed':False})
                acknowledged=False
                try:rpc('guest-shutdown',{'mode':'reboot'});acknowledged=True
                except Exception:pass
                save('readiness-recovery-'+RECOVERY_ID+'.ack.json',{'operationId':OPERATION,'responseObserved':acknowledged,'replayAllowed':False})
                result.update(state='submitted',guest='booting',shutdownAcknowledged=acknowledged)
                save('readiness-recovery-'+RECOVERY_ID+'.result.json',result)
        elif MODE in {'lease-acquire','lease-status','lease-cancel','lease-enroll','lease-enrollment-status'}:
            require(state=='running','instance_guest_not_ready');rpc('guest-ping',{})
            require(EXPECTED.get('actor')==current_actor and EXPECTED.get('hostBoot')==CONTEXT['hostBootId']
                    and EXPECTED.get('controlConnection')==result['controlConnection'],'instance_original_lease_host_changed')
            result['lease']=script('lease-enroll',None,ORIGINAL_SCRIPT)if MODE=='lease-enrollment-status'else script(MODE,LEASE_SCRIPT)
        elif MODE=='update-policy':
            require(state=='running','instance_guest_not_ready');rpc('guest-ping',{});result['guestAgent']=True
            require(EXPECTED.get('actor')==current_actor and EXPECTED.get('hostBoot')==CONTEXT['hostBootId']
                    and EXPECTED.get('controlConnection')==result['controlConnection'],'instance_recovery_identity_changed')
            name='fixture-update-policy-'+OPERATION;intent={'operationId':OPERATION,'hostBoot':CONTEXT['hostBootId'],'replayAllowed':False}
            if os.path.lexists(root/(name+'.intent.json')):require(read(name+'.intent.json')==intent,'instance_update_policy_changed')
            else:vm_guard();save(name+'.intent.json',intent)
            # A lost reply re-reads this same guest program; it is never submitted twice.
            # An ended program closes its receipt even when it could not verify the policy.
            def policy_closed(state):
                if not os.path.lexists(root/(name+'.terminal.json')):vm_guard();save(name+'.terminal.json',{'operationId':OPERATION,'state':state,'replayAllowed':False})
            try:value=script('update-policy',UPDATE_POLICY_SCRIPT)
            except ValueError as error:
                if str(error)=='instance_guest_program_failed':policy_closed('update-policy-unverified')
                raise
            if not(type(value)is dict and set(value)=={'windowsUpdate','storeAutoDownload','edgeTasksDisabled','edgeServicesDisabled','defenderSignaturesUnchanged','boot'}
                    and value['windowsUpdate']=={'noAutoUpdate':1,'noAutoRebootWithLoggedOnUsers':1}and value['storeAutoDownload']==2
                    and value['edgeTasksDisabled']is True and value['edgeServicesDisabled']is True and value['defenderSignaturesUnchanged']is True):
                policy_closed('update-policy-unverified');raise ValueError('instance_update_policy_unverified')
            policy_closed('update-policy-applied');result['updatePolicy']=value
        elif MODE=='sleep-capability':
            require(state=='running','instance_guest_not_ready');rpc('guest-ping',{});result['guestAgent']=True
            require(EXPECTED.get('actor')==current_actor and EXPECTED.get('hostBoot')==CONTEXT['hostBootId']
                    and EXPECTED.get('controlConnection')==result['controlConnection'],'instance_recovery_identity_changed')
            result['sleepFacts']=script('sleep-capability',SLEEP_SCRIPT)
        else:raise ValueError('instance_packet_action')
        vm_guard();print(json.dumps(result))
    except BaseException as error:
        reason=str(error) if type(error)is ValueError and re.fullmatch('instance_[a-z_]{1,64}',str(error)) else 'instance_observation_unknown'
        print(json.dumps({'state':'blocked','operationId':OPERATION,'reason':reason,'errorClass':type(error).__name__,'replayAllowed':False}))
    finally:
        if connection is not None:connection.close()
        if lock is not None:os.close(lock)
        for descriptor in (globals().get('wire',-1),globals().get('partial_wire',-1)):
            if descriptor!=-1:os.close(descriptor)
        for descriptor in reversed(held):os.close(descriptor)


def _interactive_source(user,machine,idle_source=None):
    """Discover WTS and display in one read-only, internally boot-bound probe."""
    from . import readiness_windows_display as display_module
    session=guest.powershell_source(user)if idle_source is None else idle_source
    marker='[Console]::WriteLine(($result|ConvertTo-Json -Depth 6 -Compress))'
    if idle_source is None:
        if session.count(marker)!=1:raise ValueError('windows_interactive_source')
        session=session.replace(marker,'$sessionFacts=$result')
    else:
        marker='[Console]::WriteLine(($result|ConvertTo-Json -Depth 10 -Compress))'
        if session.count(marker)!=1:raise ValueError('windows_interactive_source')
        session=session.replace(marker,'$idleFacts=$result;$sessionFacts=$result.sessionFacts')
    placeholder='2000-01-01T00:00:00.0000000Z'
    display=display_module.powershell_source(machine,placeholder)
    literal=repr(placeholder)
    if display.count(literal)!=2:raise ValueError('windows_interactive_source')
    display=display.replace(literal,'$sessionFacts.boot')
    last=display.splitlines()[-1]
    if not last.startswith('[Console]::WriteLine((@{schemaVersion=1;')or not last.endswith('|ConvertTo-Json -Compress))'):
        raise ValueError('windows_interactive_source')
    projection=last[len('[Console]::WriteLine(('):-len('|ConvertTo-Json -Compress))')]
    display=display.removesuffix(last+'\n')+'$displayFacts='+projection+'\n'
    display+='[Console]::WriteLine((@{sessionFacts=$sessionFacts;displayFacts=$displayFacts'+(''if idle_source is None else';idleFacts=$idleFacts')+'}|ConvertTo-Json -Depth 10 -Compress))\n'
    return session+display


_UPDATE_POLICY_READBACK=r'''$au=Get-ItemProperty -LiteralPath $windowsUpdate;$storePolicy=Get-ItemProperty -LiteralPath $store
$tasks=@(Get-ScheduledTask -TaskPath '\' | Where-Object {$_.TaskName -like 'MicrosoftEdgeUpdateTaskMachine*' -or $_.TaskName -like 'OneDrive Standalone Update Task-*'})
$services=@(Get-Service -Name 'edgeupdate','edgeupdatem' -ErrorAction SilentlyContinue)
$defender=(Get-Service -Name WinDefend).Status -eq 'Running'
[Console]::WriteLine((@{windowsUpdate=@{noAutoUpdate=[int]$au.NoAutoUpdate;noAutoRebootWithLoggedOnUsers=[int]$au.NoAutoRebootWithLoggedOnUsers};storeAutoDownload=[int]$storePolicy.AutoDownload;edgeTasksDisabled=(@($tasks|Where-Object {$_.State -ne 'Disabled'}).Count -eq 0);edgeServicesDisabled=(@($services|Where-Object {$_.StartType -ne 'Disabled'}).Count -eq 0);defenderSignaturesUnchanged=[bool]$defender;boot=(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')}|ConvertTo-Json -Depth 4 -Compress))
'''


def validate_binding(binding):
    """Validate immutable target metadata without generating commands."""
    if type(binding)is not dict or set(binding)!={'provider','spec','setup','context','uri','domain','xmlSha256'}:
        raise ValueError('windows_packet_binding')
    provider=binding['provider'];spec=FreshWindowsVmSpec.parse(binding['spec']);setup=parse_setup(binding['setup']);context=binding['context']
    if provider not in {'raw-qemu-windows','libvirt-windows'}:
        raise ValueError('windows_packet_action')
    if type(context)is not dict or not {'hostBootId','pending'}<=set(context)<={'hostBootId','pending','image','network','epochRecovery'} or str(UUID(context['hostBootId']))!=context['hostBootId']:
        raise ValueError('windows_packet_context')
    if 'epochRecovery' in context:
        from .windows_vm_epoch_recovery import validate_running_result
        if provider!='raw-qemu-windows':raise ValueError('windows_packet_recovered_provider')
        validate_running_result(context['epochRecovery'],spec,context['hostBootId'])
    if 'image' in context or 'network' in context:
        # Clones keep their exact image binding; image sources their network mode.
        from .windows_vm_image import validate_context_image,validate_context_network
        try:
            if 'image' in context:validate_context_image(context['image'])
            if 'network' in context:validate_context_network(context['network'])
        except ValueError:raise ValueError('windows_packet_context') from None
    if provider=='libvirt-windows':
        expected_uri='qemu+unix:///session?socket='+quote(str(PurePosixPath(spec.root).parent/'.cache/libvirt/virtqemud-sock'),safe='/')
        if binding['uri']!=expected_uri or binding['domain']!='vc-recovery-libvirt-'+spec.deployment_id[:8] or type(binding['xmlSha256'])is not str or re.fullmatch('[0-9a-f]{64}',binding['xmlSha256'])is None:
            raise ValueError('windows_packet_domain')
    elif any(binding[k]is not None for k in ('uri','domain','xmlSha256')):
        raise ValueError('windows_packet_domain')
    return provider,spec,setup,context


def program(binding,mode,operation,*,expected=None,recovery_id=None,interactive=False,lease_binding=None,lease_operation=None,ttl_seconds=None,original_script=None,idle=False,expected_sid=None,lease_root_generation=None,job_root_generation=None,job_admission_generation=None,reservation=None,preexec_rejections=(),original_host_phases=(),creator_handle=None,sleep_boot=None):
    """Build only reviewed actions; no caller command/source or credential input."""
    provider,spec,setup,context=validate_binding(binding)
    creator_definitions=''
    if creator_handle is not None:
        from . import readiness_windows_creator_registry as creators
        if type(creator_handle)is not creators.CreatorHandle:raise ValueError('windows_creator_custody_unresolved')
        if creator_handle.guard()['scope']!=creators._scope(binding):raise ValueError('windows_creator_custody_unresolved')
        creator_definitions=creator_handle.definitions()
    if mode not in {'observe','idle-inventory','reboot','resume','wake_display','lease-acquire','lease-status','lease-cancel','lease-enroll','lease-enrollment-status','sleep-capability','update-policy'}:
        raise ValueError('windows_packet_action')
    if type(operation)is not str or str(UUID(operation))!=operation or type(interactive)is not bool:
        raise ValueError('windows_packet_identity')
    if mode in {'resume','wake_display','reboot'} and (type(expected)is not dict or type(recovery_id)is not str or re.fullmatch('[0-9a-f]{64}',recovery_id)is None):
        raise ValueError('windows_packet_recovery')
    from . import readiness_windows_host_work as host_work_module
    if type(original_host_phases)is not tuple:raise ValueError('windows_host_work_authority_invalid')
    original_phases=[]
    for proof in original_host_phases:
        if type(proof)is not host_work_module.OriginalPhaseProof:raise ValueError('windows_host_work_authority_invalid')
        value=proof.guard()
        if (value.get('machine')!=spec.deployment_id or value.get('root')!=spec.root
                or value.get('hostBoot')!=context['hostBootId']
                or (value.get('kind'),value.get('intentName'),value.get('resultName'))not in {
                    ('libvirt-define','libvirt-define.intent.json','libvirt-defined.result.json'),
                    ('libvirt-start','libvirt-start.intent.json','libvirt-start.result.json')}):
            raise ValueError('windows_host_work_identity_changed')
        original_phases.append(value)
    if len({row['intentName']for row in original_phases})!=len(original_phases):raise ValueError('windows_host_work_authority_invalid')
    interactive_source='';lease='';idle_script=''
    if type(idle)is not bool:raise ValueError('windows_idle_mode')
    if idle or mode in {'idle-inventory','reboot'}:
        from . import readiness_windows_idle as idle_module
        idle_script=idle_module.powershell_source(spec.deployment_id,None,setup['user'],expected_sid,lease_root_generation,
                                               job_root_generation,job_admission_generation,preexec_rejections=preexec_rejections)
    if interactive:
        if mode!='observe':raise ValueError('windows_display_binding')
        interactive_source=_interactive_source(setup['user'],spec.deployment_id,idle_script or None)
    if mode.startswith('lease-')or mode in {'sleep-capability','update-policy'}:
        if type(expected)is not dict or set(expected)!={'actor','hostBoot','controlConnection'}:
            raise ValueError('windows_lease_host_binding')
    sleep_script=''
    if mode=='sleep-capability':
        from . import readiness_windows_sleep as sleep_module
        sleep_script=sleep_module.powershell_source(spec.deployment_id,sleep_boot)
    update_policy_script=''
    if mode=='update-policy':
        from .windows_vm_unattend import UPDATE_POLICY
        update_policy_script=("$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'\n[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)\n"
            "if([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){throw 'SYSTEM_REQUIRED'}\n"+UPDATE_POLICY+_UPDATE_POLICY_READBACK)
    if mode=='lease-enrollment-status':
        if (type(original_script)is not dict or set(original_script)!={'operationId','sourceSha256'}
                or type(original_script['operationId'])is not str or str(UUID(original_script['operationId']))!=original_script['operationId']
                or type(original_script['sourceSha256'])is not str or re.fullmatch('[0-9a-f]{64}',original_script['sourceSha256'])is None):
            raise ValueError('windows_lease_original_script')
    elif mode.startswith('lease-'):
        from . import readiness_windows_leases as leases
        if type(lease_binding)is not leases.WindowsLeaseBinding or lease_binding.machine!=spec.deployment_id:
            raise ValueError('windows_lease_binding')
        if lease_operation is None:lease_operation=operation
        if type(lease_operation)is not str or str(UUID(lease_operation))!=lease_operation:
            raise ValueError('windows_lease_operation')
        lease=(leases.enrollment_source(lease_binding.machine,lease_binding.boot) if mode=='lease-enroll' else
               leases.program(mode.removeprefix('lease-'),lease_binding,lease_operation,
                              **({'ttl_seconds':ttl_seconds}if mode=='lease-acquire' else {})))
        lease=lease.decode()
    source=inspect.getsource(instance._vm_main);node=next(n for n in ast.parse(source).body if isinstance(n,ast.FunctionDef))
    nodes=[n for n in node.body if isinstance(n,(ast.Import,ast.ImportFrom,ast.Assign,ast.FunctionDef)) and not(isinstance(n,ast.FunctionDef) and n.name=='launch')]
    canonical='\n'.join(ast.get_source_segment(source,n)for n in nodes)
    text=inspect.getsource(_main);marker='    _CANONICAL_INSTANCE_DEFINITIONS()\n'
    if text.count(marker)!=1:raise ValueError('windows_packet_source')
    text=text.replace(marker,''.join('    '+line+'\n'for line in canonical.splitlines()))
    bindings={'SPEC':spec.as_dict(),'SETUP':setup,'CONTEXT':context,'PROVIDER':provider,'URI':binding['uri'],'DOMAIN':binding['domain'],'XML_SHA':binding['xmlSha256'],'SOCKET_PATH':str(PurePosixPath(spec.root).parent/'.cache/libvirt/virtqemud-sock')if provider=='libvirt-windows'else None,
              'OPERATION':operation,'MODE':mode,'EXPECTED':expected,'RECOVERY_ID':recovery_id,'SESSION_SCRIPT':guest.powershell_source(setup['user']),
              'INTERACTIVE_SCRIPT':interactive_source,'LEASE_SCRIPT':lease,'SLEEP_SCRIPT':sleep_script,'UPDATE_POLICY_SCRIPT':update_policy_script,'ORIGINAL_SCRIPT':original_script,'IDLE_SCRIPT':idle_script,'RESERVATION':reservation,'ORIGINAL_HOST_PHASES':original_phases,'CREATOR_ENROLLED':creator_handle is not None}
    packet='\n'.join(key+'='+repr(value)for key,value in bindings.items())+'\n'+deployment.guest_rpc_definitions()+'\n'+host_work_module.protocol_source()+'\n'+creator_definitions+'\nwire=partial_wire=-1\n'+text+'\n_main()\n'
    compile(packet,'finite Windows readiness packet','exec');return packet.encode()
