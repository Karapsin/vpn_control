#!/usr/bin/env python3
"""Collect an original owned remote frame for the existing visual driver API.

Local files only: no guest action, SSH, credential read or visual verdict. The
operator proves native UAC activation/cancellation separately. capture-local
owns the existing HEAD/target-SHA gate and provenance stamp and names this
deployment explicitly as --target deployment:<deployment-id>; comparison and
individual image review remain required.
"""
from __future__ import annotations
import argparse,ast,base64,hashlib,io,json,os,re,stat,sys,uuid
from pathlib import Path
from PIL import Image

ROOT=Path(__file__).resolve().parents[1]
if str(ROOT)not in sys.path:sys.path.insert(0,str(ROOT))
from agent_tools.native_review_source_closure import _Held,generation

FRAME_OWNERS=('windows_vm_deploy.py','windows_vm_deploy_remote.py','windows_vm_instance.py','windows_vm_unattend.py','native_vm_spec.py')


def require(value,reason):
    if not value:raise ValueError(reason)


def pairs(rows):
    value={}
    for key,item in rows:
        require(key not in value,'duplicate JSON field');value[key]=item
    return value


def read(held,path,limit,*,private=True):
    """Bounded no-follow owned-file read, retained through output closure."""
    path=Path(path);parent=held.directory(str(path.parent))
    fd=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
    try:
        info=os.fstat(fd)
        require(stat.S_ISREG(info.st_mode)and info.st_uid==os.getuid()and info.st_nlink==1,'unowned evidence file')
        require(not info.st_mode&(0o077 if private else 0o022),'unsafe evidence permissions')
        require(0<info.st_size<=limit,'evidence size bound')
        raw=b''
        while len(raw)<info.st_size:
            chunk=os.read(fd,min(65536,info.st_size-len(raw)));require(chunk,'short evidence read');raw+=chunk
        require(generation(os.fstat(fd))==generation(info),'evidence changed during read')
        return held.read(str(path),hashlib.sha256(raw).hexdigest(),generation(info),max_bytes=limit)
    finally:os.close(fd)


def document(held,path,limit=131072,*,private=True,mapping=True):
    value=json.loads(read(held,path,limit,private=private),object_pairs_hook=pairs)
    require(not mapping or type(value)is dict,'evidence JSON object required');return value


def bindings(raw,names):
    value={}
    for node in ast.parse(raw).body:
        if isinstance(node,ast.Assign)and len(node.targets)==1 and isinstance(node.targets[0],ast.Name)and node.targets[0].id in names:
            name=node.targets[0].id;require(name not in value,'duplicate caller binding');value[name]=ast.literal_eval(node.value)
    require(set(value)==set(names),'missing caller binding');return value


def collect(root,*,deployment_id,operation_id,journal_id,manifest,scenes,output):
    require(os.name=='posix'and hasattr(os,'O_NOFOLLOW'),'POSIX capture coordinator required')
    root=Path(root).absolute()
    for value in (deployment_id,operation_id):require(type(value)is str and str(uuid.UUID(value))==value,'canonical operation UUID required')
    require(type(journal_id)is str and re.fullmatch('[0-9a-f]{32}',journal_id),'canonical journal ID required')
    require(Path(manifest).absolute()==root/'visual-tests/scenes.json','canonical visual manifest required')
    held=_Held()
    try:
        require(document(held,Path(scenes).absolute(),private=False,mapping=False)==['windows-uac'],'only windows-uac may be collected')
        inventory=document(held,Path(manifest),private=False)
        scene=[s for s in inventory['scenes']if s.get('id')=='windows-uac']
        require(len(scene)==1 and scene[0].get('geometry_required')is False and 'windows'in scene[0]['platforms'],'native Windows UAC scene required')
        intent=document(held,root/'.rag_index/windows-vm-deploy-intents'/(deployment_id+'.intent.json'))
        require(set(intent)=={'spec','setup','context','correlationId','mode','callerSha256'}and intent['mode']=='start','original deployment intent required')
        require(intent['spec']['deploymentId']==deployment_id and re.fullmatch('[0-9a-f]{32}',intent['correlationId']),'deployment identity mismatch')
        require(set(intent['setup'])=={'imageName','locale','user','administrator','purpose'}and intent['setup']['purpose']=='windowsUacVisual'and intent['setup']['locale']=='en-US','qualified visual-purpose deployment required')
        original=root/'.runtime/windows-vm-deploy'/intent['correlationId']/'caller.py'
        source=read(held,original,8*1024**2)
        require(hashlib.sha256(source).hexdigest()==intent['callerSha256'],'original start caller changed')
        wanted={'SPEC':intent['spec'],'SETUP':intent['setup'],'CONTEXT':intent['context'],'MODE':'start'}
        require(bindings(source,wanted)==wanted,'original start context mismatch')

        journal=root/'.runtime/windows-vm-deploy'/journal_id
        request=document(held,journal/'request.json')
        require(set(request)=={'spec','mode','correlationId','callerSha256'}and request['correlationId']==journal_id
                and request['mode']in ('frame','frame-collect')and request['spec']==intent['spec'],'original frame request mismatch')
        caller=read(held,journal/'caller.py',8*1024**2)
        require(hashlib.sha256(caller).hexdigest()==request['callerSha256'],'frame caller changed')
        expected={**{k:wanted[k]for k in ('SPEC','SETUP','CONTEXT')},'OPERATION_ID':operation_id,
            'LEAF':'setup-frame-'+uuid.UUID(operation_id).hex+'.png','PROBE':False,'RETURN_FRAME':True,
            'READ_EXISTING':request['mode']=='frame-collect','FRAME_INPUT':None}
        require(bindings(caller,expected)==expected,'frame operation/context mismatch')
        require(document(held,journal/'closing.json')=={'sourceClosing':True,'correlationId':journal_id},'frame source closing missing')
        terminal=document(held,journal/'native-terminal.json')
        require(terminal.get('complete')is True and type(terminal.get('returnCode'))is int and terminal['returnCode']==0
                and terminal.get('timeout')is False and terminal.get('overflow')is False and terminal.get('sendError')is None
                and terminal.get('eof')=={'stdout':True,'stderr':True},'original frame transport is incomplete')

        capsule=document(held,journal/'sources/manifest.json')
        require(capsule.get('schemaVersion')==1 and capsule.get('sourceClosingBeforeTransfer')is True
                and type(capsule.get('sources'))is list and 1<=len(capsule['sources'])<=64,'frame source capsule required')
        rows={r['name']:r for r in capsule['sources']}
        require(len(rows)==len(capsule['sources']),'duplicate captured source')
        for name in (*FRAME_OWNERS,'caller.py'):
            require(name in rows,'frame source owner missing');row=rows[name]
            origin=journal/'caller.py'if name=='caller.py'else root/'agent_tools'/name
            require(row['sourcePath']==str(origin),'frame source origin mismatch')
            raw=read(held,journal/'sources'/name,8*1024**2)
            require(type(row['bytes'])is int and len(raw)==row['bytes']and hashlib.sha256(raw).hexdigest()==row['sha256'],'captured frame source changed')
            require(read(held,origin,8*1024**2,private=name=='caller.py')==raw,'frame source differs from current owner')

        native=document(held,journal/'native-result.json',5*1024**2)
        require(native.get('state')=='observed','original native frame is unknown')
        capture=native.get('capture',{})
        require(type(capture)is dict and type(capture.get('eof'))is dict,'original native capture object required');eof=capture['eof']
        require(capture.get('complete')is True and type(capture.get('returnCode'))is int and capture['returnCode']==0
                and capture.get('timeout')is False and capture.get('refusal')is None
                and set(eof)in ({'stdout','tty'},{'stdout','stderr'})and all(v is True for v in eof.values()),'original inner frame transport is incomplete')
        frame=native['result']
        require(type(frame)is dict and set(frame)=={'engineeringOnly','state','deploymentId','operationId','frame','bytes','sha256','base64','nativeActionAllowed','replayAllowed'}
                and frame['engineeringOnly']is True and frame['state']=='frame-read-observed'
                and frame['deploymentId']==deployment_id and frame['operationId']==operation_id
                and frame['frame']==expected['LEAF']and frame['nativeActionAllowed']is False and frame['replayAllowed']is False
                and type(frame['bytes'])is int and 0<frame['bytes']<=3*1024**2,'canonical frame result required')
        raw=read(held,journal/'frame.png',3*1024**2)
        require(len(raw)==frame['bytes']and hashlib.sha256(raw).hexdigest()==frame['sha256']
                and base64.b64decode(frame['base64'],validate=True)==raw,'original frame bytes mismatch')
        with Image.open(io.BytesIO(raw))as image:
            require(image.format=='PNG'and image.size==(1280,800),'full-screen 1280x800 PNG required');image.load()
        held.finish()
        output=Path(output).absolute();parent=held.directory(str(output));path=output/'windows-uac.png'
        try:fd=os.open(path.name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=parent)
        except FileExistsError:require(read(held,path,3*1024**2)==raw,'existing output belongs to another capture')
        else:
            try:
                offset=0
                while offset<len(raw):
                    count=os.write(fd,raw[offset:]);require(count>0,'short output write');offset+=count
                os.fsync(fd)
            finally:os.close(fd)
            require(read(held,path,3*1024**2)==raw,'copied frame changed')
        held.finish()
        return {'deploymentId':deployment_id,'operationId':operation_id,'journalId':journal_id,'sha256':frame['sha256'],'bytes':len(raw),'visualReviewRequired':True}
    finally:held.close()


def collect_visual(root,*,deployment_id,visual_operation_id,manifest,scenes,output):
    """Collect the native-window pair retained by raise, only after this same prompt's verified close.

    The legacy frame collector above remains diagnostic-only: it supplies no trusted region.
    This path never contacts a host, guest or credential and never grants a visual verdict.
    """
    import tempfile
    from agent_tools import windows_uac_visual as visual
    from scripts import visual_region
    root=Path(root).absolute()
    for value in (deployment_id,visual_operation_id):
        require(type(value)is str and str(uuid.UUID(value))==value,'canonical operation UUID required')
    require(Path(manifest).absolute()==root/'visual-tests/scenes.json','canonical visual manifest required')
    held=_Held()
    try:
        require(document(held,Path(scenes).absolute(),private=False,mapping=False)==['windows-uac'],'only windows-uac may be collected')
        inventory=document(held,Path(manifest),private=False)
        require(any(row.get('id')=='windows-uac'and row.get('geometry_required')is False and 'windows'in row.get('platforms',[])for row in inventory['scenes']),
                'native Windows UAC scene required')
        intent=document(held,root/'.rag_index/windows-vm-deploy-intents'/(deployment_id+'.intent.json'))
        require(intent['mode']=='start'and intent['spec']['deploymentId']==deployment_id and intent['setup'].get('purpose')=='windowsUacVisual'
                and intent['setup']['locale']=='en-US','qualified visual-purpose deployment required')
        original=root/'.runtime/windows-vm-deploy'/intent['correlationId']/'caller.py'
        start_source=read(held,original,8*1024**2)
        require(hashlib.sha256(start_source).hexdigest()==intent['callerSha256'],'original start caller changed')
        require(bindings(start_source,('SPEC','SETUP','CONTEXT','MODE'))=={'SPEC':intent['spec'],'SETUP':intent['setup'],
                'CONTEXT':intent['context'],'MODE':'start'},'original start context mismatch')
        for module in (visual,visual.uac,visual.bounds):
            owner=read(held,root/'agent_tools'/Path(module.__file__).name,8*1024**2,private=False)
            require(module._EXECUTING_CODE==compile(owner,module.__file__,'exec',dont_inherit=True),'visual source differs from loaded owner')
        require(read(held,root/'agent_tools/windows_uac_visual_bounds.cs',8*1024**2,private=False).decode('ascii')==visual.bounds.LAUNCHER,'visual launcher differs from loaded source')
        require(read(held,root/'agent_tools/windows_uac_visual_bounds_bootstrap.ps1',8*1024**2,private=False).decode('ascii')==visual.bounds.BOOTSTRAP,'visual compiler bootstrap differs from loaded source')
        binding={'provider':'raw-qemu-windows','spec':intent['spec'],'setup':intent['setup'],'context':intent['context'],
                 'uri':None,'domain':None,'xmlSha256':None}
        directory=root/'.runtime/windows-uac-visual'/visual_operation_id
        operation=document(held,directory/'intent.json')
        require(operation=={'operationId':visual_operation_id,'deploymentId':deployment_id,'host':intent['spec']['host'],'replayAllowed':False},
                'visual deployment operation mismatch')
        for step in ('raise','cancel'):
            source=read(held,directory/(step+'.py'),8*1024**2)
            request=document(held,directory/(step+'.intent.json'))
            require(request=={'operationId':visual_operation_id,'step':step,'sourceSha256':hashlib.sha256(source).hexdigest(),'replayAllowed':False},
                    'visual original caller changed')
            # The producer's original source and the current reviewed owner must agree.
            require(source==visual.program(binding,'uac-visual-'+step,visual_operation_id),'visual source differs from current owner')
        raised=document(held,directory/'raise.result.json');closed=document(held,directory/'cancel.result.json')
        common={'operationId':visual_operation_id,'deploymentId':deployment_id,'replayAllowed':False}
        require(all(raised.get(k)==v and type(raised.get(k))is type(v)for k,v in common.items())
                and raised.get('step')=='raise'and raised.get('state')=='visual-prompt-raised'and raised.get('promptAnswered')is False,
                'trusted raised prompt required')
        require(all(closed.get(k)==v and type(closed.get(k))is type(v)for k,v in common.items())
                and closed.get('step')=='cancel'and closed.get('state')=='visual-prompt-closed'and closed.get('promptClosed')is True
                and closed.get('approvalSucceeded')is False,'verified visual prompt close required')
        capture=raised.get('capture')
        require(type(capture)is dict and set(capture)=={'region','consent','attempts','framesSha256','collectorReceipts'}and type(capture['attempts'])is int
                and 2<=capture['attempts']<=20,'trusted native bounds and stable pair required')
        visual._uac_visual_receipts(capture,deployment=deployment_id)
        region=capture['region'];target=region['parts'][0]['target']
        consent=dict(capture['consent'])
        require(set(consent)=={'pid','birth','sessionId'}and target['processBirth']==consent['birth']and target['sessionId']==consent['sessionId'],
                'native consent process identity mismatch')
        consent['windows']=[{key:target[key]for key in ('hwnd','pid','desktop','windowClass','rect','bounds','dpi','collectorSessionId','occluded')}]
        require(region==visual._uac_visual_region(consent,*region['frame_size']),'trusted consent window identity required')
        require(region['frame_size']==[1280,800],'full-screen 1280x800 PNG required')
        require(type(capture['framesSha256'])is list and len(capture['framesSha256'])==2,'two consecutive full frames required')
        paths=[]
        for index,digest in enumerate(capture['framesSha256'],1):
            raw=read(held,directory/('capture-%d.ppm'%index),16*1024**2)
            require(hashlib.sha256(raw).hexdigest()==digest,'retained full frame digest mismatch')
            path=directory/('capture-%d.png'%index)
            require(read(held,path,20*1024**2)==visual.uac._png(raw),'retained PNG differs from original full frame')
            paths.append(path)
        held.finish()
        with tempfile.TemporaryDirectory(prefix='vpn-control-uac-crop-')as temporary:
            stage=Path(temporary)
            record=visual_region.crop_frames(platform='windows',scene_id='windows-uac',frames=paths,region=region,output=stage)
            record['source']['visual_operation_id']=visual_operation_id
            record['source']['deployment_id']=deployment_id
            record['source']['collector_receipts']=capture['collectorReceipts']
            record['stable_frame']['native_attempts']=capture['attempts']
            (stage/'windows-uac.region.json').write_text(json.dumps(record,indent=2,sort_keys=True)+'\n')
            held.finish()
            output=Path(output).absolute();parent=held.directory(str(output))
            values={name:(stage/name).read_bytes()for name in ('windows-uac.png','windows-uac.frame.png','windows-uac.region.json')}
            for name,raw in values.items():
                if os.path.lexists(output/name):require(read(held,output/name,20*1024**2)==raw,'existing output belongs to another capture')
            for name,raw in values.items():
                if os.path.lexists(output/name):continue
                fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=parent)
                try:
                    with os.fdopen(fd,'wb',closefd=False)as stream:stream.write(raw);stream.flush();os.fsync(fd)
                finally:os.close(fd)
                require(read(held,output/name,20*1024**2)==raw,'copied capture changed')
            held.finish()
        return {'deploymentId':deployment_id,'visualOperationId':visual_operation_id,'sha256':hashlib.sha256(values['windows-uac.png']).hexdigest(),
                'regionEvidence':True,'promptClosed':True,'visualReviewRequired':True}
    finally:held.close()


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--deployment-id',required=True);parser.add_argument('--operation-id');parser.add_argument('--journal-id')
    parser.add_argument('--visual-operation-id',help='collect the native pair retained by the visual raise after verified close')
    parser.add_argument('--platform',required=True,choices=('windows',));parser.add_argument('--target',required=True);parser.add_argument('--manifest',type=Path,required=True)
    parser.add_argument('--scenes',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args(argv)
    try:
        require(args.target=='deployment:'+args.deployment_id,'explicit deployment target mismatch')
        if args.visual_operation_id:
            require(args.operation_id is None and args.journal_id is None,'visual pair and legacy frame selectors cannot be mixed')
            collect_visual(ROOT,deployment_id=args.deployment_id,visual_operation_id=args.visual_operation_id,manifest=args.manifest,scenes=args.scenes,output=args.output)
        else:
            require(args.operation_id is not None and args.journal_id is not None,'a visual operation or diagnostic frame operation is required')
            collect(ROOT,deployment_id=args.deployment_id,operation_id=args.operation_id,journal_id=args.journal_id,manifest=args.manifest,scenes=args.scenes,output=args.output)
    except (OSError,ValueError,KeyError,TypeError)as error:
        print('Remote Windows frame collection refused: '+str(error),file=sys.stderr);return 1
    return 0


if __name__=='__main__':raise SystemExit(main())
