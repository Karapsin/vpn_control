#!/usr/bin/env python3
"""Collect an original owned remote frame for the existing visual driver API.

Local files only: no guest action, SSH, credential read or visual verdict. The
operator proves native UAC activation/cancellation separately. capture-local
owns the existing HEAD/target-SHA gate and provenance stamp and names this
deployment explicitly as --target deployment:<deployment-id>; comparison and
individual image review remain required.
"""
from __future__ import annotations
import argparse,ast,base64,hashlib,io,json,os,re,stat,subprocess,sys,uuid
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


def _original_visual_pair(held, root, deployment_id, visual_operation_id, target_sha, *, verify_current_source=False):
    """Hold the exact published operation, its positive close and both original frames."""
    from agent_tools import windows_uac_visual as visual
    for value in (deployment_id,visual_operation_id):
        require(type(value)is str and str(uuid.UUID(value))==value,'canonical operation UUID required')
    require(type(target_sha)is str and re.fullmatch(r'[0-9a-f]{40}',target_sha),'exact visual target SHA required')
    intent=document(held,root/'.rag_index/windows-vm-deploy-intents'/(deployment_id+'.intent.json'))
    require(intent['mode']=='start'and intent['spec']['deploymentId']==deployment_id and intent['setup'].get('purpose')=='windowsUacVisual'
            and intent['setup']['locale']=='en-US','qualified visual-purpose deployment required')
    require(type(intent['correlationId'])is str and re.fullmatch('[0-9a-f]{32}',intent['correlationId']),
            'original start correlation required')
    original=root/'.runtime/windows-vm-deploy'/intent['correlationId']/'caller.py'
    start_source=read(held,original,8*1024**2)
    require(hashlib.sha256(start_source).hexdigest()==intent['callerSha256'],'original start caller changed')
    context={'SPEC':intent['spec'],'SETUP':intent['setup'],'CONTEXT':intent['context']}
    require(bindings(start_source,('SPEC','SETUP','CONTEXT','MODE'))=={**context,'MODE':'start'},'original start context mismatch')
    if verify_current_source:
        require(visual._published_visual_source(root)==target_sha,'current published visual source differs from target')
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
    proof={'visual_operation_id':visual_operation_id,'deployment_id':deployment_id,'source_commit':target_sha}
    results={}
    for step in ('raise','cancel'):
        request=document(held,directory/(step+'.intent.json'))
        require(request.get('sourceCommit')==target_sha,'visual original source commit is absent or differs from target')
        source=read(held,directory/(step+'.py'),8*1024**2)
        mode='uac-visual-'+step
        packet_sha=hashlib.sha256(source).hexdigest()
        require(request=={'operationId':visual_operation_id,'step':step,'sourceSha256':packet_sha,
                          'sourceCommit':target_sha,'replayAllowed':False},'visual original caller changed')
        proof[step+'_packet_sha256']=packet_sha
        if verify_current_source:
            require(source==visual.program(binding,mode,visual_operation_id),'visual source differs from current owner')
        else:
            fields={**context,'MODE':mode,'OPERATION':visual_operation_id}
            require(bindings(source,fields)==fields,'visual original packet binding differs')
        if step=='raise':
            resources=bindings(source,('CHILD','LAUNCHER','UAC_NATIVE_WINDOW','UAC_BOUNDS_CHILD_SHA','UAC_BOUNDS_CONTROLLER_SHA'))
            require(all(type(value)is str for value in resources.values())
                    and resources['CHILD'].count('__NATIVE_WINDOW__')==1,'visual original native resource bindings')
            child=resources['CHILD'].replace('__NATIVE_WINDOW__',resources['UAC_NATIVE_WINDOW'])
            child_sha=hashlib.sha256(child.encode('ascii')).hexdigest()
            controller_sha=hashlib.sha256(resources['LAUNCHER'].encode('ascii')).hexdigest()
            require((child_sha,controller_sha)==(resources['UAC_BOUNDS_CHILD_SHA'],resources['UAC_BOUNDS_CONTROLLER_SHA']),
                    'visual original native resource digest differs')
            proof.update(bounds_child_sha256=child_sha,bounds_controller_sha256=controller_sha)
        result=read(held,directory/(step+'.result.json'),131072)
        proof[step+'_result_sha256']=hashlib.sha256(result).hexdigest()
        results[step]=json.loads(result,object_pairs_hook=pairs)
    raised,closed=results['raise'],results['cancel']
    common={'operationId':visual_operation_id,'deploymentId':deployment_id,'replayAllowed':False}
    require(type(raised)is dict and set(raised)-{'capture'}==set(common)|{'step','state','promptOpen','promptAnswered','pointerParked',
            'consentAgeSeconds','frameSha256'} and all(raised.get(k)==v and type(raised.get(k))is type(v)for k,v in common.items())
            and raised['step']=='raise'and raised['state']=='visual-prompt-raised'and raised['promptAnswered']is False
            and raised['promptOpen']is True and raised['pointerParked']is True and type(raised['consentAgeSeconds'])is int
            and 0<=raised['consentAgeSeconds']<visual.uac.PROMPT_AGE_SECONDS and type(raised['frameSha256'])is str
            and re.fullmatch('[0-9a-f]{64}',raised['frameSha256']),
            'trusted raised prompt required')
    require(type(closed)is dict and set(closed)==set(common)|{'step','state','promptClosed','escSent','framesDuringPrompt','approvalSucceeded'}
            and all(closed.get(k)==v and type(closed.get(k))is type(v)for k,v in common.items()) and closed['step']=='cancel'
            and closed['state']=='visual-prompt-closed'and closed['promptClosed']is True and closed['approvalSucceeded']is False
            and type(closed['escSent'])is bool and type(closed['framesDuringPrompt'])is list and len(closed['framesDuringPrompt'])<=16
            and all(visual.uac._canonical(item)for item in closed['framesDuringPrompt']),'verified visual prompt close required')
    capture=raised.get('capture')
    require(type(capture)is dict and set(capture)=={'region','consent','attempts','framesSha256','collectorReceipts'}and type(capture['attempts'])is int
            and 2<=capture['attempts']<=20,'trusted native bounds and stable pair required')
    visual._uac_visual_receipts(capture,deployment=deployment_id,child_sha=proof['bounds_child_sha256'],
                                controller_sha=proof['bounds_controller_sha256'])
    region=capture['region']
    require(region['frame_size']==[1280,800],'full-screen 1280x800 PNG required')
    require(type(capture['framesSha256'])is list and len(capture['framesSha256'])==2,'two consecutive full frames required')
    paths=[];crops=[];digests=[]
    for index,digest in enumerate(capture['framesSha256'],1):
        raw=read(held,directory/('capture-%d.ppm'%index),16*1024**2)
        require(hashlib.sha256(raw).hexdigest()==digest,'retained full frame digest mismatch')
        path=directory/('capture-%d.png'%index)
        png=read(held,path,20*1024**2)
        require(png==visual.uac._png(raw),'retained PNG differs from original full frame')
        paths.append(path);crops.append(visual._uac_visual_crop(raw,region));digests.append(hashlib.sha256(png).hexdigest())
    require(crops[0]==crops[1] and crops[0]!=crops[0][:3]*(len(crops[0])//3),'no two consecutive matching nonflat native crops')
    proof['collector_receipts']=capture['collectorReceipts']
    return paths,region,proof,digests,capture['attempts']


def verify_collected_visual(root, target_sha, directory, *, verify_current_source=False):
    """Re-verify a collected secure-desktop scene against the original local custody without writing."""
    from scripts import visual_region
    root=Path(root).absolute();directory=Path(directory).absolute()
    held=_Held()
    try:
        record=document(held,directory/'windows-uac.region.json',private=False)
        source=record['source']
        _,region,proof,digests,attempts=_original_visual_pair(
            held,root,source['deployment_id'],source['visual_operation_id'],target_sha,
            verify_current_source=verify_current_source)
        require(source=={**proof,'crop_step':'scripts/visual_region.py','frame_sha256':digests[1]},
                'collected visual source proof differs from the original')
        require(record['frame_size']==region['frame_size'] and record['screen']==[0,0,*region['frame_size']]
                and record['occlusion']==region['occlusion']
                and record['parts']==[{**region['parts'][0],'offset':[0,0]}]
                and record['stable_frame']=={'attempts':2,'max_attempts':2,'frames_sha256':digests,'native_attempts':attempts},
                'collected visual region differs from the original')
        frame=read(held,directory/'windows-uac.frame.png',20*1024**2,private=False)
        require(hashlib.sha256(frame).hexdigest()==digests[1],'collected visual frame differs from the original')
        read(held,directory/'windows-uac.png',20*1024**2,private=False)
        require(visual_region.check_scene('windows','windows-uac',directory)==record,'collected visual region changed')
        held.finish()
        return record
    finally:held.close()


class _CheckoutChanged(ValueError):
    pass


def _checkout_head(root):
    from agent_tools import committed_source
    try:
        return committed_source._git(root,'rev-parse','HEAD').decode('ascii').strip()
    except (OSError,ValueError,subprocess.SubprocessError) as error:
        raise _CheckoutChanged('visual collection checkout unavailable') from error


def collect_visual(root,*,deployment_id,visual_operation_id,manifest,scenes,output,target_sha=None):
    """Collect a verified closed native-window pair for its own published source."""
    import tempfile
    from scripts import visual_region
    root=Path(root).absolute()
    opening_head=_checkout_head(root)
    if target_sha is None:target_sha=opening_head
    require(target_sha==opening_head,'visual collection target does not match checked-out HEAD')
    require(Path(manifest).absolute()==root/'visual-tests/scenes.json','canonical visual manifest required')
    held=_Held()
    try:
        require(document(held,Path(scenes).absolute(),private=False,mapping=False)==['windows-uac'],'only windows-uac may be collected')
        inventory=document(held,Path(manifest),private=False)
        require(any(row.get('id')=='windows-uac'and row.get('geometry_required')is False and 'windows'in row.get('platforms',[])for row in inventory['scenes']),
                'native Windows UAC scene required')
        paths,region,proof,digests,attempts=_original_visual_pair(
            held,root,deployment_id,visual_operation_id,target_sha,verify_current_source=True)
        held.finish()
        with tempfile.TemporaryDirectory(prefix='vpn-control-uac-crop-')as temporary:
            stage=Path(temporary)
            record=visual_region.crop_frames(platform='windows',scene_id='windows-uac',frames=paths,region=region,output=stage)
            record['source'].update(proof)
            require(record['stable_frame']['frames_sha256']==digests,'collected visual frames changed')
            record['stable_frame']['native_attempts']=attempts
            (stage/'windows-uac.region.json').write_text(json.dumps(record,indent=2,sort_keys=True)+'\n')
            held.finish()
            output=Path(output).absolute();parent=held.directory(str(output))
            values={name:(stage/name).read_bytes()for name in ('windows-uac.png','windows-uac.frame.png','windows-uac.region.json')}
            for name,raw in values.items():
                if os.path.lexists(output/name):require(read(held,output/name,20*1024**2)==raw,'existing output belongs to another capture')
            created={}
            try:
                if _checkout_head(root)!=target_sha:raise _CheckoutChanged('visual collection checkout changed before emission')
                for name,raw in values.items():
                    if os.path.lexists(output/name):continue
                    fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=parent)
                    try:
                        with os.fdopen(fd,'wb',closefd=False)as stream:stream.write(raw);stream.flush();os.fsync(fd)
                        created[name]=generation(os.fstat(fd))
                    finally:os.close(fd)
                    require(read(held,output/name,20*1024**2)==raw,'copied capture changed')
                held.finish()
                if _checkout_head(root)!=target_sha:raise _CheckoutChanged('visual collection checkout changed during emission')
            except _CheckoutChanged:
                for name,pin in created.items():
                    try:
                        current=os.stat(name,dir_fd=parent,follow_symlinks=False)
                    except FileNotFoundError:
                        continue
                    if generation(current)==pin:os.unlink(name,dir_fd=parent)
                raise
        return {'deploymentId':deployment_id,'visualOperationId':visual_operation_id,'sha256':hashlib.sha256(values['windows-uac.png']).hexdigest(),
                'regionEvidence':True,'promptClosed':True,'visualReviewRequired':True}
    finally:held.close()


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--deployment-id',required=True);parser.add_argument('--operation-id');parser.add_argument('--journal-id')
    parser.add_argument('--visual-operation-id',help='collect the native pair retained by the visual raise after verified close')
    parser.add_argument('--platform',required=True,choices=('windows',));parser.add_argument('--target',required=True);parser.add_argument('--manifest',type=Path,required=True)
    parser.add_argument('--target-sha',help='exact published source of the original visual steps; defaults to HEAD')
    parser.add_argument('--scenes',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args(argv)
    try:
        require(args.target=='deployment:'+args.deployment_id,'explicit deployment target mismatch')
        if args.visual_operation_id:
            require(args.operation_id is None and args.journal_id is None,'visual pair and legacy frame selectors cannot be mixed')
            collect_visual(ROOT,deployment_id=args.deployment_id,visual_operation_id=args.visual_operation_id,
                           manifest=args.manifest,scenes=args.scenes,output=args.output,target_sha=args.target_sha)
        else:
            require(args.operation_id is not None and args.journal_id is not None,'a visual operation or diagnostic frame operation is required')
            collect(ROOT,deployment_id=args.deployment_id,operation_id=args.operation_id,journal_id=args.journal_id,manifest=args.manifest,scenes=args.scenes,output=args.output)
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError)as error:
        print('Remote Windows frame collection refused: '+str(error),file=sys.stderr);return 1
    return 0


if __name__=='__main__':raise SystemExit(main())
