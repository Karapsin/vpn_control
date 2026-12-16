"""Finite read-only scoped-TUN actor custody in an admitted SYSTEM observer.

No launch/stop/elevation/repair API. The current source/runtime-bound SYSTEM
collection Owner is a real prerequisite, not minted by this module. Original
helper/runtime handles remain retained between ready and explicit OFF stages.
"""
from __future__ import annotations
import base64
import struct
import time
import ctypes
import hashlib
from pathlib import Path, PureWindowsPath
from ctypes import wintypes as W
import json
import os
import re

STAGE=re.compile('vpn-control-vpn-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')  # windows-vpn-broker.cs
STAGE_ENTRIES=256


def require(value, code):
    if not value:raise ValueError(code)


def command_line(process):
    """The process's own command line from its PEB, through the handle the custody already holds (QUERY_LIMITED)."""
    n=process.native.n
    query=n.NtQueryInformationProcess
    query.argtypes,query.restype=(W.HANDLE,ctypes.c_ulong,ctypes.c_void_p,ctypes.c_ulong,ctypes.POINTER(ctypes.c_ulong)),ctypes.c_long
    size=ctypes.c_ulong(0);buffer=ctypes.create_string_buffer(65536+64)
    require(query(process.handle,60,buffer,len(buffer),ctypes.byref(size))==0,'tun-helper-command-line-read')
    class UnicodeString(ctypes.Structure):
        _fields_=[('length',ctypes.c_ushort),('maximum',ctypes.c_ushort),('buffer',ctypes.c_void_p)]
    text=UnicodeString.from_buffer(buffer)
    require(0<text.length<=65534 and text.length%2==0,'tun-helper-command-line-bound')
    return ctypes.wstring_at(text.buffer,text.length//2)


def split(text):
    """CommandLineToArgvW: how the broker's own Main received its arguments."""
    shell=ctypes.WinDLL('shell32',use_last_error=True)
    convert=shell.CommandLineToArgvW
    convert.argtypes,convert.restype=(W.LPCWSTR,ctypes.POINTER(ctypes.c_int)),ctypes.POINTER(W.LPWSTR)
    count=ctypes.c_int(0);values=convert(text,ctypes.byref(count))
    require(bool(values) and 0<count.value<=16,'tun-helper-command-line-split')
    try:return [values[index] for index in range(count.value)]
    finally:ctypes.windll.kernel32.LocalFree(values)


def helper_invocation(request, process):
    """The broker's pipe, from its own argv: [image, pipe, owner pid, owner creation, owner SID, runtime digest].

    The pipe exists only there (the job census reads argv too); the rest must name this row's owner and runtime."""
    argv=split(command_line(process));owner=request['ownerActor']
    require(len(argv)==6 and STAGE.fullmatch(argv[1]) and argv[2]==str(owner['pid'])
            and argv[3]==str(owner['creationFileTime']) and argv[4]==request['context']['ordinarySid']
            and argv[5]==request['runtimeImageSha256'],'tun-helper-invocation')
    return {'pipeName':argv[1]}


def path_rows(value, context=()):
    """Every `path` key of a sing-box config: its context (arrays as *), its object's type and its value."""
    rows=[]
    if type(value) is dict:
        for key,child in value.items():
            if key=='path':
                rows.append({'context':'.'.join(context),'type':value.get('type'),'value':child if type(child) is str else None})
            else:rows+=path_rows(child,context+(key,))
    elif type(value) is list:
        for child in value:rows+=path_rows(child,context+('*',))
    return rows


def public_fingerprint(text):
    """The public half of an inline OpenSSH private key, as OpenSSH prints its fingerprint; None for anything else.

    The container's header holds the public key blob before any private field, so nothing secret is decoded."""
    import base64,struct
    lines=text.strip().splitlines() if type(text) is str else []
    if len(lines)<3 or lines[0]!='-----BEGIN OPENSSH PRIVATE KEY-----' or lines[-1]!='-----END OPENSSH PRIVATE KEY-----':
        return None
    try:body=base64.b64decode(''.join(lines[1:-1]),validate=True)
    except ValueError:return None
    magic=b'openssh-key-v1\0'
    if not body.startswith(magic):return None
    at=len(magic)
    for _ in range(3):  # cipher, kdf, kdf options
        if at+4>len(body):return None
        at+=4+struct.unpack('>I',body[at:at+4])[0]
    if at+8>len(body) or struct.unpack('>I',body[at:at+4])[0]!=1:return None
    size=struct.unpack('>I',body[at+4:at+8])[0];blob=body[at+8:at+8+size]
    if len(blob)!=size:return None
    return 'SHA256:'+base64.b64encode(hashlib.sha256(blob).digest()).decode('ascii').rstrip('=')


def stage_observation(owner, receipts, request):
    """The broker's protected stage as SYSTEM reads it: the runtime image's parent under ProgramData, its entries, and
    from its captured config every `path`, the cache file, the local rule sets with their bytes' digests, and each ssh
    outbound's key form with the public fingerprint of an inline key. Nothing here judges: the cases do."""
    image=receipts.canonical_path(request['runtimeImagePath'])
    stage=image.parent
    require(image.name.casefold()=='sing-box.exe' and STAGE.fullmatch(stage.name)
            and stage.parent==receipts.canonical_path(request['context']['programData']),'tun-runtime-private-stage')
    names=os.listdir(str(stage))
    require(len(names)<=STAGE_ENTRIES,'tun-stage-entry-bound')
    observed=receipts.FileObservation(owner,str(stage/'config.json'))
    try:config=json.loads(observed.read(32*1024*1024));security=observed.opening['security']
    finally:observed.close()
    require(type(config) is dict,'tun-stage-config-object')
    cache=(config.get('experimental') or {}).get('cache_file')
    rule_sets=[]
    for item in (config.get('route') or {}).get('rule_set') or []:
        if type(item) is not dict or item.get('type')!='local':continue
        path=item.get('path')
        # Only a copy inside the protected stage is read: SYSTEM never opens a path the user's config named elsewhere.
        if type(path) is not str or not str(receipts.canonical_path(path)).casefold().startswith(str(stage).casefold()+'\\'):
            rule_sets.append({'tag':item.get('tag'),'path':path,'sha256':None,'sizeBytes':None});continue
        held=receipts.FileObservation(owner,path)
        try:raw=held.read(32*1024*1024)
        finally:held.close()
        rule_sets.append({'tag':item.get('tag'),'path':path,'sha256':hashlib.sha256(raw).hexdigest(),'sizeBytes':len(raw)})
    ssh=[{'tag':item.get('tag'),'privateKeyInline':type(item.get('private_key')) is str,'privateKeyPath':'private_key_path' in item,
          'inlinePublicFingerprint':public_fingerprint(item.get('private_key'))}
         for item in config.get('outbounds') or [] if type(item) is dict and item.get('type')=='ssh']
    return {'path':str(stage),'name':stage.name,'entries':sorted(names),'configSecurity':security,'paths':path_rows(config),
            'cache':None if type(cache) is not dict else {'enabled':cache.get('enabled'),'path':cache.get('path')},
            'ruleSets':rule_sets,'ssh':ssh}


def source_guard(owner, request):
    require(owner.native.token()['sid']=='S-1-5-18' and owner.native.token()['elevation']==1,
            'tun-read-only-system-collection-owner-required')
    require(request['context']['bootIdentifier']==owner.native.boot_identifier(), 'tun-current-native-boot')
    key=str(Path(__file__)).casefold()
    require(key in owner.by_path and owner.by_path[key].record['sha256']==request['collectorSourceSha256'],
            'tun-actual-current-collector-source-pin')
    owner.guard()


def validate(request, receipts):
    required={'schemaVersion','ordinaryTaskOperationId','productOperationId','originRequestId','controllerId',
        'collectorSourceSha256','sourceSha','context','ownerActor','guiActor','helperActor','runtimeActor',
        'helperImagePath','helperImageSha256','runtimeImagePath','runtimeImageSha256','configuration'}
    if type(request)is dict and 'scopeObservation' in request:
        required.add('scopeObservation')
    require(type(request) is dict and set(request)==required and request['schemaVersion']==1
            and all(request[key] is not None for key in required-{'guiActor'}), 'tun-native-request-pending')
    for key in ('ordinaryTaskOperationId','productOperationId','originRequestId','controllerId'):
        receipts.canonical_uuid(request[key])
    require(re.fullmatch('[a-f0-9]{40}',request['sourceSha']) and all(re.fullmatch('[a-f0-9]{64}',request[key])
        for key in ('collectorSourceSha256','helperImageSha256','runtimeImageSha256')),
        'tun-native-source-artifact-pins')
    cf={'ordinarySid','ordinarySessionId','approvingAdminSid','bootIdentifier','programData','workspace'}
    require(type(request['context']) is dict and set(request['context'])==cf
            and request['context']['ordinarySid']!=request['context']['approvingAdminSid'],
            'tun-native-ordinary-approving-context')
    if 'scopeObservation' in request:validate_scope(request['scopeObservation'],request['context']['workspace'])
    config=request['configuration']
    require(type(config) is dict and set(config)=={'path','sha256','sizeBytes'}
            and receipts.canonical_path(config['path'])==receipts.canonical_path(request['context']['workspace'])/'runtime-config.json'
            and re.fullmatch('[a-f0-9]{64}',config['sha256'])
            and type(config['sizeBytes']) is int and 0<config['sizeBytes']<=32*1024*1024,
            'tun-actual-product-runtime-config-role')
    return request


# A private observer inside the already admitted SYSTEM TUN collector; no standalone entry point.
class _AuditApi:
    U32=ctypes.c_uint32;P=ctypes.c_void_p
    class US(ctypes.Structure):_fields_=[('Length',ctypes.c_uint16),('MaximumLength',ctypes.c_uint16),('Buffer',ctypes.c_void_p)]
    class OA(ctypes.Structure):_fields_=[('Length',ctypes.c_uint32),('RootDirectory',ctypes.c_void_p),('ObjectName',ctypes.c_void_p),('Attributes',ctypes.c_uint32),('SecurityDescriptor',ctypes.c_void_p),('SecurityQualityOfService',ctypes.c_void_p)]
    class IO(ctypes.Structure):_fields_=[('Status',ctypes.c_void_p),('Information',ctypes.c_size_t)]
    def __init__(self,owner):
        require(os.name=='nt'and ctypes.sizeof(ctypes.c_void_p)==8,'tun-audit-windows-amd64')
        require(callable(getattr(owner,'guard_context',None)),'tun-audit-qualified-context-guard')
        require(ctypes.sizeof(self.US)==16 and self.US.Buffer.offset==8 and ctypes.sizeof(self.OA)==48
            and self.OA.RootDirectory.offset==8 and self.OA.ObjectName.offset==16 and self.OA.Attributes.offset==24
            and self.OA.SecurityDescriptor.offset==32 and self.OA.SecurityQualityOfService.offset==40
            and ctypes.sizeof(self.IO)==16,'tun-audit-native-abi')
        self.owner=owner;self.k=ctypes.WinDLL('kernel32',use_last_error=True);self.n=ctypes.WinDLL('ntdll');self.a=ctypes.WinDLL('advapi32',use_last_error=True)
        p,u=self.P,self.U32;outp=ctypes.POINTER(p)
        self.k.CreateFileW.argtypes=(ctypes.c_wchar_p,u,u,p,u,u,p);self.k.CreateFileW.restype=p
        self.k.CloseHandle.argtypes=(p,);self.k.CloseHandle.restype=ctypes.c_int
        self.k.GetFileInformationByHandle.argtypes=(p,ctypes.POINTER(u));self.k.GetFileInformationByHandle.restype=ctypes.c_int
        self.k.GetFileInformationByHandleEx.argtypes=(p,ctypes.c_int,p,u);self.k.GetFileInformationByHandleEx.restype=ctypes.c_int
        self.k.GetFinalPathNameByHandleW.argtypes=(p,ctypes.c_wchar_p,u,u);self.k.GetFinalPathNameByHandleW.restype=u
        self.k.GetFileType.argtypes=(p,);self.k.GetFileType.restype=u
        self.k.ReadFile.argtypes=(p,p,u,ctypes.POINTER(u),p);self.k.ReadFile.restype=ctypes.c_int
        self.k.SetFilePointerEx.argtypes=(p,ctypes.c_int64,ctypes.POINTER(ctypes.c_int64),u);self.k.SetFilePointerEx.restype=ctypes.c_int
        self.n.NtCreateFile.argtypes=(outp,u,ctypes.POINTER(self.OA),ctypes.POINTER(self.IO),p,u,u,u,u,p,u);self.n.NtCreateFile.restype=ctypes.c_int32
        self.a.GetSecurityInfo.argtypes=(p,u,u,outp,outp,outp,outp,outp);self.a.GetSecurityInfo.restype=u
        self.a.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes=(p,u,u,outp,ctypes.POINTER(u));self.a.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype=ctypes.c_int
        self.a.ConvertSidToStringSidW.argtypes=(p,outp);self.a.ConvertSidToStringSidW.restype=ctypes.c_int
        self.k.LocalFree.argtypes=(p,);self.k.LocalFree.restype=p
        self.active=[];self.opened=0;self.acks=[];self.uncertain=False;self.free_ok=True;self.end=None
    def budget(self):
        require(self.end is None or time.monotonic()<self.end,'tun-audit-deadline')
        self.owner.guard_context()
    def own(self,handle,path,directory):
        require(handle not in (None,0,ctypes.c_void_p(-1).value),'tun-audit-open')
        value={'handle':handle,'path':str(path),'directory':directory,'active':True};self.active.append(value);self.opened+=1
        require(self.opened<=24 and sum(x['active']for x in self.active)<=12,'tun-audit-handle-bound');return value
    def root(self):
        self.budget();return self.own(self.k.CreateFileW('C:\\',0x120081,7,None,3,0x02200000,None),'C:\\',True)
    def child(self,parent,name,directory):
        self.budget();require(type(directory)is bool and any(parent is x and x['active']and x['directory']for x in self.active),'tun-audit-owned-parent')
        require(type(name)is str and 0<len(name)<=255 and name not in ('.','..')and not any(c in name for c in '\\/:\0'),'tun-audit-one-component')
        chars=ctypes.create_unicode_buffer(name);s=self.US(len(name)*2,(len(name)+1)*2,ctypes.cast(chars,self.P))
        attributes=self.OA(ctypes.sizeof(self.OA),parent['handle'],ctypes.cast(ctypes.pointer(s),self.P),0x1040,None,None)
        h=self.P();io=self.IO();rc=self.n.NtCreateFile(ctypes.byref(h),0x120081 if directory else 0x80120080,ctypes.byref(attributes),ctypes.byref(io),None,0,7,1,0x200020|(1 if directory else 0x40),None,0)
        value=None
        if rc>=0 and h.value not in (None,0,ctypes.c_void_p(-1).value):value=self.own(h.value,PureWindowsPath(parent['path'])/name,directory)
        elif rc>=0 or h.value not in (None,0,ctypes.c_void_p(-1).value):self.uncertain=True
        require(value is not None,'tun-audit-relative-open');return value
    def close_one(self,value):
        require(any(value is x for x in self.active),'tun-audit-close-only-owned')
        if value['active']:
            value['active']=False;ok=bool(self.k.CloseHandle(value['handle']));self.acks.append(ok)
    def close(self):
        started=time.monotonic()
        for value in reversed(self.active):self.close_one(value)
        require(time.monotonic()-started<20,'tun-audit-own-close-deadline')
        require(not self.uncertain and all(self.acks)and self.free_ok,'tun-audit-own-close-unknown')
    def free(self,pointer):
        if pointer.value:
            ok=not self.k.LocalFree(pointer);self.free_ok&=ok
            require(ok,'tun-audit-localfree-unknown')
    def security(self,handle):
        self.budget()
        owner,group,dacl,sacl,sd=(self.P()for _ in range(5));text=self.P();sid=self.P();owned=[]
        try:
            rc=self.a.GetSecurityInfo(handle,1,5,ctypes.byref(owner),ctypes.byref(group),ctypes.byref(dacl),ctypes.byref(sacl),ctypes.byref(sd))
            if rc==0 and sd.value:owned.append(sd)
            elif sd.value:self.free_ok=False
            require(rc==0 and sd.value,'tun-audit-security')
            self.budget();count=self.U32();ok=self.a.ConvertSecurityDescriptorToStringSecurityDescriptorW(sd,1,5,ctypes.byref(text),ctypes.byref(count))
            if ok and text.value:owned.append(text)
            elif text.value:self.free_ok=False
            require(ok and text.value and count.value<=2048,'tun-audit-sddl')
            self.budget();ok=self.a.ConvertSidToStringSidW(owner,ctypes.byref(sid))
            if ok and sid.value:owned.append(sid)
            elif sid.value:self.free_ok=False
            require(ok and sid.value,'tun-audit-owner-sid')
            return {'ownerSid':ctypes.wstring_at(sid),'sddl':ctypes.wstring_at(text)}
        finally:
            failed=False
            for pointer in reversed(owned):
                try:self.free(pointer)
                except BaseException:failed=True
            require(not failed,'tun-audit-own-allocation-close-unknown')
    def info(self,value):
        self.budget()
        require(any(value is x and x['active']for x in self.active),'tun-audit-query-only-owned')
        row=(self.U32*13)();require(self.k.GetFileInformationByHandle(value['handle'],row),'tun-audit-file-info');return row
    def legacy(self,value):
        self.budget()
        row=self.info(value);return format(row[7],'08x')+format((row[11]<<32)|row[12],'016x')
    def snapshot(self,value):
        self.budget();h=value['handle'];row=self.info(value);directory=value['directory']
        self.budget();require(self.k.GetFileType(h)==1 and not row[0]&0x400 and bool(row[0]&0x10)==directory and(directory or row[10]==1),'tun-audit-type-links')
        self.budget();final=ctypes.create_unicode_buffer(1024);n=self.k.GetFinalPathNameByHandleW(h,final,1024,0)
        require(0<n<1024 and final.value.startswith('\\\\?\\')and final.value[4:].rstrip('\\').casefold()==value['path'].rstrip('\\').casefold(),'tun-audit-canonical-path')
        self.budget();identity=ctypes.create_string_buffer(24);require(self.k.GetFileInformationByHandleEx(h,18,identity,24),'tun-audit-file-id')
        return {'path':value['path'],'nativeId':identity.raw.hex(),'creationFileTime':str((row[2]<<32)|row[1]),'lastWriteFileTime':str((row[6]<<32)|row[5]),'attributes':row[0],'sizeBytes':(row[8]<<32)|row[9],'links':row[10],'security':self.security(h)}
    def inventory(self,stage):
        rows=[];names=set();total=0;buffer=ctypes.create_string_buffer(4096);done=False
        for turn in range(16):
            self.budget();ok=self.k.GetFileInformationByHandleEx(stage['handle'],20 if turn==0 else 19,buffer,4096)
            if not ok:
                require(ctypes.get_last_error()==18,'tun-audit-inventory-query');done=True;break
            raw=buffer.raw;at=0
            while True:
                require(at+88<=4096,'tun-audit-directory-row');nxt,length=struct.unpack_from('<I',raw,at)[0],struct.unpack_from('<I',raw,at+60)[0]
                require(0<length<=510 and length%2==0 and at+88+length<=4096,'tun-audit-directory-name')
                name=raw[at+88:at+88+length].decode('utf-16-le','strict')
                require(not any(c in name for c in '\\/:\0'),'tun-audit-directory-component')
                if name not in ('.','..'):
                    total+=length;require(len(rows)<256 and total<=2048 and name.casefold()not in names,'tun-audit-directory-cap');names.add(name.casefold())
                    size=struct.unpack_from('<q',raw,at+40)[0];require(size>=0,'tun-audit-directory-size')
                    rows.append({'name':name,'fileId':raw[at+72:at+88].hex(),'attributes':struct.unpack_from('<I',raw,at+56)[0],'reparseTag':struct.unpack_from('<I',raw,at+68)[0],'sizeBytes':size,'creationFileTime':str(struct.unpack_from('<Q',raw,at+8)[0]),'lastWriteFileTime':str(struct.unpack_from('<Q',raw,at+24)[0])})
                if nxt==0:break
                require(nxt>=88+length and nxt%8==0 and at+nxt<4096,'tun-audit-directory-next');at+=nxt
        require(done and len(json.dumps(rows,separators=(',',':')).encode())<=4096,'tun-audit-directory-complete-bound')
        return sorted(rows,key=lambda x:x['name'])
    def read_equal(self,value,record,cap=8192):
        opening=self.snapshot(value);record.update(opening=opening,firstBase64='',firstEof=False,secondEof=False,equal=False,secondComparedBytes=0)
        require(opening['sizeBytes']<=cap,'tun-audit-known-oversize');first=bytearray()
        for turn in range(2):
            if turn:
                self.budget();pos=ctypes.c_int64();require(self.k.SetFilePointerEx(value['handle'],0,ctypes.byref(pos),0)and pos.value==0,'tun-audit-seek')
            total=0;eof=False
            for call in range(16):
                self.budget();buffer=ctypes.create_string_buffer(1024);got=self.U32();ok=self.k.ReadFile(value['handle'],buffer,1024,ctypes.byref(got),None)
                require(got.value<=1024,'tun-audit-native-read-count');part=buffer.raw[:got.value]
                if not turn:
                    if total+len(part)>cap:record.update(overflowOffset=total,overflowChunkBase64=base64.b64encode(part).decode());raise ValueError('tun-audit-read-growth')
                    first.extend(part);record['firstBase64']=base64.b64encode(first).decode()
                elif bytes(first[total:total+len(part)])!=part or total+len(part)>len(first):
                    record.update(changedOffset=total,changedChunkBase64=base64.b64encode(part).decode());raise ValueError('tun-audit-changed-read')
                else:record['secondComparedBytes']=total+len(part)
                require(ok,'tun-audit-read-failed')
                if not part:eof=True;break
                total+=len(part)
            record['secondEof'if turn else'firstEof']=eof
            require(eof and total==opening['sizeBytes'],'tun-audit-full-eof')
        record.update(equal=True,sha256=hashlib.sha256(first).hexdigest(),closing=self.snapshot(value))
        require(record['opening']==record['closing'],'tun-audit-read-generation');return bytes(first)


def _scope_workspace(workspace,operation):
    require(workspace.name=='workspace'and workspace.parent.name=='VpnControlOrdinary-'+operation
        and workspace.drive.casefold()=='c:'and len(workspace.parts)==7
        and tuple(x.casefold()for x in workspace.parts[1:2]+workspace.parts[3:5])==('users','appdata','local')
        and re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}',workspace.parts[2]),'tun-audit-owned-workspace')


def capture_scope(owner,workspace,operation,ordinary_sid):
    """Read only the current ordinary user's private scope before requesting SYSTEM custody."""
    workspace=PureWindowsPath(workspace)
    _scope_workspace(workspace,operation)
    owner.guard()
    token=owner.native.token()
    require(token['sid']==ordinary_sid and token['elevation']==0,'tun-audit-ordinary-scope-token')
    api=_AuditApi(owner)
    api.end=time.monotonic()+60
    record={}
    try:
        parent=api.root()
        for name in workspace.parts[1:]:parent=api.child(parent,name,True)
        scope=api.child(parent,'runtime-resource-scope.json',False)
        raw=api.read_equal(scope,record,128)
        match=re.fullmatch(rb'\{"schemaVersion":1,"scopeId":"([a-f0-9-]{36})"}',raw)
        require(match is not None and record['opening']['security']['ownerSid']==ordinary_sid,'tun-audit-original-scope-record')
        named=api.child(parent,'runtime-resource-scope.json',False)
        require(api.snapshot(named)==record['opening'],'tun-audit-ready-scope-namespace')
        result={'scopeId':match.group(1).decode(),'scopeRecord':{'path':str(workspace/'runtime-resource-scope.json'),
            'parentIdentity':api.legacy(parent),'fileIdentity':api.legacy(scope),'sizeBytes':len(raw),
            'sha256':hashlib.sha256(raw).hexdigest()}}
        api.budget()
    finally:
        api.close()
    owner.guard()
    return result


def validate_scope(value,workspace):
    require(type(value)is dict and set(value)=={'scopeId','scopeRecord'} and type(value['scopeId'])is str
        and re.fullmatch('[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}',value['scopeId']),
        'tun-audit-ordinary-scope-proof')
    record=value['scopeRecord']
    raw=('{"schemaVersion":1,"scopeId":"'+value['scopeId']+'"}').encode()
    require(type(record)is dict and set(record)=={'path','parentIdentity','fileIdentity','sizeBytes','sha256'}
        and record['path']==str(PureWindowsPath(workspace)/'runtime-resource-scope.json')
        and type(record['sizeBytes'])is int and record['sizeBytes']==len(raw)
        and record['sha256']==hashlib.sha256(raw).hexdigest()
        and all(type(record[key])is str and re.fullmatch('[0-9a-f]{24}',record[key]) for key in ('parentIdentity','fileIdentity')),
        'tun-audit-ordinary-scope-proof')
    return value


class _TerminalAuditCustody:
    """Fixed two metadata children of this row's already native-verified runtime parent."""
    def __init__(self,request,owner,pure,stage_observation):
        self.request,self.owner,self.pure=request,owner,pure;self.api=None;self.ready=None;self.partial={};self.closed=False
        context=request['context'];stage=PureWindowsPath(request['runtimeImagePath']).parent
        require(stage.parent==PureWindowsPath(context['programData'])and str(stage.parent).casefold()=='c:\\programdata'and STAGE.fullmatch(stage.name),'tun-audit-admitted-stage')
        cache=stage_observation['cache']
        if cache is None or cache.get('enabled')is not True:return
        cache_path=PureWindowsPath(cache.get('path',''))
        match=re.fullmatch(r'cache-([a-f0-9-]{36})\.db',cache_path.name)
        if cache_path.parent!=stage or match is None:return  # No owned mutable metadata stage: old strict census remains.
        resource=pure._audit_canonical_uuid(match.group(1));workspace=PureWindowsPath(context['workspace'])
        _scope_workspace(workspace,request['ordinaryTaskOperationId'])
        proof=validate_scope(request.get('scopeObservation'),workspace)
        scope_id=pure._audit_canonical_uuid(proof['scopeId'])
        owner.guard()
        self.api=_AuditApi(owner);self.api.end=time.monotonic()+60
        try:
            self.root=self.api.root();self.parent=self.api.child(self.root,'ProgramData',True);self.stage=self.api.child(self.parent,stage.name,True)
            stage_pin=self.api.snapshot(self.stage);pure._audit_security(stage_pin,context['approvingAdminSid'],True)
            expected={'version':1,'jobId':stage.name.removeprefix('vpn-control-vpn-'),'scopeId':scope_id,'controllerId':request['controllerId'],
                'nativeOwner':{'pid':request['ownerActor']['pid'],'creationFileTime':request['ownerActor']['creationFileTime'],'sid':context['ordinarySid']},
                'scopeRecord':proof['scopeRecord'],
                'resources':[{'id':resource,'kind':'CACHE'}],
                'manifestNames':sorted({'sing-box.exe','config.json','received.json','runtime.log','cache.db',cache_path.name,'publication-'+resource+'.journal',
                    *(PureWindowsPath(x['path']).name for x in stage_observation['ruleSets']if PureWindowsPath(x['path']).parent==stage)})}
            self.api.budget();pure._audit_expected(expected);self.ready={'schemaVersion':1,'stage':stage_pin,'binding':expected}
            self.api.budget();owner.guard()
        except BaseException as error:
            try:
                if self.api:self.api.close()
            finally:
                owner.event('tun-terminal-audit-ready-unverified',{'readOnly':True,'state':'unknown',
                    'partial':self.partial,'reason':str(error)[:120],'replayAllowed':False})
            raise
    def finish(self):
        if self.ready is None:return None
        self.owner.guard()
        self.api.end=time.monotonic()+60;started=time.monotonic();r={};self.partial['off']=r
        try:
            r.update(schemaVersion=1,openingStage=self.api.snapshot(self.stage),entriesBefore=self.api.inventory(self.stage),files={})
            handles={name:self.api.child(self.stage,name,False)for name in ('.admission','terminal-resource-receipt')}
            for name,value in handles.items():
                item={};r['files'][name]=item;self.api.read_equal(value,item)
            r.update(closingStage=self.api.snapshot(self.stage),entriesAfter=self.api.inventory(self.stage))
            # Reopen the absolute named ancestors, not just descendants of a retained old directory.
            root=self.api.root();parent=self.api.child(root,'ProgramData',True);named=self.api.child(parent,PureWindowsPath(self.stage['path']).name,True)
            r['namedStage']=self.api.snapshot(named)
            for name in handles:r['files'][name]['named']=self.api.snapshot(self.api.child(named,name,False))
            self.api.budget()
        finally:
            self.api.close();self.closed=True;r['ownHandlesClosed']=True
        self.owner.guard();r['elapsedMs']=int((time.monotonic()-started)*1000)
        return r


class TunCustody:
    def __init__(self, request, collection_owner, receipts, observer):
        self.request=validate(request,receipts);self.owner=collection_owner
        self.receipts,self.observer=receipts,observer
        self.handles=[];self.ready=None;self.off=None;self.closed=False;self.publish_attempted=set();self.audit=None
        if not hasattr(collection_owner,'tun_custodies'):collection_owner.tun_custodies=[]
        collection_owner.tun_custodies.append(self)  # Before original native opens.
        source_guard(collection_owner,request)
        self.native=observer.WindowsNative()
        self.open_ready()

    def open_ready(self):
        r=self.request;c=r['context'];observations={}
        for role,elevated,sid in (('ownerActor',0,c['ordinarySid']),('guiActor',0,c['ordinarySid']),
            ('helperActor',1,c['approvingAdminSid']),('runtimeActor',1,c['approvingAdminSid'])):
            expected=r[role]
            if role=='guiActor' and expected is None:continue
            require(type(expected) is dict and set(expected)=={'pid','creationFileTime','image','sha256','sid','sessionId'}
                    and expected['sid']==sid and expected['sessionId']==c['ordinarySessionId'], 'tun-exact-'+role+'-role')
            process=self.native.open_process(expected['pid'],0x101410 if role=='helperActor' else 0x101000)
            self.handles.append((role,expected,process))
            value=process.describe();self.observer.require_identity(value,expected)
            require(process.wait()==258 and value['token']['elevated']==elevated
                    and value['token']['sessionId']==c['ordinarySessionId'], 'tun-current-'+role+'-token')
            if role in {'helperActor','runtimeActor'}:
                key='helper' if role=='helperActor' else 'runtime'
                require(self.receipts.canonical_path(expected['image'])==self.receipts.canonical_path(r[key+'ImagePath'])
                        and expected['sha256']==r[key+'ImageSha256'], 'tun-admitted-'+key+'-artifact')
            observations[role]={'pid':expected['pid'],**value}
        parents={row['pid']:row['parentPid'] for row in self.native.processes()}
        require(parents.get(r['runtimeActor']['pid'])==r['helperActor']['pid'], 'tun-runtime-not-exact-helper-child')
        helper=[item[2] for item in self.handles if item[0]=='helperActor'][0]
        modules=helper.modules()
        require(modules==helper.modules(), 'tun-helper-module-generation-changed')
        for module in modules:module.update(self.native.file_identity(module['path']))
        config=self.receipts.FileObservation(self.owner,r['configuration']['path'])
        try:
            raw=config.read(32*1024*1024)
            require(len(raw)==r['configuration']['sizeBytes'] and hashlib.sha256(raw).hexdigest()==r['configuration']['sha256'],
                    'tun-actual-runtime-config-digest')
            require(config.opening['security']['ownerSid']==c['ordinarySid'], 'tun-config-original-ordinary-owner')
            observations['configuration']={'sha256':hashlib.sha256(raw).hexdigest(),'sizeBytes':len(raw),
                'nativeFile':config.opening}
        finally:config.close()
        # The reserved cases read the broker's protected stage and its pipe only through this record.
        observations['stage']=stage_observation(self.owner,self.receipts,r)
        cache=observations['stage']['cache']
        if (cache is not None and cache.get('enabled')is True and
                re.fullmatch(r'cache-[a-f0-9-]{36}\.db',PureWindowsPath(cache.get('path','')).name)):
            role=self.owner.request['modules']['audit']
            require(PureWindowsPath(role['path']).name=='windows_tun_stages.py','tun-audit-fixed-held-module')
            pure=self.owner.module(role['path'],'_held_tun_audit_'+self.owner.request['operationId'].replace('-',''))
            self.audit=_TerminalAuditCustody.__new__(_TerminalAuditCustody)
            _TerminalAuditCustody.__init__(self.audit,r,self.owner,pure,observations['stage'])
            observations['stage']['terminalAuditExpected']=self.audit.ready
        invocation=helper_invocation(r,helper)
        self.current_live()
        self.ready={**self.identity('ready'),'observations':observations,'helperModules':modules,'helperInvocation':invocation,
            'runtimeParentPid':parents[r['runtimeActor']['pid']],'readOnly':True,
            'trafficAndPublicOperationCorrelationStillRequired':True}

    def identity(self,stage):
        return {key:self.request[key] for key in ('schemaVersion','ordinaryTaskOperationId','productOperationId',
            'originRequestId','controllerId','collectorSourceSha256','sourceSha','context')}|{'stage':stage}

    def current_live(self):
        require(not self.closed, 'tun-original-custody-closed')
        source_guard(self.owner,self.request)
        for role,expected,process in self.handles:
            actual=process.describe();self.observer.require_identity(actual,expected)
            require(process.wait()==258, 'tun-original-'+role+'-not-live')

    def after_off(self):
        """Only observes retained original handles after explicit public OFF."""
        require(not self.closed and self.ready is not None,'tun-original-ready-custody-required')
        source_guard(self.owner,self.request)
        results=[]
        for role,expected,process in self.handles:
            if role in {'helperActor','runtimeActor'}:
                times=process.times()
                require(times['creationFileTime']==expected['creationFileTime'] and process.wait()==0,
                        'tun-original-helper-runtime-not-signaled-after-off')
                results.append({'role':role,'pid':expected['pid'],'creationFileTime':expected['creationFileTime'],
                    'originalHandleSignaled':True,'times':times})
            else:
                self.observer.require_identity(process.describe(),expected)
                require(process.wait()==258,'tun-off-closed-ordinary-owner-or-gui')
        value={**self.identity('off'),'originalProcesses':results,'readOnly':True,
            'publicOffIntentAndTrafficClosureStillRequired':True}
        self.off=value  # Keep proof reachable even if later file publication fails.
        try:
            for _,_,process in reversed(self.handles):process.__exit__(None,None,None)
        except BaseException:
            if self.audit is not None and self.audit.api is not None:self.audit.api.close()
            raise
        self.closed=True
        try:
            value['terminalAudit']=self.audit.finish() if self.audit is not None else None
        except BaseException as error:
            self.owner.event('tun-terminal-audit-unverified',{'readOnly':True,'state':'unknown',
                'partial':getattr(self.audit,'partial',{}),'reason':str(error)[:120],'replayAllowed':False})
            raise
        source_guard(self.owner,self.request)
        return value


def collect_ready(request,collection_owner,receipts,observer):
    return TunCustody(request,collection_owner,receipts,observer)


def publish(custody,stage):
    """Create only fixed machine-protected TUN evidence under current ProgramData."""
    require(stage in {'ready','off'} and custody in custody.owner.tun_custodies,'finite-tun-collector-stage')
    source_guard(custody.owner,custody.request)
    require(stage not in custody.publish_attempted,'tun-original-stage-publication-already-attempted')
    custody.publish_attempted.add(stage) # Consume before any CreateDirectory/CreateFile.
    custody.owner.event('tun-native-publication-intent',{'stage':stage,
        'ordinaryTaskOperationId':custody.request['ordinaryTaskOperationId'],
        'productOperationId':custody.request['productOperationId'],'replayAllowed':False})
    value=custody.ready if stage=='ready' else custody.after_off()
    if stage=='ready':custody.current_live()
    owner,receipts=custody.owner,custody.receipts
    root=str(receipts.canonical_path(custody.request['context']['programData']) / ('tun-evidence-'+custody.request['ordinaryTaskOperationId']))
    return publish_machine_record(owner,receipts,root,stage,value)


def publish_machine_record(owner, receipts, root, stage, value):
    """Create only this operation's machine evidence directory and phase file."""
    require(stage in {"ready", "off"} and PureWindowsPath(root).name == "tun-evidence-" + value["ordinaryTaskOperationId"],
            "one-fixed-machine-evidence-destination")
    native = owner.native
    require(native.token()["sid"] == "S-1-5-18", "machine-evidence-system-writer")
    class SecurityAttributes(ctypes.Structure):
        _fields_ = [("length", W.DWORD), ("descriptor", W.LPVOID), ("inherit", W.BOOL)]
    convert = native.a.ConvertStringSecurityDescriptorToSecurityDescriptorW
    convert.argtypes, convert.restype = (W.LPCWSTR, W.DWORD, ctypes.POINTER(W.LPVOID), ctypes.POINTER(W.DWORD)), W.BOOL
    descriptor = W.LPVOID()
    require(convert("O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)",
                    1, ctypes.byref(descriptor), None), "machine-directory-security-descriptor")
    create_dir = native.k.CreateDirectoryW
    create_dir.argtypes, create_dir.restype = (W.LPCWSTR, ctypes.POINTER(SecurityAttributes)), W.BOOL
    try:
        attributes = SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor, False)
        if not create_dir(root, ctypes.byref(attributes)):
            require(ctypes.get_last_error() == 183, "machine-evidence-directory-create")
    finally:
        native.k.LocalFree(descriptor)
    directory = receipts.FileObservation(owner, root, directory=True)
    try:
        receipts.machine_security(directory.opening["security"], True)
        descriptor = W.LPVOID()
        require(convert("O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GR;;;BU)",
                        1, ctypes.byref(descriptor), None), "machine-file-security-descriptor")
        try:
            attributes = SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor, False)
            path = str(PureWindowsPath(root) / (stage + ".json"))
            handle = native.k.CreateFileW(path, 0xC0020000, 0, ctypes.byref(attributes), 1, 0x02200000, None)
            require(handle != ctypes.c_void_p(-1).value, "machine-phase-evidence-create-only")
        finally:
            native.k.LocalFree(descriptor)
        try:
            raw = receipts.encoded(value)
            require(len(raw) <= 256 * 1024, "machine-phase-evidence-byte-bound")
            written = W.DWORD()
            write = native.k.WriteFile
            write.argtypes = (W.HANDLE, W.LPVOID, W.DWORD, ctypes.POINTER(W.DWORD), W.LPVOID)
            buffer = ctypes.create_string_buffer(raw)
            require(write(W.HANDLE(handle), buffer, len(raw), ctypes.byref(written), None)
                    and written.value == len(raw), "machine-phase-evidence-full-write")
            flush = native.k.FlushFileBuffers
            flush.argtypes, flush.restype = (W.HANDLE,), W.BOOL
            require(flush(W.HANDLE(handle)), "machine-phase-evidence-flush")
        finally:
            require(native.k.CloseHandle(W.HANDLE(handle)), "machine-phase-evidence-close")
        require(directory.describe() == directory.opening, "machine-phase-directory-closing")
        owner.guard()
        return {"path": path, "sizeBytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                "createOnly": True, "readOnlyProductObservation": True}
    finally:
        directory.close()
