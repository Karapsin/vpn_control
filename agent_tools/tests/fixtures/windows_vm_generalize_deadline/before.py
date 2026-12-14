def refusal_token(terminal):
    """Fixed refusal token of a failed guest script's first error message, or None."""
    import base64,re
    if type(terminal)is not dict or terminal.get('exited')is not True or terminal.get('exitcode')in (0,None):return None
    err=base64.b64decode(terminal.get('err-data',''),validate=True)[:65536]
    if err.startswith(b'#< CLIXML'):
        match=re.search(rb'<S S="Error">(.*?)</S>',err,re.S);first=match.group(1) if match else b''
        first=re.sub(rb'_x([0-9A-Fa-f]{4})_',lambda m:bytes([int(m.group(1),16)]) if int(m.group(1),16)<128 else b'?',first).split(b'\n',1)[0]
    else:first=err.split(b'\n',1)[0]
    tokens=re.findall(rb'\b((?:TEMPLATE|FIXTURE|GUEST)_[A-Z_]{2,48})\b',first)
    return tokens[0].decode() if tokens else None

def generalize_instance(spec,setup,operation_id,status_only,root,read,save,process,owns,instance_intent,closing,observed,birth):
    """Prepare and generalize one qualified fixture; the guest powers itself off.

    One create-only intent and guest-exec acknowledgement; status never replays
    them. The guest result must be collected before its agent is removed.
    """
    import base64,hashlib,json,os,re,time,uuid
    global wire,partial_wire,QGA_PEER_PID,QGA_GUARD
    def require(value,reason):
        if not value:raise ValueError(reason)
    def guard_epoch():
        with open('/proc/sys/kernel/random/boot_id')as stream:boot=stream.read(128).strip()
        require(boot==CONTEXT['hostBootId'],'instance_host_epoch');instance_intent();closing()
    def absent(row):
        return _actor_absent(row,process,birth)
    def collect(prefix,script,payload,seconds):
        """Return a retained terminal, or None while the guest command runs."""
        global wire,partial_wire,QGA_PEER_PID,QGA_GUARD
        row=read('qemu-started.json');process(row);owns(row['pid'],root/'qga.sock',True);named=os.lstat(root/'qga.sock')
        wire=partial_wire=-1
        try:
            suffix=os.urandom(12).hex()
            wire=os.open(root/(prefix+'.'+suffix+'.wire'),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            partial_wire=os.open(root/(prefix+'.'+suffix+'.partial-wire'),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            QGA_PEER_PID=row['pid']
            def guard():
                process(row);require(os.lstat(root/'qga.sock').st_ino==named.st_ino,'instance_qga_changed');guard_epoch()
            QGA_GUARD=guard
            if not os.path.lexists(root/(prefix+'.ack.json')):
                require(script is not None,'instance_guest_exec_ack')
                arguments={'path':'powershell.exe','arg':['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-EncodedCommand',base64.b64encode(script.encode('utf-16le')).decode()],'capture-output':True}
                if payload is not None:arguments['input-data']=base64.b64encode(json.dumps(payload).encode()).decode()
                ack=call(str(root/'qga.sock'),'guest-exec',arguments)
                require(type(ack)is dict and set(ack)=={'pid'} and type(ack['pid'])is int and ack['pid']>0,'instance_guest_exec_ack')
                save(prefix+'.ack.json',{'operationId':operation_id,'ack':ack,'replayAllowed':False})
            receipt=read(prefix+'.ack.json');require(receipt['operationId']==operation_id and receipt['replayAllowed']is False,'instance_guest_exec_ack')
            deadline=time.monotonic()+seconds
            while True:
                terminal=call(str(root/'qga.sock'),'guest-exec-status',receipt['ack'],_deadline=deadline)
                if terminal.get('exited')is True:break
                if time.monotonic()>=deadline:guard();return None
                time.sleep(.2)
            save(prefix+'.terminal.json',terminal);guard();return terminal
        finally:
            for fd in (wire,partial_wire):
                if fd>=0:os.close(fd)
    def output(terminal,bound):
        out=base64.b64decode(terminal.get('out-data',''),validate=True);err=base64.b64decode(terminal.get('err-data',''),validate=True)
        if terminal.get('exited')is True and terminal.get('exitcode')!=0:
            # Project only the script's own fixed refusal token, never free text.
            token=refusal_token(terminal)
            require(False,'instance_generalize_'+(token.lower() if token else 'guest_error'))
        require(terminal.get('exited')is True and terminal.get('exitcode')==0 and not terminal.get('out-truncated',False)
                and not terminal.get('err-truncated',False) and not err and len(out)<=bound,'instance_generalize_output')
        return json.loads(out.decode('utf-8-sig'))
    if not status_only and os.path.lexists(root/'generalize-intent.json'):
        # A previous attempt may be retired only after the guest positively
        # refused it before its first modification; its records are kept.
        prior=read('generalize-intent.json')
        require(prior['operationId']!=operation_id and os.path.lexists(root/'generalize.terminal.json'),'instance_generalize_original_exists')
        require(refusal_token(read('generalize.terminal.json'))in PRE_EFFECT_REFUSALS,'instance_generalize_original_exists')
        retired=root/('generalize-refused-'+prior['operationId']);os.mkdir(retired,0o700)
        for name in ('generalize-intent.json','generalize.ps1','generalize.ack.json','generalize.terminal.json','generalize-submitted.json'):
            if os.path.lexists(root/name):os.rename(root/name,retired/name)
    if not status_only:
        require(not os.path.lexists(root/'generalize-intent.json'),'instance_generalize_original_exists')
        check_id=str(uuid.uuid5(uuid.UUID(operation_id),'generalize-setup-admission'))
        check=qualify_instance(spec,setup,check_id,False,root,read,save,process,owns,instance_intent,closing,observed,GENERALIZE_CHECK_SCRIPT)
        require(check['state']=='setup-observed' and check['setupReady']is True,'instance_generalize_admission')
        save('generalize-intent.json',{'operationId':operation_id,'qualificationId':check_id,'os':check['result']['os'],
                                       'powerShellSha256':hashlib.sha256(GENERALIZE_SCRIPT.encode()).hexdigest(),'finalSha256':GENERALIZE_FINAL_SHA256})
        save('generalize.ps1',GENERALIZE_SCRIPT.encode())
    intent=read('generalize-intent.json');require(intent['operationId']==operation_id,'instance_generalize_identity')
    qemu=read('qemu-started.json');tpm=read('swtpm-started.json')
    if os.path.lexists(root/'generalize-failed.json'):
        # A guest-reported failure is final; a later power-off never turns it into success.
        failed=read('generalize-failed.json');require(failed['operationId']==operation_id,'instance_generalize_identity')
        return {'state':'generalize-failed','operationId':operation_id,'failure':failed['failure'],'sysprepErrors':failed['sysprepErrors'],'productReady':False}
    if os.path.lexists(root/'generalize-stopped.json'):
        stopped=read('generalize-stopped.json');require(stopped['operationId']==operation_id,'instance_generalize_identity')
        return {'state':'generalized-stopped','operationId':operation_id,'qemu':stopped['qemu'],'swtpm':stopped['swtpm'],'positiveAbsence':True,'productReady':False}
    if os.path.lexists(root/'generalize.terminal.json'):terminal=read('generalize.terminal.json')
    else:
        require(not absent(qemu),'instance_generalize_result_unknown')
        guard_epoch()
        terminal=collect('generalize',None if status_only else GENERALIZE_SCRIPT,
                         None if status_only else {'operationId':operation_id,'finalScript':GENERALIZE_FINAL,'imageAnswer':IMAGE_ANSWER},40 if status_only else 25)
        if terminal is None:return {'state':'generalize-pending','operationId':operation_id,'productReady':False}
        save('generalize-submitted.json',{'operationId':operation_id,'collectedAtUnixMs':time.time_ns()//1_000_000})
    result=output(terminal,4096)
    # Sysprep runs in the built-in Administrator's interactive session after a
    # restart, never as SYSTEM (F3d); temporary OOBE accounts are removed.
    temporary=('temporaryAccountsRemoved','temporaryAccountsDeferred')
    require(type(result)is dict and type(result.get('volumeDecryptionStarted'))is bool
            and all(type(result.get(k))is list and all(type(n)is str and re.fullmatch('defaultuser[0-9]{1,9}',n,re.I) for n in result[k]) for k in temporary)
            and len({n.lower() for k in temporary for n in result[k]})==sum(len(result[k]) for k in temporary) and
            {k:v for k,v in result.items()if k not in ('volumeDecryptionStarted',*temporary)}=={'nonce':operation_id,'sysprepPrincipal':'builtin-administrator-interactive',
            'accountsRemoved':[setup['user'],setup['administrator']],'sessionsSignedOut':True,'fixtureAutomaticLogonRemoved':True,'setupStateRemoved':True,
            'setupCachesRemoved':True,'finalSha256':GENERALIZE_FINAL_SHA256,'finalScheduled':True,'restartScheduled':True},
            'instance_generalize_result')
    submitted=read('generalize-submitted.json');require(submitted['operationId']==operation_id,'instance_generalize_identity')
    if absent(qemu):
        # Only the guest's own sysprep power-off counts. A host stop (its intent is
        # saved before QMP quit) also ends QEMU; that disk is never generalized.
        require(not os.path.lexists(root/'stop-intent.json'),'instance_generalize_host_stopped')
        if not absent(tpm):
            # QEMU ended; release only the exact original TPM emulator.
            import signal
            fd=os.pidfd_open(tpm['pid'],0)
            try:process(tpm);signal.pidfd_send_signal(fd,signal.SIGTERM,None,0)
            finally:os.close(fd)
            deadline=time.monotonic()+5
            while not absent(tpm):
                require(time.monotonic()<deadline,'instance_generalize_tpm_running');time.sleep(.05)
        stopped={'operationId':operation_id,'qemu':{k:qemu[k] for k in ('pid','startTicks')},'swtpm':{k:tpm[k] for k in ('pid','startTicks')},
                 'observedAtUnixMs':time.time_ns()//1_000_000}
        save('generalize-stopped.json',stopped)
        return {'state':'generalized-stopped','operationId':operation_id,'qemu':stopped['qemu'],'swtpm':stopped['swtpm'],'positiveAbsence':True,'productReady':False}
    if not status_only:return {'state':'generalize-submitted','operationId':operation_id,'productReady':False}
    guard_epoch();value=observed()
    elapsed=time.time_ns()//1_000_000-submitted['collectedAtUnixMs']
    if value['guestAgentReady'] and elapsed>PROBE_AFTER_SECONDS*1000:
        # The final step restores the agent only after a failure. Read its
        # bounded record with a fresh read-only probe; nothing is retried.
        probe=str(uuid.uuid4());saved=collect('generalize-probe-'+probe,GENERALIZE_PROBE_TEMPLATE.replace('__PROBE_ID__',probe),None,25)
        if saved is not None:
            report=output(saved,16384);require(type(report)is dict and report.get('nonce')==probe,'instance_generalize_probe')
            if report.get('failure')is not None:
                save('generalize-failed.json',{'operationId':operation_id,'failure':report.get('failure'),'sysprepErrors':report.get('sysprepErrors')})
                return {'state':'generalize-failed','operationId':operation_id,'failure':report.get('failure'),'sysprepErrors':report.get('sysprepErrors'),'productReady':False}
    return {'state':'generalize-running','operationId':operation_id,'guestAgentReady':value['guestAgentReady'],'productReady':False}
