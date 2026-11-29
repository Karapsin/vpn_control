"""Real authority files and held descriptors; only the gateway reply is simulated."""
import ast
import hashlib
import json
import os
from pathlib import Path
import shlex
import unittest
from unittest import mock

from agent_tools.tests.test_ssh_direct_nested_channel import COORDINATOR_CAPABLE

if COORDINATOR_CAPABLE:
    from agent_tools import ssh_direct_nested_channel as direct
    from agent_tools import ssh_fresh_nested_channel as channel
    from agent_tools import ssh_connection_session as session


@unittest.skipUnless(COORDINATOR_CAPABLE, 'POSIX coordinator with protected descriptor ancestry')
class OriginalTrustSnapshotTests(unittest.TestCase):
    def fixture(self):
        from agent_tools.tests.test_ssh_direct_nested_channel import DirectChannelTests
        case=DirectChannelTests('runTest');case.setUp();self.addCleanup(case.doCleanups)
        known=case.f.f.known;known.write_bytes(b'original complete trust line\n')
        ready=case.invoke();self.assertEqual('ready',ready['state'])
        from agent_tools.tests.test_current_unix_table_budget import pin_historical_original
        ready=pin_historical_original(case,ready)
        raw,pin=session._bytes(known,private=False)
        parent=case.root/'trust-snapshot';parent.mkdir(mode=0o700)
        path=parent/'known_hosts';path.write_bytes(raw);path.chmod(0o600)
        proof={'path':str(path),'sha256':hashlib.sha256(raw).hexdigest(),'fingerprint':pin}
        known.write_bytes(raw+b'additional complete trust line\n')
        return case,ready,proof,known

    def capture(self,value,rc=0,**changes):
        return dict({'complete':True,'overflow':False,'returnCode':rc,'stderr':b'',
                     'stdout':json.dumps(value).encode()},**changes)

    def ended(self,case):
        return {'state':'ended','correlationId':case.corr,'prior':case.result,
                'gatewayBoot':case.result['master']['gatewayBoot']}

    def before(self):
        folder=Path(__file__).parent/'fixtures/original_trust_snapshot_before'
        path=folder/'ssh_direct_nested_channel.before.source';raw=path.read_bytes()
        self.assertEqual(json.loads((folder/'provenance.json').read_bytes())['sourceSha256'],hashlib.sha256(raw).hexdigest())
        node=next(n for n in ast.parse(raw).body if isinstance(n,ast.FunctionDef)and n.name=='reconcile_original')
        namespace=dict(vars(direct));exec(compile(ast.Module(body=[node],type_ignores=[]),str(path),'exec'),namespace)
        return namespace['reconcile_original']

    def test_preserved_observer_red_authenticated_snapshot_exact_end_green(self):
        case,ready,proof,known=self.fixture();calls=[];captures=[]
        from agent_tools.tests.test_current_unix_table_budget import original_remote
        remote=original_remote()
        refusal={'state':'unknown','correlationId':case.corr,'failurePhase':'remote_intent',
                 'failureReason':'changed','exceptionClass':'ValueError','errno':None,'launchCapture':None}
        diagnostic=direct.original_end_diagnostic(remote,self.capture(refusal,3),case.corr)
        def collect(argv,payload,timeout):
            self.assertEqual(b'{}',payload);self.assertEqual(35,timeout)
            source=ast.literal_eval(ast.parse(shlex.split(argv[-1])[4],mode='eval').body.args[0])
            self.assertEqual('status',shlex.split(argv[-1])[6]);self.assertIn(source,(remote,diagnostic))
            options=[argv[i+1] for i,v in enumerate(argv[:-1])if v=='-o']
            self.assertEqual('UserKnownHostsFile='+proof['path'],next(x for x in options if x.startswith('UserKnownHostsFile=')))
            self.assertIn('StrictHostKeyChecking=yes',options);self.assertIn('GlobalKnownHostsFile=/dev/null',options)
            self.assertIn('UpdateHostKeys=no',options);calls.append(source)
            return self.capture(refusal,3)if source==remote else self.capture(self.ended(case))
        before=known.read_bytes()
        with mock.patch.object(channel,'_collect',side_effect=collect):
            self.assertEqual('unknown',self.before()(case.root,'archlinux',case.corr)['state']);self.assertEqual([],calls)
            value=direct.reconcile_original(case.root,'archlinux',case.corr,trust_snapshot=proof,_private_capture=captures.append)
        self.assertEqual('ended',value['state']);self.assertFalse(value['nativeActionAllowed']);self.assertFalse(value['replayAllowed'])
        self.assertEqual([remote,diagnostic],calls);self.assertEqual(2,len(captures));self.assertEqual(before,known.read_bytes())
        journal=channel._context_journal(case.root,'archlinux',case.corr,False,True)
        terminal=json.loads((journal/(case.corr+'.terminal.json')).read_bytes())
        self.assertEqual(ready['receiptSha256'],terminal['receiptSha256'])

    def test_foreign_snapshot_prefix_route_key_source_and_unknown_original_refuse_before_collect(self):
        for attack in ('digest','fingerprint','prefix','key','route','source','unknown','symlink','hardlink','mode','parent','incomplete_line'):
            with self.subTest(attack=attack):
                case,ready,proof,known=self.fixture();path=Path(proof['path'])
                journal=channel._context_journal(case.root,'archlinux',case.corr,False,True)
                if attack=='digest':proof['sha256']='f'*64
                if attack=='fingerprint':proof['fingerprint'][1]+=1
                if attack=='prefix':known.write_bytes(b'changed original complete trust line\n')
                if attack=='key':case.f.f.key.write_bytes(b'changed inert key')
                if attack=='route':case.drift_metadata()
                if attack=='source':
                    intent=journal/(case.corr+'.intent.json');v=json.loads(intent.read_bytes());v['directSourcePins']['ssh_direct_inventory.py']='f'*64;intent.write_text(json.dumps(v))
                if attack=='unknown':(journal/(case.corr+'.ready.json')).unlink()
                if attack=='symlink':target=path.with_name('target');path.rename(target);path.symlink_to(target)
                if attack=='hardlink':os.link(path,path.with_name('alias'))
                if attack=='mode':path.chmod(0o644)
                if attack=='parent':path.parent.chmod(0o755)
                if attack=='incomplete_line':path.write_bytes(b'incomplete');proof['sha256']=hashlib.sha256(path.read_bytes()).hexdigest();proof['fingerprint'][5]=len(path.read_bytes())
                with mock.patch.object(channel,'_collect',side_effect=AssertionError('unadmitted status submitted')):
                    self.assertEqual('unknown',direct.reconcile_original(case.root,'archlinux',case.corr,trust_snapshot=proof)['state'])

    def test_ready_uncertain_and_foreign_end_never_close_or_grant_ready(self):
        for attack in ('ready','partial','overflow','stderr','foreign','capture_failure'):
            with self.subTest(attack=attack):
                case,ready,proof,known=self.fixture();value=self.capture(self.ended(case))
                if attack=='ready':value=self.capture(case.result)
                if attack=='partial':value['complete']=False
                if attack=='overflow':value['overflow']=True
                if attack=='stderr':value['stderr']=b'uncertain'
                if attack=='foreign':value=self.capture({**self.ended(case),'correlationId':'f'*32})
                def capture(result):
                    if attack=='capture_failure':raise ValueError('retention_failed')
                with mock.patch.object(channel,'_collect',return_value=value):
                    result=direct.reconcile_original(case.root,'archlinux',case.corr,trust_snapshot=proof,_private_capture=capture)
                self.assertEqual('unknown',result['state']);self.assertFalse(result['nativeActionAllowed'])
                journal=channel._context_journal(case.root,'archlinux',case.corr,False,True)
                self.assertFalse((journal/(case.corr+'.terminal.json')).exists())

    def test_changed_live_or_snapshot_during_status_retains_unknown(self):
        for attack in ('live','snapshot','snapshot_same_bytes','parent'):
            with self.subTest(attack=attack):
                case,ready,proof,known=self.fixture();path=Path(proof['path'])
                def collect(*_):
                    if attack=='live':known.write_bytes(known.read_bytes()+b'changed during status\n')
                    if attack=='snapshot':path.write_bytes(b'changed snapshot\n')
                    if attack=='snapshot_same_bytes':other=path.with_name('other');other.write_bytes(path.read_bytes());other.chmod(0o600);other.replace(path)
                    if attack=='parent':path.parent.chmod(0o755)
                    return self.capture(self.ended(case))
                with mock.patch.object(channel,'_collect',side_effect=collect):
                    self.assertEqual('unknown',direct.reconcile_original(case.root,'archlinux',case.corr,trust_snapshot=proof)['state'])

    def test_openssh_path_expansion_and_multi_file_names_refuse_before_collect(self):
        for name in ('known%h','known${HOME}','known hosts','known~hosts','known"hosts','known\\hosts'):
            with self.subTest(name=name):
                case,ready,proof,known=self.fixture();path=Path(proof['path']);target=path.with_name(name)
                path.rename(target);proof['path']=str(target)
                with mock.patch.object(channel,'_collect',side_effect=AssertionError('expandable trust option submitted')):
                    self.assertEqual('unknown',direct.reconcile_original(case.root,'archlinux',case.corr,trust_snapshot=proof)['state'])

    def test_actual_no_connect_openssh_parser_keeps_snapshot_first(self):
        import subprocess
        case,ready,proof,known=self.fixture();commands=[]
        def collect(argv,*_):
            commands.append(argv);return self.capture(self.ended(case))
        with mock.patch.object(channel,'_collect',side_effect=collect):
            self.assertEqual('ended',direct.reconcile_original(case.root,'archlinux',case.corr,trust_snapshot=proof)['state'])
        # -G with one numeric destination parses locally; no config hooks,
        # remote command, connection, default service lookup or SSH session.
        parsed=subprocess.run([*commands[0][:-2],'-G','192.0.2.1'],stdin=subprocess.DEVNULL,
                              capture_output=True,check=True,timeout=5)
        options=dict(line.split(' ',1)for line in parsed.stdout.decode().splitlines()if ' ' in line)
        self.assertEqual(proof['path'],options['userknownhostsfile'])
        self.assertEqual('/dev/null',options['globalknownhostsfile'])
        self.assertEqual('false',options['updatehostkeys']);self.assertEqual('true',options['stricthostkeychecking'])

    def test_appended_markers_refuse_but_comments_preserve_snapshot_status(self):
        for suffix in (b'@revoked host key\n',b'  @revoked host key\n',b'\t@cert-authority host key\n',b'  # @revoked comment\n'):
            with self.subTest(suffix=suffix):
                case,ready,proof,known=self.fixture();known.write_bytes(known.read_bytes()+suffix)
                harmless=suffix.lstrip().startswith(b'#')
                collect=mock.Mock(return_value=self.capture(self.ended(case)))
                with mock.patch.object(channel,'_collect',collect):
                    result=direct.reconcile_original(case.root,'archlinux',case.corr,trust_snapshot=proof)
                self.assertEqual('ended'if harmless else 'unknown',result['state'])
                self.assertEqual(1 if harmless else 0,collect.call_count)

    def test_normal_ready_and_mutation_entries_do_not_accept_snapshot(self):
        case,ready,proof,known=self.fixture()
        with mock.patch.object(channel,'_collect',side_effect=AssertionError('normal authority weakened')):
            self.assertEqual('unknown',direct.status(case.root,'archlinux',case.corr)['state'])
        for action in (direct.prepare,direct.status,direct.route_options):
            with self.assertRaises(TypeError):action(case.root,'archlinux',case.corr,trust_snapshot=proof)
