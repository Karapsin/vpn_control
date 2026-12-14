"""Inert seed-collector controls; no Windows, SSH or native acceptance claim."""
import copy
from pathlib import PureWindowsPath
from types import SimpleNamespace
import unittest
from unittest import mock
from uuid import UUID
from agent_tools import windows_tun_replacement_observer as seed
from agent_tools import windows_tun_native_observer as native

IDS=[str(UUID(int=i)) for i in (1,2,3,4)]

class Receipts:
    canonical_path=staticmethod(PureWindowsPath)
    @staticmethod
    def canonical_uuid(value):
        if str(UUID(value))!=value:raise ValueError('uuid')
        return value


def request():
    context={'ordinarySid':'S-1-5-21-1-2-3-1001','approvingAdminSid':'S-1-5-21-1-2-3-1002',
             'ordinarySessionId':7,'bootIdentifier':IDS[3],
             'programData':r'C:\ProgramData','workspace':r'C:\Users\fixture\workspace'}
    native={'schemaVersion':1,'ordinaryTaskOperationId':IDS[0],'productOperationId':IDS[1],
            'originRequestId':IDS[2],'controllerId':IDS[3],'collectorSourceSha256':seed.NATIVE_SHA,
            'sourceSha':'a'*40,'context':context,'ownerActor':{},'guiActor':None,
            'helperActor':{},'runtimeActor':{},'helperImagePath':r'C:\ProgramData\broker.exe',
            'helperImageSha256':'b'*64,'runtimeImagePath':r'C:\ProgramData\sing-box.exe',
            'runtimeImageSha256':'c'*64,'configuration':{'path':context['workspace']+r'\runtime-config.json',
                                                     'sha256':'d'*64,'sizeBytes':5}}
    return {'schemaVersion':1,'ordinaryTaskOperationId':IDS[0],'sourceSha':'a'*40,
            'collectorSourceSha256':'e'*64,'context':context,'nativeRequest':native}

class Process:
    def __init__(self,role):
        self.role=role;self.wait_value=0 if role in ('helperActor','runtimeActor') else 258
        self.creation=100;self.exit=200;self.closed=0;self.fail_close=False
    def times(self):return {'creationFileTime':self.creation,'exitFileTime':self.exit}
    def wait(self):return self.wait_value
    def describe(self):return {'role':self.role}
    def __exit__(self,*args):
        self.closed+=1
        if self.fail_close:raise OSError('owned close failure')


def custody():
    value=seed.SeedCustody.__new__(seed.SeedCustody);value.request=request()
    value.native=native
    value.owner=SimpleNamespace(tun_seed_custodies=[value],event=mock.Mock())
    value.receipts=Receipts;value.observer=SimpleNamespace(require_identity=lambda a,b:None)
    value.closed=False;value.retired=None;value.publish_attempted=set()
    handles=[(role,{'pid':i+10,'creationFileTime':100},Process(role))
             for i,role in enumerate(('ownerActor','guiActor','helperActor','runtimeActor'))]
    value.original=SimpleNamespace(handles=handles,ready={'stage':'ready'},closed=False,off=None,audit=None,
        identity=lambda stage:{'stage':stage,'productOperationId':IDS[1]},current_live=mock.Mock())
    value.ready={'stage':'seed-ready'}
    return value

class SeedRequestTests(unittest.TestCase):
    def test_actual_native_request_join_and_extra_fields(self):
        value=request();self.assertIs(value,seed.validate(value,Receipts,native))
        mutations=[lambda v:v.update(extra=True),
                   lambda v:v.update(ordinaryTaskOperationId=IDS[2]),
                   lambda v:v.update(sourceSha='f'*40),
                   lambda v:v['nativeRequest'].update(collectorSourceSha256='f'*64),
                   lambda v:v.update(context={**v['context'],'ordinarySessionId':8})]
        for change in mutations:
            value=copy.deepcopy(request());change(value)
            with self.subTest(value=value):
                with self.assertRaises(ValueError):seed.validate(value,Receipts,native)

class SeedSourceTests(unittest.TestCase):
    def test_actual_wrapper_and_native_source_guards_both_apply(self):
        value=request();value['collectorSourceSha256']='e'*64
        by_path={str(seed.Path(seed.__file__)).casefold():SimpleNamespace(record={'sha256':'e'*64}),
                 str(seed.Path(native.__file__)).casefold():SimpleNamespace(record={'sha256':seed.NATIVE_SHA})}
        owner=SimpleNamespace(guard=mock.Mock(),by_path=by_path,
            native=SimpleNamespace(token=lambda:{'sid':'S-1-5-18','elevation':1},boot_identifier=lambda:IDS[3]))
        seed.source_guard(owner,value,native)
        for mutation in ('wrapper','native','boot','principal'):
            candidate=copy.deepcopy(value);original=owner.by_path.copy()
            if mutation=='wrapper':candidate['collectorSourceSha256']='f'*64
            elif mutation=='native':candidate['nativeRequest']['collectorSourceSha256']='f'*64
            elif mutation=='boot':candidate['nativeRequest']['context']={**candidate['nativeRequest']['context'],'bootIdentifier':IDS[0]}
            else:owner.native.token=lambda:{'sid':'S-1-5-21-1-2-3-1001','elevation':0}
            with self.subTest(mutation=mutation):
                with self.assertRaises(ValueError):seed.source_guard(owner,candidate,native)
            owner.by_path=original;owner.native.token=lambda:{'sid':'S-1-5-18','elevation':1}

class SeedRetirementTests(unittest.TestCase):
    def setUp(self):
        patch=mock.patch.object(seed,'source_guard');patch.start();self.addCleanup(patch.stop)
    def test_retirement_is_exact_actor_absence_and_never_explicit_off(self):
        value=custody();result=value.after_replacement()
        self.assertEqual('seed-retired',result['stage'])
        self.assertTrue(result['replacementOperationJoinStillRequired'])
        self.assertFalse(result['explicitOffProven'])
        self.assertTrue(result['complete'])
        self.assertEqual({'helperActor','runtimeActor'},{r['role']for r in result['originalProcesses']})
        self.assertTrue(value.closed);self.assertTrue(value.original.closed)
        self.assertIsNone(value.original.off)
        self.assertTrue(all(p.closed==1 for _,_,p in value.handles))
    def test_foreign_generation_live_actor_and_ended_owner_refuse_without_closing(self):
        for field in ('foreign-generation','live-runtime','ended-owner','invalid-exit-time'):
            value=custody();processes={role:p for role,_,p in value.handles}
            if field=='foreign-generation':processes['helperActor'].creation=101
            elif field=='live-runtime':processes['runtimeActor'].wait_value=258
            elif field=='ended-owner':processes['ownerActor'].wait_value=0
            else:processes['runtimeActor'].exit=99
            with self.subTest(field=field):
                with self.assertRaises(ValueError):value.after_replacement()
                self.assertFalse(value.closed);self.assertIsNone(value.retired)
                self.assertTrue(all(p.closed==0 for _,_,p in value.handles))
    def test_duplicate_retirement_refuses_before_second_handle_close(self):
        value=custody();value.after_replacement()
        with self.assertRaises(ValueError):value.after_replacement()
        self.assertTrue(all(p.closed==1 for _,_,p in value.handles))
    def test_failed_handle_close_attempts_all_and_cannot_publish_completion(self):
        value=custody();value.handles[-1][2].fail_close=True
        with self.assertRaisesRegex(OSError,'owned close failure'):value.after_replacement()
        self.assertFalse(value.closed);self.assertFalse(value.original.closed)
        self.assertTrue(all(p.closed==1 for _,_,p in value.handles))
        self.assertIsNone(value.original.off)
    def test_duplicate_publication_and_lost_write_never_replay(self):
        value=custody()
        with mock.patch.object(seed,'publish_machine_record',side_effect=OSError('lost write'))as writer:
            with self.assertRaises(OSError):seed.publish(value,'seed-ready')
            with self.assertRaises(ValueError):seed.publish(value,'seed-ready')
            self.assertEqual(1,writer.call_count)
    def test_audit_failure_retains_closed_actors_without_a_terminal_publication(self):
        value=custody();value.original.audit=SimpleNamespace(finish=mock.Mock(side_effect=ValueError('audit unknown')))
        with mock.patch.object(seed,'publish_machine_record')as writer:
            with self.assertRaisesRegex(ValueError,'audit unknown'):seed.publish(value,'seed-retired')
            writer.assert_not_called()
        self.assertNotIn('complete',value.retired)
        self.assertIsNone(value.original.off)
        self.assertTrue(all(p.closed==1 for _,_,p in value.handles))
        with self.assertRaises(ValueError):seed.publish(value,'seed-retired')

    def test_legacy_off_destination_is_not_a_seed_destination(self):
        value=custody()
        with self.assertRaises(ValueError):seed.publish(value,'off')
        with self.assertRaises(ValueError):
            seed.publish_machine_record(value.owner,Receipts,r'C:\ProgramData\tun-evidence-'+IDS[0],
                                        'seed-ready',{'ordinaryTaskOperationId':IDS[0]})

if __name__=='__main__':unittest.main()
