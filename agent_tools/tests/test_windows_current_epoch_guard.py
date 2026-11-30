import ast
import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
import unittest

FIXTURES = Path(__file__).with_name('fixtures')/'windows_current_epoch'
PROVENANCE_SHA256 = '43d5bd8f1b81aa730b1dc73f88ab1687b79a97af3c5533aeefbfb6a2f61c19da'
PROVENANCE_BYTES = 1784
SOURCE_ORIGIN = {'callerSha256': '146928fb02c7a93e4847580eaabd3367f0c46c46d60dfcf5d06570c0fab92280', 'predicateSha256': '214f835dc0c7f346bd2f2238cfad3d2a0765abccf310e7f9a8ee399e2610f41a', 'fixedBinderSha256': 'c6d49f4a0cf3096d8583d7988cd8ed43b62fdf4d71c6422fcb50c3059d1f8757', 'projection': 'exact-six-field-or-predicate-with-four-constant-role-substitutions', 'substitutionRoles': ['fixture-label-to-public-fixture-key', 'historical-cim-string-to-historical_boot-name', 'original-wts-session-to-expected_session-name', 'diagnostic-text-to-public-error-label'], 'operatorBranchOrOrderingChanges': False}
EXPECTED_BEFORE = "if observed.get('transport') != 'ready' or observed.get('guest') != 'running' or observed.get('ordinary_session') != 'ready' or (observed.get('account') != historical_sid['fixture']) or (observed.get('boot') != historical_boot) or (observed.get('session') != expected_session):\n    raise ValueError('original_effect_preflight_differs')\n"
FIXTURE_NAMES = frozenset({'frontier.before.source','epoch_guard.fixed.source','case.json'})


def verify_provenance(provenance, raws):
    def need(condition, reason):
        if not condition:
            raise ValueError(reason)
    need(type(provenance) is dict and set(provenance) ==
         {'schema','schemaVersion','sourceOrigin','files','semantics','actualProof','routineEnrollment'},
         'fixture_provenance_schema')
    need(provenance['schema'] == 'vpn-control.current-epoch-causal-fixtures'
         and type(provenance['schemaVersion']) is int and provenance['schemaVersion'] == 2,
         'fixture_provenance_version')
    need(provenance['sourceOrigin'] == SOURCE_ORIGIN, 'fixture_source_origin_projection')
    need(provenance['semantics'] == {'frontierOnly':True,'historicalEpochEquivalence':False,
         'claimsNoRebootOccurred':False,'nativePerOperationGuardsUnchanged':True,'privateEnvironmentIdentifiersPresent':False},
         'fixture_semantics')
    need(all(type(provenance[field]) is str and provenance[field] for field in ('actualProof','routineEnrollment')),
         'fixture_provenance_description')
    need(type(provenance['files']) is dict and set(provenance['files']) == set(raws) == FIXTURE_NAMES,
         'fixture_manifest_names')
    for name, raw in raws.items():
        record=provenance['files'][name]
        need(type(record) is dict and set(record) == {'sha256','bytes'}
             and type(record['bytes']) is int and record['bytes'] > 0
             and type(record['sha256']) is str and len(record['sha256']) == 64
             and all(char in '0123456789abcdef' for char in record['sha256']), 'fixture_manifest_record')
        need(type(raw) is bytes and len(raw) == record['bytes']
             and hashlib.sha256(raw).hexdigest() == record['sha256'], 'fixture_bytes:' + name)
    need(provenance['files']['epoch_guard.fixed.source']['sha256'] == SOURCE_ORIGIN['fixedBinderSha256'],
         'fixture_fixed_source_origin')
    # Both trees are parsed in this interpreter; no version-specific AST digest.
    need(ast.dump(ast.parse(raws['frontier.before.source']),include_attributes=False) ==
         ast.dump(ast.parse(EXPECTED_BEFORE),include_attributes=False), 'fixture_before_predicate_projection')
    return provenance


def authenticate_fixture_set(raws, provenance_raw):
    if (type(provenance_raw) is not bytes or len(provenance_raw) != PROVENANCE_BYTES
            or hashlib.sha256(provenance_raw).hexdigest() != PROVENANCE_SHA256):
        raise ValueError('fixture_provenance_bytes')
    return verify_provenance(json.loads(provenance_raw), raws)


# All fixture bytes and provenance are authenticated BEFORE compiling either fragment.
RAW_FIXTURES = {name:(FIXTURES/name).read_bytes() for name in FIXTURE_NAMES}
PROVENANCE_RAW = (FIXTURES/'provenance.json').read_bytes()
AUTHENTICATED = authenticate_fixture_set(RAW_FIXTURES, PROVENANCE_RAW)
GUARD = {}
exec(compile(RAW_FIXTURES['epoch_guard.fixed.source'],str(FIXTURES/'epoch_guard.fixed.source'),'exec',dont_inherit=True),GUARD)

class ExactCurrentEpochTests(unittest.TestCase):
    def setUp(self):
        self.case=json.loads(RAW_FIXTURES['case.json'])
        self.journal=json.dumps(self.case['journal'],sort_keys=True).encode()
        self.effects=[]

    def frontier(self):
        case=self.case
        epoch=GUARD['bind_epoch'](self.journal,case['journalSha256'],case['receiptSha256'],case['binding'],case['expectedNative'])
        if os.environ.get('EPOCH_GUARD_CAUSAL_BEFORE')=='1':
            env={'observed':case['observed'],'historical_sid':{'fixture':case['expectedNative']['ordinarySid']},
                 'historical_boot':case['historicalBoot'],'expected_session':case['expectedSession']}
            path=FIXTURES/'frontier.before.source'
            exec(compile(RAW_FIXTURES['frontier.before.source'],str(path),'exec',dont_inherit=True),env)
        else:
            GUARD['admit_preflight'](case['observed'],case['reference'],epoch,case['referenceAdmission'])
        self.effects.append('next_plan_permitted')  # Pure decision-frontier marker; no scenario API or effect.
        return epoch

    def deny(self):
        with self.assertRaises(ValueError):self.frontier()
        self.assertEqual(self.effects,[])

    def test_explicit_exact_current_epoch_reaches_frontier_without_rewriting_history(self):
        epoch=self.frontier()
        self.assertEqual(epoch['boot'],self.case['newBoot'])
        self.assertNotEqual(epoch['boot'],self.case['historicalBoot'])
        self.assertEqual(self.effects,['next_plan_permitted'])

    def test_further_cim_change_is_denied_without_tolerance(self):
        self.case['observed']['boot']=self.case['newBoot'].replace('0Z','1Z');self.deny()

    def test_historical_time_is_not_accepted_as_equivalent(self):
        self.case['observed']['boot']=self.case['historicalBoot'];self.deny()

    def test_other_sid_is_denied(self):
        self.case['observed']['account']+='1';self.deny()

    def test_other_session_is_denied(self):
        self.case['observed']['session']='3:'+self.case['expectedSession'].split(':')[1];self.deny()

    def test_changed_wts_logon_is_denied(self):
        self.case['reference']['sessionFacts']['session']['Logon']+=1;self.deny()

    def test_changed_wts_connect_is_denied(self):
        self.case['reference']['sessionFacts']['session']['Connect']+=1;self.deny()

    def test_other_kernel_identity_is_denied(self):
        self.case['expectedNative']['bootIdentifier']='00000000-0000-0000-0000-000000000001';self.deny()

    def test_other_machine_identity_is_denied(self):
        self.case['expectedNative']['machineGuid']='00000000-0000-0000-0000-000000000001';self.deny()

    def test_unauthenticated_context_bytes_are_denied(self):
        self.journal+=b' ';self.deny()

    def test_changed_qemu_identity_is_denied(self):
        self.case['reference']['actor']['startTicks']+=1;self.deny()

    def test_missing_collection_is_denied_even_with_new_byte_hash(self):
        self.case['journal']['collection']['state']='pending';self.journal=json.dumps(self.case['journal'],sort_keys=True).encode()
        self.case['journalSha256']=hashlib.sha256(self.journal).hexdigest();self.deny()

    def test_other_bundle_location_is_denied(self):
        self.case['binding']['bundleManifestLocationId']='location-'+'c'*64;self.deny()

    def test_changed_receipt_bytes_are_denied_even_with_new_journal_hash(self):
        self.case['journal']['collection']['rawJson']+=' ';self.journal=json.dumps(self.case['journal'],sort_keys=True).encode()
        self.case['journalSha256']=hashlib.sha256(self.journal).hexdigest()
        # Change actual receipt bytes inside its outer JSON, preserving independently pinned receipt SHA.
        outer=json.loads(self.case['journal']['collection']['rawJson']);outer['actualReceiptRaw']+=' '
        self.case['journal']['collection']['rawJson']=json.dumps(outer,sort_keys=True)
        self.journal=json.dumps(self.case['journal'],sort_keys=True).encode();self.case['journalSha256']=hashlib.sha256(self.journal).hexdigest();self.deny()

    def test_context_only_receipt_does_not_admit_task_effects(self):
        outer=json.loads(self.case['journal']['collection']['rawJson']);receipt=json.loads(outer['actualReceiptRaw']);receipt['task']['events']=1
        outer['actualReceiptRaw']=json.dumps(receipt,sort_keys=True);self.case['receiptSha256']=hashlib.sha256(outer['actualReceiptRaw'].encode()).hexdigest();outer['actualReceiptSha256']=self.case['receiptSha256']
        self.case['journal']['collection']['rawJson']=json.dumps(outer,sort_keys=True);self.journal=json.dumps(self.case['journal'],sort_keys=True).encode();self.case['journalSha256']=hashlib.sha256(self.journal).hexdigest();self.deny()

class FixtureAuthenticationTests(unittest.TestCase):
    def denied(self, raws=None, provenance_raw=None):
        with self.assertRaises(ValueError):
            authenticate_fixture_set(RAW_FIXTURES if raws is None else raws,
                                     PROVENANCE_RAW if provenance_raw is None else provenance_raw)

    def test_each_changed_fixture_is_denied_before_compilation(self):
        for name in sorted(FIXTURE_NAMES):
            with self.subTest(name=name):
                raws=dict(RAW_FIXTURES);raws[name]+=b' '
                self.denied(raws=raws)

    def test_changed_provenance_bytes_are_denied(self):
        self.denied(provenance_raw=PROVENANCE_RAW+b' ')

    def test_provenance_hash_length_mismatch_is_denied(self):
        provenance=json.loads(PROVENANCE_RAW)
        provenance['files']['case.json']['bytes']+=1
        raw=json.dumps(provenance,sort_keys=True).encode()
        self.denied(provenance_raw=raw)
        with self.assertRaisesRegex(ValueError,'fixture_bytes:case.json'):
            verify_provenance(provenance,RAW_FIXTURES)

    def test_provenance_schema_is_closed(self):
        provenance=json.loads(PROVENANCE_RAW);provenance['unexpected']=True
        with self.assertRaisesRegex(ValueError,'fixture_provenance_schema'):
            verify_provenance(provenance,RAW_FIXTURES)

    def test_opaque_original_source_authority_cannot_be_replaced(self):
        for field in ('callerSha256','predicateSha256','fixedBinderSha256'):
            with self.subTest(field=field):
                provenance=json.loads(PROVENANCE_RAW);provenance['sourceOrigin'][field]='0'*64
                with self.assertRaisesRegex(ValueError,'fixture_source_origin_projection'):
                    verify_provenance(provenance,RAW_FIXTURES)

    def test_declared_privacy_projection_roles_cannot_be_changed(self):
        provenance=json.loads(PROVENANCE_RAW);provenance['sourceOrigin']['substitutionRoles'].append('replace-whole-predicate')
        with self.assertRaisesRegex(ValueError,'fixture_source_origin_projection'):
            verify_provenance(provenance,RAW_FIXTURES)

    def test_unconditional_same_error_fails_projection_even_with_updated_manifest(self):
        raws=dict(RAW_FIXTURES);raws['frontier.before.source']=b"raise ValueError('original_effect_preflight_differs')\n"
        provenance=json.loads(PROVENANCE_RAW)
        provenance['files']['frontier.before.source']={'sha256':hashlib.sha256(raws['frontier.before.source']).hexdigest(),
                                                     'bytes':len(raws['frontier.before.source'])}
        with self.assertRaisesRegex(ValueError,'fixture_before_predicate_projection'):
            verify_provenance(provenance,raws)

    def test_unconditional_same_error_cannot_masquerade_as_causal_red(self):
        with tempfile.TemporaryDirectory(prefix='epoch-fixture-auth-') as directory:
            target=Path(directory);script=target/Path(__file__).name
            script.write_bytes(Path(__file__).read_bytes())
            fixtures=target/'fixtures/windows_current_epoch';fixtures.mkdir(parents=True)
            for name,raw in {**RAW_FIXTURES,'provenance.json':PROVENANCE_RAW}.items():
                (fixtures/name).write_bytes(raw)
            (fixtures/'frontier.before.source').write_bytes(b"raise ValueError('original_effect_preflight_differs')\n")
            result=subprocess.run([sys.executable,str(script),
                'ExactCurrentEpochTests.test_explicit_exact_current_epoch_reaches_frontier_without_rewriting_history'],
                env={**os.environ,'EPOCH_GUARD_CAUSAL_BEFORE':'1'},capture_output=True,text=True,timeout=60)
        self.assertNotEqual(result.returncode,0)
        self.assertIn('ValueError: fixture_bytes:frontier.before.source',result.stderr)
        self.assertNotIn('ValueError: original_effect_preflight_differs',result.stderr)
        self.assertNotIn('Ran 1 test',result.stderr)

class CurrentEpochCausalProof(unittest.TestCase):
    def test_preserved_guard_fails_the_same_exact_current_epoch_oracle(self):
        from agent_tools.tests import red_gate
        if not red_gate.red_required(self, FIXTURES/'frontier.before.source',
                                     FIXTURES/'epoch_guard.fixed.source', FIXTURES/'case.json', FIXTURES/'provenance.json'):
            return
        result=subprocess.run(
            [sys.executable,str(Path(__file__).resolve()),
             'ExactCurrentEpochTests.test_explicit_exact_current_epoch_reaches_frontier_without_rewriting_history'],
            cwd=Path(__file__).resolve().parents[2],
            env={**os.environ,'EPOCH_GUARD_CAUSAL_BEFORE':'1'},capture_output=True,text=True,timeout=60)
        self.assertNotEqual(result.returncode,0)
        self.assertIn('ValueError: original_effect_preflight_differs',result.stderr)
        self.assertIn('Ran 1 test',result.stderr)
        self.assertIn('FAILED (errors=1)',result.stderr)

if __name__=='__main__':unittest.main()
