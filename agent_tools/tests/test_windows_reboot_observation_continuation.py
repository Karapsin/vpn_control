"""Captured caller continuation after a controlled post-effect observation refusal.

The real readiness engine, journal and existing Unix provider socket execute.
The provider injects one public AdapterBlocked after its sole reboot effect;
this does not model the Windows timeout's unrecorded inner sub-call.
"""
import contextlib
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest

from agent_tools import readiness
from agent_tools.tests.test_readiness import Clock, Provider, SocketAdapter

FIXTURES=Path(__file__).with_name('fixtures')/'windows_reboot_observation_continuation'
VARIANT=os.environ.get('NF5_REBOOT_CONTINUATION_VARIANT')
OPERATION='11111111-2222-4333-8444-555555555555'


def fragment(name):
    raw=(FIXTURES/name).read_bytes()
    index=json.loads((FIXTURES/'provenance.json').read_text())
    record=next(r for r in index['fragments']if r['file']==name)
    if hashlib.sha256(raw).hexdigest()!=record['sha256']:
        raise AssertionError('Captured caller AST fragment changed')
    return compile(raw,name,'exec')


class ReadOnlyClient(SocketAdapter):
    def close(self):
        pass


class OneObservationRefusal(ReadOnlyClient):
    def __init__(self,path,provider):
        super().__init__(path);self.provider=provider;self.refused=False

    def observe(self,requirements,deadline):
        value=super().observe(requirements,deadline)
        if self.provider.effects and not self.refused:
            self.refused=True
            raise readiness.AdapterBlocked('provider_unavailable')
        return value


@unittest.skipUnless(os.name=='posix','private readiness journal and Unix provider socket')
class RebootObservationContinuationTests(unittest.TestCase):
    @contextlib.contextmanager
    def scope(self,*,advance=True):
        with tempfile.TemporaryDirectory(prefix='nf5-ready-')as directory:
            root=Path(directory);root.chmod(0o700);path=root/'p.sock'
            provider=Provider(path)
            if not advance:provider.dont_apply.add('reboot')
            thread=threading.Thread(target=provider.serve_forever,kwargs={'poll_interval':.01},daemon=True)
            thread.start()
            try:
                clock=Clock();client=OneObservationRefusal(path,provider)
                journal=readiness.RecoveryJournal(root)
                context=readiness.Context('fixture','machine-a',client,journal,clock=clock,sleep=clock.sleep)
                def backend(capabilities):
                    value=ReadOnlyClient(path);value.capabilities=capabilities;return value
                def make_fixture(value):
                    return SimpleNamespace(context=lambda deadline:replace(context,adapter=value,deadline=deadline))
                scope={'readiness':readiness,'time':SimpleNamespace(monotonic=clock),'b':client,'backend':backend,
                       'make_fixture':make_fixture,'operation':OPERATION,'before':{'boot':'boot-a'},'SID':'uid1000'}
                yield scope,provider,journal,clock
            finally:
                provider.shutdown();provider.server_close();thread.join(2)

    def original_refusal(self,scope,provider,journal,clock):
        with self.assertRaises(readiness.ReadinessBlocked)as error:
            exec(fragment('before.initial_flow.source'),scope)
        self.assertEqual('provider_unavailable',error.exception.reason)
        self.assertEqual(['reboot'],[action for action,_ in provider.effects])
        with journal.locked(deadline=clock()+30,clock=clock,sleep=clock.sleep)as opened:
            request=opened.lookup('requested-reboot:'+OPERATION)
            self.assertEqual(OPERATION,request['operationId'])
            self.assertEqual('boot-a',request['boot'])
            self.assertFalse(opened._completed(request['recoveryId']))
        return request

    def qualification(self,variant):
        with self.scope()as(scope,provider,journal,clock):
            request=self.original_refusal(scope,provider,journal,clock)
            if variant=='fixed':
                exec(fragment('fixed.status_continuation.source'),scope)
            # The identical positive oracle evaluates the actual captured
            # caller result: the initial call raised before assigning ready.
            ready=scope.get('ready')
            self.assertIsInstance(ready,readiness.ReadyContext,'No correlated READY survived the original observation refusal')
            self.assertEqual(OPERATION,ready.operation_identity)
            self.assertEqual('boot-b',ready.boot)
            self.assertNotIn('reboot',scope['b'].capabilities)
            self.assertNotIn('reboot',scope['req'].permitted_recoveries)
            with journal.locked(deadline=clock()+30,clock=clock,sleep=clock.sleep)as opened:
                self.assertEqual(request,opened.lookup('requested-reboot:'+OPERATION))
                self.assertTrue(readiness._requested_reboot_complete(opened,OPERATION,scope['context'],provider.observation))
            self.assertEqual(['reboot'],[action for action,_ in provider.effects])
            self.assertEqual(1,len(provider.attempts))

    def test_actual_caller_status_continuation_closes_same_original_without_second_power(self):
        if VARIANT:
            self.assertIn(VARIANT,('before','fixed'));self.qualification(VARIANT)
        else:
            with self.assertRaises(AssertionError):self.qualification('before')
            self.qualification('fixed')

    def test_actual_fixed_postcondition_refuses_healthy_but_unadvanced_boot(self):
        with self.scope(advance=False)as(scope,provider,journal,clock):
            request=self.original_refusal(scope,provider,journal,clock)
            with self.assertRaisesRegex(AssertionError,'fresh current same-SID new boot required'):
                exec(fragment('fixed.status_continuation.source'),scope)
            self.assertNotIn('reboot',scope['b'].capabilities)
            self.assertNotIn('reboot',scope['req'].permitted_recoveries)
            self.assertEqual(['reboot'],[action for action,_ in provider.effects])
            with journal.locked(deadline=clock()+30,clock=clock,sleep=clock.sleep)as opened:
                self.assertEqual(request,opened.lookup('requested-reboot:'+OPERATION))
                self.assertFalse(opened._completed(request['recoveryId']))


if __name__=='__main__':
    unittest.main()
