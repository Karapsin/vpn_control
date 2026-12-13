"""Real automatic staging must dispose each inner inline fallback it owns."""
from contextlib import contextmanager
import ast
import hashlib
import json
import os
from pathlib import Path
import types
import unittest
from unittest import mock

from agent_tools import ssh_automatic_program as automatic, ssh_transport as transport
from agent_tools.tests import test_ssh_gateway_tmux_master_ssh as gateway_fixture
from agent_tools.tests.red_gate import red_required

FIXTURE = Path(__file__).parent / 'fixtures/ssh_automatic_inner_plan_lifetime'


def before():
    path = FIXTURE / 'ssh_automatic_program.py.before.source'
    raw = path.read_bytes()
    record = json.loads((FIXTURE / 'provenance.json').read_bytes())['sources'][0]
    if record != {'path': 'agent_tools/ssh_automatic_program.py',
                  'sha256': hashlib.sha256(raw).hexdigest(), 'bytes': len(raw)}:
        raise ValueError('automatic_inner_plan_beforeimage_changed')
    # Replay the exact unfixed owner function, with the current authenticated
    # binders and helpers. Loading a historical whole module at a current source
    # path would rightly fail its executing-source guard before reaching custody.
    tree = ast.parse(raw, filename=str(path))
    node = next(item for item in tree.body
                if isinstance(item, ast.FunctionDef) and item.name == 'automatic_submission')
    node.decorator_list = []
    namespace = {}
    exec(compile(ast.Module(body=[node], type_ignores=[]), str(path), 'exec'), namespace)
    function = types.FunctionType(namespace['automatic_submission'].__code__,
                                  vars(automatic), 'automatic_submission')
    function.__kwdefaults__ = namespace['automatic_submission'].__kwdefaults__
    return contextmanager(function)


def custody(argv):
    plan = getattr(argv, 'saved_plan', argv)
    if plan is None:
        return ()
    return tuple(value for name in ('config_custody', 'key_custody')
                 if (value := getattr(plan, name, None)) is not None)


def live_descriptors(argv):
    count = 0
    for owner in custody(argv):
        for fd in owner._fds:
            try:
                os.fstat(fd); count += 1
            except OSError:
                pass
    return count


@unittest.skipUnless(os.name == 'posix', 'real owned POSIX gateway fixture')
class AutomaticInnerPlanLifetimeTests(unittest.TestCase):
    @contextmanager
    def scenario(self, implementation):
        case = gateway_fixture.GatewayAdapterTests('runTest'); case.setUp()
        built = []
        real_build = transport.build_ssh_argv
        def build(*args, **kwargs):
            value = real_build(*args, **kwargs); built.append(value)
            return value
        try:
            with mock.patch.object(automatic, 'automatic_submission', implementation), \
                    mock.patch.object(transport, 'build_ssh_argv', side_effect=build):
                yield case, built
        finally:
            # Beforeimage RED deliberately leaves local snapshots. Rescue only
            # these completed/refused fixture calls before removing their roots.
            for argv in built:
                plan = getattr(argv, 'saved_plan', argv)
                if plan is not None:
                    plan.close()
            self.assertTrue(case.doCleanups(), 'owned gateway fixture cleanup failed')

    def check_closed(self, built):
        inner = [value for value in built if type(value).__name__ == 'BoundInlineArgv']
        self.assertTrue(inner, 'actual automatic receiver/execution carriers required')
        self.assertTrue(all(custody(value) for value in inner))
        remaining = sum(live_descriptors(value) for value in inner)
        self.assertEqual(0, remaining, 'automatic owner retained inner fallback descriptors')
        self.assertTrue(all(owner._closed for value in inner for owner in custody(value)))
        return len(inner)

    def red_green(self, oracle):
        if red_required(self, FIXTURE / 'ssh_automatic_program.py.before.source',
                        FIXTURE / 'provenance.json'):
            result = unittest.TestResult()
            unittest.FunctionTestCase(lambda: oracle(before())).run(result)
            self.assertEqual(1, result.testsRun)
            self.assertEqual([], result.errors)
            self.assertEqual(1, len(result.failures), result.failures)
            self.assertIn('automatic owner retained inner fallback descriptors',
                          result.failures[0][1])
        oracle(automatic.automatic_submission)

    def test_original_ready_routine_before_red_current_green_repeated(self):
        def oracle(implementation):
            for repetition in range(2):
                with self.scenario(implementation) as (case, built):
                    case.test_actual_prepare_release_ready_fixed_gateway_only()
                    self.assertGreaterEqual(self.check_closed(built), 2)
        self.red_green(oracle)

    def test_stage_start_failure_disposes_allocated_fallback(self):
        def oracle(implementation):
            with self.scenario(implementation) as (case, built), \
                    mock.patch.object(automatic, '_stage', side_effect=OSError('owned stage refusal')):
                result = case_adapter(case).operate(case.controller, 'prepare', case.request_inputs)
                self.assertEqual({'state': 'unknown', 'replayAllowed': False}, result)
                self.assertEqual(1, self.check_closed(built))
                self.assertEqual([], case.calls)
        self.red_green(oracle)

    def test_raw_refusal_after_each_allocation_disposes_fallbacks(self):
        for allocation in (1, 2):
            def oracle(implementation):
                actual_raw = automatic._raw; calls = []
                def refuse(value):
                    raw = actual_raw(value); calls.append(value)
                    if len(calls) == allocation:
                        raise ValueError('owned raw refusal')
                    return raw
                with self.scenario(implementation) as (case, built), \
                        mock.patch.object(automatic, '_raw', side_effect=refuse):
                    result = case_adapter(case).operate(case.controller, 'prepare', case.request_inputs)
                    self.assertEqual({'state': 'unknown', 'replayAllowed': False}, result)
                    self.assertEqual(allocation, self.check_closed(built))
            with self.subTest(allocation=allocation):
                self.red_green(oracle)

    def test_oversized_inner_carrier_refusal_disposes_its_saved_plan(self):
        def oracle(implementation):
            with self.scenario(implementation) as (case, built):
                actual_build = transport.build_ssh_argv
                def saved(*args, **kwargs):
                    value = actual_build(*args, **kwargs)
                    # Keep the authentic saved plan; only exercise _raw's
                    # explicit PlannedArgv refusal instead of the inline list.
                    return value.saved_plan if type(value).__name__ == 'BoundInlineArgv' else value
                with mock.patch.object(transport, 'build_ssh_argv', side_effect=saved):
                    result = case_adapter(case).operate(case.controller, 'prepare', case.request_inputs)
                self.assertEqual({'state': 'unknown', 'replayAllowed': False}, result)
                self.assertEqual([], case.calls)
                self.assertEqual(1, self.check_closed(built))
        self.red_green(oracle)

    def test_inner_custody_remains_open_through_child_collection(self):
        with self.scenario(automatic.automatic_submission) as (case, built):
            actual = automatic._stage; observed = []
            def stage(argv, *args):
                self.assertGreater(live_descriptors(argv), 0)
                result = actual(argv, *args)
                self.assertGreater(live_descriptors(argv), 0)
                observed.append(argv)
                return result
            with mock.patch.object(automatic, '_stage', side_effect=stage):
                case.test_actual_prepare_release_ready_fixed_gateway_only()
            self.assertTrue(observed)
            self.check_closed(built)


    def test_disposal_errors_attempt_all_owners_and_preserve_primary_failure(self):
        for primary_failure in (False, True):
            with self.subTest(primary_failure=primary_failure):
                submission = automatic.automatic_submission
                failures = []
                @contextmanager
                def observed(*args, **kwargs):
                    try:
                        with submission(*args, **kwargs) as child:
                            yield child
                    except BaseException as error:
                        failures.append(error)
                        raise
                primary = ValueError('owned primary submission failure')
                cleanup = OSError('owned cleanup failure')
                closed = []
                actual_close = transport.close_unused_inline_plan
                def close(value):
                    actual_close(value)
                    closed.append(value)
                    raise cleanup
                actual_raw = automatic._raw
                allocated = []
                def raw(value):
                    allocated.append(value)
                    if primary_failure and len(allocated) == 2:
                        raise primary
                    return actual_raw(value)
                with self.scenario(observed) as (case, built), \
                        mock.patch.object(transport, 'close_unused_inline_plan', side_effect=close), \
                        mock.patch.object(automatic, '_raw', side_effect=raw):
                    result = case_adapter(case).operate(case.controller, 'prepare', case.request_inputs)
                    self.assertEqual({'state': 'unknown', 'replayAllowed': False}, result)
                    self.assertEqual(2, len(closed))
                    self.assertEqual(2, self.check_closed(built))
                    self.assertEqual(1, len(failures))
                    self.assertIs(primary if primary_failure else cleanup, failures[0])
                    if primary_failure:
                        journals = list((case.controller / '.rag_index/ssh-automatic-program').glob('*/unknown.json'))
                        self.assertEqual(1, len(journals))
                        self.assertEqual({'state': 'unknown', 'replayAllowed': False},
                                         json.loads(journals[0].read_bytes()))
                        self.assertFalse((journals[0].parent / 'submission-returned.json').exists())


def case_adapter(case):
    # The original fixture owns this module's current adapter and its exact
    # local process substitute; no configured SSH host is consulted.
    from agent_tools.tests import test_ssh_gateway_tmux_master_ssh as fixture
    return fixture.adapter


if __name__ == '__main__':
    unittest.main()
