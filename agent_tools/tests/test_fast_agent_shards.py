"""Validate actual CI jobs and receipt wiring against the retained full tail."""
import ast
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from agent_tools.tests import test_agent_ci_shards as fixture


ROOT = Path(__file__).resolve().parents[2]
ORDINALS = ('FIRST', 'SECOND', 'THIRD', 'FOURTH', 'FIFTH', 'SIXTH', 'SEVENTH', 'EIGHTH')


def hosted_job_keys():
    """Every hosted shard has its own job, beside the hygiene and Gradle job."""
    return ['agent-tests-shard-%d' % index for index in range(fixture.selector.CI_SHARD_COUNT)]


# Steps that left the Fast Checks build job because release hygiene, which the
# same job runs first, already runs each of their commands.
HYGIENE_DUPLICATES = ('Check documentation hygiene', 'Check whitespace', 'Verify Windows PowerShell command bounds')


# Only Gradle Cache Warm writes the hosted Gradle cache, and release-ready
# sources never restore it (test_gradle_ci_cache).
GRADLE_CACHE_INPUTS = {'cache-read-only': True,
                       'cache-disabled': "${{ steps.gradle-restore.outputs.restore != 'true' }}"}
# A dev push skips every job when its exact SHA already passed on a ci/* branch (test_ci_run_reuse).
REUSE_GATE = "needs.reuse.outputs.skip != 'true'"
GRADLE_CACHE_ENV = {'GRADLE_OPTS': '${{ env.GRADLE_BUILD_CACHE_OPTS }}'}


def hygiene_commands():
    """The commands scripts/check_release_hygiene.sh runs, one per run_check line."""
    lines = (ROOT / 'scripts/check_release_hygiene.sh').read_text(encoding='utf-8').splitlines()
    return {line.removeprefix('run_check ').strip() for line in lines if line.startswith('run_check ')}


def covered_by_hygiene(command):
    command = command.strip()
    variants = {command, command.replace('python ', 'python3 ', 1), 'bash ' + command.removeprefix('./'),
                command.replace('python -m py_compile ', 'python3 -m py_compile ', 1)}
    return bool(variants & hygiene_commands())


def workflow_jobs(raw):
    """Strict stdlib reader for this workflow's jobs/maps/lists/literal blocks.

    This deliberately refuses YAML anchors, folded blocks and unknown nesting;
    CI wiring changes require review rather than an optional parser dependency.
    """
    lines = raw.decode('utf-8').splitlines()
    starts = [index for index, line in enumerate(lines) if line == 'jobs:']
    if len(starts) != 1:
        raise ValueError('Expected one workflow jobs mapping')
    lines = lines[starts[0] + 1:]

    def scalar(value):
        if value.startswith(('&', '*', '!', '>', '{')):
            raise ValueError('Unsupported workflow scalar')
        if value.startswith(('"', "'")):
            parsed = ast.literal_eval(value)
            if not isinstance(parsed, str):
                raise ValueError('Workflow string required')
            return parsed
        if value in ('true', 'false'):
            return value == 'true'
        if re.fullmatch(r'0|[1-9][0-9]*', value):
            return int(value)
        if value.startswith('['):
            if not value.endswith(']'):
                raise ValueError('Invalid workflow sequence')
            items = [item.strip() for item in value[1:-1].split(',')]
            if not items or any(not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_-]*', item) for item in items):
                raise ValueError('Invalid workflow sequence item')
            return items
        return value

    def skip(index):
        while index < len(lines) and not lines[index].strip():
            index += 1
        return index

    def indentation(line):
        if '\t' in line:
            raise ValueError('Workflow tabs are unsupported')
        return len(line) - len(line.lstrip(' '))

    def mapping(index, indent):
        result = {}
        while (index := skip(index)) < len(lines):
            line = lines[index]
            depth = indentation(line)
            if depth < indent:
                break
            if depth != indent:
                raise ValueError('Unexpected workflow indentation')
            key, separator, value = line[indent:].partition(':')
            if not separator or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_-]*', key) or key in result:
                raise ValueError('Invalid or duplicate workflow key')
            value = value.strip()
            index += 1
            if value == '|':
                body = []
                while index < len(lines):
                    body_line = lines[index]
                    if body_line.strip() and indentation(body_line) < indent + 2:
                        break
                    body.append(body_line[indent + 2:] if body_line.strip() else '')
                    index += 1
                result[key] = '\n'.join(body).rstrip('\n') + '\n'
            elif value:
                result[key] = scalar(value)
            else:
                index = skip(index)
                if index >= len(lines) or indentation(lines[index]) != indent + 2:
                    raise ValueError('Missing workflow nested mapping')
                if lines[index][indent + 2:].startswith('- '):
                    values = []
                    while (index := skip(index)) < len(lines) and indentation(lines[index]) == indent + 2:
                        if not lines[index][indent + 2:].startswith('- '):
                            raise ValueError('Invalid workflow step list')
                        # Inline first map entry and subsequent keys have the
                        # same logical indentation after the sequence marker.
                        lines[index] = ' ' * (indent + 4) + lines[index][indent + 4:]
                        item, index = mapping(index, indent + 4)
                        values.append(item)
                    result[key] = values
                else:
                    result[key], index = mapping(index, indent + 2)
        return result, index

    jobs, end = mapping(skip(0), 2)
    if skip(end) != len(lines):
        raise ValueError('Unconsumed workflow source')
    return jobs


class FastAgentShardWorkflowTests(unittest.TestCase):
    maxDiff = None
    workflow_raw = None

    def workflow(self):
        raw = self.workflow_raw if self.workflow_raw is not None else (ROOT / '.github/workflows/fast-checks.yml').read_bytes()
        return {'jobs': workflow_jobs(raw)}

    def named(self, job, name):
        steps = [step for step in job['steps'] if step.get('name') == name]
        self.assertEqual(1, len(steps), name)
        return steps[0]

    def test_both_fresh_hosted_jobs_have_identical_admission_and_unchanged_limits(self):
        # Every hosted shard job (all CI_SHARD_COUNT of them, not only two).
        jobs = self.workflow()['jobs']
        hosted = [key for key, job in jobs.items() if any(step.get('name') == 'Test affected agent tools' for step in job['steps'])]
        self.assertEqual(hosted_job_keys(), hosted)
        self.assertEqual(fixture.selector.CI_SHARD_COUNT, fixture.public.SHARD_COUNT)
        agent = [jobs[key] for key in hosted]
        phases = []
        for index, job in enumerate(agent):
            self.assertEqual('ubuntu-24.04', job['runs-on'])
            self.assertEqual(90, job['timeout-minutes'])
            self.assertNotIn('strategy', job)
            steps = job['steps']
            checkout = self.named(job, 'Checkout')
            self.assertEqual({'fetch-depth': 0}, checkout['with'])
            python = self.named(job, 'Set up Python 3.12')
            self.assertEqual('3.12', python['with']['python-version'])
            dependency = self.named(job, 'Install agent tool dependencies')
            qemu = self.named(job, 'Install qemu-img for agent fixtures')
            phase = self.named(job, 'Test affected agent tools')
            phases.append(phase)
            self.assertEqual(50, phase['timeout-minutes'])
            self.assertLess(steps.index(checkout), steps.index(python))
            self.assertLess(steps.index(python), steps.index(dependency))
            self.assertLess(steps.index(dependency), steps.index(phase))
            self.assertLess(steps.index(qemu), steps.index(phase))
            commands = [shlex.split(line.strip()) for line in phase['run'].splitlines()
                        if line.strip().startswith('python agent_tools/affected_agent_tests.py ')]
            self.assertEqual(2, len(commands))
            audit, affected = commands
            self.assertEqual(['python', 'agent_tools/affected_agent_tests.py', '--baseline', '$AGENT_TEST_BASELINE', '--audit', '--run'], audit[:6])
            # Push and pull request runs use the CI gate: none, or the complete suite.
            self.assertEqual(['python', 'agent_tools/affected_agent_tests.py', '--run', '--ci-gate'], affected[:4])
            tail = ['--shard-index', str(index), '--shard-count', str(fixture.selector.CI_SHARD_COUNT),
                    '--ci-evidence-dir', '.rag_index/agent-ci-evidence-%d' % index]
            self.assertEqual(tail, audit[6:])
            self.assertEqual(tail, affected[4:])
            self.assertNotIn('--include', phase['run'])
            self.assertEqual('Agent Tools Shard %d' % (index + 1), job['name'])
            self.assertEqual(['Checkout', 'Set up Python 3.12', 'Install agent tool dependencies',
                              'Install qemu-img for agent fixtures', 'Test affected agent tools',
                              'Retain agent test footprints', 'Retain public agent shard evidence'],
                             [step['name'] for step in steps])
            self.assertEqual(('reuse', REUSE_GATE), (job.get('needs'), job.get('if')))
            # Selector footprints: a fixed per-shard directory, uploaded only when present.
            footprints = '${{ runner.temp }}/agent-test-footprints-%d' % index
            self.assertEqual(footprints, phase['env']['AGENT_TEST_FOOTPRINT_DIR'])
            upload = self.named(job, 'Retain agent test footprints')
            self.assertEqual({'name': 'Retain agent test footprints', 'if': 'always()',
                              'uses': 'actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2',
                              'with': {'name': 'agent-test-footprints-%d' % index, 'path': footprints,
                                       'if-no-files-found': 'ignore', 'overwrite': True, 'retention-days': 30}}, upload)
        def shared(phase):
            return {key: value for key, value in phase['env'].items() if key != 'AGENT_TEST_FOOTPRINT_DIR'}
        for phase in phases[1:]:
            self.assertEqual(shared(phases[0]), shared(phase))
        self.assertEqual("${{ github.event_name == 'workflow_dispatch' && (inputs.baseline || github.sha) || '' }}", phases[0]['env']['AGENT_TEST_BASELINE'])
        self.assertEqual("${{ inputs.audit_agent_tests && '1' || '' }}", phases[0]['env']['AUDIT_AGENT_TESTS'])

    def test_entire_original_build_tail_remains_once_in_its_original_job(self):
        original = workflow_jobs(fixture.retained('workflow.before.yml'))['fast-checks']['steps']
        start = next(index for index, step in enumerate(original) if step.get('name') == 'Test affected agent tools')
        # The pinned JDK moved ahead of release hygiene, the first step that can start Gradle
        # (test_workflow_jdk_order); it keeps its exact action, once, in this job.
        moved = [step for step in original[start + 1:] if step.get('name') == 'Set up JDK 17']
        # Theme, comparator, platform and review checks run in release hygiene; the
        # remaining visual entry-point checks keep their exact commands.
        visual = next(step for step in original[start + 1:] if step.get('name') == 'Check fixed UI theme and visual comparator')
        removed = [step for step in original[start + 1:] if step.get('name') in HYGIENE_DUPLICATES]
        tail = [step for step in original[start + 1:] if step not in moved and step is not visual and step not in removed]
        # Keep the historical step and require its stricter catalog check.
        localization, = [step for step in tail if step.get('name') == 'Check localization catalogs']
        self.assertEqual('./scripts/check_localization.py', localization['run'])
        localization['run'] += ' --strict'
        jobs = self.workflow()['jobs']
        current = jobs['fast-checks']['steps']
        def without_failure_discovery(step):
            # TEST-006 continues each retained step after an earlier failed
            # check and lets Gradle finish its other tasks; commands stay exact.
            step = dict(step)
            if 'uses' in step:
                # Third-party actions are pinned to a commit with a version comment.
                step['uses'] = re.sub(r'@[0-9a-f]{40} # (v\d+)\.\d+\.\d+$', r'@\1', step['uses'])
            if step.get('if') == '${{ !cancelled() }}':
                del step['if']
            if 'run' in step:
                step['run'] = step['run'].replace('./gradlew --continue ', './gradlew ', 1)
            # The Gradle build cache (test_gradle_ci_cache) adds only these inputs and this option.
            if step.get('with') == GRADLE_CACHE_INPUTS and step.get('uses') == 'gradle/actions/setup-gradle@v4':
                del step['with']
            if step.get('env') == GRADLE_CACHE_ENV:
                del step['env']
            return step
        self.assertEqual(tail, [without_failure_discovery(step) for step in current
                                if any(step.get('name') == old.get('name') for old in tail)])
        names = [step.get('name') for step in current]
        self.assertEqual(1, len(moved))
        self.assertEqual(moved, [without_failure_discovery(step) for step in current if step.get('name') == 'Set up JDK 17'])
        self.assertLess(names.index('Set up JDK 17'), names.index('Check release hygiene'))
        for old in tail + moved:
            owners = [name for name, job in jobs.items() for step in job['steps'] if step.get('name') == old.get('name')]
            self.assertEqual(['fast-checks'], owners)
        kept = self.named(jobs['fast-checks'], 'Check visual capture entry points')['run'].splitlines()
        for command in visual['run'].splitlines():
            self.assertTrue(command in kept or covered_by_hygiene(command), command)
        for step in removed:
            self.assertNotIn(step['name'], [step.get('name') for job in jobs.values() for step in job['steps']])
            for command in step['run'].splitlines():
                self.assertTrue(covered_by_hygiene(command), command)
        self.assertLess(names.index('Check release hygiene'), names.index('Check visual capture entry points'))

    def test_uploads_only_fixed_public_files_from_this_run_and_attempt(self):
        jobs = self.workflow()['jobs']
        self.assertEqual(hosted_job_keys(), [key for key, job in jobs.items() if any(
            step.get('name') == 'Retain public agent shard evidence' for step in job['steps'])])
        names = []
        for index, key in enumerate(hosted_job_keys()):
            step = self.named(jobs[key], 'Retain public agent shard evidence')
            self.assertEqual('always()', step['if'])
            self.assertEqual('actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2', step['uses'])
            self.assertEqual({'name', 'if', 'uses', 'with'}, set(step))
            options = step['with']
            self.assertEqual({'name', 'path', 'if-no-files-found', 'include-hidden-files', 'retention-days'}, set(options))
            name = 'agent-test-shard-${{ github.run_id }}-${{ github.run_attempt }}-%d' % index
            self.assertEqual(name, options['name'])
            names.append(name)
            expected = ['.rag_index/agent-ci-evidence-%d/%s' % (index, name)
                        for name in ('plan.json', 'events.jsonl', 'summary.json')]
            self.assertEqual(expected, options['path'].splitlines())
            self.assertEqual('error', options['if-no-files-found'])
            self.assertIs(True, options['include-hidden-files'])
            self.assertEqual(7, options['retention-days'])
        coverage = jobs['agent-test-coverage']
        self.assertEqual('always() && ' + REUSE_GATE, coverage['if'])
        self.assertEqual(['reuse'] + hosted_job_keys(), coverage['needs'])
        downloads = [step for step in coverage['steps'] if step.get('uses') == 'actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093 # v4.3.0']
        self.assertEqual(names, [step['with']['name'] for step in downloads])
        self.assertEqual(['.rag_index/agent-ci-evidence-%d' % index for index in range(len(names))],
                         [step['with']['path'] for step in downloads])
        self.assertEqual(['Fetch %s current-attempt public receipt' % ORDINALS[index].lower() for index in range(len(names))],
                         [step['name'] for step in downloads])

    def test_coverage_verifier_requires_actual_parents_and_current_invocation(self):
        job = self.workflow()['jobs']['agent-test-coverage']
        step = self.named(job, 'Require actual complete disjoint shard coverage')
        keys = hosted_job_keys()
        results = ['%s_SHARD_RESULT' % ORDINALS[index] for index in range(len(keys))]
        self.assertEqual({name: '${{ needs.%s.result }}' % key for name, key in zip(results, keys)}, step['env'])
        argv = shlex.split(step['run'])
        self.assertEqual(['python', 'agent_tools/agent_ci_evidence.py', '--verify',
                          *('.rag_index/agent-ci-evidence-%d' % index for index in range(len(keys))),
                          '--parent-results', *('$' + name for name in results),
                          '--run-id', '${{ github.run_id }}', '--run-attempt', '${{ github.run_attempt }}',
                          '--head', '${{ github.sha }}'], argv)
        self.assertFalse(any(step.get('continue-on-error') for step in job['steps']))
        self.assertNotIn('continue-on-error', job)

    def test_strict_reader_refuses_duplicate_keys_and_unknown_yaml_features(self):
        for source in (b'jobs:\n  task:\n    name: first\n    name: second\n',
                       b'jobs:\n  task:\n    name: &shared value\n',
                       b'jobs:\n  task:\n    run: >\n      folded\n',
                       b'jobs:\n  task:\n     name: wrong-indent\n'):
            with self.subTest(source=source):
                with self.assertRaises(ValueError):
                    workflow_jobs(source)

    def test_whole_two_shard_workflow_fails_the_same_hosted_wiring_positives(self):
        # RED on the whole cc2873b5 workflow: two hosted jobs and a two-receipt
        # coverage job cannot run or prove the hosted shard count; GREEN now.
        names = ('test_both_fresh_hosted_jobs_have_identical_admission_and_unchanged_limits',
                 'test_uploads_only_fixed_public_files_from_this_run_and_attempt',
                 'test_coverage_verifier_requires_actual_parents_and_current_invocation')
        records = {}
        for name in names:
            for label, raw in (('before', fixture.preserved('workflow.before.yml')), ('current', None)):
                case = type(self)(name)
                case.workflow_raw = raw
                result = unittest.TestResult()
                case.run(result)
                records[label + ':' + name] = {'testsRun': result.testsRun,
                                               'failures': [text for unused, text in result.failures],
                                               'errors': [text for unused, text in result.errors]}
        print(json.dumps({'event': 'hosted-wiring-causal', 'records': records}, sort_keys=True))
        for name in names:
            self.assertEqual((1, 1, []), (records['before:' + name]['testsRun'], len(records['before:' + name]['failures']),
                                          records['before:' + name]['errors']), records)
            self.assertEqual((1, [], []), (records['current:' + name]['testsRun'], records['current:' + name]['failures'],
                                           records['current:' + name]['errors']), records)

    def test_saved_isolated_stdlib_child_runs_the_same_positive_without_yaml(self):
        before = fixture.retained('wiring.before.source')
        current_path = ROOT / 'agent_tools/tests/test_fast_agent_shards.py'
        current = current_path.read_bytes()
        harness = '''import hashlib,sys,unittest
from pathlib import Path
root,source,expected=sys.argv[1:]
sys.path.insert(0,root)
raw=Path(source).read_bytes()
if hashlib.sha256(raw).hexdigest()!=expected:raise ValueError('Owned wiring source changed')
namespace={'__name__':'owned_wiring','__file__':source}
exec(compile(raw,source,'exec'),namespace)
case=namespace['FastAgentShardWorkflowTests']('test_both_fresh_hosted_jobs_have_identical_admission_and_unchanged_limits')
result=unittest.TextTestRunner().run(case)
raise SystemExit(0 if result.wasSuccessful() else 1)
'''
        records = []
        with tempfile.TemporaryDirectory() as temporary:
            program = Path(temporary).resolve() / 'stdlib-wiring.py'
            fd = os.open(program, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'wb') as stream:
                stream.write(harness.encode('utf-8'))
            env = dict(os.environ)
            env.pop('DYLD_INSERT_LIBRARIES', None)
            for label, source, raw in (('before', fixture.FIXTURE / 'wiring.before.source', before),
                                       ('current', current_path, current)):
                args = [sys.executable, '-I', '-S', '-B', str(program), str(ROOT), str(source), hashlib.sha256(raw).hexdigest()]
                result = subprocess.run(args, env=env, capture_output=True, text=True, timeout=20)
                records.append({'source': label, 'args': args, 'sourceSha256': hashlib.sha256(raw).hexdigest(),
                                'returncode': result.returncode, 'stdout': result.stdout, 'stderr': result.stderr})
            print(json.dumps({'event': 'stdlib-wiring-causal', 'children': records}, sort_keys=True))
            self.assertEqual(1, records[0]['returncode'], records)
            self.assertIn("ModuleNotFoundError: No module named 'yaml'", records[0]['stderr'])
            self.assertEqual(0, records[1]['returncode'], records)
            self.assertIn('Ran 1 test', records[1]['stderr'])


if __name__ == '__main__':
    unittest.main()
