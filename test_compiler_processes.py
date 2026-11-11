"""Exercise compiler process groups with owned shell fixtures, not Bun binaries."""
import contextlib
import errno
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import traceback
import unittest
from unittest import mock

import embedded_compiler as compiler


# The child must outlive the compiler's <3-second return and the death check.
CHILD_LIFETIME_SECONDS = 60
CHILD_DEATH_WAIT_SECONDS = 10


def alive(pid):
    try:
        stat = Path(f'/proc/{pid}/stat').read_text()
    except (FileNotFoundError, ProcessLookupError):
        return False
    # proc_pid_stat(5) defines Z as zombie and X as dead.
    return stat[stat.rfind(')') + 2:].split()[0] not in ('Z', 'X')


def wait_dead(pid, seconds=CHILD_DEATH_WAIT_SECONDS):
    deadline = time.monotonic() + seconds
    while alive(pid):
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.01)
    return True


def process_details(pid):
    """Read process state and group information for a failure report."""
    details = {'pid': pid, 'observed_at_monotonic': time.monotonic()}
    for name in ('stat', 'status'):
        try:
            details[name] = Path(f'/proc/{pid}/{name}').read_text(errors='replace')
        except OSError as error:
            details[name + '_read_error'] = f'{type(error).__name__}: {error}'
    if 'stat' in details:
        raw = details['stat']
        try:
            end = raw.rindex(')')
            _, command = raw[:end].split('(', 1)
            fields = raw[end + 1:].split()
            details.update(command=command, state=fields[0], parent_pid=int(fields[1]),
                           process_group=int(fields[2]), session=int(fields[3]),
                           starttime_ticks=int(fields[19]))
        except (ValueError, IndexError) as error:
            details['stat_parse_error'] = f'{type(error).__name__}: {error}'
    return details


def timeout_diagnostics(root, child):
    details = {'observation_phase': 'after failed wait_dead, before cleanup',
               'child': process_details(child)}
    try:
        expected_group = int((root / 'group.pid').read_text())
    except (OSError, ValueError) as error:
        details['expected_group_read_error'] = f'{type(error).__name__}: {error}'
    else:
        details['expected_group'] = expected_group
        if expected_group > 1:
            details['group_leader'] = process_details(expected_group)
    return 'Compiler timeout process diagnostics:\n' + json.dumps(details, indent=2, sort_keys=True)


def fixture(root, wait):
    script = root / 'compiler'
    script.write_text(
        '#!/bin/sh\n'
        'echo $$ > "$GROUP_FILE"\n'
        f'/bin/sleep {CHILD_LIFETIME_SECONDS} &\n'
        'echo $! > "$CHILD_FILE"\n' + ('wait\n' if wait else 'exit 0\n'))
    script.chmod(0o700)
    env = {'PATH': '/usr/bin:/bin', 'GROUP_FILE': str(root / 'group.pid'),
           'CHILD_FILE': str(root / 'child.pid')}
    return script, env


def cleanup(root):
    # These PIDs were written by processes this fixture started. Never follow
    # parent IDs: the shell may already have exited and its child been adopted.
    for name in ('child.pid', 'group.pid'):
        file = root / name
        if file.exists():
            pid = int(file.read_text())
            if pid > 1 and alive(pid):
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass


class ProcessStateTests(unittest.TestCase):
    def test_fixture_child_lives_for_sixty_seconds(self):
        self.assertEqual(CHILD_LIFETIME_SECONDS, 60)
        with tempfile.TemporaryDirectory() as temporary:
            for should_wait in (False, True):
                script, _ = fixture(Path(temporary), wait=should_wait)
                text = script.read_text()
                self.assertIn('/bin/sleep 60 &\n', text)
                self.assertTrue(text.endswith('wait\n' if should_wait else 'exit 0\n'))

    def test_default_child_death_window_is_ten_seconds(self):
        self.assertEqual(CHILD_DEATH_WAIT_SECONDS, 10)
        with mock.patch(__name__ + '.alive', return_value=True) as living, \
                mock.patch.object(time, 'monotonic', side_effect=[0, 0, 9.9, 10]) as clock, \
                mock.patch.object(time, 'sleep') as pause:
            self.assertFalse(wait_dead(555))
        self.assertEqual(clock.call_count, 4)
        self.assertEqual(living.call_count, 3)
        self.assertEqual(pause.call_args_list, [mock.call(0.01), mock.call(0.01)])

    def test_zombie_and_dead_states_are_dead_and_live_states_are_alive(self):
        for state in ('Z', 'X', 'R', 'S', 'D', 'T', 't', 'P', 'I'):
            with self.subTest(state=state), \
                    mock.patch.object(Path, 'read_text', return_value=f'555 (sleep) {state} 1 444 444\n'):
                self.assertEqual(alive(555), state not in ('Z', 'X'))

    def test_wait_returns_at_the_first_dead_observation(self):
        for observations, clocks, expected_reads, expected_sleeps in (
            ([False, True], [0], 1, 0),
            ([True, False, True], [0, 0], 2, 1),
        ):
            with self.subTest(observations=observations), \
                    mock.patch(__name__ + '.alive', side_effect=observations) as living, \
                    mock.patch.object(time, 'monotonic', side_effect=clocks), \
                    mock.patch.object(time, 'sleep') as pause:
                self.assertTrue(wait_dead(555))
                self.assertEqual(living.call_count, expected_reads)
                self.assertEqual(pause.call_count, expected_sleeps)

    def test_missing_stat_file_means_the_process_exited(self):
        with mock.patch.object(Path, 'read_text', side_effect=FileNotFoundError):
            self.assertFalse(alive(123))

    def test_process_disappearing_during_read_means_it_exited(self):
        with mock.patch.object(Path, 'read_text', side_effect=ProcessLookupError):
            self.assertFalse(alive(123))

    def test_other_stat_read_errors_are_not_hidden(self):
        for error in (PermissionError(errno.EACCES, 'Permission denied'),
                      OSError(errno.EIO, 'Input/output error')):
            with self.subTest(error=error), \
                    mock.patch.object(Path, 'read_text', side_effect=error):
                with self.assertRaises(type(error)) as caught:
                    alive(123)
                self.assertIs(caught.exception, error)


class ProcessDiagnosticTests(unittest.TestCase):
    @staticmethod
    def stat_text(pid, group=777):
        fields = ['D', '1', str(group), '444'] + ['0'] * 15 + ['9876']
        return f'{pid} (sleep ) fixture) ' + ' '.join(fields) + '\n'

    def test_process_state_and_group_are_parsed_and_raw_data_is_retained(self):
        raw = self.stat_text(555)
        status = 'State:\tD (disk sleep)\nTracerPid:\t17\nSigPnd:\t0000000000000100\n'
        def read(file, **kwargs):
            return raw if file.name == 'stat' else status
        with mock.patch.object(Path, 'read_text', autospec=True, side_effect=read):
            details = process_details(555)
        self.assertEqual(details['state'], 'D')
        self.assertEqual(details['process_group'], 777)
        self.assertEqual(details['parent_pid'], 1)
        self.assertEqual(details['session'], 444)
        self.assertEqual(details['starttime_ticks'], 9876)
        self.assertEqual(details['command'], 'sleep ) fixture')
        self.assertEqual(details['stat'], raw)
        self.assertEqual(details['status'], status)

    def test_diagnostic_read_and_parse_errors_are_recorded(self):
        for error in (FileNotFoundError(errno.ENOENT, 'gone'),
                      ProcessLookupError(errno.ESRCH, 'gone'),
                      PermissionError(errno.EACCES, 'denied'), OSError(errno.EIO, 'read failed')):
            with self.subTest(error=error), mock.patch.object(Path, 'read_text', side_effect=error):
                details = process_details(555)
            self.assertIn(type(error).__name__, details['stat_read_error'])
            self.assertIn(type(error).__name__, details['status_read_error'])
        with mock.patch.object(Path, 'read_text', return_value='malformed stat'):
            details = process_details(555)
        self.assertEqual(details['stat'], 'malformed stat')
        self.assertIn('ValueError', details['stat_parse_error'])

    def test_missing_expected_group_is_reported(self):
        with tempfile.TemporaryDirectory() as temporary, \
                mock.patch(__name__ + '.process_details', return_value={'pid': 555, 'state': 'D'}) as observe:
            report = timeout_diagnostics(Path(temporary), 555)
        details = json.loads(report.split('\n', 1)[1])
        self.assertIn('FileNotFoundError', details['expected_group_read_error'])
        self.assertEqual(details['child']['state'], 'D')
        observe.assert_called_once_with(555)

    def run_timeout_case(self, dead):
        events = []
        original_read = Path.read_text
        def setup(root, wait):
            self.assertTrue(wait)
            (root / 'group.pid').write_text('444')
            (root / 'child.pid').write_text('555')
            return root / 'compiler', {}
        def read(file, **kwargs):
            if file.parent in (Path('/proc/555'), Path('/proc/444')):
                events.append('observe-' + file.parent.name + '-' + file.name)
                if file.parent.name == '444':
                    raise ProcessLookupError(errno.ESRCH, 'group leader exited')
                return self.stat_text(555) if file.name == 'stat' else 'State:\tD (disk sleep)\n'
            return original_read(file, **kwargs)
        output = io.StringIO()
        case = CompilerProcessTests('test_timeout_kills_the_actual_process_group')
        with mock.patch(__name__ + '.fixture', side_effect=setup), \
                mock.patch.object(compiler, '_run_bootstrap', side_effect=compiler.EmbeddedCompileError('exceeded')) as run, \
                mock.patch(__name__ + '.wait_dead', return_value=dead) as wait, \
                mock.patch(__name__ + '.cleanup', side_effect=lambda root: events.append('cleanup')), \
                mock.patch.object(time, 'monotonic', return_value=0), \
                mock.patch.object(Path, 'read_text', autospec=True, side_effect=read), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            if dead:
                case.test_timeout_kills_the_actual_process_group()
                failure = None
            else:
                with self.assertRaises(AssertionError) as caught:
                    case.test_timeout_kills_the_actual_process_group()
                failure = caught.exception
        wait.assert_called_once_with(555)
        self.assertEqual(run.call_args.args[-1], 1)
        self.assertEqual(output.getvalue(), '')
        return failure, events

    def test_timeout_failure_records_observations_before_cleanup(self):
        failure, events = self.run_timeout_case(False)
        self.assertEqual(events, ['observe-555-stat', 'observe-555-status',
                                  'observe-444-stat', 'observe-444-status', 'cleanup'])
        self.assertIn('compiler child 555 survived its timeout', str(failure))
        self.assertEqual(len(failure.__notes__), 1)
        self.assertIn(failure.__notes__[0], ''.join(traceback.format_exception(failure)))
        details = json.loads(failure.__notes__[0].split('\n', 1)[1])
        self.assertEqual(details['expected_group'], 444)
        self.assertEqual(details['child']['state'], 'D')
        self.assertEqual(details['child']['process_group'], 777)
        self.assertIn('ProcessLookupError', details['group_leader']['stat_read_error'])
        self.assertEqual(details['observation_phase'], 'after failed wait_dead, before cleanup')

    def test_success_does_not_collect_or_emit_diagnostics(self):
        failure, events = self.run_timeout_case(True)
        self.assertIsNone(failure)
        self.assertEqual(events, ['cleanup'])


@unittest.skipUnless(sys.platform == 'linux', 'process-group checks use Linux /proc')
class CompilerProcessTests(unittest.TestCase):
    def test_timeout_kills_the_actual_process_group(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            script, env = fixture(root, wait=True)
            started = time.monotonic()
            try:
                with self.assertRaisesRegex(compiler.EmbeddedCompileError, 'exceeded'):
                    compiler._run_bootstrap(script, env, root / 'out', root / 'err', 1)
                self.assertLess(time.monotonic() - started, 3)
                child = int((root / 'child.pid').read_text())
                try:
                    self.assertTrue(wait_dead(child), f'compiler child {child} survived its timeout')
                except AssertionError as error:
                    error.add_note(timeout_diagnostics(root, child))
                    raise
            finally:
                cleanup(root)

    def test_missing_child_kill_fails_before_natural_expiry(self):
        actual_killpg = os.killpg
        actual_cleanup = cleanup
        groups = []
        observed = {}
        started = time.monotonic()
        def kill_bootstrap_only(group, sig):
            # Deliberately omit the child's signal, using the recorded bootstrap
            # PID supplied by _run_bootstrap, not a looked-up parent process.
            self.assertGreater(group, 1)
            self.assertEqual(sig, signal.SIGKILL)
            self.assertEqual(os.getpgid(group), group)
            groups.append(group)
            os.kill(group, sig)
        def observe_and_cleanup(root):
            try:
                child = int((root / 'child.pid').read_text())
                observed.update(child=child, expected_group=int((root / 'group.pid').read_text()),
                                alive_before_cleanup=alive(child),
                                elapsed_before_cleanup=time.monotonic() - started)
                observed['child_group'] = os.getpgid(child)
            finally:
                actual_cleanup(root)
        try:
            with mock.patch.object(compiler.os, 'killpg', side_effect=kill_bootstrap_only), \
                    mock.patch(__name__ + '.cleanup', side_effect=observe_and_cleanup):
                case = CompilerProcessTests('test_timeout_kills_the_actual_process_group')
                with self.assertRaises(AssertionError) as caught:
                    case.test_timeout_kills_the_actual_process_group()
        finally:
            for group in groups:
                try:
                    actual_killpg(group, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        self.assertIn('survived its timeout', str(caught.exception))
        self.assertTrue(observed['alive_before_cleanup'], observed)
        self.assertEqual(groups, [observed['expected_group']])
        self.assertEqual(observed['child_group'], observed['expected_group'])
        self.assertGreaterEqual(observed['elapsed_before_cleanup'], CHILD_DEATH_WAIT_SECONDS)
        self.assertLess(observed['elapsed_before_cleanup'], CHILD_LIFETIME_SECONDS)
        self.assertTrue(wait_dead(observed['child']), observed)

    def test_normal_exit_also_stops_descendants(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            script, env = fixture(root, wait=False)
            try:
                self.assertEqual(compiler._run_bootstrap(script, env, root / 'out', root / 'err', 3), 0)
                child = int((root / 'child.pid').read_text())
                self.assertTrue(wait_dead(child), f'compiler child {child} survived a normal exit')
            finally:
                cleanup(root)

    def test_interrupt_stops_the_compiler_and_its_child(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            script, env = fixture(root, wait=True)
            code = (
                'import signal,sys;from pathlib import Path;'
                f'sys.path.insert(0,{str(Path(compiler.__file__).parent)!r});'
                'import embedded_compiler as c;'
                'signal.signal(signal.SIGINT,signal.default_int_handler);'
                f'c._run_bootstrap(Path({str(script)!r}),{env!r},'
                f'Path({str(root / "out")!r}),Path({str(root / "err")!r}),30)')
            with (root / 'parent.err').open('w') as stderr:
                parent = subprocess.Popen([sys.executable, '-I', '-B', '-c', code],
                                          stdout=subprocess.DEVNULL, stderr=stderr)
                try:
                    deadline = time.monotonic() + 3
                    while not (root / 'child.pid').exists() and time.monotonic() < deadline:
                        time.sleep(0.01)
                    self.assertTrue((root / 'child.pid').exists())
                    parent.send_signal(signal.SIGINT)
                    self.assertNotEqual(parent.wait(timeout=3), 0)
                    self.assertTrue(wait_dead(int((root / 'child.pid').read_text())))
                finally:
                    if parent.poll() is None:
                        parent.kill()
                        parent.wait()
                    cleanup(root)


if __name__ == '__main__':
    unittest.main()
