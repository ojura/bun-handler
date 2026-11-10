"""Exercise compiler process groups with owned shell fixtures, not Bun binaries."""
import errno
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import embedded_compiler as compiler


def alive(pid):
    try:
        stat = Path(f'/proc/{pid}/stat').read_text()
    except (FileNotFoundError, ProcessLookupError):
        return False
    return stat[stat.rfind(')') + 2:].split()[0] != 'Z'


def wait_dead(pid, seconds=1):
    deadline = time.monotonic() + seconds
    while alive(pid) and time.monotonic() < deadline:
        time.sleep(0.01)
    return not alive(pid)


def fixture(root, wait):
    script = root / 'compiler'
    script.write_text(
        '#!/bin/sh\n'
        'echo $$ > "$GROUP_FILE"\n'
        '/bin/sleep 4 &\n'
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
                self.assertTrue(wait_dead(child), f'compiler child {child} survived its timeout')
            finally:
                cleanup(root)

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
