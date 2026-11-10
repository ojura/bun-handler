"""Compiler orchestration tests with synthetic binaries and a mocked runner.

These tests do not execute the fixture binaries. Native execution is covered by
validate_embedded_compiler.py with an explicitly supplied executable.
"""
import contextlib
import io
import json
import os
from pathlib import Path
import signal
import struct
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

import bun_handler as h
import embedded_compiler as c
from test_bun_handler import _module, build_bun_elf
from test_graph_flags_278 import add_records
from test_bun_windows import build_bun_pe


def image_data(source=b'console.log("source");', bytecode=b'cached-code', *, fmt=1, flags=15,
               compile_argv=b''):
    return build_bun_elf([_module('/$bunfs/root/claude', source, bytecode=bytecode,
                                 module_format=fmt)], flags=flags, compile_argv=compile_argv)


class EmbeddedCompilerTests(unittest.TestCase):
    def setUp(self):
        self.runtime = image_data()
        self.output = image_data(b'console.log("target");', bytecode=b'fresh-code!')
        self.options = {'entrypoints': ['./main.js']}
        self.calls = []

    def runner(self, bootstrap, env, stdout_path, stderr_path, timeout):
        config = json.loads(Path(env['BUN_HANDLER_BUILD_CONFIG']).read_text())
        self.calls.append((bootstrap, env, config))
        stdout_path.write_text('')
        stderr_path.write_text('')
        Path(config['options']['compile']['outfile']).write_bytes(self.output)
        Path(env['BUN_HANDLER_BUILD_REPORT']).write_text(json.dumps({
            'success': True, 'runtimeVersion': '1.4.4', 'runtimeRevision': 'fixture',
            'diagnostics': ['example warning'],
        }))
        return 0

    def compile(self, **kwargs):
        with mock.patch.object(c, '_run_bootstrap', side_effect=self.runner):
            return c.compile_with_embedded_runtime(self.runtime, self.options, **kwargs)

    def test_separate_untouched_template_and_source_bootstrap(self):
        original = self.runtime
        original_runner = self.runner

        def inspect(bootstrap, env, stdout_path, stderr_path, timeout):
            config = json.loads(Path(env['BUN_HANDLER_BUILD_CONFIG']).read_text())
            template = Path(config['options']['compile']['executablePath'])
            self.assertNotEqual(template, bootstrap)
            self.assertEqual(template.read_bytes(), original)
            parsed = h.BunImage(bootstrap.read_bytes())
            entry = parsed.entrypoint_module()
            self.assertEqual(entry['bytecode'], (0, 0))
            self.assertIn(b'Bun.build(config.options)', parsed.read_source(entry))
            self.assertNotIn('ANTHROPIC_API_KEY', env)
            self.assertEqual(timeout, 300)
            return original_runner(bootstrap, env, stdout_path, stderr_path, timeout)

        with mock.patch.object(c, '_run_bootstrap', side_effect=inspect):
            result = c.compile_with_embedded_runtime(self.runtime, self.options)
        self.assertEqual(result.executable, self.output)
        self.assertEqual(result.runtime_version, '1.4.4')
        self.assertEqual(result.runtime_revision, 'fixture')
        self.assertEqual(result.diagnostics, ('example warning',))
        self.assertEqual(self.runtime, original)
        self.assertFalse(self.calls[0][0].parent.exists())
        self.assertEqual(self.options, {'entrypoints': ['./main.js']})

    def test_cjs_runtime_gets_the_compiled_cjs_wrapper(self):
        self.runtime = image_data(fmt=2)
        runner = self.runner

        def inspect(bootstrap, env, stdout_path, stderr_path, timeout):
            parsed = h.BunImage(bootstrap.read_bytes())
            source = parsed.read_source(parsed.entrypoint_module())
            self.assertTrue(source.startswith(b'// @bun @bun-cjs\n(function('))
            return runner(bootstrap, env, stdout_path, stderr_path, timeout)

        with mock.patch.object(c, '_run_bootstrap', side_effect=inspect):
            c.compile_with_embedded_runtime(self.runtime, self.options)

    def test_runtime_autoload_bits_map_to_build_options(self):
        for flags in range(16):
            options = c._runtime_options(SimpleNamespace(
                flags=flags, compile_argv_len=0, runtime_options=None))
            for bit, name in enumerate(('autoloadDotenv', 'autoloadBunfig',
                                        'autoloadTsconfig', 'autoloadPackageJson')):
                self.assertEqual(options[name], not bool(flags & (1 << bit)))

    def test_jit_policy_is_preserved(self):
        raw = struct.pack('<If', 2, 8.0)
        self.runtime, _ = add_records(self.runtime, prelink=False, options=raw)
        self.output, _ = add_records(self.output, prelink=False, options=raw)
        self.compile()
        self.assertEqual(self.calls[0][2]['options']['compile']['jitPolicy'], 8.0)

    def test_unrepresentable_runtime_options_are_refused(self):
        for flags, value in ((0, 0), (3, 0x41000000), (2, 0x7f800000),
                             (2, 0x3f800000), (2, 0x7fc00000)):
            with self.subTest(flags=flags, value=value):
                image = SimpleNamespace(flags=15, compile_argv_len=0, runtime_options=(flags, value))
                with self.assertRaisesRegex(c.EmbeddedCompileError, 'runtime-option'):
                    c._runtime_options(image)

    def test_compile_argv_is_preserved_without_reinterpreting_quoting(self):
        for raw in (b'--zero-fill-buffers', b'--zero-fill-buffers --smol', b'--title="two words"'):
            with self.subTest(argv=raw):
                self.runtime = image_data(compile_argv=raw)
                self.output = image_data(b'console.log("target");', b'fresh-code!', compile_argv=raw)
                self.compile()
                self.assertEqual(self.calls[-1][2]['options']['compile']['execArgv'], [raw.decode()])

    def test_invalid_utf8_runtime_arguments_are_refused(self):
        image = h.BunImage(image_data(compile_argv=b'--title=\xff'))
        with self.assertRaisesRegex(c.EmbeddedCompileError, 'runtime arguments are not UTF-8'):
            c._runtime_options(image)

    def test_changed_runtime_arguments_are_refused(self):
        self.runtime = image_data(compile_argv=b'--smol')
        self.output = image_data(b'console.log("target");', b'fresh-code!', compile_argv=b'--test')
        with self.assertRaisesRegex(c.EmbeddedCompileError, 'changed embedded runtime arguments'):
            self.compile()

    def test_invalid_options_are_refused_before_running(self):
        invalid = (None, [], {}, {'entrypoints': []}, {'entrypoints': ['']},
                   {'entrypoints': [1]}, dict(self.options, target='node'),
                   dict(self.options, bytecode=False), dict(self.options, format='iife'),
                   dict(self.options, compile=True), dict(self.options, outdir='somewhere'),
                   dict(self.options, outfile='somewhere'), dict(self.options, plugins=[lambda: None]),
                   dict(self.options, value=float('nan')))
        with mock.patch.object(c, '_run_bootstrap') as runner:
            for options in invalid:
                with self.subTest(options=options):
                    with self.assertRaises(c.EmbeddedCompileError):
                        c.compile_with_embedded_runtime(self.runtime, options)
            runner.assert_not_called()

    def test_invalid_timeout_is_refused(self):
        for timeout in (0, -1, True, '1', float('inf'), float('nan'), 10 ** 1000):
            with self.subTest(timeout=timeout), self.assertRaisesRegex(c.EmbeddedCompileError, 'timeout'):
                c.compile_with_embedded_runtime(self.runtime, self.options, timeout=timeout)

    def test_unsupported_host_or_runtime_is_refused(self):
        with mock.patch.object(c.sys, 'platform', 'darwin'):
            with self.assertRaisesRegex(c.EmbeddedCompileError, 'Linux x64'):
                c.compile_with_embedded_runtime(self.runtime, self.options)
        with self.assertRaisesRegex(c.EmbeddedCompileError, 'Linux ELF'):
            c.compile_with_embedded_runtime(build_bun_pe(), self.options)

    def test_relative_paths_use_requested_working_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            self.compile(working_directory=directory)
            self.assertEqual(self.calls[0][2]['workingDirectory'], str(Path(directory).resolve()))
            self.assertEqual(self.calls[0][2]['options']['entrypoints'], ['./main.js'])

    def test_nonexistent_working_directory_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(c.EmbeddedCompileError, 'working directory'):
                self.compile(working_directory=str(Path(directory) / 'missing'))

    def test_build_environment_does_not_inherit_user_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.dict(os.environ, {'ANTHROPIC_API_KEY': 'secret', 'CLAUDE_CODE_OAUTH_TOKEN': 'secret'}):
                env = c._environment(Path(directory))
            self.assertNotIn('ANTHROPIC_API_KEY', env)
            self.assertNotIn('CLAUDE_CODE_OAUTH_TOKEN', env)
            self.assertEqual(env['HOME'], str(Path(directory) / 'home'))
            self.assertEqual(env['DBUS_SESSION_BUS_ADDRESS'], 'disabled:')
            self.assertEqual(env['GIT_SSH_COMMAND'], 'false')

    def test_compiler_failure_includes_its_diagnostics(self):
        runner = self.runner

        def failing(*args):
            runner(*args)
            report = Path(args[1]['BUN_HANDLER_BUILD_REPORT'])
            report.write_text(json.dumps({'success': False, 'diagnostics': ['could not resolve helper']}))
            return 1

        with mock.patch.object(c, '_run_bootstrap', side_effect=failing):
            with self.assertRaisesRegex(c.EmbeddedCompileError, 'could not resolve helper'):
                c.compile_with_embedded_runtime(self.runtime, self.options)
        self.assertFalse(self.calls[0][0].parent.exists())

    def test_missing_report_includes_stderr(self):
        def failing(bootstrap, env, stdout, stderr, timeout):
            stdout.write_text('')
            stderr.write_text('bootstrap failed')
            return 19
        with mock.patch.object(c, '_run_bootstrap', side_effect=failing):
            with self.assertRaisesRegex(c.EmbeddedCompileError, 'exit 19.*bootstrap failed'):
                c.compile_with_embedded_runtime(self.runtime, self.options)

    def test_success_without_executable_is_refused(self):
        runner = self.runner

        def omit(*args):
            code = runner(*args)
            Path(self.calls[-1][2]['options']['compile']['outfile']).unlink()
            return code
        with mock.patch.object(c, '_run_bootstrap', side_effect=omit):
            with self.assertRaisesRegex(c.EmbeddedCompileError, 'without an executable'):
                c.compile_with_embedded_runtime(self.runtime, self.options)

    def test_output_without_bytecode_is_refused(self):
        self.output = h.repack_with_js(self.runtime, b'console.log("target");')
        with self.assertRaisesRegex(c.EmbeddedCompileError, 'does not contain JavaScript bytecode'):
            self.compile()

    def test_changed_runtime_autoload_options_are_refused(self):
        self.output = image_data(flags=14)
        with self.assertRaisesRegex(c.EmbeddedCompileError, 'autoload settings'):
            self.compile()

    def test_changed_runtime_option_bytes_are_refused(self):
        self.runtime, _ = add_records(self.runtime, prelink=False, options=struct.pack('<If', 2, 8.0))
        self.output, _ = add_records(self.output, prelink=False, options=struct.pack('<If', 2, 4.0))
        with self.assertRaisesRegex(c.EmbeddedCompileError, 'runtime-option bytes'):
            self.compile()

    def test_different_native_runtime_is_refused(self):
        changed = bytearray(self.output)
        changed[24] ^= 1
        self.output = bytes(changed)
        with self.assertRaisesRegex(c.EmbeddedCompileError, 'invalid compiler output'):
            self.compile()

    def test_timeout_terminates_the_recorded_process_group(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            process = mock.Mock(pid=4321)
            process.wait.side_effect = [subprocess.TimeoutExpired('compiler', 3), 0]
            with mock.patch.object(c.subprocess, 'Popen', return_value=process), \
                    mock.patch.object(c.os, 'killpg') as kill:
                with self.assertRaisesRegex(c.EmbeddedCompileError, 'exceeded 3 seconds'):
                    c._run_bootstrap(root / 'compiler', {}, root / 'out', root / 'err', 3)
                kill.assert_called_once_with(4321, signal.SIGKILL)

    def test_timeout_handles_a_process_group_that_just_exited(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            process = mock.Mock(pid=4321)
            process.wait.side_effect = [subprocess.TimeoutExpired('compiler', 3), 0]
            with mock.patch.object(c.subprocess, 'Popen', return_value=process), \
                    mock.patch.object(c.os, 'killpg', side_effect=ProcessLookupError):
                with self.assertRaisesRegex(c.EmbeddedCompileError, 'exceeded 3 seconds'):
                    c._run_bootstrap(root / 'compiler', {}, root / 'out', root / 'err', 3)
            self.assertEqual(process.wait.call_count, 2)

    def test_cli_refuses_missing_output_directory_before_compiling(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'missing' / 'output'
            with mock.patch.object(c, 'compile_with_embedded_runtime') as compile_, \
                    contextlib.redirect_stderr(io.StringIO()) as stderr:
                self.assertEqual(h.main(['compile', 'missing', 'missing', str(output)]), 1)
                compile_.assert_not_called()
                self.assertIn('output directory', stderr.getvalue())

    def test_cli_refuses_existing_output_before_compiling(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'output'
            output.write_text('keep')
            runtime, config = Path(directory) / 'runtime', Path(directory) / 'build.json'
            runtime.write_bytes(self.runtime)
            config.write_text(json.dumps(self.options))
            with mock.patch.object(c, 'compile_with_embedded_runtime',
                                   return_value=c.CompileResult(self.output, 'fixture', 'fixture', ())) as compile_, \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(h.main(['compile', str(runtime), str(config), str(output)]), 1)
                compile_.assert_not_called()
            self.assertEqual(output.read_text(), 'keep')


    def test_nonzero_exit_is_rejected_even_with_a_success_report(self):
        runner = self.runner
        def failed(*args):
            runner(*args)
            return 7
        with mock.patch.object(c, '_run_bootstrap', side_effect=failed):
            with self.assertRaisesRegex(c.EmbeddedCompileError, 'compiler exit 7'):
                c.compile_with_embedded_runtime(self.runtime, self.options)

    def test_false_report_is_rejected_even_after_zero_exit(self):
        runner = self.runner
        def failed(*args):
            runner(*args)
            path = Path(args[1]['BUN_HANDLER_BUILD_REPORT'])
            report = json.loads(path.read_text())
            report.update(success=False, diagnostics=['reported failure'])
            path.write_text(json.dumps(report))
            return 0
        with mock.patch.object(c, '_run_bootstrap', side_effect=failed):
            with self.assertRaisesRegex(c.EmbeddedCompileError, 'reported failure'):
                c.compile_with_embedded_runtime(self.runtime, self.options)

    def test_report_requires_version_and_revision(self):
        runner = self.runner
        for key in ('runtimeVersion', 'runtimeRevision'):
            for value in (None, '', 7):
                def invalid(*args):
                    code = runner(*args)
                    path = Path(args[1]['BUN_HANDLER_BUILD_REPORT'])
                    report = json.loads(path.read_text())
                    report[key] = value
                    path.write_text(json.dumps(report))
                    return code
                with self.subTest(key=key, value=value), \
                        mock.patch.object(c, '_run_bootstrap', side_effect=invalid):
                    with self.assertRaisesRegex(c.EmbeddedCompileError, 'version or revision'):
                        c.compile_with_embedded_runtime(self.runtime, self.options)

    def test_report_and_diagnostics_have_checked_types(self):
        runner = self.runner
        for bad in ([], {'success': True, 'diagnostics': 'not a list'},
                    {'success': True, 'diagnostics': [3]}):
            def invalid(*args):
                code = runner(*args)
                Path(args[1]['BUN_HANDLER_BUILD_REPORT']).write_text(json.dumps(bad))
                return code
            with self.subTest(report=bad), mock.patch.object(c, '_run_bootstrap', side_effect=invalid):
                with self.assertRaises(c.EmbeddedCompileError):
                    c.compile_with_embedded_runtime(self.runtime, self.options)

    def test_non_javascript_runtime_entry_has_a_plain_cli_error(self):
        data = build_bun_elf([_module('/$bunfs/root/claude', b'asset', loader=5, module_format=0)])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'runtime').write_bytes(data)
            (root / 'build.json').write_text(json.dumps(self.options))
            with mock.patch.object(c, '_run_bootstrap') as runner, \
                    contextlib.redirect_stderr(io.StringIO()) as stderr:
                result = h.main(['compile', str(root / 'runtime'), str(root / 'build.json'), str(root / 'output')])
                self.assertEqual(result, 1)
                self.assertIn('not an executable JavaScript record', stderr.getvalue())
                self.assertNotIn('Traceback', stderr.getvalue())
                runner.assert_not_called()
            self.assertFalse((root / 'output').exists())

    def test_json_error_names_its_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'runtime').write_bytes(self.runtime)
            config = root / 'build.json'
            config.write_text('{ bad json }')
            with contextlib.redirect_stderr(io.StringIO()) as stderr:
                self.assertEqual(h.main(['compile', str(root / 'runtime'), str(config), str(root / 'output')]), 1)
                self.assertIn(str(config) + ':1:', stderr.getvalue())

    def test_missing_file_cli_errors_are_plain(self):
        with tempfile.TemporaryDirectory() as directory:
            missing = str(Path(directory) / 'missing')
            for command in ('detect', 'selftest'):
                with self.subTest(command=command), contextlib.redirect_stderr(io.StringIO()) as stderr:
                    self.assertEqual(h.main([command, missing]), 1)
                    self.assertIn(missing, stderr.getvalue())
                    self.assertNotIn('Traceback', stderr.getvalue())

    def test_non_x64_linux_host_is_refused(self):
        with mock.patch.object(c.os, 'uname', return_value=SimpleNamespace(machine='aarch64')):
            with self.assertRaisesRegex(c.EmbeddedCompileError, 'Linux x64'):
                c.compile_with_embedded_runtime(self.runtime, self.options)

if __name__ == '__main__':
    unittest.main()
