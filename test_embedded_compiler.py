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


def _compiler_template(data):
    """Put an unexecuted synthetic graph in Bun's replaceable ELF layout."""
    image = h.BunImage(data)
    old = image.bun_section
    payload = data[old['foff']:old['foff'] + old['size']]
    bun_offset = 4096
    load_end = (bun_offset + len(payload) + 4095) // 4096 * 4096
    names = b'\0.bun\0.shstrtab\0.text\0'
    shoff = (load_end + len(names) + 7) // 8 * 8
    output = bytearray(shoff + 4 * 64)
    output[:128] = data[:128]
    output[128:144] = b'synthetic text!!'
    output[bun_offset:bun_offset + len(payload)] = payload
    output[load_end:load_end + len(names)] = names
    struct.pack_into('<Q', output, 40, shoff)
    struct.pack_into('<H', output, 60, 4)
    struct.pack_into('<Q', output, image.elf.e_phoff + 32, load_end)
    struct.pack_into('<Q', output, image.elf.e_phoff + 40, load_end)
    for index, name, flags, address, offset, size, alignment in (
        (1, '.bun', 3, 0x400000 + bun_offset, bun_offset, len(payload), 16),
        (2, '.shstrtab', 0, 0, load_end, len(names), 1),
        (3, '.text', h.ELF_SHF_ALLOC, 0x400080, 128, 16, 16),
    ):
        header = shoff + index * 64
        struct.pack_into('<IIQQQQIIQQ', output, header, names.index(name.encode() + b'\0'),
                         3 if name == '.shstrtab' else 1, flags, address, offset, size,
                         0, 0, alignment, 0)
    return bytes(output)


def image_data(source=b'console.log("source");', bytecode=b'cached-code', *, fmt=1, flags=15,
               compile_argv=b'', runtime_options=None, modules=None):
    modules = modules if modules is not None else [
        _module('/$bunfs/root/claude', source, bytecode=bytecode, module_format=fmt)]
    data = build_bun_elf(modules, flags=flags, compile_argv=compile_argv)
    if runtime_options is not None:
        data, _ = add_records(data, prelink=False, options=runtime_options)
    return _compiler_template(data)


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
        self.runtime = image_data(runtime_options=raw)
        self.output = image_data(b'console.log("target");', b'fresh-code!', runtime_options=raw)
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
        with self.assertRaisesRegex(c.EmbeddedCompileError, r'did not generate bytecode for: /\$bunfs/root/claude'):
            self.compile()

    def test_changed_runtime_autoload_options_are_refused(self):
        self.output = image_data(flags=14)
        with self.assertRaisesRegex(c.EmbeddedCompileError, 'autoload settings'):
            self.compile()

    def test_changed_runtime_option_bytes_are_refused(self):
        self.runtime = image_data(runtime_options=struct.pack('<If', 2, 8.0))
        self.output = image_data(b'console.log("target");', b'fresh-code!',
                                 runtime_options=struct.pack('<If', 2, 4.0))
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

    def test_every_javascript_module_requires_bytecode(self):
        self.output = image_data(modules=[
            _module('/$bunfs/root/claude', b'export {};', bytecode=b'cache', module_format=1),
            _module('/$bunfs/root/helper.js', b'export {};', module_format=1),
        ])
        with self.assertRaises(c.EmbeddedCompileError) as caught:
            self.compile()
        self.assertIn('/$bunfs/root/helper.js', str(caught.exception))
        self.assertIn('build diagnostic: example warning', str(caught.exception))

    def test_project_compile_keeps_explicit_defines(self):
        self.options['define'] = {'process.env.NODE_ENV': '"requested"', 'process.browser': 'true',
                                  'require': 'globalThis.projectRequire'}
        self.compile()
        self.assertEqual(self.calls[0][2]['options']['define'], self.options['define'])

    def test_project_compile_keeps_explicit_tree_shaking_and_annotation_options(self):
        self.options.update(treeShaking=True, ignoreDCEAnnotations=False)
        self.compile()
        actual = self.calls[0][2]['options']
        self.assertIs(actual['treeShaking'], True)
        self.assertIs(actual['ignoreDCEAnnotations'], False)
        self.assertIs(self.options['treeShaking'], True)
        self.assertIs(self.options['ignoreDCEAnnotations'], False)

    def test_unaligned_repacked_template_is_refused_before_compilation(self):
        changed = h.repack_with_js(self.runtime, b'console.log("source"); // length-changing edit')
        with mock.patch.object(c, '_run_bootstrap') as runner:
            with self.assertRaises(c.EmbeddedCompileError) as caught:
                c.compile_with_embedded_runtime(changed, self.options)
        self.assertIn("the payload's final page", str(caught.exception))
        self.assertLess(str(caught.exception).index('--source edited.js'), str(caught.exception).index('Layout:'))
        self.assertIn('original', str(caught.exception))
        self.assertIn('--source edited.js', str(caught.exception))
        runner.assert_not_called()

    def test_page_sized_source_growth_remains_a_template(self):
        changed = h.repack_with_js(self.runtime, b'console.log("source");' + b' ' * 4096)
        c._validate_template_layout(h.BunImage(changed))

    def test_template_wrapper_and_start_checks(self):
        for field, value, message in (
            ('section_header_size', 4, 'eight-byte length'),
            ('vaddr', 0x401080, 'start at a memory-page boundary'),
        ):
            image = h.BunImage(self.runtime)
            segment = image.elf.segments[0]
            if field == 'section_header_size':
                image.section_header_size = value
            else:
                image.bun_section[field] = value
            with self.subTest(field=field), \
                    mock.patch.object(h, '_validate_elf_patch_layout', return_value=segment):
                with self.assertRaisesRegex(c.EmbeddedCompileError, message):
                    c._validate_template_layout(image)

    def test_template_must_follow_the_linked_sections(self):
        image = h.BunImage(self.runtime)
        image.elf.sections[3]['vaddr'] -= 4096
        with self.assertRaisesRegex(c.EmbeddedCompileError, 'immediately after the linked sections'):
            c._validate_template_layout(image)

    def moved_section_table(self, offset, stride=64):
        image = h.BunImage(self.runtime)
        elf = image.elf
        table = bytearray(elf.e_shnum * stride)
        for index in range(elf.e_shnum):
            start = elf.e_shoff + index * elf.e_shentsize
            table[index * stride:index * stride + 64] = self.runtime[start:start + 64]
        strings = elf.sections[elf.e_shstrndx]
        names = self.runtime[strings['foff']:strings['foff'] + strings['size']]
        names_offset = max(len(self.runtime), offset + len(table))
        output = bytearray(self.runtime)
        output.extend(b'\0' * (names_offset + len(names) - len(output)))
        output[offset:offset + len(table)] = table
        output[names_offset:names_offset + len(names)] = names
        struct.pack_into('<Q', output, 40, offset)
        struct.pack_into('<H', output, 58, stride)
        struct.pack_into('<Q', output, offset + elf.e_shstrndx * stride + 24, names_offset)
        return bytes(output)

    def test_section_table_must_be_in_the_tail_the_writer_moves(self):
        image = h.BunImage(self.runtime)
        segment = image.elf.segments[0]
        file_end = segment['foff'] + segment['filesz']
        for offset in (256, file_end - 1, file_end, file_end + 8):
            with self.subTest(offset=offset):
                data = self.moved_section_table(offset)
                parsed = h.BunImage(data)  # The general reader accepts every case.
                if offset < file_end:
                    with mock.patch.object(c, '_run_bootstrap') as runner:
                        with self.assertRaisesRegex(c.EmbeddedCompileError, 'section-header table starts before'):
                            c.compile_with_embedded_runtime(data, self.options)
                    runner.assert_not_called()
                else:
                    c._validate_template_layout(parsed)

    def test_section_table_end_bound_is_already_checked_by_the_reader(self):
        image = h.BunImage(self.runtime)
        self.assertEqual(image.elf.e_shoff + image.elf.e_shnum * image.elf.e_shentsize, len(self.runtime))
        c._validate_template_layout(image)
        with self.assertRaisesRegex(h.BunFormatError, 'section header table out of range'):
            h.BunImage(self.runtime[:-1])

    def test_compiler_requires_the_public_writers_fixed_header_strides(self):
        program_wide = bytearray(self.runtime)
        struct.pack_into('<H', program_wide, 54, 64)
        section_wide = self.moved_section_table(len(self.runtime), stride=72)
        for data in (bytes(program_wide), section_wide):
            with self.subTest(size=len(data)):
                image = h.BunImage(data)
                with self.assertRaisesRegex(c.EmbeddedCompileError, 'header sizes this Bun writer does not support'):
                    c._validate_template_layout(image)

    def test_bun_template_error_has_actionable_context(self):
        runner = self.runner
        def fail(*args):
            runner(*args)
            Path(args[1]['BUN_HANDLER_BUILD_REPORT']).write_text(json.dumps({
                'success': False, 'diagnostics': ['BunSectionAlreadyWritten']}))
            return 1
        with mock.patch.object(c, '_run_bootstrap', side_effect=fail):
            with self.assertRaises(c.EmbeddedCompileError) as caught:
                c.compile_with_embedded_runtime(self.runtime, self.options)
        self.assertIn('rejected the template layout', str(caught.exception))
        self.assertIn('--source edited.js', str(caught.exception))
        self.assertNotIn('running executable', str(caught.exception))

    def test_cli_labels_diagnostics_before_its_success_line(self):
        import recompile_graph
        result = c.CompileResult(self.output, 'fixture', 'fixture', ('example diagnostic',))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime, config = root / 'runtime', root / 'build.json'
            runtime.write_bytes(self.runtime)
            config.write_text(json.dumps(self.options))
            for command in ('compile', 'recompile'):
                args = [command, str(runtime)]
                if command == 'compile':
                    args.append(str(config))
                args.append(str(root / command))
                output = io.StringIO()
                with self.subTest(command=command), \
                        mock.patch.object(c, 'compile_with_embedded_runtime', return_value=result), \
                        mock.patch.object(recompile_graph, 'recompile_with_embedded_runtime', return_value=result), \
                        contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                    self.assertEqual(h.main(args), 0)
                lines = output.getvalue().splitlines()
                self.assertEqual(lines[0], 'build diagnostic: example diagnostic')
                self.assertTrue(lines[1].startswith('wrote '), lines)


if __name__ == '__main__':
    unittest.main()
