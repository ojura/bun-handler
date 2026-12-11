"""Graph materialization and validation tests; fixture binaries are not executed."""
import contextlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import bun_handler as h
from embedded_compiler import CompileResult, EmbeddedCompileError
import recompile_graph as r
from test_bun_handler import _module, build_bun_elf


def fixture(*, entry='/$bunfs/root/cli', fmt=1, resource_name='/$bunfs/root/README-abcd1234.md',
            resource_loader=13, resource_text='čaj 🦆', generated=False):
    text = resource_text.encode('utf-16-le')
    modules = [
        _module(entry, b'import {value} from "other";', bytecode=b'entry-cache', module_format=fmt),
        _module('/$bunfs/root/other.js', b'export const value = 1;', bytecode=b'helper-cache', module_format=1),
        _module(resource_name, text, module_format=0, loader=resource_loader, encoding=2),
        _module('/$bunfs/root/data.bin', b'\x00\xffdata', module_format=0, loader=5, encoding=0),
        _module('/$bunfs/root/native.node', b'\x00native', module_format=0, loader=10, encoding=0),
    ]
    if generated:
        modules.append(_module('/$bunfs/root/.bun-handler-resources.js', b'export {};', module_format=1))
    return build_bun_elf(modules)


class RecompileGraphTests(unittest.TestCase):
    def setUp(self):
        self.data = fixture()
        self.image = h.BunImage(self.data)

    def materialize(self, directory, image=None):
        return r._materialize(image or self.image, Path(directory))

    def test_every_js_module_is_an_entrypoint(self):
        with tempfile.TemporaryDirectory() as directory:
            options, records, expected, entry, generated_names = self.materialize(directory)
            by_name = {m['name']: m for m in records}
            self.assertEqual(entry, 'cli')
            self.assertEqual(options['entrypoints'][:2],
                             [by_name[m['name_str']]['path'] for m in self.image.source_modules()])
            self.assertEqual(len(options['entrypoints']), 3)
            self.assertEqual(Path(options['entrypoints'][0]).read_bytes(),
                             self.image.read_source(self.image.entrypoint_module()))
            self.assertTrue(options['splitting'])
            self.assertFalse(options['minify'])
            self.assertNotIn('keepNames', options)

    def test_generated_input_paths_do_not_collide_with_original_modules(self):
        data = build_bun_elf([
            _module('/$bunfs/root/cli', b'export {};', module_format=1),
            _module('/$bunfs/root/.bun-handler-text/module.js', b'export {};', module_format=1),
            _module('/$bunfs/root/.bun-handler-resources.js', b'export {};', module_format=1),
            _module('/$bunfs/root/README-abcd1234.md', b'text', loader=13, module_format=0),
        ])
        with tempfile.TemporaryDirectory() as directory:
            options, records, _, _, _ = self.materialize(directory, h.BunImage(data))
            self.assertEqual(Path(options['entrypoints'][-1]).name, '.bun-handler-resources-1.js')
            resource = next(m for m in records if m['loader'] == 13)
            self.assertIn('.bun-handler-text-1', Path(resource['path']).parts)
            original = Path(directory) / '.bun-handler-resources.js'
            self.assertEqual(original.read_bytes(), b'export {};')

    def test_noncanonical_relative_paths_are_refused(self):
        for name in ('', '.', '/file', 'a/./b', 'a//b', 'a/../b'):
            with self.subTest(name=name), self.assertRaisesRegex(EmbeddedCompileError, 'unsafe'):
                r._relative_name('/$bunfs/root/' + name)

    def test_text_resources_use_utf8_and_pre_hash_filenames(self):
        with tempfile.TemporaryDirectory() as directory:
            _, records, expected, _, _ = self.materialize(directory)
            text = next(m for m in records if m['loader'] == 13)
            self.assertEqual(Path(text['path']).name, 'README.md')
            self.assertEqual(Path(text['path']).read_bytes(), 'čaj 🦆'.encode())
            self.assertEqual(expected[text['name']]['value'], 'čaj 🦆')

    def test_resource_holder_is_separate_from_main(self):
        with tempfile.TemporaryDirectory() as directory:
            options, records, _, _, _ = self.materialize(directory)
            holder = Path(options['entrypoints'][-1])
            text = holder.read_text()
            self.assertIn('with {type:"text"}', text)
            self.assertIn('with {type:"file"}', text)
            self.assertIn('import * as resource_4', text)
            self.assertNotIn(holder.name, Path(options['entrypoints'][0]).read_text())
            binary = next(m for m in records if m['loader'] == 5)
            self.assertEqual(Path(binary['path']).read_bytes(), b'\x00\xffdata')

    def test_unsafe_module_path_is_refused(self):
        data = fixture(resource_name='/$bunfs/root/../../outside-abcd1234.md')
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(EmbeddedCompileError, 'unsafe embedded module name'):
                self.materialize(directory, h.BunImage(data))

    def test_unsupported_text_naming_is_refused(self):
        data = fixture(resource_name='/$bunfs/root/README.md')
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(EmbeddedCompileError, 'text input filename'):
                self.materialize(directory, h.BunImage(data))

    def test_cjs_graph_is_explicitly_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(EmbeddedCompileError, 'ESM module graphs'):
                self.materialize(directory, h.BunImage(fixture(fmt=2)))

    def test_nested_entrypoint_is_explicitly_refused(self):
        data = fixture(entry='/$bunfs/root/src/entrypoints/cli.js')
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(EmbeddedCompileError, 'entrypoint at the bunfs root'):
                self.materialize(directory, h.BunImage(data))

    def test_unsupported_resource_loader_is_refused(self):
        data = fixture(resource_loader=12)
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(EmbeddedCompileError, 'unsupported resource loader 12'):
                self.materialize(directory, h.BunImage(data))

    def test_modified_source_is_compiled_with_the_pristine_template(self):
        changed = h.extract_js(self.data).replace(b'value = 1', b'value = 9')
        paths = []

        def compile_(runtime, options, directory, timeout, records, entry):
            self.assertEqual(runtime, self.data)
            self.assertEqual(entry, 'cli')
            helper = next(m for m in records if m['name'].endswith('/other.js'))
            self.assertIn(b'value = 9', Path(helper['path']).read_bytes())
            paths.append(Path(directory))
            return CompileResult(fixture(generated=True), 'fixture', 'fixture', ())

        from test_recompile_compare import report
        checked = report([m['name_str'] for m in self.image.source_modules()])
        with mock.patch.object(r, '_compile_runtime', side_effect=compile_), \
                mock.patch.object(r, 'compare_rebuilt', return_value=checked) as compare_:
            result = r.recompile_with_embedded_runtime(self.data, changed)
        compare_.assert_called_once()
        self.assertEqual(compare_.call_args.args[0], self.data)
        self.assertIn('2 modules checked', result.diagnostics[0])
        self.assertEqual(result.executable, fixture(generated=True))
        self.assertFalse(paths[0].exists())

    def test_source_comparison_refusal_prevents_returning_compiler_output(self):
        built = CompileResult(fixture(generated=True), 'fixture', 'fixture', ())
        with mock.patch.object(r, '_compile_runtime', return_value=built), \
                mock.patch.object(r, 'compare_rebuilt', side_effect=EmbeddedCompileError(
                    'source comparison refused /$bunfs/root/other.js')) as compare_:
            with self.assertRaisesRegex(EmbeddedCompileError, 'source comparison refused'):
                r.recompile_with_embedded_runtime(self.data)
        compare_.assert_called_once()

    def test_source_identity_validation_happens_before_compilation(self):
        changed = h.extract_js(self.data).replace(b'2f2462756e66732f726f6f742f636c69',
                                                 b'2f2462756e66732f726f6f742f626164')
        self.assertNotEqual(changed, h.extract_js(self.data))
        with mock.patch.object(r, '_compile_runtime') as compile_:
            with self.assertRaises(EmbeddedCompileError):
                r.recompile_with_embedded_runtime(self.data, changed)
            compile_.assert_not_called()

    def test_resource_validation_accepts_the_original_values(self):
        with tempfile.TemporaryDirectory() as directory:
            _, _, expected, _, _ = self.materialize(directory)
            r._validate_resources(self.image, expected)

    def test_missing_module_name_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            _, _, expected, _, _ = self.materialize(directory)
            expected['/$bunfs/root/missing'] = {}
            with self.assertRaisesRegex(EmbeddedCompileError, 'omitted required module names'):
                r._validate_resources(self.image, expected)

    def test_changed_resource_value_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            _, _, expected, _, _ = self.materialize(directory)
            expected['/$bunfs/root/README-abcd1234.md']['value'] = 'wrong'
            with self.assertRaisesRegex(EmbeddedCompileError, 'resource value'):
                r._validate_resources(self.image, expected)

    def test_changed_resource_loader_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            _, _, expected, _, _ = self.materialize(directory)
            expected['/$bunfs/root/README-abcd1234.md']['loader'] = 5
            with self.assertRaisesRegex(EmbeddedCompileError, 'resource loader'):
                r._validate_resources(self.image, expected)

    def test_changed_module_side_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            _, _, expected, _, _ = self.materialize(directory)
            expected['/$bunfs/root/cli']['side'] = 1
            with self.assertRaisesRegex(EmbeddedCompileError, 'module side'):
                r._validate_resources(self.image, expected)

    def test_cli_refuses_existing_output_before_compiling(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / 'out'
            out.write_text('keep')
            runtime = Path(directory) / 'runtime'
            runtime.write_bytes(self.data)
            with mock.patch.object(r, 'recompile_with_embedded_runtime',
                                   return_value=CompileResult(self.data, 'fixture', 'fixture', ())) as compile_, \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(h.main(['recompile', str(runtime), str(out)]), 1)
                compile_.assert_not_called()
            self.assertEqual(out.read_text(), 'keep')


    def test_exact_names_reject_an_unexpected_module(self):
        with tempfile.TemporaryDirectory() as directory:
            _, _, expected, _, _ = self.materialize(directory)
            with self.assertRaisesRegex(EmbeddedCompileError, 'unexpected module names'):
                r._validate_resources(h.BunImage(fixture(generated=True)), expected)

    def test_extra_javascript_is_not_classified_from_helper_names(self):
        entry = _module('/$bunfs/root/cli', b'export {};', bytecode=b'cache', module_format=1)
        with tempfile.TemporaryDirectory() as directory:
            _, _, expected, _, _ = self.materialize(directory, h.BunImage(build_bun_elf([entry])))
        messages = []
        for source, fmt in (
            (b'globalThis.sideEffect=1; export const value=2;', 1),
            (b'export const __commonJS=1; export const __require=2; globalThis.sideEffect=3;', 1),
            (b'module.exports={__commonJS:1}; globalThis.sideEffect=4;', 2),
        ):
            with self.subTest(source=source, format=fmt):
                output = build_bun_elf([entry, _module('/$bunfs/root/extra.js', source,
                                                      bytecode=b'cache', module_format=fmt)])
                with self.assertRaises(EmbeddedCompileError) as caught:
                    r._validate_resources(h.BunImage(output), expected)
                message = str(caught.exception)
                self.assertTrue(message.startswith('compiler introduced unexpected module names: /$bunfs/root/extra.js'))
                self.assertIn('One possible cause', message)
                self.assertIn('ESM imports/exports', message)
                self.assertIn('existing import.meta.require', message)
                self.assertNotIn('__commonJS', message)
                self.assertNotIn('__require', message)
                messages.append(message)
        self.assertEqual(messages, [messages[0]] * len(messages))

    def test_extra_non_javascript_keeps_the_generic_diagnostic(self):
        entry = _module('/$bunfs/root/cli', b'export {};', bytecode=b'cache', module_format=1)
        with tempfile.TemporaryDirectory() as directory:
            _, _, expected, _, _ = self.materialize(directory, h.BunImage(build_bun_elf([entry])))
        output = build_bun_elf([entry, _module('/$bunfs/root/extra.bin', b'__commonJS __require',
                                              loader=h.BUN_LOADER_FILE, module_format=0)])
        with self.assertRaises(EmbeddedCompileError) as caught:
            r._validate_resources(h.BunImage(output), expected)
        self.assertEqual(str(caught.exception),
                         'compiler introduced unexpected module names: /$bunfs/root/extra.bin')

    def test_exact_names_allow_only_the_declared_resource_entry(self):
        with tempfile.TemporaryDirectory() as directory:
            _, _, expected, _, generated = self.materialize(directory)
            r._validate_resources(h.BunImage(fixture(generated=True)), expected, generated)
            with self.assertRaisesRegex(EmbeddedCompileError, 'omitted required module names'):
                r._validate_resources(self.image, expected, generated)

    def test_recompile_actually_validates_the_compiler_result(self):
        bad = fixture(resource_text='changed by compiler', generated=True)
        with mock.patch.object(r, '_compile_runtime', return_value=CompileResult(bad, 'test', 'test', ())):
            with self.assertRaisesRegex(EmbeddedCompileError, 'resource value'):
                r.recompile_with_embedded_runtime(self.data)

    def test_equal_text_basenames_keep_separate_contents(self):
        data = build_bun_elf([
            _module('/$bunfs/root/cli', b'export {};', module_format=1),
            _module('/$bunfs/root/README-aaaaaaaa.md', b'first', loader=13, module_format=0),
            _module('/$bunfs/root/README-bbbbbbbb.md', b'second', loader=13, module_format=0),
        ])
        with tempfile.TemporaryDirectory() as directory:
            _, records, _, _, _ = self.materialize(directory, h.BunImage(data))
            texts = [Path(m['path']) for m in records if m['loader'] == 13]
            self.assertNotEqual(texts[0], texts[1])
            self.assertEqual([p.read_text() for p in texts], ['first', 'second'])
            self.assertEqual([p.name for p in texts], ['README.md', 'README.md'])

    def test_latin1_resource_is_decoded_as_latin1(self):
        data = build_bun_elf([
            _module('/$bunfs/root/cli', b'export {};', module_format=1),
            _module('/$bunfs/root/README-aaaaaaaa.md', b'caf\xe9', loader=13, encoding=1, module_format=0),
        ])
        with tempfile.TemporaryDirectory() as directory:
            _, records, expected, _, _ = self.materialize(directory, h.BunImage(data))
            text = next(m for m in records if m['loader'] == 13)
            self.assertEqual(Path(text['path']).read_text(), 'café')
            self.assertEqual(expected[text['name']]['value'], 'café')

    def test_non_bunfs_prefix_is_refused(self):
        with self.assertRaisesRegex(EmbeddedCompileError, 'unsupported embedded module name'):
            r._relative_name('/different-root/valid/module.js')

    def test_source_module_cannot_turn_into_a_resource(self):
        with tempfile.TemporaryDirectory() as directory:
            _, _, expected, _, _ = self.materialize(directory)
            image = h.BunImage(self.data)
            image.modules[1]['loader'] = h.BUN_LOADER_FILE
            image.modules[1]['module_format'] = 0
            with self.assertRaisesRegex(EmbeddedCompileError, 'ESM module into a resource'):
                r._validate_resources(image, expected)

    def test_graph_options_preserve_runtime_environment_and_require_reads(self):
        with tempfile.TemporaryDirectory() as directory:
            options, _, _, _, _ = self.materialize(directory)
        self.assertEqual(options['define'], {
            'process.env.NODE_ENV': 'process.env.NODE_ENV', 'process.browser': 'process.browser',
            'require': 'require'})

    def test_graph_options_retain_declarations_imports_and_annotated_calls(self):
        with tempfile.TemporaryDirectory() as directory:
            options, _, _, _, _ = self.materialize(directory)
        self.assertIs(options['treeShaking'], False)
        self.assertIs(options['ignoreDCEAnnotations'], True)
        self.assertIs(options['minify'], False)

    def test_common_leading_comments_become_the_build_banner(self):
        header = b'// @bun @bytecode\n// Copyright fixture\n\n// Version: 1.2.3\n'
        data = build_bun_elf([
            _module('/$bunfs/root/cli', header + b'// cli.js\nexport {};', module_format=1),
            _module('/$bunfs/root/helper.js', header + b'// helper.js\nexport {};', module_format=1),
        ])
        with tempfile.TemporaryDirectory() as directory:
            options, _, expected, _, _ = self.materialize(directory, h.BunImage(data))
        self.assertEqual(options['banner'], '// Copyright fixture\n// Version: 1.2.3\n')
        self.assertEqual(expected['/$bunfs/root/cli']['banner'],
                         ['// Copyright fixture', '// Version: 1.2.3'])
        r._validate_resources(h.BunImage(data), expected)
        changed = data.replace(b'// Version: 1.2.3', b'// Version: 9.9.9', 1)
        with self.assertRaisesRegex(EmbeddedCompileError, 'shared leading comments in'):
            r._validate_resources(h.BunImage(changed), expected)

    def test_reversed_shared_comments_with_equal_counts_are_refused(self):
        comments = [b'/*! Copyright fixture */', b'// Version: fixture']
        header = b'\n'.join(comments) + b'\n'
        reversed_header = b'\n'.join(reversed(comments)) + b'\n'
        names = ('/$bunfs/root/cli', '/$bunfs/root/helper.js')
        def compiled_image(headers):
            return h.BunImage(build_bun_elf([
                _module(name, current + b'export {};', bytecode=b'synthetic cache', module_format=1)
                for name, current in zip(names, headers)
            ]))
        original = compiled_image([header, header])
        with tempfile.TemporaryDirectory() as directory:
            _, _, expected, _, _ = self.materialize(directory, original)
        r._validate_resources(original, expected)
        for index, name in enumerate(names):
            with self.subTest(module=name):
                headers = [header, header]
                headers[index] = reversed_header
                output = compiled_image(headers)
                actual = r._leading_comments(output.read_source(output.modules[index]))
                wanted = expected[name]['banner']
                self.assertEqual(len(actual), len(set(actual)))
                self.assertCountEqual(actual, wanted)
                self.assertNotEqual(actual, wanted)
                with self.assertRaisesRegex(EmbeddedCompileError, 'changed the shared leading comments') as caught:
                    r._validate_resources(output, expected)
                self.assertIn(name, str(caught.exception))

    def test_duplicated_shared_comments_are_refused(self):
        header = b'/*! Shared copyright fixture */\n// Version: shared\n'
        def data(extra=b''):
            return build_bun_elf([
                _module('/$bunfs/root/cli', header + extra + b'export {};', module_format=1),
                _module('/$bunfs/root/helper.js', header + b'export {};', module_format=1),
            ])
        with tempfile.TemporaryDirectory() as directory:
            _, _, expected, _, _ = self.materialize(directory, h.BunImage(data()))
        with self.assertRaisesRegex(EmbeddedCompileError, 'duplicated shared leading comments'):
            r._validate_resources(h.BunImage(data(b'/*! Shared copyright fixture */\n')), expected)

    def test_line_comment_terminators_do_not_include_code(self):
        for terminator in ('\n', '\r\n', '\r', '\u2028', '\u2029'):
            with self.subTest(terminator=repr(terminator)):
                source = ('// Copyright fixture' + terminator + 'globalThis.count++;\n').encode()
                self.assertEqual(r._leading_comments(source), ['// Copyright fixture'])

    def test_shared_legal_comments_move_to_banner_without_losing_module_comments(self):
        shared = b'/*! Shared copyright fixture */\n// Version: shared\n'
        own = [b'/*! Entry license */\n', b'/* @license Helper license */\n']
        modules = [
            _module('/$bunfs/root/cli', shared + own[0] + b'export {};', module_format=1),
            _module('/$bunfs/root/helper.js', shared + own[1] + b'export {};', module_format=1),
        ]
        with tempfile.TemporaryDirectory() as directory:
            options, records, _, _, _ = self.materialize(directory, h.BunImage(build_bun_elf(modules)))
            self.assertEqual(options['banner'].count('/*! Shared copyright fixture */'), 1)
            for record, license_text in zip(records, own):
                prepared = Path(record['path']).read_bytes()
                self.assertNotIn(b'/*! Shared copyright fixture */', prepared)
                self.assertNotIn(b'// Version: shared', prepared)
                self.assertTrue(prepared.endswith(license_text + b'export {};'))
                self.assertEqual(prepared.count(license_text), 1)

    def test_comment_spans_and_removal_stop_before_code_for_every_terminator(self):
        for terminator in ('\n', '\r\n', '\r', '\u2028', '\u2029'):
            with self.subTest(terminator=repr(terminator)):
                comment = '// Copyright fixture'
                code = 'globalThis.count++;'
                text = comment + terminator + code
                self.assertEqual(r._leading_comment_ranges(text), [(0, len(comment), comment)])
                prepared = r._without_shared_comments(text.encode(), [comment]).decode()
                self.assertEqual(prepared, ' ' * len(comment) + terminator + code)
        text = '\ufeff\u00a0/*! first\r\nsecond */\n/*! Module license */\nexport {};'
        prepared = r._without_shared_comments(text.encode(), ['/*! first\r\nsecond */']).decode()
        self.assertTrue(prepared.startswith('\ufeff\u00a0'))
        self.assertEqual(prepared.count('\r\n'), 1)
        self.assertTrue(prepared.endswith('/*! Module license */\nexport {};'))

    def test_comment_like_string_is_not_counted_as_a_duplicate_banner(self):
        header = b'/*! Shared copyright fixture */\n'
        data = build_bun_elf([
            _module('/$bunfs/root/cli', header + b'export const text="/*! Shared copyright fixture */";',
                    module_format=1),
        ])
        with tempfile.TemporaryDirectory() as directory:
            _, _, expected, _, _ = self.materialize(directory, h.BunImage(data))
        r._validate_resources(h.BunImage(data), expected)

    def test_assembled_banner_is_rescanned_for_executable_text(self):
        for terminator in ('\n', '\r', '\r\n', '\u2028', '\u2029'):
            with self.subTest(terminator=repr(terminator)):
                with self.assertRaisesRegex(EmbeddedCompileError, 'shared banner contains code'):
                    r._comment_banner(['// header' + terminator + 'run();'])
        with self.assertRaisesRegex(EmbeddedCompileError, 'incomplete comment'):
            r._comment_banner(['/* unfinished'])
        self.assertEqual(r._comment_banner(['/*! license */', '// Version: fixture']),
                         '/*! license */\n// Version: fixture\n')

    def test_nonshared_bytes_and_body_comments_remain_unchanged(self):
        shared = ['/*! čopyright */', '// Version: fixture']
        body = '\nexport function value(){/*! čopyright */ return "č // not a comment";}\n'.encode()
        source = '\ufeff/*! čopyright */\r\n\u00a0// Version: fixture\u2029'.encode() + body
        prepared = r._without_shared_comments(source, shared)
        expected = ('\ufeff' + ' ' * len(shared[0]) + '\r\n\u00a0' +
                    ' ' * len(shared[1]) + '\u2029').encode() + body
        self.assertEqual(prepared, expected)
        data = build_bun_elf([_module('/$bunfs/root/cli', source, module_format=1)])
        with tempfile.TemporaryDirectory() as directory:
            _, _, expected_modules, _, _ = self.materialize(directory, h.BunImage(data))
        r._validate_resources(h.BunImage(data), expected_modules)

    def test_generated_resource_module_also_requires_one_shared_prefix(self):
        header = b'/*! Shared license */\n'
        data = build_bun_elf([
            _module('/$bunfs/root/cli', header + b'export {};', module_format=1),
            _module('/$bunfs/root/data.bin', b'data', loader=5, module_format=0),
        ])
        with tempfile.TemporaryDirectory() as directory:
            _, _, expected, _, generated = self.materialize(directory, h.BunImage(data))
        for helper_source, valid in ((header + b'export {};', True),
                                     (header * 2 + b'export {};', False),
                                     (b'export {};', False)):
            output = build_bun_elf([
                _module('/$bunfs/root/cli', header + b'export {};', module_format=1),
                _module('/$bunfs/root/data.bin', b'data', loader=5, module_format=0),
                _module(next(iter(generated)), helper_source, module_format=1),
            ])
            with self.subTest(helper=helper_source):
                if valid:
                    r._validate_resources(h.BunImage(output), expected, generated)
                else:
                    with self.assertRaisesRegex(EmbeddedCompileError, 'shared leading comments'):
                        r._validate_resources(h.BunImage(output), expected, generated)

    def test_original_banner_survives_missing_partial_or_interleaved_edited_headers(self):
        license_text = b'/*! Shared copyright fixture */'
        version_text = b'// Version: original'
        header = license_text + b'\n' + version_text + b'\n'
        original_entry = header + b'// original entry\nexport {};'
        helper = header + b'/*! Helper license */\nexport {};'
        for edited_header in (b'', license_text + b'\n', version_text + b'\n',
                              b'/*! Edited note */\n' + license_text + b'\n' + version_text + b'\n',
                              license_text + b'\n' + license_text + b'\n'):
            edited = edited_header + b'/*! Entry license */\nexport const value=7;'
            data = build_bun_elf([
                _module('/$bunfs/root/cli', edited, module_format=1),
                _module('/$bunfs/root/helper.js', helper, module_format=1),
            ])
            with self.subTest(header=edited_header), tempfile.TemporaryDirectory() as directory:
                options, records, expected, _, _ = r._materialize(
                    h.BunImage(data), Path(directory), {'/$bunfs/root/cli': original_entry})
                self.assertEqual(options['banner'], header.decode())
                self.assertEqual(expected['/$bunfs/root/cli']['banner'],
                                 [license_text.decode(), version_text.decode()])
                prepared = Path(records[0]['path']).read_bytes()
                self.assertNotIn(license_text, prepared)
                self.assertNotIn(version_text, prepared)
                self.assertTrue(prepared.endswith(b'/*! Entry license */\nexport const value=7;'))
                if b'/*! Edited note */' in edited_header:
                    self.assertIn(b'/*! Edited note */', prepared)
                self.assertEqual(Path(records[0]['originalSource']).read_bytes(), original_entry)
                self.assertIn(b'/*! Helper license */', Path(records[1]['path']).read_bytes())

    def test_original_graph_without_shared_prefix_does_not_blank_edited_headers(self):
        names = ('/$bunfs/root/cli', '/$bunfs/root/helper.js')
        actual = b'/*! New edited header */\nexport {};'
        data = build_bun_elf([_module(name, actual, module_format=1) for name in names])
        originals = {names[0]: b'// entry\nexport {};', names[1]: b'// helper\nexport {};'}
        with tempfile.TemporaryDirectory() as directory:
            options, records, _, _, _ = r._materialize(h.BunImage(data), Path(directory), originals)
            self.assertNotIn('banner', options)
            for record in records:
                self.assertEqual(Path(record['path']).read_bytes(), actual)

    def test_repeated_comment_in_original_prefix_is_explicitly_refused(self):
        source = b'/*! Repeated */\n/*! Repeated */\nexport {};'
        data = build_bun_elf([_module('/$bunfs/root/cli', source, module_format=1)])
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(EmbeddedCompileError, 'original shared prefix repeats a comment'):
                self.materialize(directory, h.BunImage(data))

    def test_different_module_comments_are_not_copied_to_every_module(self):
        data = build_bun_elf([
            _module('/$bunfs/root/cli', b'// entry only\nexport {};', module_format=1),
            _module('/$bunfs/root/helper.js', b'// helper only\nexport {};', module_format=1),
        ])
        with tempfile.TemporaryDirectory() as directory:
            options, _, _, _, _ = self.materialize(directory, h.BunImage(data))
        self.assertNotIn('banner', options)

    def test_leading_comment_parser_keeps_complete_comments_only(self):
        self.assertEqual(r._leading_comments(b'// @bun @bytecode\n /* license */\n// version\ncode(); // later'),
                         ['/* license */', '// version'])
        self.assertEqual(r._leading_comments(b' \n// @bun @bytecode\n// license\ncode();'), ['// license'])
        self.assertEqual(r._leading_comments(b'// final line'), ['// final line'])
        self.assertEqual(r._leading_comments(b'/* unterminated'), [])
        self.assertEqual(r._leading_comments(b'code(); /* later */'), [])


if __name__ == '__main__':
    unittest.main()
