"""The compiler consumes actual printed texts and refuses incomplete comparison reports."""
import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import bun_handler as h
import recompile_compare as c
from embedded_compiler import EmbeddedCompileError
from test_recompile_graph import fixture


def report(names):
    return {'modules': [{'name': name, 'rules': {}, 'renamedBindings': 0,
                         'changedFunctionNames': 0} for name in names],
            'rules': {}, 'renamedBindings': 0, 'changedFunctionNames': 0, 'computedRequires': 0}


class ComparisonReportsTests(unittest.TestCase):
    def test_complete_counts_and_diagnostics(self):
        r = report(['/a.js', '/b.js'])
        r['modules'][0].update(rules={'nested-binding-rename': 2}, renamedBindings=2, changedFunctionNames=1)
        r.update(rules={'nested-binding-rename': 2}, renamedBindings=2, changedFunctionNames=1, computedRequires=3)
        self.assertEqual(c._validate_report(r, ['/a.js', '/b.js']), r)
        text = '\n'.join(c.comparison_diagnostics(r))
        self.assertIn('2 modules checked', text)
        self.assertIn('1 function names changed', text)
        self.assertIn('3 synchronous requires with computed targets remain unanalyzed', text)

    def test_missing_wrong_reordered_or_extra_modules_refuse(self):
        for rows in ([], ['/b.js', '/a.js'], ['/a.js'], ['/a.js', '/b.js', '/c.js'], ['/a.js', '/a.js']):
            with self.subTest(rows=rows), self.assertRaises(EmbeddedCompileError):
                c._validate_report(report(rows), ['/a.js', '/b.js'])

    def test_unknown_rules_and_false_or_float_counts_refuse(self):
        original = report(['/a.js'])
        mutations = [
            lambda r: r.update(rules={'unreviewed': 1}),
            lambda r: r['modules'][0].update(rules={'unreviewed': 1}),
            lambda r: r.update(renamedBindings=False),
            lambda r: r.update(changedFunctionNames=0.0),
            lambda r: r.update(computedRequires=True),
            lambda r: r.update(computedRequires=-1),
            lambda r: r['modules'][0].update(renamedBindings=0.0),
            lambda r: r['modules'][0].update(changedFunctionNames=False),
            lambda r: r['modules'][0].update(rules={'block-function': False}),
            lambda r: r['modules'][0].update(rules={'block-function': -1}),
            lambda r: r['modules'][0].update(changedFunctionNames=1),
            lambda r: r.update(rules={'block-function': 1}),
            lambda r: r['modules'][0].update(rules={'block-function': 1}),
            lambda r: r.update(renamedBindings=1),
            lambda r: r.update(extra=True),
        ]
        for mutation in mutations:
            value = copy.deepcopy(original)
            mutation(value)
            with self.subTest(value=value), self.assertRaises(EmbeddedCompileError):
                c._validate_report(value, ['/a.js'])

    def test_error_preserves_module_and_both_locations(self):
        with self.assertRaisesRegex(EmbeddedCompileError,
                                  r'/a.js \(before 2:3, after 4:5\): binding changed'):
            c._failure({'error': {'module': '/a.js', 'message': 'binding changed',
                                 'before': {'line': 2, 'column': 3},
                                 'after': {'line': 4, 'column': 5}}}, 1, '')


class ComparisonBoundaryTests(unittest.TestCase):
    def test_actual_output_and_exact_input_files_reach_the_owned_child(self):
        data = fixture()
        image = h.BunImage(data)
        names = [m['name_str'] for m in image.source_modules()]
        expected = report(names)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            records = []
            for m in image.modules:
                path = root / str(m['index'])
                path.write_bytes(b'edited source' if m['index'] == 0 else image.read_field(m, 'contents'))
                records.append({'name': m['name_str'], 'loader': m['loader'], 'path': str(path)})
            calls = []
            def run(binary, env, stdout, stderr, timeout):
                work = binary.parent
                config = json.loads((work / 'inputs.json').read_text())
                self.assertEqual([r['name'] for r in config['modules']], names)
                self.assertEqual(Path(config['modules'][0]['before']).read_bytes(), b'edited source')
                for row, module in zip(config['modules'], image.source_modules()):
                    self.assertEqual(Path(row['after']).read_bytes(), image.read_source(module))
                self.assertEqual(env['HOME'], str(work / 'home'))
                self.assertNotEqual(env['HOME'], os.environ.get('HOME'))
                self.assertEqual(timeout, 17)
                checked = h.BunImage(binary.read_bytes())
                source = checked.read_source(checked.entrypoint_module())
                self.assertIn(b'recompile_compare_driver.mjs', source)
                self.assertNotIn(b'edited source', source)
                stdout.write_text('')
                stderr.write_text('')
                Path(config['report']).write_text(json.dumps({'success': True, 'comparison': expected}))
                calls.append(binary)
                return 0
            with mock.patch.object(c, '_run_bootstrap', side_effect=run):
                self.assertEqual(c.compare_rebuilt(data, records, image, timeout=17), expected)
            self.assertEqual(len(calls), 1)
            self.assertFalse(calls[0].exists())

    def test_false_success_or_exit_never_returns_an_executable(self):
        data = fixture()
        image = h.BunImage(data)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            records = []
            for m in image.source_modules():
                path = root / str(m['index'])
                path.write_bytes(image.read_source(m))
                records.append({'name': m['name_str'], 'loader': m['loader'], 'path': str(path)})
            for value, code in [
                ({'success': False, 'error': {'module': '/source', 'message': 'unsupported'}}, 0),
                ({'success': True, 'comparison': report([])}, 0),
                ({'success': True, 'comparison': report([r['name'] for r in records])}, 1),
            ]:
                def run(binary, env, stdout, stderr, timeout):
                    stdout.write_text(''); stderr.write_text('')
                    (binary.parent / 'report.json').write_text(json.dumps(value))
                    return code
                with self.subTest(value=value, code=code), mock.patch.object(c, '_run_bootstrap', side_effect=run):
                    with self.assertRaises(EmbeddedCompileError):
                        c.compare_rebuilt(data, records, image)

    def test_invalid_timeout_refuses_before_execution(self):
        for value in (False, 0, -1, float('inf'), float('nan'), '1', 10**1000):
            with self.subTest(value=value), self.assertRaisesRegex(EmbeddedCompileError, 'timeout'):
                c.compare_rebuilt(b'not parsed', [], None, timeout=value)


if __name__ == '__main__':
    unittest.main()
