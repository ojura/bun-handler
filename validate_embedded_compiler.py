#!/usr/bin/env python3
"""Compile and execute fixtures with an explicitly supplied native runtime.

Run under the isolated environment described in README.md. The fixtures test
fresh bytecode, source edits, ESM and CJS, dynamic imports, top-level await,
embedded data, compiler failures, and using a generated CJS executable as the
next compiler's runtime. This is not a full-Claude rebuild test.
"""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bun_handler as h
from embedded_compiler import compile_with_embedded_runtime, EmbeddedCompileError


def main(runtime):
    data = Path(runtime).read_bytes()
    input_image = h.BunImage(data)
    passed = []
    with tempfile.TemporaryDirectory(prefix='embedded-compiler-validation-') as directory:
        root = Path(directory)
        source = root / 'src'
        source.mkdir()
        (source / 'helper.ts').write_text('export const value: number = 41;\n')
        (source / 'data.txt').write_text('embedded data')
        simple = ('import {value} from "./helper.ts";'
                  'console.log(JSON.stringify({value:value+1,revision:Bun.revision}));')
        (source / 'cli.js').write_text(simple)

        def compile_and_run(label, options, expected, runtime_data=data):
            result = compile_with_embedded_runtime(runtime_data, options, working_directory=source)
            image = h.BunImage(result.executable)
            assert image.runtime_options_bytes == input_image.runtime_options_bytes
            assert image.flags & 15 == input_image.flags & 15
            assert any(m['bytecode'][1] for m in image.source_modules())
            executable = root / label
            h._write_new_executable(executable, result.executable)
            process = subprocess.run([str(executable)], cwd='/', capture_output=True,
                                     text=True, timeout=60)
            assert process.returncode == 0, (label, process.returncode, process.stderr)
            assert process.stderr == '', (label, process.stderr)
            actual = json.loads(process.stdout)
            assert actual == dict(expected, revision=result.runtime_revision), (label, actual)
            print(json.dumps({'case': label, 'exit': process.returncode, 'output': actual,
                              'flags': hex(image.flags), 'runtimeOptions': image.runtime_options,
                              'modules': len(image.modules)}), flush=True)
            passed.append(label)
            return result

        options = {'entrypoints': ['./cli.js'], 'root': '.', 'format': 'esm'}
        first = compile_and_run('esm', options, {'value': 42})
        (source / 'helper.ts').write_text('export const value: number = 99;\n')
        compile_and_run('edited-source', options, {'value': 100})
        cjs = compile_and_run('cjs', dict(options, format='cjs'), {'value': 100})
        compile_and_run('cjs-runtime', options, {'value': 100}, cjs.executable)
        del cjs

        # In this small generated fixture, keep the cache while replacing its
        # source with a distinct program. Then remove the cache through the normal
        # writer. The two outcomes distinguish using bytecode from source fallback.
        image = h.BunImage(first.executable)
        entry = image.entrypoint_module()
        off, length = entry['contents']
        replacement = b'throw new Error("SOURCE_FALLBACK_CONTROL");'
        assert len(replacement) <= length
        poisoned = bytearray(first.executable)
        start = image.bun_section['foff'] + image.section_header_size + off
        poisoned[start:start + length] = replacement.ljust(length, b' ')
        poisoned = bytes(poisoned)
        h.BunImage(poisoned)
        executable = root / 'cache-use-control'
        h._write_new_executable(executable, poisoned)
        process = subprocess.run([str(executable)], cwd='/', capture_output=True, text=True, timeout=60)
        assert process.returncode == 0, (process.returncode, process.stderr)
        assert json.loads(process.stdout) == {'value': 42, 'revision': first.runtime_revision}
        fallback = h.repack_module_sources(poisoned, [(entry['index'], entry['name_bytes'], replacement)],
                                           expected_sha256=None)
        executable = root / 'source-fallback-control'
        h._write_new_executable(executable, fallback)
        process = subprocess.run([str(executable)], cwd='/', capture_output=True, text=True, timeout=60)
        assert process.returncode != 0 and 'SOURCE_FALLBACK_CONTROL' in process.stderr
        print(json.dumps({'case': 'bytecode-use-and-source-fallback', 'passed': True}), flush=True)
        passed.append('bytecode-use-and-source-fallback')
        del first, image, poisoned, fallback

        (source / 'cli.js').write_text(
            'const m=await import("./helper.ts");'
            'console.log(JSON.stringify({value:m.value,revision:Bun.revision}));')
        compile_and_run('dynamic-import', dict(options, splitting=True), {'value': 99})
        (source / 'helper.ts').write_text('export const value = await Promise.resolve(123);\n')
        (source / 'cli.js').write_text(simple)
        compile_and_run('top-level-await', options, {'value': 124})
        (source / 'cli.js').write_text(
            'import text from "./data.txt" with {type:"text"};'
            'console.log(JSON.stringify({text,revision:Bun.revision}));')
        compile_and_run('embedded-text', options, {'text': 'embedded data'})
        (source / 'cli.js').write_text('export const invalid = ;')
        try:
            compile_with_embedded_runtime(data, options, working_directory=source)
        except EmbeddedCompileError as error:
            assert any(word in str(error) for word in ('SyntaxError', 'Expected', 'Unexpected')), str(error)
            passed.append('syntax-error')
            print(json.dumps({'case': 'syntax-error', 'passed': True}), flush=True)
        else:
            raise AssertionError('invalid syntax compiled successfully')
    print(json.dumps({'passed': len(passed), 'cases': passed}))


if __name__ == '__main__':
    main(sys.argv[1])
