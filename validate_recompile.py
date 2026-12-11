#!/usr/bin/env python3
"""Validate a complete graph rebuild and an edited-source rebuild.

Supply a disposable Claude executable and run in the environment described in
README.md. Checks compare version/help output, a headless response and tool list
using a local fake API, then rebuild an edited version string. The installed
application and remote model services are not used.
"""
import collections
import contextlib
import io
import json
import errno
import fcntl
import os
from pathlib import Path
import posixpath
import pty
import selectors
import signal
import struct
import termios
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bun_handler as h
from embedded_compiler import _environment, compile_with_embedded_runtime, EmbeddedCompileError
from recompile_graph import _leading_comments, recompile_with_embedded_runtime


class FakeAPI(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get('Content-Length', '0')))
        route = self.path.split('?', 1)[0]
        if route == '/v1/messages/count_tokens':
            output = b'{"input_tokens":10}'
            content_type = 'application/json'
        elif route == '/v1/messages':
            try:
                model = json.loads(body).get('model', 'claude-opus-5-5')
            except (ValueError, UnicodeError):
                model = 'claude-opus-5-5'
            message = {'id': 'msg_recompile_fixture', 'type': 'message', 'role': 'assistant',
                       'model': model, 'content': [], 'stop_reason': None, 'stop_sequence': None,
                       'usage': {'input_tokens': 10, 'output_tokens': 1}}
            events = [
                ('message_start', {'type': 'message_start', 'message': message}),
                ('content_block_start', {'type': 'content_block_start', 'index': 0,
                                         'content_block': {'type': 'text', 'text': ''}}),
                ('content_block_delta', {'type': 'content_block_delta', 'index': 0,
                                         'delta': {'type': 'text_delta', 'text': 'FIXTURE_OK'}}),
                ('content_block_stop', {'type': 'content_block_stop', 'index': 0}),
                ('message_delta', {'type': 'message_delta', 'delta': {'stop_reason': 'end_turn',
                                                                  'stop_sequence': None},
                                   'usage': {'output_tokens': 3}}),
                ('message_stop', {'type': 'message_stop'}),
            ]
            output = ''.join(f'event: {name}\ndata: {json.dumps(event)}\n\n'
                             for name, event in events).encode()
            content_type = 'text/event-stream'
        else:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(output)))
        self.end_headers()
        self.wfile.write(output)


def run(executable, args, env=None):
    if env is None:
        with tempfile.TemporaryDirectory(prefix='bun-recompile-run-') as temporary:
            return run(executable, args, _environment(Path(temporary)))
    process = subprocess.run([str(executable), *args], cwd='/', env=env,
                             capture_output=True, text=True, timeout=90)
    if process.returncode != 0:
        raise AssertionError((args, process.returncode, process.stdout, process.stderr))
    return process.stdout, process.stderr


def headless(executable, home, base_url):
    home.mkdir()
    env = _environment(home)
    key = 'sk-ant-api03-synthetic-recompile-validation'
    env.update(ANTHROPIC_API_KEY=key, ANTHROPIC_BASE_URL=base_url)
    config = {'hasCompletedOnboarding': True,
              'customApiKeyResponses': {'approved': [key[-20:]], 'rejected': []},
              'projects': {'/': {'hasTrustDialogAccepted': True}}}
    (Path(env['CLAUDE_CONFIG_DIR']) / '.claude.json').write_text(json.dumps(config))
    (Path(env['CLAUDE_CONFIG_DIR']) / 'settings.json').write_text('{"disableAllHooks":true}')
    stdout, stderr = run(executable, ['-p', '--model', 'claude-opus-5-5', '--output-format',
                                     'stream-json', '--verbose', '--max-turns', '1',
                                     '--no-session-persistence', '--strict-mcp-config',
                                     'Answer FIXTURE_OK.'], env)
    events = [json.loads(line) for line in stdout.splitlines() if line.startswith('{')]
    result = next(e for e in events if e.get('type') == 'result')
    assert result.get('is_error') is False and result.get('result') == 'FIXTURE_OK', result
    initial = next(e for e in events if e.get('type') == 'system' and e.get('subtype') == 'init')
    return initial['tools'], stderr


def hooks_worker(executable, home, failure_marker=None):
    """Start a live session and verify its function hook ran in a Worker."""
    home.mkdir()
    env = _environment(home)
    key = 'sk-ant-api03-synthetic-worker-validation'
    env.update(ANTHROPIC_API_KEY=key, TERM='xterm-256color', COLORTERM='truecolor',
               CLAUDE_CODE_ENTRYPOINT='cli', CLAUDE_CODE_ENABLE_FUNCTION_HOOKS='1',
               CLAUDE_CODE_GB_DISK_CACHE_WHEN_TELEMETRY_OFF='1',
               CLAUDE_CODE_ENABLE_PROMPT_SUGGESTION='0',
               _CLAUDE_CODE_ASSUME_FIRST_PARTY_BASE_URL='1')
    plugin = home / 'hook-fixture'
    (plugin / '.claude-plugin').mkdir(parents=True)
    (plugin / 'hooks').mkdir()
    (plugin / '.claude-plugin' / 'plugin.json').write_text(json.dumps({
        'name': 'recompile-hook-fixture', 'version': '1.0.0', 'description': 'Rebuild worker test'}))
    (plugin / 'hooks' / 'hooks.json').write_text('{"modules":["./fixture.js"]}')
    (plugin / 'hooks' / 'fixture.js').write_text(
        'export function register(on){on("session.start",async($,e,next)=>{'
        'await $.fs.write(`${$.plugin.root}/loaded.json`,JSON.stringify({loaded:true}));'
        'return next(e);});}')
    config = {'hasCompletedOnboarding': True, 'hasSeenAutoDefaultNudge': True,
              'bypassPermissionsModeAccepted': True, 'theme': 'dark',
              'customApiKeyResponses': {'approved': [key[-20:]], 'rejected': []},
              'projects': {'/': {'hasTrustDialogAccepted': True, 'hasCompletedProjectOnboarding': True}},
              'cachedGrowthBookFeatures': {'tengu_plugin_hooks_modules': True, 'tengu_fancy_wand': True},
              'cachedGrowthBookFeaturesAt': int(time.time() * 1000)}
    config_dir = Path(env['CLAUDE_CONFIG_DIR'])
    (config_dir / '.claude.json').write_text(json.dumps(config))
    (config_dir / 'settings.json').write_text(json.dumps({
        'permissions': {'defaultMode': 'bypassPermissions'}, 'disableAllHooks': False,
        'skipDangerousModePermissionPrompt': True}))
    marker = plugin / 'loaded.json'
    pid, master = pty.fork()
    if pid == 0:
        os.chdir('/')
        os.execve(str(executable), [str(executable), '--model', 'claude-opus-5-5',
                  '--dangerously-skip-permissions', '--plugin-dir', str(plugin),
                  '--strict-mcp-config', '--debug-file', str(home / 'debug.log')], env)
        os._exit(127)
    fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack('HHHH', 42, 160, 0, 0))
    selector = selectors.DefaultSelector()
    selector.register(master, selectors.EVENT_READ)
    output = bytearray()
    try:
        deadline = time.monotonic() + 30
        worker, ended = None, False
        while worker is None and not ended and time.monotonic() < deadline:
            if failure_marker:
                debug = home / 'debug.log'
                details = output.decode(errors='replace')
                if debug.exists():
                    details += debug.read_text(errors='replace')
                if failure_marker in details:
                    assert not marker.exists(), 'hook ran after its Worker entry failed'
                    return {'worker_entry_failed': True}
            if marker.exists():
                try:
                    worker = json.loads(marker.read_text())
                    break
                except (OSError, ValueError):
                    pass
            for _, _ in selector.select(0.1):
                try:
                    chunk = os.read(master, 65536)
                except OSError as error:
                    if error.errno == errno.EIO:
                        chunk = b''
                    else:
                        raise
                if not chunk:
                    ended = True
                    break
                output.extend(chunk)
        assert worker is not None, ('function hook did not run', output.decode(errors='replace'))
        assert failure_marker is None, 'hook ran despite the Worker-entry control'
        assert worker == {'loaded': True}, worker
        return worker
    finally:
        selector.close()
        try:
            os.killpg(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        os.waitpid(pid, 0)
        os.close(master)


def check_recompile_options(runtime):
    output = io.StringIO()
    try:
        with contextlib.redirect_stdout(output):
            observed_name_change = _check_recompile_options(runtime)
    finally:
        text = output.getvalue()
        print(text, end='', flush=True)
    records = [json.loads(line) for line in text.splitlines() if line.startswith('{')]
    reports = [record for record in records if record.get('case') == 'nested-function-name-change']
    assert reports == [observed_name_change], ('missing or incorrect nested-name report', reports)


def _check_recompile_options(runtime):
    with tempfile.TemporaryDirectory(prefix='bun-recompile-options-') as temporary:
        root = Path(temporary)
        shared_license = '/*! Shared copyright fixture */'
        banner = shared_license + '\n// Version: fixture\n'
        (root / 'data.txt').write_text('resource fixture')
        (root / 'seed.js').write_text('import text from "./data.txt" with {type:"text"}; console.log(text);')
        (root / 'helper.js').write_text('/*! Helper license */\nexport const untouched=42;')
        options = {'entrypoints': ['./seed.js', './helper.js'], 'root': '.',
                   'splitting': True, 'banner': banner}
        original = compile_with_embedded_runtime(runtime, options, working_directory=root)
        image = h.BunImage(original.executable)
        entry = image.entrypoint_module()
        program = ('Object.defineProperty(process,"browser",{value:true,configurable:true});'
                   'function probe(){function collision(){return 3}return collision;}'
                   'console.log(JSON.stringify({environment:process.env.NODE_ENV,'
                   'browser:process.browser,unbound:typeof collision,'
                   'name:probe().name,value:probe()()}));')
        source = ('// @bun @bytecode\n' + banner + '/*! Entry license */\n' + program).encode()
        source_only = h.repack_module_sources(original.executable,
            [(entry['index'], entry['name_bytes'], source)], expected_sha256=None)
        modified = h.extract_js(source_only)
        rebuilt = recompile_with_embedded_runtime(original.executable, modified)
        before, after = root / 'before', root / 'after'
        h._write_new_executable(before, source_only)
        h._write_new_executable(after, rebuilt.executable)
        state = root / 'state'
        state.mkdir()
        env = _environment(state)
        env['NODE_ENV'] = 'production'
        old_stdout, old_stderr = run(before, [], env)
        new_stdout, new_stderr = run(after, [], env)
        assert old_stderr == new_stderr == ''
        old, new = json.loads(old_stdout), json.loads(new_stdout)
        assert old['name'] == 'collision' and new['name'] != old['name'], (old, new)
        assert any(re.search(r'[1-9][0-9]* function names changed', message)
                   for message in rebuilt.diagnostics), rebuilt.diagnostics
        assert {k: v for k, v in old.items() if k != 'name'} == \
               {k: v for k, v in new.items() if k != 'name'}, (old, new)
        assert new['environment'] == 'production' and new['browser'] is True
        print(json.dumps({'case': 'runtime-environment-reads', 'matched': True}), flush=True)
        name_change = {'case': 'nested-function-name-change', 'module': entry['name_str'],
                       'before': old['name'], 'after': new['name'],
                       'effect': 'function name and stack text can change'}
        print(json.dumps(name_change), flush=True)
        def check_banner(result):
            output = h.BunImage(result.executable)
            for module in output.source_modules():
                assert module['bytecode'][1], module['name_str']
                text = output.read_source(module)
                assert text.startswith(('// @bun @bytecode\n' + banner).encode()), module['name_str']
                comments = _leading_comments(text)
                assert comments.count(shared_license) == 1, (module['name_str'], comments)
                if module['index'] == output.entry_point_id:
                    assert comments.count('/*! Entry license */') == 1, (module['name_str'], comments)
                elif module['name_str'] == '/$bunfs/root/helper.js':
                    assert comments.count('/*! Helper license */') == 1, (module['name_str'], comments)
            assert any(m['name_str'] == '/$bunfs/root/.bun-handler-resources.js'
                       for m in output.source_modules())
            return len(output.source_modules())
        print(json.dumps({'case': 'shared-banner', 'modules': check_banner(rebuilt),
                          'copyright_and_version_preserved': True,
                          'shared_legal_comment_count': 1, 'module_licenses_preserved': True,
                          'resource_helper_checked': True}), flush=True)
        for label, edited_header in (('missing', ''), ('partial', shared_license + '\n')):
            changed = h.repack_module_sources(original.executable,
                [(entry['index'], entry['name_bytes'],
                  (edited_header + '/*! Entry license */\n' + program).encode())], expected_sha256=None)
            result = recompile_with_embedded_runtime(original.executable, h.extract_js(changed))
            count = check_banner(result)
            print(json.dumps({'case': 'edited-banner-' + label, 'modules': count,
                              'original_header_restored_once': True}), flush=True)
            del changed, result

        invalid = ('// @bun @bytecode\n' + banner + 'with({}){};').encode()
        bad_source = h.repack_module_sources(original.executable,
            [(entry['index'], entry['name_bytes'], invalid)], expected_sha256=None)
        try:
            recompile_with_embedded_runtime(original.executable, h.extract_js(bad_source))
        except EmbeddedCompileError as error:
            assert 'did not generate bytecode' in str(error) and entry['name_str'] in str(error), str(error)
            assert 'build diagnostic:' in str(error), str(error)
            print(json.dumps({'case': 'missing-module-bytecode', 'refused': True,
                              'module': entry['name_str'], 'error': str(error)}), flush=True)
        else:
            raise AssertionError('the module without bytecode was accepted')
        del bad_source
        try:
            recompile_with_embedded_runtime(source_only)
        except EmbeddedCompileError as error:
            assert 'unsupported compiler template' in str(error) and '--source edited.js' in str(error), str(error)
            print(json.dumps({'case': 'repacked-template', 'refused_before_build': True,
                              'error': str(error)}), flush=True)
        else:
            raise AssertionError('expected the non-page-aligned fixture template to be refused')
        del source_only, rebuilt, image

        (root / 'seed.js').write_text(program)
        for label, definitions, expected in (
            ('project-defaults', None, ('development', False)),
            ('project-explicit-defines', {'process.env.NODE_ENV': '"caller-defined"',
                                         'process.browser': 'true'}, ('caller-defined', True)),
        ):
            config = dict(options)
            if definitions is not None:
                config['define'] = definitions
            result = compile_with_embedded_runtime(runtime, config, working_directory=root)
            executable = root / label
            h._write_new_executable(executable, result.executable)
            stdout, stderr = run(executable, [], env)
            values = json.loads(stdout)
            assert stderr == '' and (values['environment'], values['browser']) == expected, values
            print(json.dumps({'case': label, 'values': values}), flush=True)
            executable.unlink()
        return name_change


def check_comment_line_terminators(runtime):
    with tempfile.TemporaryDirectory(prefix='bun-comment-lines-') as temporary:
        root = Path(temporary)
        (root / 'seed.js').write_text('console.log("seed");')
        original = compile_with_embedded_runtime(runtime, {
            'entrypoints': ['./seed.js'], 'root': '.', 'banner': '// Copyright fixture\n',
        }, working_directory=root)
        image = h.BunImage(original.executable)
        entry = image.entrypoint_module()
        for label, terminator in (('LF', '\n'), ('CRLF', '\r\n'), ('CR', '\r'),
                                  ('LS', '\u2028'), ('PS', '\u2029')):
            source = ('// @bun @bytecode\n// Copyright fixture' + terminator +
                      'globalThis.bannerCount=(globalThis.bannerCount||0)+1;\n'
                      'console.log(globalThis.bannerCount);').encode()
            source_only = h.repack_module_sources(original.executable,
                [(entry['index'], entry['name_bytes'], source)], expected_sha256=None)
            rebuilt = recompile_with_embedded_runtime(original.executable, h.extract_js(source_only))
            before, after = root / ('before-' + label), root / ('after-' + label)
            h._write_new_executable(before, source_only)
            h._write_new_executable(after, rebuilt.executable)
            old, new = run(before, []), run(after, [])
            assert old == new == ('1\n', ''), (label, old, new)
            print(json.dumps({'case': 'comment-terminator-' + label,
                              'original': old[0].strip(), 'rebuilt': new[0].strip()}), flush=True)
            before.unlink()
            after.unlink()


def check_recompile_preventions(runtime):
    with tempfile.TemporaryDirectory(prefix='bun-recompile-preventions-') as temporary:
        root = Path(temporary)
        (root / 'seed.js').write_text('console.log("seed");')
        (root / 'helper.js').write_text('export const placeholder=1;')
        options = {'entrypoints': ['./seed.js', './helper.js'], 'root': '.', 'splitting': True}
        original = compile_with_embedded_runtime(runtime, options, working_directory=root)
        image = h.BunImage(original.executable)
        entry = image.entrypoint_module()
        helper = next(m for m in image.source_modules() if m['name_str'].endswith('/helper.js'))

        def build_pair(label, source):
            changed = h.repack_module_sources(original.executable,
                [(entry['index'], entry['name_bytes'], source.encode())], expected_sha256=None)
            built = recompile_with_embedded_runtime(original.executable, h.extract_js(changed))
            before, after = root / (label + '-before'), root / (label + '-after')
            h._write_new_executable(before, changed)
            h._write_new_executable(after, built.executable)
            old_stdout, old_error = run(before, [])
            new_stdout, new_error = run(after, [])
            assert old_error == new_error == '', (label, old_error, new_error)
            output = h.BunImage(built.executable)
            printed = output.read_source(output.entrypoint_module()).decode()
            before.unlink()
            after.unlink()
            return json.loads(old_stdout), json.loads(new_stdout), printed

        program = '\n'.join([
            'import {readFileSync as unusedRead} from "fs";',
            'import {sep as unusedSep} from "path";',
            'import {writeFileSync as unusedWrite} from "fs";',
            'globalThis.preventionEvents=[];',
            'globalThis.projectRequire=()=>"project-call";',
            'globalThis.projectRequire.resolve=()=>"project-resolve";',
            'function unusedTopLevel(){return unusedRead}',
            'var unusedAlpha=11,unusedBeta=22;',
            'function effect(label){globalThis.preventionEvents.push(label);return label}',
            'var unusedPure=/* @__PURE__ */effect("declaration");',
            '/* @__PURE__ */effect("statement");',
            'function observe(fn){try{return {value:fn()}}catch(error){return {error:error.name}}}',
            'console.log(JSON.stringify({events:globalThis.preventionEvents,requireType:typeof require,',
            ' call:observe(()=>typeof require("fs")),resolve:observe(()=>require.resolve("fs"))}));',
        ])
        old, new, printed = build_pair('prevented-rewrites', program)
        assert old == new, (old, new)
        assert new['events'] == ['declaration', 'statement'] and new['requireType'] == 'undefined', new
        assert all(new[key] == {'error': 'ReferenceError'} for key in ('call', 'resolve')), new
        assert re.search(r'\bfunction\s+unusedTopLevel\s*\(', printed), printed
        assert re.search(r'\bvar\s+unusedAlpha\s*=\s*11\s*,\s*unusedBeta\s*=\s*22\s*;', printed), printed
        imports = re.findall(r'import\s*\{([^}]+)\}\s*from\s*"([^"]+)"', printed)
        assert [target for _, target in imports] == ['fs', 'path', 'fs'], imports
        assert [re.sub(r'\s+', '', names) for names, _ in imports] == [
            'readFileSyncasunusedRead', 'sepasunusedSep', 'writeFileSyncasunusedWrite'], imports
        print(json.dumps({'case': 'prevented-rewrites', 'values': new,
                          'unused_declarations_retained': True, 'var_list_retained': True,
                          'builtin_requests': [target for _, target in imports]}), flush=True)

        (root / 'seed.js').write_text(program)
        project = compile_with_embedded_runtime(runtime, dict(options, treeShaking=True,
            ignoreDCEAnnotations=False, define={'require': 'globalThis.projectRequire'}), working_directory=root)
        executable = root / 'project-options'
        h._write_new_executable(executable, project.executable)
        stdout, stderr = run(executable, [])
        values = json.loads(stdout)
        assert stderr == '' and values['events'] == [], (values, stderr)
        assert values['call'] == {'value': 'string'} and values['resolve'] == {'value': 'project-resolve'}, values
        project_image = h.BunImage(project.executable)
        project_text = project_image.read_source(project_image.entrypoint_module()).decode()
        assert 'unusedTopLevel' not in project_text and 'unusedAlpha' not in project_text, project_text
        print(json.dumps({'case': 'project-prevention-options', 'caller_options_preserved': True,
                          'values': values}), flush=True)
        executable.unlink()
        del project, project_image

        def refuse_source(label, source):
            changed = h.repack_module_sources(original.executable,
                [(entry['index'], entry['name_bytes'], source.encode())], expected_sha256=None)
            try:
                recompile_with_embedded_runtime(original.executable, h.extract_js(changed))
            except EmbeddedCompileError as error:
                assert 'source comparison refused' in str(error), (label, str(error))
                assert entry['name_str'] in str(error), (label, str(error))
                print(json.dumps({'case': label, 'refused': True, 'error': str(error)}), flush=True)
            else:
                raise AssertionError(('unsupported source transformation was accepted', label))

        refuse_source('free-commonjs-wrapper',
            'import {sep} from "path";console.log(require.main===module);')

        refuse_source('builtin-specifier-respelling',
            'import {sep} from "node:path"; console.log(JSON.stringify({sep}));')

        old, new, printed = build_pair('local-destructuring',
            'var base={first:1,second:2};var left=base.first,right=base.second;'
            'console.log(JSON.stringify([left,right]));')
        assert old == new == [1, 2], (old, new)
        assert re.search(r'var\s*\{\s*first\s*:\s*left\s*,\s*second\s*:\s*right\s*\}\s*=\s*base', printed), printed
        print(json.dumps({'case': 'local-destructuring-merge', 'values': new, 'merge_observed': True}), flush=True)

        refuse_source('global-destructuring-change',
            'globalThis.Reflect={get p(){globalThis.Reflect={q:"new-q"};return "p"},q:"old-q"};'
            'var first=Reflect.p,second=Reflect.q;console.log(JSON.stringify({first,second}));')
        for name in ('require', 'module', 'exports'):
            refuse_source('bare-' + name, name + ';console.log("after");')
        refuse_source('global-typeof-accessor',
            'Object.defineProperty(globalThis,"ACCESSOR",{get(){console.log("getter");return 1}});'
            'typeof ACCESSOR;console.log("after");')
        refuse_source('free-exports-write', 'exports.value=1;console.log("after");')
        refuse_source('free-module-write', 'module.exports.value=1;console.log("after");')

        changed = h.repack_module_sources(original.executable, [
            (entry['index'], entry['name_bytes'], b'exports.entryValue=1; export const result=()=>typeof exports;'),
            (helper['index'], helper['name_bytes'], b'exports.helperValue=2; export const result=()=>typeof exports;'),
        ], expected_sha256=None)
        try:
            recompile_with_embedded_runtime(original.executable, h.extract_js(changed))
        except EmbeddedCompileError as error:
            assert 'compiler introduced unexpected module names: /$bunfs/root/chunk-' in str(error), str(error)
            print(json.dumps({'case': 'shared-helper-chunk', 'refused': True, 'error': str(error)}), flush=True)
        else:
            raise AssertionError('the extra shared helper chunk was accepted')


def check_module_reflection(runtime):
    with tempfile.TemporaryDirectory(prefix='bun-module-reflection-') as temporary:
        root = Path(temporary)
        (root / 'nested').mkdir()
        (root / 'cli.js').write_text(
            'import {where} from "./nested/helper.js";'
            'console.log(JSON.stringify({entry:import.meta.url,...where()}));')
        external_file = root / 'runtime-dependency.mjs'
        external_file.write_text('export const externalValue="initial";')
        (root / 'nested' / 'helper.js').write_text(
            f'import {{externalValue}} from {json.dumps(str(external_file))};'
            'import {sep} from "node:path";'
            'export class Label {}'
            'export function where(){return {url:import.meta.url,dir:import.meta.dirname,'
            'name:where.name,className:Label.name,externalValue,sep};}')
        options = {'entrypoints': ['./cli.js', './nested/helper.js'], 'root': '.',
                   'splitting': True, 'minify': False,
                   'external': [str(external_file)]}
        original = compile_with_embedded_runtime(runtime, options, working_directory=root)
        rebuilt = recompile_with_embedded_runtime(original.executable)
        before, after = root / 'before', root / 'after'
        h._write_new_executable(before, original.executable)
        h._write_new_executable(after, rebuilt.executable)
        external_file.write_text('export const externalValue="updated after compilation";')
        old_output, old_error = run(before, [])
        new_output, new_error = run(after, [])
        assert old_error == new_error == ''
        old_values, new_values = json.loads(old_output), json.loads(new_output)
        assert old_values == new_values, (old_values, new_values)
        assert new_values['externalValue'] == 'updated after compilation'
        print(json.dumps({'case': 'module-reflection', 'matched': True, 'values': new_values}), flush=True)

        # Repack the fixture's imports as relative specifiers before rebuilding.
        # They must retain runtime resolution just like its absolute bunfs imports.
        image = h.BunImage(original.executable)
        sources = image.source_modules()
        replacements = []
        for module in sources:
            text = image.read_source(module).decode()
            for target in sources:
                relative = posixpath.relpath(target['name_str'], posixpath.dirname(module['name_str']))
                if not relative.startswith('.'):
                    relative = './' + relative
                text = text.replace(json.dumps(target['name_str']), json.dumps(relative))
            replacements.append((module['index'], module['name_bytes'], text.encode()))
        changed = h.repack_module_sources(original.executable, replacements, expected_sha256=None)
        modified_source = h.extract_js(changed)
        assert modified_source != h.extract_js(original.executable)
        relative_result = recompile_with_embedded_runtime(original.executable, modified_source)
        relative_executable = root / 'relative'
        h._write_new_executable(relative_executable, relative_result.executable)
        relative_output, relative_error = run(relative_executable, [])
        assert relative_error == '' and json.loads(relative_output) == old_values
        print(json.dumps({'case': 'relative-runtime-imports', 'matched': True}), flush=True)
        entry = image.entrypoint_module()
        for specifier in ('/$bunfs/root/does-not-exist.js', './does-not-exist.js',
                          'bun-handler-package-that-does-not-exist'):
            edited = ('import ' + json.dumps(specifier) + ';\n').encode() + image.read_source(entry)
            changed = h.repack_module_sources(original.executable,
                [(entry['index'], entry['name_bytes'], edited)], expected_sha256=None)
            try:
                recompile_with_embedded_runtime(original.executable, h.extract_js(changed))
            except EmbeddedCompileError as error:
                assert 'cannot add unresolved graph dependency' in str(error), str(error)
                assert specifier in str(error), str(error)
            else:
                raise AssertionError(('unresolved dependency was accepted', specifier))
        print(json.dumps({'case': 'unresolved-edited-imports', 'refused': 3}), flush=True)


# These patterns compare the literal bunfs references emitted by Bun. Runtime
# fixtures below separately exercise resolution, identity and evaluation order.
_IMPORT_PATTERNS = {
    'static': re.compile(rb'(?:\bfrom\s*|\bimport\s*)"(/\$bunfs/[^"]+)"'),
    'dynamic': re.compile(rb'\bimport\s*\(\s*"(/\$bunfs/[^"]+)"\s*\)'),
    'require': re.compile(rb'(?:import\.meta\.require|\b__require)\s*\(\s*"(/\$bunfs/[^"]+)"\s*\)'),
    'meta': re.compile(rb'import\.meta\.(url|dirname|dir|path|require)\b'),
    'strings': re.compile(rb'"(/\$bunfs/[^"]+)"'),
}


def check_imports(original, rebuilt):
    after = {m['name_str']: m for m in rebuilt.source_modules()}
    checked = 0
    for module in original.source_modules():
        before_source = original.read_source(module)
        after_source = rebuilt.read_source(after[module['name_str']])
        for label, pattern in _IMPORT_PATTERNS.items():
            before, current = pattern.findall(before_source), pattern.findall(after_source)
            if label == 'static':
                before, current = list(dict.fromkeys(before)), list(dict.fromkeys(current))
            else:
                before, current = collections.Counter(before), collections.Counter(current)
            assert before == current, (module['name_str'], label, before, current)
        checked += 1
    print(json.dumps({'case': 'literal-import-comparison', 'modules': checked}), flush=True)


def check_cli_bytecode(data, version, root):
    image = h.BunImage(data)
    entry = image.entrypoint_module()
    assert entry['bytecode'][1]
    offset, length = entry['contents']
    codec = h.BUN_TEXT_ENCODINGS[entry['encoding']]
    text = 'throw new Error("RECOMPILE_SOURCE_CONTROL");'
    replacement, padding = text.encode(codec), ' '.encode(codec)
    assert len(replacement) <= length and (length - len(replacement)) % len(padding) == 0
    changed = bytearray(data)
    absolute = image.bun_section['foff'] + image.section_header_size + offset
    changed[absolute:absolute + length] = replacement + padding * ((length - len(replacement)) // len(padding))
    retained = bytes(changed)
    h.BunImage(retained)
    cached = root / 'cached-control'
    h._write_new_executable(cached, retained)
    stdout, stderr = run(cached, ['--version'])
    assert stdout == version and stderr == ''
    fallback = h.repack_module_sources(retained,
        [(entry['index'], entry['name_bytes'], text.encode())], expected_sha256=None)
    source = root / 'source-control'
    h._write_new_executable(source, fallback)
    with tempfile.TemporaryDirectory(prefix='bun-source-control-') as temporary:
        env = _environment(Path(temporary))
        process = subprocess.run([str(source), '--version'], cwd='/', env=env,
                                 capture_output=True, text=True, timeout=60)
    assert process.returncode != 0 and 'RECOMPILE_SOURCE_CONTROL' in process.stderr
    cached.unlink()
    source.unlink()
    print(json.dumps({'case': 'cli-bytecode-use', 'passed': True}), flush=True)


def check_singletons_and_cycles(runtime):
    sources = {
        'cli.js': '\n'.join([
            'import "./order-a.js";',
            'import {x} from "./cycle-x.js";',
            'import {state,bump} from "./shared.js";',
            'import text from "./data.txt" with {type:"text"};',
            'bump();',
            'const required=import.meta.require("/$bunfs/root/shared.js"); required.bump();',
            'const dynamic=await import("/$bunfs/root/shared.js"); dynamic.bump();',
            'const lazy=await import("./lazy.js");',
            'const worker=await new Promise((resolve,reject)=>{',
            ' const w=new Worker("/$bunfs/root/"+"worker.js");',
            ' w.onmessage=e=>{resolve(e.data);w.terminate()};w.onerror=e=>reject(e.message);',
            '});',
            'console.log(JSON.stringify({log:globalThis.graphLog,cycle:x(),count:state.count,',
            'evaluations:globalThis.sharedEvaluations,same:required.state===state&&dynamic.state===state,',
            'lazy:lazy.read(),text,worker}));',
        ]),
        'order-a.js': 'import "./order-b.js";(globalThis.graphLog??=[]).push("a");',
        'order-b.js': '(globalThis.graphLog??=[]).push("b");',
        'cycle-x.js': 'import {y} from "./cycle-y.js";(globalThis.graphLog??=[]).push("x");export function x(){return "x"+y()}',
        'cycle-y.js': 'import {x} from "./cycle-x.js";(globalThis.graphLog??=[]).push("y:"+typeof x);export function y(){return "y"}',
        'shared.js': '(globalThis.graphLog??=[]).push("shared");globalThis.sharedEvaluations=(globalThis.sharedEvaluations??0)+1;export const state={count:0};export function bump(){state.count++}',
        'lazy.js': 'import {state} from "./shared.js";(globalThis.graphLog??=[]).push("lazy");export function read(){return state.count}',
        'worker.js': 'import {state} from "./shared.js";postMessage({url:import.meta.url,count:state.count,evaluations:globalThis.sharedEvaluations});',
        'data.txt': 'graph text ✓\n',
    }
    with tempfile.TemporaryDirectory(prefix='bun-graph-semantics-') as temporary:
        root = Path(temporary)
        for name, text in sources.items():
            (root / name).write_text(text)
        options = {'entrypoints': ['./cli.js', './shared.js', './worker.js'], 'root': '.',
                   'splitting': True, 'external': ['/$bunfs/root/shared.js']}
        original = compile_with_embedded_runtime(runtime, options, working_directory=root)
        rebuilt = recompile_with_embedded_runtime(original.executable)
        before, after = root / 'before', root / 'after'
        h._write_new_executable(before, original.executable)
        h._write_new_executable(after, rebuilt.executable)
        old_stdout, old_stderr = run(before, [])
        new_stdout, new_stderr = run(after, [])
        assert old_stderr == new_stderr == ''
        old, new = json.loads(old_stdout), json.loads(new_stdout)
        assert old == new, (old, new)
        assert new['same'] and new['count'] == new['lazy'] == 3 and new['evaluations'] == 1
        assert new['cycle'] == 'xy' and new['text'] == sources['data.txt']
        assert new['worker'] == {'url': 'file:///$bunfs/root/worker.js', 'count': 0, 'evaluations': 1}
        print(json.dumps({'case': 'singletons-cycles-order-worker', 'matched': True, 'values': new}), flush=True)


def main(binary):
    binary = Path(binary).resolve()
    data = binary.read_bytes()
    check_recompile_options(data)
    check_comment_line_terminators(data)
    check_recompile_preventions(data)
    check_module_reflection(data)
    check_singletons_and_cycles(data)
    source = h.extract_js(data)
    image = h.BunImage(data)
    started = time.monotonic()
    built = recompile_with_embedded_runtime(data)
    print(json.dumps({'case': 'recompile', 'seconds': time.monotonic() - started,
                      'original_bytes': len(data), 'compiled_bytes': len(built.executable),
                      'runtime_revision': built.runtime_revision,
                      'diagnostics': built.diagnostics}), flush=True)
    with tempfile.TemporaryDirectory(prefix='bun-recompile-validation-') as directory:
        root = Path(directory)
        executable = root / 'rebuilt'
        h._write_new_executable(executable, built.executable)
        after = h.BunImage(built.executable)
        original_names = {m['name_str'] for m in image.modules}
        expected_names = set(original_names)
        if len(image.modules) != len(image.source_modules()):
            candidate, index = '/$bunfs/root/.bun-handler-resources.js', 1
            while candidate in original_names:
                candidate = f'/$bunfs/root/.bun-handler-resources-{index}.js'
                index += 1
            expected_names.add(candidate)
        assert {m['name_str'] for m in after.modules} == expected_names
        assert len(after.modules) == len(expected_names)
        check_imports(image, after)
        assert after.runtime_options_bytes == image.runtime_options_bytes
        assert bytes(after.blob[after.compile_argv_off:after.compile_argv_off + after.compile_argv_len]) == \
               bytes(image.blob[image.compile_argv_off:image.compile_argv_off + image.compile_argv_len])
        print(json.dumps({'case': 'graph', 'original_modules': len(image.modules),
                          'compiled_modules': len(after.modules),
                          'compiled_bytecode_modules': sum(bool(m['bytecode'][1]) for m in after.modules)}),
              flush=True)
        for flag in ('--version', '--help'):
            before_output = run(binary, [flag])
            after_output = run(executable, [flag])
            assert before_output == after_output, flag
            print(json.dumps({'case': flag, 'matched': True, 'stdout_bytes': len(after_output[0].encode())}), flush=True)
        check_cli_bytecode(built.executable, run(binary, ['--version'])[0], root)
        original_worker = hooks_worker(binary, root / 'original-worker-state')
        rebuilt_worker = hooks_worker(executable, root / 'rebuilt-worker-state')
        workers = [m for m in after.source_modules()
                   if m['name_str'].endswith('/src/plugins/functionHooks/hooks-worker/hooks-worker.js')]
        assert len(workers) == 1, 'the hooks Worker entry was not found'
        worker = workers[0]
        assert worker['bytecode'][1]
        failure_marker = 'BUN_HANDLER_WORKER_ENTRY_CONTROL'
        disabled = h.repack_module_sources(built.executable,
            [(worker['index'], worker['name_bytes'],
              ('throw new Error(' + json.dumps(failure_marker) + ');').encode())],
            expected_sha256=None)
        disabled_file = root / 'disabled-worker'
        h._write_new_executable(disabled_file, disabled)
        del disabled
        control = hooks_worker(disabled_file, root / 'disabled-worker-state', failure_marker)
        disabled_file.unlink()
        print(json.dumps({'case': 'hooks-worker', 'original': original_worker,
                          'rebuilt': rebuilt_worker, 'control': control}), flush=True)
        server = ThreadingHTTPServer(('127.0.0.1', 0), FakeAPI)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base_url = f'http://127.0.0.1:{server.server_address[1]}'
            original_tools, original_stderr = headless(binary, root / 'original-state', base_url)
            rebuilt_tools, rebuilt_stderr = headless(executable, root / 'rebuilt-state', base_url)
            assert original_tools == rebuilt_tools, (original_tools, rebuilt_tools)
            assert original_stderr == rebuilt_stderr, (original_stderr, rebuilt_stderr)
            print(json.dumps({'case': 'headless', 'result': 'FIXTURE_OK',
                              'tool_count': len(rebuilt_tools), 'tools_match': True}), flush=True)
        finally:
            server.shutdown()
            server.server_close()
            thread.join()
        del built, after
        modified = source.replace(b'(Claude Code)', b'(Recompiled Claude)')
        assert modified != source, 'version marker was not found'
        patched = recompile_with_embedded_runtime(data, modified)
        patched_file = root / 'patched'
        h._write_new_executable(patched_file, patched.executable)
        old_version, old_stderr = run(binary, ['--version'])
        new_version, new_stderr = run(patched_file, ['--version'])
        assert new_version == old_version.replace('(Claude Code)', '(Recompiled Claude)'), new_version
        assert new_stderr == old_stderr
        print(json.dumps({'case': 'edited-source', 'version': new_version.strip()}), flush=True)
    print('all graph rebuild checks passed')


if __name__ == '__main__':
    main(sys.argv[1])
