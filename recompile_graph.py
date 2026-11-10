"""Rebuild an extracted ESM graph using the executable's own compiler.

Every original JavaScript module is retained as an entrypoint, because bundled
code can refer to its original name through computed require/import calls. A
separate entrypoint retains resources without loading them in the main program.
Validation requires the original names and resource values, plus only the
declared resource entrypoint.
"""
import json
from pathlib import Path, PurePosixPath
import re
import tempfile

import bun_handler as h
from embedded_compiler import EmbeddedCompileError, _compile_runtime

PREFIX = '/$bunfs/root/'
TEXT_NAME = re.compile(r'(.+)-[a-z0-9]{8}(\.[^.]+)')


def _relative_name(name):
    if not name.startswith(PREFIX):
        raise EmbeddedCompileError(f'unsupported embedded module name: {name}')
    relative = name[len(PREFIX):]
    if not relative or any(part in ('', '.', '..') for part in relative.split('/')):
        raise EmbeddedCompileError(f'unsafe embedded module name: {name}')
    return PurePosixPath(relative)


def _text(image, module):
    raw = image.read_field(module, 'contents')
    try:
        return raw.decode(h.BUN_TEXT_ENCODINGS[module['encoding']])
    except (KeyError, UnicodeError) as error:
        raise EmbeddedCompileError(f'invalid text resource: {module["name_str"]}') from error


def _unused_path(directory, used_names, stem, suffix=''):
    name = stem + suffix
    index = 1
    while name in used_names:
        name = f'{stem}-{index}{suffix}'
        index += 1
    used_names.add(name)
    return directory / name


def _materialize(image, directory, original_sources=None):
    sources = image.source_modules()
    source_ids = {m['index'] for m in sources}
    entry = image.entrypoint_module()
    entry_relative = _relative_name(entry['name_str'])
    if len(entry_relative.parts) != 1:
        raise EmbeddedCompileError('recompilation currently requires an entrypoint at the bunfs root')
    if any(m['module_format'] != 1 for m in sources):
        raise EmbeddedCompileError('recompilation currently supports ESM module graphs')
    records = []
    expected = {}
    assets = []
    relative_names = {m['index']: _relative_name(m['name_str']) for m in image.modules}
    used_names = {relative.parts[0] for relative in relative_names.values()}
    text_root = _unused_path(directory, used_names, '.bun-handler-text')
    holder = _unused_path(directory, used_names, '.bun-handler-resources', '.js')
    original_sources = original_sources or {}
    originals = _unused_path(directory, used_names, '.bun-handler-originals')
    for module in image.modules:
        relative = relative_names[module['index']]
        is_source = module['index'] in source_ids
        loader = module['loader']
        destination = directory.joinpath(*relative.parts)
        if is_source:
            contents = image.read_source(module)
            value = None
        elif loader == h.BUN_LOADER_TEXT:
            value = _text(image, module)
            match = TEXT_NAME.fullmatch(relative.name)
            if match is None:
                raise EmbeddedCompileError(f'cannot recover the text input filename: {module["name_str"]}')
            # Bun's text loader adds its content hash to the input filename even
            # when naming.asset is set. Supplying the pre-hash name prevents a
            # second hash suffix. Separate directories keep equal basenames apart.
            basename = match.group(1) + match.group(2)
            destination = text_root / str(module['index']) / basename
            contents = value.encode('utf-8')
        elif loader in (h.BUN_LOADER_FILE, h.BUN_LOADER_NAPI):
            value = contents = image.read_field(module, 'contents')
        else:
            raise EmbeddedCompileError(f'unsupported resource loader {loader}: {module["name_str"]}')
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(contents)
        record = {'name': module['name_str'], 'path': str(destination), 'loader': loader}
        if module['name_str'] in original_sources:
            originals.mkdir(exist_ok=True)
            original_file = originals / (str(module['index']) + '.js')
            original_file.write_bytes(original_sources[module['name_str']])
            record['originalSource'] = str(original_file)
        records.append(record)
        expected[module['name_str']] = {
            'source': is_source, 'loader': loader, 'side': module['side'], 'value': value,
        }
        if not is_source:
            name = 'resource_' + str(module['index'])
            quoted = json.dumps(str(destination))
            if loader == h.BUN_LOADER_NAPI:
                statement = f'import * as {name} from {quoted};'
            else:
                kind = 'text' if loader == h.BUN_LOADER_TEXT else 'file'
                statement = f'import {name} from {quoted} with {{type:"{kind}"}};'
            assets.append((name, statement))
    by_name = {m['name']: m['path'] for m in records}
    entrypoints = [by_name[entry['name_str']]]
    entrypoints += [by_name[m['name_str']] for m in sources if m['index'] != entry['index']]
    if assets:
        holder.write_text('\n'.join(statement for _, statement in assets)
                          + '\nexport {' + ','.join(name for name, _ in assets) + '};\n')
        entrypoints.append(str(holder))
    options = {
        'entrypoints': entrypoints, 'root': str(directory), 'format': 'esm',
        'splitting': True, 'sourcemap': 'none',
        'minify': False,
        'naming': {'entry': '[dir]/[name].[ext]', 'chunk': 'chunk-[hash].[ext]',
                   'asset': '[name].[ext]'},
    }
    generated_names = {PREFIX + holder.name} if assets else set()
    return options, records, expected, entry_relative.name, generated_names


def _validate_resources(image, expected, generated_names=()):
    modules = {m['name_str']: m for m in image.modules}
    required_names = set(expected) | set(generated_names)
    missing = sorted(required_names - set(modules))
    if missing:
        raise EmbeddedCompileError('compiler omitted required module names: ' + ', '.join(missing))
    extra = sorted(set(modules) - required_names)
    if extra:
        raise EmbeddedCompileError('compiler introduced unexpected module names: ' + ', '.join(extra))
    for name in generated_names:
        module = modules[name]
        if module['loader'] not in h._JS_LOADERS or module['module_format'] != 1 or module['side'] != 0:
            raise EmbeddedCompileError(f'compiler changed the generated resource entrypoint: {name}')
    for name, before in expected.items():
        after = modules[name]
        if after['side'] != before['side']:
            raise EmbeddedCompileError(f'compiler changed the module side: {name}')
        if before['source']:
            if after['loader'] not in h._JS_LOADERS or after['module_format'] != 1:
                raise EmbeddedCompileError(f'compiler changed an ESM module into a resource: {name}')
        else:
            if after['loader'] != before['loader']:
                raise EmbeddedCompileError(f'compiler changed a resource loader: {name}')
            value = _text(image, after) if after['loader'] == h.BUN_LOADER_TEXT else image.read_field(after, 'contents')
            if value != before['value']:
                raise EmbeddedCompileError(f'compiler changed a resource value: {name}')


def recompile_with_embedded_runtime(runtime_data, modified_source=None, *, timeout=300):
    """Return a CompileResult for the existing graph, optionally with new source.

    runtime_data supplies the compiler and native template.
    modified_source, when supplied, is the UTF-8 output of extract_js() with edits.
    The normal repacker validates its module identities before compilation. This
    function executes the compiler but does not execute the rebuilt application.
    Unsupported graphs and compiler failures raise EmbeddedCompileError; invalid
    Python arguments and filesystem errors use TypeError, ValueError and OSError.
    """
    try:
        data = h._immutable_bytes(runtime_data, 'runtime executable')
        source_data = data if modified_source is None else h.repack_with_js(data, modified_source)
        source_image = h.BunImage(source_data)
        original_sources = {}
        if modified_source is not None:
            original_image = h.BunImage(data)
            for module in original_image.source_modules():
                original = original_image.read_source(module)
                if original != source_image.read_source(source_image.modules[module['index']]):
                    original_sources[module['name_str']] = original
            del original_image
        with tempfile.TemporaryDirectory(prefix='bun-handler-recompile-') as temporary:
            directory = Path(temporary).resolve()
            options, records, expected, entry_name, generated_names = _materialize(
                source_image, directory, original_sources)
            del source_image, source_data
            result = _compile_runtime(data, options, directory, timeout, records, entry_name)
            _validate_resources(h.BunImage(result.executable), expected, generated_names)
            return result
    except (h.BunFormatError, NotImplementedError) as error:
        raise EmbeddedCompileError(str(error)) from error
