"""Rebuild an extracted ESM graph using the executable's own compiler.

Every original JavaScript module is retained as an entrypoint, because bundled
code can refer to its original name through computed require/import calls. A
separate entrypoint retains resources without loading them in the main program.
Validation requires the original names and resource values, plus only the
declared resource entrypoint. Bun still rewrites module bodies: nested names,
function source text, diagnostics and some language constructs can change.
README.md describes these transformations and the source-only repacking option.
"""
from collections import Counter
import json
from pathlib import Path, PurePosixPath
import re
import tempfile

import bun_handler as h
from embedded_compiler import EmbeddedCompileError, _compile_runtime
from recompile_compare import compare_rebuilt, comparison_diagnostics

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


# ECMAScript WhiteSpace and LineTerminator characters. A line comment ends
# before CR, LF, LINE SEPARATOR or PARAGRAPH SEPARATOR, not only before LF.
_LEADING_SPACE = re.compile(r'[\t\v\f \u00a0\u1680\u2000-\u200a\u202f\u205f\u3000\ufeff\r\n\u2028\u2029]*')
_LEADING_COMMENT = re.compile(r'//[^\r\n\u2028\u2029]*|/\*[\s\S]*?\*/')


def _leading_comment_ranges(text, *, skip_bytecode_marker=True):
    """Return complete comment spans, excluding Bun's first bytecode marker."""
    comments = []
    position = 0
    first = True
    while position < len(text):
        position = _LEADING_SPACE.match(text, position).end()
        match = _LEADING_COMMENT.match(text, position)
        if match is None:
            break
        comment = match.group()
        if not skip_bytecode_marker or not first or comment != '// @bun @bytecode':
            comments.append((match.start(), match.end(), comment))
        first = False
        position = match.end()
    return comments


def _leading_comments(source):
    return [comment for _, _, comment in _leading_comment_ranges(source.decode('utf-8'))]


def _comment_banner(comments):
    if len(set(comments)) != len(comments):
        raise EmbeddedCompileError('the original shared prefix repeats a comment; it cannot be retained exactly once')
    banner = '\n'.join(comments) + '\n'
    ranges = _leading_comment_ranges(banner, skip_bytecode_marker=False)
    end = ranges[-1][1] if ranges else 0
    if _LEADING_SPACE.match(banner, end).end() != len(banner):
        raise EmbeddedCompileError('shared banner contains code or an incomplete comment')
    return banner


def _without_shared_comments(source, shared):
    """Move matching shared comments out of a temporary input's leading region.

    The original graph supplies the canonical prefix. An edit may omit part of
    it or interleave other comments. Move every matching leading occurrence;
    leave unrelated comments and body text unchanged. The banner restores the
    canonical sequence once, without asking Bun to retain a second legal copy.
    """
    text = source.decode('utf-8')
    shared_set = set(shared)
    comments = [(start, end, comment) for start, end, comment in _leading_comment_ranges(text)
                if comment in shared_set]
    parts = []
    position = 0
    for start, end, _ in comments:
        parts.append(text[position:start])
        parts.append(''.join(c if c in '\r\n\u2028\u2029' else ' ' for c in text[start:end]))
        position = end
    parts.append(text[position:])
    return ''.join(parts).encode('utf-8')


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
    common_comments = None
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
            comments = _leading_comments(original_sources.get(module['name_str'], contents))
            if common_comments is None:
                common_comments = comments
            else:
                count = 0
                for before, current in zip(common_comments, comments):
                    if before != current:
                        break
                    count += 1
                common_comments = common_comments[:count]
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
        'treeShaking': False,
        'ignoreDCEAnnotations': True,
        # Keep runtime access to NODE_ENV, process.browser and require.
        'define': {'process.env.NODE_ENV': 'process.env.NODE_ENV',
                   'process.browser': 'process.browser', 'require': 'require'},
        'naming': {'entry': '[dir]/[name].[ext]', 'chunk': 'chunk-[hash].[ext]',
                   'asset': '[name].[ext]'},
    }
    if common_comments:
        options['banner'] = _comment_banner(common_comments)
        for record in records:
            before = expected[record['name']]
            if before['source']:
                before['banner'] = common_comments
                source_file = Path(record['path'])
                source_file.write_bytes(_without_shared_comments(source_file.read_bytes(), common_comments))
    generated_names = {PREFIX + holder.name} if assets else set()
    return options, records, expected, entry_relative.name, generated_names


def _validate_shared_comments(image, module, banner):
    """Check presence and multiplicity in the leading-comment region."""
    name = module['name_str']
    leading = _leading_comments(image.read_source(module))
    if leading[:len(banner)] != banner:
        raise EmbeddedCompileError(f'compiler changed the shared leading comments in {name}')
    counts = Counter(leading)
    if any(counts[comment] != count for comment, count in Counter(banner).items()):
        raise EmbeddedCompileError(f'compiler duplicated shared leading comments in {name}')


def _validate_resources(image, expected, generated_names=()):
    modules = {m['name_str']: m for m in image.modules}
    required_names = set(expected) | set(generated_names)
    missing = sorted(required_names - set(modules))
    if missing:
        raise EmbeddedCompileError('compiler omitted required module names: ' + ', '.join(missing))
    extra = sorted(set(modules) - required_names)
    if extra:
        message = 'compiler introduced unexpected module names: ' + ', '.join(extra)
        # Loader/format identify JavaScript records, not helper-only contents.
        if any(modules[name]['loader'] in h._JS_LOADERS and modules[name]['module_format'] in (1, 2)
               for name in extra):
            message += ('\nOne possible cause is Bun runtime-helper generation for CommonJS expressions '
                        'in a graph with resources. For module operations in edited ESM, use ESM '
                        "imports/exports or the module's existing import.meta.require for loading modules.")
        raise EmbeddedCompileError(message)
    shared_banner = next((before['banner'] for before in expected.values() if 'banner' in before), [])
    for name in generated_names:
        module = modules[name]
        if module['loader'] not in h._JS_LOADERS or module['module_format'] != 1 or module['side'] != 0:
            raise EmbeddedCompileError(f'compiler changed the generated resource entrypoint: {name}')
        _validate_shared_comments(image, module, shared_banner)
    for name, before in expected.items():
        after = modules[name]
        if after['side'] != before['side']:
            raise EmbeddedCompileError(f'compiler changed the module side: {name}')
        if before['source']:
            if after['loader'] not in h._JS_LOADERS or after['module_format'] != 1:
                raise EmbeddedCompileError(f'compiler changed an ESM module into a resource: {name}')
            _validate_shared_comments(image, after, before.get('banner', []))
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
    Its fixed options retain top-level declarations, built-in import specifiers
    and annotated calls. Every original source module's actual printed output is
    compared with its materialized input through the shared parser and binding
    model. Unsupported changes refuse the result with module and source positions.
    Shared comments, module/resource identities and bytecode are also checked.
    Permitted nested renaming and other supported printer changes are counted in
    diagnostics, including computed synchronous requires that remain unanalyzed.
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
            rebuilt = h.BunImage(result.executable)
            _validate_resources(rebuilt, expected, generated_names)
            comparison = compare_rebuilt(data, records, rebuilt, timeout=timeout)
            return result._replace(diagnostics=result.diagnostics + comparison_diagnostics(comparison))
    except (h.BunFormatError, NotImplementedError) as error:
        raise EmbeddedCompileError(str(error)) from error
