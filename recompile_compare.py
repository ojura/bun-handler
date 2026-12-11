"""Compare every rebuilt source module in the supplied executable's own runtime."""
import json
import math
from pathlib import Path
import tempfile

import bun_handler as h
from embedded_compiler import EmbeddedCompileError, _environment, _run_bootstrap

_RULES = frozenset((
    'nested-binding-rename', 'constant-conditional', 'constant-logical',
    'constant-test-operand', 'unused-right-operand', 'constant-template',
    'default-export-lowering', 'empty-statement', 'unused-statement',
    'empty-dead-if', 'unused-conditional-and', 'unused-conditional-or',
    'block-function', 'destructuring-merge',
))


def _counts(value, label):
    if not isinstance(value, dict) or not set(value) <= _RULES:
        raise EmbeddedCompileError(f'invalid source comparison {label}')
    if any(type(n) is not int or n < 1 for n in value.values()):
        raise EmbeddedCompileError(f'invalid source comparison {label} counts')


def _validate_report(report, names):
    if not isinstance(report, dict) or set(report) != {
            'modules', 'rules', 'renamedBindings', 'changedFunctionNames', 'computedRequires'}:
        raise EmbeddedCompileError('invalid source comparison result')
    modules = report['modules']
    if not isinstance(modules, list) or len(modules) != len(names):
        raise EmbeddedCompileError('source comparison omitted a module')
    actual = []
    totals = {}
    renamed = changed = 0
    for row in modules:
        if not isinstance(row, dict) or set(row) != {
                'name', 'rules', 'renamedBindings', 'changedFunctionNames'}:
            raise EmbeddedCompileError('invalid source comparison module result')
        actual.append(row['name'])
        _counts(row['rules'], 'module rules')
        for field in ('renamedBindings', 'changedFunctionNames'):
            if type(row[field]) is not int or row[field] < 0:
                raise EmbeddedCompileError('invalid source comparison module counts')
        if row['changedFunctionNames'] > row['renamedBindings']:
            raise EmbeddedCompileError('invalid source comparison function-name count')
        if row['rules'].get('nested-binding-rename', 0) != row['renamedBindings']:
            raise EmbeddedCompileError('source comparison rename counts differ')
        renamed += row['renamedBindings']
        changed += row['changedFunctionNames']
        for key, n in row['rules'].items():
            totals[key] = totals.get(key, 0) + n
    if actual != names:
        raise EmbeddedCompileError('source comparison module identities differ')
    _counts(report['rules'], 'total rules')
    if report['rules'] != totals:
        raise EmbeddedCompileError('source comparison rule totals differ')
    for field, expected in (('renamedBindings', renamed), ('changedFunctionNames', changed)):
        if type(report[field]) is not int or report[field] != expected:
            raise EmbeddedCompileError('source comparison binding totals differ')
    if type(report['computedRequires']) is not int or report['computedRequires'] < 0:
        raise EmbeddedCompileError('invalid source comparison computed-require count')
    return report


def _failure(report, code, stderr):
    error = report.get('error')
    if not isinstance(error, dict) or not isinstance(error.get('message'), str):
        raise EmbeddedCompileError(f'source comparison exit {code} without an error: {stderr}')
    module = error.get('module') or '<module>'
    positions = []
    for field in ('before', 'after'):
        position = error.get(field)
        if isinstance(position, dict) and type(position.get('line')) is int and type(position.get('column')) is int:
            positions.append(f"{field} {position['line']}:{position['column']}")
    where = ', '.join(positions)
    raise EmbeddedCompileError(f"source comparison refused {module}" +
                               (f" ({where})" if where else '') + ': ' + error['message'])


def compare_rebuilt(runtime_data, records, rebuilt, *, timeout=300):
    """Return checked comparison counts for the actual printed module texts.

    records are the materialized inputs used by the build, including edited text.
    rebuilt is the parsed output image. A disposable entrypoint runs only this
    analysis under the supplied source runtime; it does not import the modules
    being compared. The existing isolated compiler environment is reused.
    """
    try:
        valid_timeout = type(timeout) in (int, float) and math.isfinite(timeout) and timeout > 0
    except OverflowError:
        valid_timeout = False
    if not valid_timeout:
        raise EmbeddedCompileError('comparison timeout must be a finite positive number')
    image = h.BunImage(runtime_data)
    image.source_modules()
    if image.elf is None:
        raise EmbeddedCompileError('source comparison requires a Linux ELF runtime')
    entry = image.entrypoint_module()
    sources = [r for r in records if r['loader'] in h._JS_LOADERS]
    if not sources:
        raise EmbeddedCompileError('source comparison has no source modules')
    by_name = {m['name_str']: m for m in rebuilt.source_modules()}
    with tempfile.TemporaryDirectory(prefix='bun-handler-compare-') as temporary:
        work = Path(temporary).resolve()
        pairs = []
        for index, row in enumerate(sources):
            name = row['name']
            if name not in by_name:
                raise EmbeddedCompileError(f'source comparison omitted {name}')
            after = work / f'{index}.js'
            after.write_bytes(rebuilt.read_source(by_name[name]))
            pairs.append({'name': name, 'before': row['path'], 'after': str(after)})
        config, report_path = work / 'inputs.json', work / 'report.json'
        config.write_text(json.dumps({'modules': pairs, 'report': str(report_path)}))
        driver = (Path(__file__).resolve().parent / 'js' / 'recompile_compare_driver.mjs').as_uri()
        source = ('const {run}=await import(' + json.dumps(driver) + ');'
                  'await run(' + json.dumps(str(config)) + ');')
        if entry['module_format'] == 2:
            source = ('// @bun @bun-cjs\n'
                      '(function(exports,require,module,__filename,__dirname){'
                      '(async()=>{' + source + '})().catch(e=>{console.error(e);process.exitCode=1});'
                      '})')
        executable = work / 'comparison'
        replaced = h.repack_module_sources(runtime_data, [
            (entry['index'], entry['name_bytes'], source.encode())], expected_sha256=None)
        h._write_new_executable(executable, replaced)
        del replaced, image
        stdout, stderr_path = work / 'stdout', work / 'stderr'
        code = _run_bootstrap(executable, _environment(work), stdout, stderr_path, timeout)
        stderr = stderr_path.read_text(errors='replace')
        try:
            report = json.loads(report_path.read_text())
        except (OSError, ValueError) as error:
            raise EmbeddedCompileError(f'source comparison exit {code} without a readable report: {stderr}') from error
        if not isinstance(report, dict):
            raise EmbeddedCompileError('source comparison report must be an object')
        if code or report.get('success') is not True:
            _failure(report, code, stderr)
        return _validate_report(report.get('comparison'), [r['name'] for r in sources])


def comparison_diagnostics(report):
    result = [
        f"source comparison: {len(report['modules'])} modules checked; "
        f"{report['renamedBindings']} nested bindings renamed; "
        f"{report['changedFunctionNames']} function names changed",
        f"source comparison: {report['computedRequires']} synchronous requires with computed targets "
        "remain unanalyzed",
    ]
    if report['rules']:
        result.append('source comparison changes: ' + ', '.join(
            f'{name}={count}' for name, count in sorted(report['rules'].items())))
    return tuple(result)
