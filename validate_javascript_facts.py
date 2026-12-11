"""Exercise the shared JavaScript facts with an explicitly supplied source runtime."""
import json
from pathlib import Path
import sys
import tempfile

import bun_handler as h
from embedded_compiler import _environment, _run_bootstrap


def validate(runtime):
    data = Path(runtime).read_bytes()
    image = h.BunImage(data)
    image.source_modules()
    entry = image.entrypoint_module()
    module = (Path(__file__).resolve().parent / 'js' / 'facts.mjs').as_uri()
    source = """
const { Facts, ts, runFactsProtocol } = await import(MODULE);
const text = 'export function f(value){ let local=1; return value+local+missing; }';
const facts = new Facts({index:0, name:'/fixture.js', text});
const names = [];
function visit(node) {
  if (ts.isIdentifier(node)) names.push([node.text, facts.reference(node)]);
  ts.forEachChild(node, visit);
}
visit(facts.sourceFile);
const result = {typescript:ts.version, names, protocol:typeof runFactsProtocol};
console.log(JSON.stringify({runtimeVersion:Bun.version, runtimeRevision:Bun.revision, result}));
""".replace('MODULE', json.dumps(module))
    if entry['module_format'] == 2:
        source = ('// @bun @bun-cjs\n'
                  '(function(exports,require,module,__filename,__dirname){'
                  '(async()=>{' + source + '})().catch(e=>{console.error(e);process.exitCode=1});'
                  '})')
    changed = h.repack_module_sources(data, [(entry['index'], entry['name_bytes'], source.encode())],
                                     expected_sha256=None)
    with tempfile.TemporaryDirectory(prefix='bun-handler-facts-') as temporary:
        work = Path(temporary)
        binary = work / 'facts'
        h._write_new_executable(binary, changed)
        stdout, stderr = work / 'stdout', work / 'stderr'
        code = _run_bootstrap(binary, _environment(work), stdout, stderr, 60)
        if code:
            raise AssertionError(f'facts runtime exit {code}: {stderr.read_text()}')
        report = json.loads(stdout.read_text())
        expected = {'typescript':'5.9.3', 'protocol':'function', 'names':[
            ['f', {'b':'m0@16'}], ['value', {'b':'m0@18'}], ['local', {'b':'m0@30'}],
            ['value', {'b':'m0@18'}], ['local', {'b':'m0@30'}], ['missing', {'free':'missing'}]]}
        if report['result'] != expected:
            raise AssertionError(report)
        return report


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('usage: validate_javascript_facts.py <source executable>')
    print(json.dumps(validate(sys.argv[1]), sort_keys=True))
