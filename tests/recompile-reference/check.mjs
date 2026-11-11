// Development-reference checks only. This does not implement R1 acceptance.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {createRequire} from 'node:module';
import {fileURLToPath} from 'node:url';
import {pairs} from './planted/pairs.mjs';
import * as acorn from './vendor/acorn/dist/acorn.mjs';

const root = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const controls = pairs.filter(([name]) => name.startsWith('control-')).map(([name]) => name);
const changes = pairs.filter(([name]) => !name.startsWith('control-')).map(([name]) => name);
const r1AcceptedControls = [
  'control-fold-short-circuit', 'control-paren-redundant', 'control-paren-after-fold',
  'control-paren-void0-chain', 'control-unused-stmt', 'control-empty-stmt', 'control-template-fold',
];
const r1UnsupportedControls = ['control-top-removed-fn', 'control-fold-if-effect-test-kept'];
assert.equal(pairs.length, 82);
assert.equal(new Set(pairs.map(([name]) => name)).size, 82);
assert.equal(changes.length, 73);
assert.deepEqual([...r1AcceptedControls, ...r1UnsupportedControls].sort(), [...controls].sort());

function run(args, cwd, settings = {}) {
  const env = {...process.env};
  for (const key of Object.keys(env)) {
    if (key.startsWith('COMPARE_') || ['NODE_PATH', 'NODE_OPTIONS', 'AC_DIR'].includes(key)) delete env[key];
  }
  Object.assign(env, settings);
  const result = spawnSync(process.execPath, args, {cwd, env, encoding: 'utf8', timeout: 120000, maxBuffer: 16 * 1024 * 1024});
  if (result.error) throw result.error;
  return result;
}

const temporary = fs.mkdtempSync(path.join(os.tmpdir(), 'bun reference checks '));
try {
  let baselineOutput;
  for (const noVarSplit of [false, true]) {
    const result = run([path.join(root, 'planted/run.mjs'), path.join(root, 'tools/compare.mjs')], temporary,
      {COMPARE_STRICT: '2', ...(noVarSplit ? {COMPARE_NO_VARSPLIT: '1'} : {})});
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stderr, '');
    if (!noVarSplit) baselineOutput = result.stdout;
    const verdicts = new Map([...result.stdout.matchAll(/^(ACCEPTED|REPORTED)\s+(\S+)\s+\[/gm)].map(m => [m[2], m[1]]));
    assert.equal(verdicts.size, 82, result.stdout);
    for (const name of changes) assert.equal(verdicts.get(name), 'REPORTED', name);
    for (const name of controls) {
      assert.equal(verdicts.get(name), name === 'control-fold-if-effect-test-kept' ? 'REPORTED' : 'ACCEPTED', name);
    }
    console.log(JSON.stringify({check: 'strict-reference', strict: 2, noVarSplit,
      changesReported: 73, controlsAccepted: 8, controlReported: 'control-fold-if-effect-test-kept'}));
  }

  const groups = [['probes', 6, 'probe_pairs.mjs'], ['probes2', 7, 'probe_globals.mjs'],
                  ['r1pairs', 39, 'r1_class_pairs.mjs']];
  let caseCount = 0;
  for (const [group, expectedCount, definitionsFile] of groups) {
    const groupDir = path.join(root, 'matcher', group);
    const cases = fs.readdirSync(groupDir, {withFileTypes: true}).filter(d => d.isDirectory()).map(d => d.name).sort();
    assert.equal(cases.length, expectedCount, group);
    const definitions = (await import(new URL('./matcher/definitions/' + definitionsFile, import.meta.url))).pairs;
    assert.deepEqual(definitions.map(([name]) => name).sort(), cases);
    const byName = new Map(definitions.map(row => [row[0], row]));
    for (const name of cases) {
      const directory = path.join(groupDir, name);
      assert.deepEqual(fs.readdirSync(directory).sort(), ['orig.js', 'orig.js.map', 'rebuilt.js', 'rebuilt.js.map']);
      for (const side of ['orig', 'rebuilt']) {
        const text = fs.readFileSync(path.join(directory, side + '.js'), 'utf8');
        assert.equal(text, byName.get(name)[side === 'orig' ? 1 : 2], name + ':' + side);
        acorn.parse(text, {ecmaVersion: 'latest', sourceType: 'module'});
        const map = JSON.parse(fs.readFileSync(path.join(directory, side + '.js.map'), 'utf8'));
        assert.equal(map.version, 3);
        assert.deepEqual(map.sources, ['module.js']);
        assert.deepEqual(map.names, []);
        assert.equal(map.mappings.split(';').length, text.split(/\r\n|[\r\n\u2028\u2029]/).length, name + ':' + side);
      }
      caseCount++;
    }
  }
  console.log(JSON.stringify({check: 'matcher-inputs', cases: caseCount, sourceMaps: caseCount * 2}));

  await import('./tools/compare.mjs');
  const vendor = path.join(root, 'vendor') + path.sep;
  for (const filename of Object.keys(require.cache)) assert.ok(filename.startsWith(vendor), filename);
  assert.ok(Object.keys(require.cache).some(p => p.endsWith(path.join('esrecurse', 'node_modules', 'estraverse', 'estraverse.js'))));
  assert.ok(Object.keys(require.cache).some(p => p.endsWith(path.join('vendor', 'node_modules', 'estraverse', 'estraverse.js'))));
  console.log(JSON.stringify({check: 'local-dependency-resolution', commonJsFiles: Object.keys(require.cache).length,
    acornVersion: acorn.version}));

  // Exercise CLI paths with spaces and require identical research output after relocation.
  const relocated = path.join(temporary, 'relocated reference');
  fs.cpSync(root, relocated, {recursive: true});
  const result = run([path.join(relocated, 'planted/run.mjs'), path.join(relocated, 'tools/compare.mjs')], temporary,
                     {COMPARE_STRICT: '2'});
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, baselineOutput);
  assert.equal(result.stderr, '');
  const pairOutput = path.join(temporary, 'literal-output.jsonl');
  const pairResult = run([path.join(relocated, 'tools/compare.mjs'), '--pair',
    path.join(relocated, 'planted/literal-spelling/orig/0.js'),
    path.join(relocated, 'planted/literal-spelling/rebuilt/0.js'), pairOutput], temporary, {COMPARE_STRICT: '2'});
  assert.equal(pairResult.status, 0, pairResult.stderr);
  const pair = JSON.parse(fs.readFileSync(pairOutput, 'utf8'));
  assert.equal(pair.strictMode, true);
  assert.deepEqual(pair.hunks, []);
  console.log(JSON.stringify({check: 'relocated-runner-and-pair-cli', pairs: 82, literalHunks: pair.hunks.length}));

  const external = run([path.join(root, 'matcher/tools/score_pair.js')], temporary);
  assert.notEqual(external.status, 0);
  assert.match(external.stderr, /Set AC_DIR to an existing ast-correspondence checkout/);
  console.log(JSON.stringify({check: 'external-matcher-requirement', missingCheckoutReported: true}));
  console.log(JSON.stringify({check: 'planned-r1-outcomes-only', changesToRefuse: 73,
    acceptedControls: r1AcceptedControls, unsupportedControls: r1UnsupportedControls}));
} finally {
  fs.rmSync(temporary, {recursive: true, force: true});
}
