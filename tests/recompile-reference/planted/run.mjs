// Run every planted pair through one comparer and say, per pair, what it reports.
// Usage: node run.mjs <comparer.mjs> [--strict]
// The verdict "ACCEPTED" means: every hunk is in a class whose name the comparer
// uses for a meaning-preserving change, the side checks do not report a problem,
// and the legacy import/export checks below pass. These are research verdicts,
// not the planned R1 acceptance rules. --strict selects mode 1; use the
// COMPARE_STRICT=2 environment setting to reproduce the refined reference.
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {pairs} from './pairs.mjs';

const comparer = process.argv[2];
const strict = process.argv.includes('--strict');
if (strict) process.env.COMPARE_STRICT = '1';
if (!comparer) throw new Error('Usage: node run.mjs <comparer.mjs> [--strict]');
const {analyze} = await import(pathToFileURL(path.resolve(comparer)).href);

const WARN = /MAY HAVE EFFECTS|WHERE THE VALUE IS USED|VALUE DIFFERS|IN A TAGGED TEMPLATE|unclassified|^other$|^insertion$|deletion with template tokens|STRICT-REJECT/;
const sameJSON = (x, y) => JSON.stringify(x) === JSON.stringify(y);

for (const [name, orig, rebuilt, differs] of pairs) {
  let r;
  try { r = analyze(name, orig, rebuilt); } catch (e) { console.log(name, 'ERROR', String(e).slice(0, 200)); continue; }
  const flags = [];
  for (const h of r.hunks) {
    if (WARN.test(h.cls)) flags.push('class: ' + h.cls);
    for (const v of h.tdz || []) if (/TDZ POSSIBLE|CHECK/.test(v)) flags.push('tdz: ' + v);
    if (h.sub && h.sub.hoisting) flags.push('hoisting: ' + h.sub.hoisting);
  }
  if (r.bind.captures.length) flags.push('captures: ' + r.bind.captures.map(c => c.kind).join(', '));
  if (r.bind.conflicts.length) flags.push('conflicts: ' + r.bind.conflicts.map(c => c.kind).join(', '));
  if (r.canonSpecial.length) flags.push('canonSpecial: ' + r.canonSpecial.length);
  for (const part of r.removedRefs || []) for (const n of part.names) if (!n.found || n.refsOutsideRemoved) flags.push('removed name referenced: ' + n.name);
  const imp = x => x.map(i => [i.source, i.specs, i.attributes]);
  const exp = x => x.map(e => [e.source, e.specs]);
  // Import lists: the earlier report accepted removed specifiers of Node built-ins whose
  // references all lie in removed code; anything else is a reported difference.
  if (!sameJSON(imp(r.imports.orig), imp(r.imports.rebuilt))) {
    const key = i => JSON.stringify(i);
    const rebuiltSet = new Set(imp(r.imports.rebuilt).map(key));
    const removed = imp(r.imports.orig).filter(i => !rebuiltSet.has(key(i)));
    const builtin = s => /^(node:)?(path|fs|fs\/promises|child_process|crypto|os|path\/win32|url|util|events|stream)$/.test(s);
    const onlyUnusedBuiltins = removed.every(([src, specs]) => builtin(src) && specs.every(([, local]) => r.importRefs && r.importRefs[local] && r.importRefs[local][1] === 0))
      && imp(r.imports.rebuilt).every(i => imp(r.imports.orig).some(j => key(j) === key(i)));
    if (!onlyUnusedBuiltins) flags.push('import list differs: ' + JSON.stringify(imp(r.imports.orig)) + ' vs ' + JSON.stringify(imp(r.imports.rebuilt)));
  }
  // Export lists: the earlier report accepted an added "X as default" next to an
  // "export default printed as var" hunk.
  if (!sameJSON(exp(r.exports.orig), exp(r.exports.rebuilt))) {
    const o = exp(r.exports.orig).flatMap(([src, specs]) => specs.map(sp => JSON.stringify([src, sp])));
    const b = exp(r.exports.rebuilt).flatMap(([src, specs]) => specs.map(sp => JSON.stringify([src, sp])));
    const added = b.filter(x => !o.includes(x)), lost = o.filter(x => !b.includes(x));
    const defaultVar = r.hunks.some(h => h.cls === 'export default printed as var');
    const ok = !lost.length && defaultVar && added.every(x => JSON.parse(x)[0] === null && JSON.parse(x)[1][1] === 'default') && o.length + added.length === b.length;
    if (!ok) flags.push('export list differs: ' + JSON.stringify(exp(r.exports.orig)) + ' vs ' + JSON.stringify(exp(r.exports.rebuilt)));
  }
  const verdict = flags.length ? 'REPORTED' : 'ACCEPTED';
  console.log(`${verdict.padEnd(9)} ${name}  [${differs}]`);
  console.log('    hunks:', r.hunks.length ? r.hunks.map(h => h.cls).join(' | ') : '(none)');
  if (Object.keys(r.folds).length) console.log('    folds:', JSON.stringify(r.folds));
  const canon = Object.keys(r.canon).filter(k => k !== 'void 0 -> undefined' && k !== '!0 -> true' && k !== '!1 -> false');
  if (canon.length) console.log('    canonical classes:', canon.join(', '));
  if (flags.length) console.log('    flags:', flags.join(' || '));
  const tdz = r.hunks.flatMap(h => h.tdz || []);
  if (tdz.length) console.log('    tdz verdicts:', tdz.join('; '));
  if (r.strictExtra && r.strictExtra.length) console.log('    strict extra:', JSON.stringify(r.strictExtra));
}
