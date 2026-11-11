'use strict';
// Score one original/rebuilt module pair with the exported matcher in both directions.
// Usage: node score_pair.js <orig.js> <rebuilt.js> <out.json> [proofCacheMode]
// For every unmatched root it also finds the comparator root with the same kind and
// display name (or the matcher's nearest candidate) and records the first canonical
// event at which the two diverge, with a short text window on each side.
const fs = require('fs');
const path = require('path');
const { M, summarize, scoreFiles, AC } = require('./lib.js');
const ts = require(path.join(AC, 'node_modules', 'typescript'));

const [origPath, rebuiltPath, outPath, cacheMode] = process.argv.slice(2);

function tokenText(text, scanner, pos) {
  scanner.resetTokenState(pos);
  scanner.scan();
  return scanner.getTokenText();
}

function classify(q, c) {
  const qs = q.join(' '), cs = c.join(' ');
  if (/^! [01]\b/.test(qs) && /^(true|false)\b/.test(cs)) return '!0/!1 printed as true/false';
  if (/^(true|false)\b/.test(qs) && /^! [01]\b/.test(cs)) return 'true/false printed as !0/!1';
  if (/^void 0\b/.test(qs) && /^undefined\b/.test(cs)) return 'void 0 printed as undefined';
  if (/^undefined\b/.test(qs) && /^void 0\b/.test(cs)) return 'undefined printed as void 0';
  if (/^1 \/ 0\b/.test(qs) && /^Infinity\b/.test(cs)) return '1/0 printed as Infinity';
  if (q[0] === '}' && c[0] === ';') return 'semicolon added before }';
  if (q[0] === ';' && c[0] === '}') return 'semicolon removed before }';
  if (q[0] === '(' || c[0] === '(' || q[0] === ')' || c[0] === ')') return 'parentheses';
  if (q[0] === c[0]) return 'binding bijection conflict or same text';
  return 'other';
}

function firstDivergence(query, qRoot, comparator, cRoot, qText, cText) {
  const qs = ts.createScanner(ts.ScriptTarget.Latest, false, ts.LanguageVariant.Standard, qText);
  const cs = ts.createScanner(ts.ScriptTarget.Latest, false, ts.LanguageVariant.Standard, cText);
  const forward = new Map(), reverse = new Map();
  const qn = qRoot.end - qRoot.start, cn = cRoot.end - cRoot.start;
  let offset = 0;
  for (; offset < Math.min(qn, cn); offset++) {
    const qi = qRoot.start + offset, ci = cRoot.start + offset;
    const qt = query.types[qi], ct = comparator.types[ci];
    if (qt !== ct) break;
    const qv = query.values[qi], cv = comparator.values[ci];
    if (qt === M.FREE) {
      const a = forward.get(qv), b = reverse.get(cv);
      if ((a !== undefined && a !== cv) || (b !== undefined && b !== qv)) break;
      forward.set(qv, cv); reverse.set(cv, qv);
    } else if (qv !== cv) break;
  }
  if (offset === Math.min(qn, cn) && qn === cn) return null;
  const take = (file, root, text, scanner, at) => {
    const out = [];
    for (let k = 0; k < 4 && root.start + at + k < root.end; k++) {
      const i = root.start + at + k;
      out.push(tokenText(text, scanner, file.positions[i]));
    }
    return out;
  };
  const qTok = take(query, qRoot, qText, qs, offset), cTok = take(comparator, cRoot, cText, cs, offset);
  const window = (file, root, text, at) => {
    const i = Math.min(root.start + at, root.end - 1);
    const p = file.positions[i];
    return text.slice(Math.max(0, p - 80), p) + '<<<' + text.slice(p, p + 60) + '>>>';
  };
  return {
    relative_event_offset: offset, query_events: qn, comparator_events: cn,
    query_tokens: qTok, comparator_tokens: cTok, category: classify(qTok, cTok),
    query_excerpt: window(query, qRoot, qText, offset), comparator_excerpt: window(comparator, cRoot, cText, offset),
  };
}

function direction(qPath, cPath) {
  const started = process.hrtime.bigint();
  const { frozen, score, comparator } = scoreFiles(qPath, cPath, { proofCacheMode: cacheMode });
  const ms = Number(process.hrtime.bigint() - started) / 1e6;
  const summary = summarize(score);
  summary.ms = ms;
  // Divergence diagnostics for unmatched roots.
  const query = frozen.query;
  const qText = fs.readFileSync(qPath, 'utf8'), cText = fs.readFileSync(cPath, 'utf8');
  const qProofs = query.proofRegions, cProofs = comparator.proofRegions;
  const byName = new Map();
  for (const proof of cProofs) {
    if (proof.proof_role !== 'statement') continue;
    const key = `${proof.root.kind}\0${proof.display_name}`;
    if (!byName.has(key)) byName.set(key, []);
    byName.get(key).push(proof);
  }
  const categories = {};
  const divergences = [];
  for (const root of score.roots) {
    if (root.paired_state === 'both') continue;
    const qProof = qProofs[root.query_root_index];
    let cProof = null;
    const same = byName.get(`${qProof.root.kind}\0${qProof.display_name}`) || [];
    if (same.length === 1) cProof = same[0];
    else {
      const near = root.rejection_evidence?.near_comparator_candidates?.[0];
      if (near) cProof = cProofs[near.comparator_root_index];
      else if (root.rejection_evidence?.rejected_candidates?.[0]) cProof = cProofs[root.rejection_evidence.rejected_candidates[0].comparator_root_index];
    }
    let d = null;
    if (cProof) d = firstDivergence(query, qProof.root, comparator, cProof.root, qText, cText);
    if (d && d.category === 'other' && qProof.root.kind === 'TopLevel:ExportDeclaration') d.category = 'export clause order';
    const category = !cProof ? 'no comparator root of the same kind' : d ? d.category : 'event streams equal (refusal elsewhere)';
    categories[category] = (categories[category] || 0) + 1;
    if (divergences.length < 400) divergences.push({ display_name: root.display_name, root_kind: root.root_kind, unmatched_reason: root.unmatched_reason, comparator_display_name: cProof?.display_name ?? null, divergence: d });
  }
  summary.first_divergence_categories = categories;
  summary.divergences = divergences;
  return summary;
}

const out = { orig: origPath, rebuilt: rebuiltPath, cache_mode: cacheMode || 'bounded' };
for (const [label, q, c] of [['forward', origPath, rebuiltPath], ['reverse', rebuiltPath, origPath]]) {
  try {
    out[label] = direction(q, c);
  } catch (error) {
    out[label] = { error: String(error && error.stack || error).slice(0, 2000) };
  }
  out[label].rss_after_mb = Math.round(process.memoryUsage().rss / 1048576);
}
fs.writeFileSync(outPath, JSON.stringify(out) + '\n');
const tag = x => x.error ? `ERROR ${x.error.split('\n')[0]}` : `${x.complete ? 'complete' : 'refused'} roots ${x.metric.roots_in_both}/${x.metric.roots} units ${x.metric.units_in_both}/${x.metric.units} edges ${x.metric.edges_in_both}/${x.metric.edges} ${Math.round(x.ms)} ms ${JSON.stringify(x.first_divergence_categories)}`;
console.log(`forward ${tag(out.forward)}\nreverse ${tag(out.reverse)}`);
