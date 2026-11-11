'use strict';
// Shared helpers: score one module pair with the exported matcher, using a source map
// that names the query text as its one first-party source (the same construction as
// tests/lib/matcher.js writeSimpleMap: one segment at column 0 of every line).
const fs = require('fs');
const path = require('path');

if (!process.env.AC_DIR) throw new Error('Set AC_DIR to an existing ast-correspondence checkout; it is not included in this reference.');
const AC = path.resolve(process.env.AC_DIR);
const M = require(path.join(AC, 'matcher.js'));
const ts = require(path.join(AC, 'node_modules', 'typescript'));
const RUST_PROFILE_PATH = path.join(AC, 'method', 'bun-rust-v1.json');
const RUST_PROFILE = M.loadGrammarProfile(RUST_PROFILE_PATH);
const SOURCE_NAME = 'module.js';

function vlq(value) {
  const base64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  let n = value < 0 ? ((-value) << 1) | 1 : value << 1;
  let out = '';
  do {
    let digit = n & 31;
    n >>>= 5;
    if (n) digit |= 32;
    out += base64[digit];
  } while (n);
  return out;
}

// One segment per line: generated column 0, source 0, original line = generated line, column 0.
function writeSingleSourceMap(jsPath) {
  const text = fs.readFileSync(jsPath, 'utf8');
  const lines = ts.computeLineStarts(text).length; // the matcher's own line computation
  const segments = [];
  for (let i = 0; i < lines; i++) segments.push(i === 0 ? 'AAAA' : `AA${vlq(1)}A`);
  const mapPath = `${jsPath}.map`;
  fs.writeFileSync(mapPath, `${JSON.stringify({ version: 3, sources: [SOURCE_NAME], names: [], mappings: segments.join(';') })}\n`);
  return mapPath;
}

function summarize(score) {
  const roots = score.roots.filter(r => r.paired_state !== 'both').map(r => {
    const ev = r.rejection_evidence || {};
    const first = (ev.rejected_candidates || [])[0];
    const detail = first?.verification_failure_counters?.failure_details?.[0];
    return {
      display_name: r.display_name,
      root_kind: r.root_kind,
      canonical_event_count: r.canonical_event_end - r.canonical_event_start,
      unmatched_reason: r.unmatched_reason,
      failed_edge_kind: ev.failed_edge_kind || null,
      digest_candidate_count: r.digest_candidate_count,
      first_failure_detail: detail ? { kind: detail.kind, relative_event_offset: detail.relative_event_offset } : null,
      near: (ev.near_comparator_candidates || []).slice(0, 1).map(c => ({ kind: c.comparator_root_kind, event_delta: c.canonical_event_count_delta, op_distance: c.distance })),
    };
  });
  const units = score.units.filter(u => u.paired_state !== 'both').map(u => ({ kind: u.kind, display_name: u.display_name, unmatched_reason: u.unmatched_reason }));
  const edges = score.edge_correspondences.filter(e => e.paired_state !== 'both').map(e => ({ relation: score.query_edges[e.query_edge_index].relation, unmatched_reason: e.unmatched_reason }));
  const count = (rows, key) => rows.reduce((acc, row) => { const k = typeof key === 'function' ? key(row) : row[key]; acc[k] = (acc[k] || 0) + 1; return acc; }, {});
  const m = score.primary_metric;
  return {
    complete: roots.length === 0 && units.length === 0 && edges.length === 0 && m.first_party_roots > 0,
    metric: { roots: m.first_party_roots, roots_in_both: m.roots_in_both, units: m.first_party_grammar_units, units_in_both: m.grammar_units_in_both, edges: m.first_party_edges, edges_in_both: m.edges_in_both },
    unmatched_root_reasons: count(roots, 'unmatched_reason'),
    unmatched_unit_reasons: count(units, 'unmatched_reason'),
    unmatched_edge_reasons: count(edges, e => `${e.relation}:${e.unmatched_reason}`),
    unmatched_roots: roots,
    unmatched_units: units.slice(0, 40),
    unmatched_unit_total: units.length,
  };
}

function scoreFiles(queryPath, comparatorPath, options = {}) {
  const mapPath = `${queryPath}.map`; // Use the preserved map without rewriting the input.
  const sourceMap = M.parseSourceMap(mapPath);
  const classifier = { included_files: [{ source: SOURCE_NAME, category: 'main' }], excluded_files: [] };
  const frozen = M.freezeFirstPartyCorrespondence(
    M.buildCanonicalFile(queryPath, sourceMap),
    sourceMap,
    classifier,
    { querySourceMapPath: mapPath, grammarProfile: RUST_PROFILE, grammarProfilePath: RUST_PROFILE_PATH },
  );
  const scoreOptions = { occurrenceCap: 8, comparatorGrammarProfile: RUST_PROFILE, comparatorGrammarProfilePath: RUST_PROFILE_PATH };
  if (options.proofCacheMode) scoreOptions.proofCacheMode = options.proofCacheMode;
  const comparator = M.buildCanonicalFile(comparatorPath);
  const score = M.scoreCorrespondenceGraph(frozen, comparator, scoreOptions);
  return { frozen, score, comparator };
}

module.exports = { M, AC, writeSingleSourceMap, summarize, scoreFiles, SOURCE_NAME };
