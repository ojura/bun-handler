// Development reference from the rebuild review, not a production R1 check.
// Comparison behavior is preserved; imports and CLI path handling are relocated.
// See ../README.md for known differences from the draft R1 requirements.
// Part 1 comparison of every original JavaScript module with its rebuilt version.
//
// Usage: node compare.mjs <mods dir> <out jsonl> [n ...]
//        node compare.mjs --pair <orig file> <rebuilt file> <out jsonl>
//
// Both texts are parsed with acorn (ecmaVersion latest, sourceType module), and
// the parser's own token stream (onToken) is compared, so the parser decides
// whether "/" starts a regular expression.
//
// Rules applied before the token comparison, and only these:
//   R1 whitespace and comments are not tokens. Comments are compared separately.
//   R2 a string literal compares by its value, a numeric literal by its numeric
//      value, a BigInt literal by its value, a regular expression literal by its
//      pattern text and flags, a template chunk by its raw text.
//   R3 a ";" token directly before "}" or at the end of the module is dropped.
//
// Not rules but bookkeeping, each reported as its own class with counts:
//   - top-level import declarations and top-level export clauses ("export {...}",
//     "export ... from", "export * from") are taken out of the token stream and
//     compared as lists (order and contents);
//   - the expressions "void 0", "!0", "!1", "1/0" and "-1/0" (found as AST nodes,
//     so precedence is the parser's) become one canonical token each on both
//     sides ("undefined", "true", "false", "Infinity", "- Infinity"), and every
//     aligned pair whose spellings differ is counted as a class. This keeps such
//     a change from merging with a neighbouring hunk;
//   - identifiers are compared by text in the diff, and a separate pass resolves
//     every aligned identifier pair to its binding in each side (eslint-scope)
//     and checks that the renaming is one-to-one and keeps globals global.
import * as acorn from '../vendor/acorn/dist/acorn.mjs';
import {createRequire} from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

const require = createRequire(import.meta.url);
const eslintScope = require('../vendor/node_modules/eslint-scope');
const evk = require('../vendor/node_modules/eslint-visitor-keys');
const tt = acorn.tokTypes;

// ---------------------------------------------------------------------------
// Fold review additions (fold/scripts/compare.mjs).
//
// With COMPARE_STRICT unset this file makes the same decisions as
// body/scripts/compare.mjs and adds instrumentation: every applied fold and
// emptied branch is listed in `foldSites`, and every hunk gets a `strict`
// verdict that says whether the strict rules below would accept it.
//
// With COMPARE_STRICT=1:
//   - a fold or a dead-branch emptying is emulated only when the test or left
//     operand is built from literals and operators alone (strictConst), and no
//     dropped part holds a top-level await;
//   - a hunk class that the original calls meaning-preserving keeps its name only
//     when the strict verdict accepts it; otherwise the class becomes
//     "STRICT-REJECT: <class> [<reasons>]";
//   - an aligned canonical-token pair whose identifier side is not the global
//     binding becomes a hunk of its own.

// Built from literals and operators alone: literals, templates of such, the
// unary operators ! - + ~ typeof, binary, logical and conditional operators, the
// expression `void 0`, and the identifiers undefined, Infinity and NaN where
// they resolve to the global binding.
function strictConst(n, ctx) {
  if (!n) return false;
  switch (n.type) {
    case 'Literal': return true;
    case 'TemplateLiteral': return n.expressions.every(e => strictConst(e, ctx));
    case 'Identifier': return ['undefined', 'Infinity', 'NaN'].includes(n.name) && ctx.isGlobal(n);
    case 'UnaryExpression':
      if (n.operator === 'void') return n.argument.type === 'Literal' && n.argument.value === 0;
      return ['!', '-', '+', '~', 'typeof'].includes(n.operator) && strictConst(n.argument, ctx);
    case 'BinaryExpression': case 'LogicalExpression': return strictConst(n.left, ctx) && strictConst(n.right, ctx);
    case 'ConditionalExpression': return strictConst(n.test, ctx) && strictConst(n.consequent, ctx) && strictConst(n.alternate, ctx);
  }
  return false;
}

// Refined rule (COMPARE_STRICT=2): like strictConst, but a part that short-circuiting
// skips may be any expression, since it is never evaluated.
function strictEval(n, ctx) {
  if (!n) return false;
  switch (n.type) {
    case 'Literal': return true;
    case 'TemplateLiteral': return n.expressions.every(e => strictEval(e, ctx));
    case 'Identifier': return ['undefined', 'Infinity', 'NaN'].includes(n.name) && ctx.isGlobal(n);
    case 'UnaryExpression':
      if (n.operator === 'void') return n.argument.type === 'Literal' && n.argument.value === 0;
      return ['!', '-', '+', '~', 'typeof'].includes(n.operator) && strictEval(n.argument, ctx);
    case 'BinaryExpression': return strictEval(n.left, ctx) && strictEval(n.right, ctx);
    case 'LogicalExpression': {
      if (!strictEval(n.left, ctx)) return false;
      const skips = n.operator === '??' ? nullish(n.left) === false : n.operator === '&&' ? truthy(n.left) === false : truthy(n.left) === true;
      return skips || strictEval(n.right, ctx);
    }
    case 'ConditionalExpression': {
      if (!strictEval(n.test, ctx)) return false;
      const t = truthy(n.test);
      return t === true ? strictEval(n.consequent, ctx) : t === false ? strictEval(n.alternate, ctx) : strictEval(n.consequent, ctx) && strictEval(n.alternate, ctx);
    }
  }
  return false;
}
// The constant-part check of the active strict mode.
const constCheck = (n, ctx) => (ctx && ctx.mode === 2 ? strictEval(n, ctx) : strictConst(n, ctx));

// A short description of an expression's syntactic form, for grouping fold sites.
function formOf(n, ctx, depth = 0) {
  if (!n) return '';
  if (depth > 6) return '...';
  const f = x => formOf(x, ctx, depth + 1);
  switch (n.type) {
    case 'Literal': return n.regex ? 'regex' : n.value === null ? 'null' : typeof n.value === 'string' ? 'str' : typeof n.value === 'number' ? String(n.value) : typeof n.value;
    case 'Identifier': return ['undefined', 'Infinity', 'NaN'].includes(n.name) ? n.name + (ctx.isGlobal(n) ? '' : '(LOCAL)') : 'id';
    case 'UnaryExpression': return n.operator + (/^[a-z]/.test(n.operator) ? ' ' : '') + f(n.argument);
    case 'BinaryExpression': case 'LogicalExpression': return '(' + f(n.left) + n.operator + f(n.right) + ')';
    case 'ConditionalExpression': return '(' + f(n.test) + '?' + f(n.consequent) + ':' + f(n.alternate) + ')';
    case 'TemplateLiteral': return n.expressions.length ? 'template(' + n.expressions.map(f).join(',') + ')' : 'template';
    case 'CallExpression': return 'call';
    case 'NewExpression': return 'new';
    case 'MemberExpression': return 'member';
    case 'ChainExpression': return 'chain';
    case 'ObjectExpression': return n.properties.length ? 'object' : '{}';
    case 'ArrayExpression': return n.elements.length ? 'array' : '[]';
    case 'ArrowFunctionExpression': case 'FunctionExpression': return 'function';
    case 'ClassExpression': return 'class';
    case 'AssignmentExpression': return 'assign';
    case 'SequenceExpression': return 'sequence';
  }
  return n.type;
}

// Node types inside an expression that can have an effect or read a binding.
function effectNotes(n, ctx) {
  const notes = new Set();
  walk(n, x => {
    switch (x.type) {
      case 'CallExpression': notes.add('call'); break;
      case 'NewExpression': notes.add('new'); break;
      case 'AssignmentExpression': notes.add('assignment'); break;
      case 'UpdateExpression': notes.add('update'); break;
      case 'UnaryExpression': if (x.operator === 'delete') notes.add('delete'); break;
      case 'MemberExpression': notes.add('property read'); break;
      case 'AwaitExpression': notes.add('await'); break;
      case 'YieldExpression': notes.add('yield'); break;
      case 'TaggedTemplateExpression': notes.add('tagged template'); break;
      case 'ClassExpression': notes.add('class'); break;
      case 'ImportExpression': notes.add('import()'); break;
      case 'Identifier': if (ctx.isRef(x)) notes.add(ctx.isGlobal(x) ? 'global read ' + x.name : 'binding read ' + x.name + (ctx.initialized(x).ok ? '' : ' (MAY BE UNINITIALIZED)')); break;
    }
  });
  return [...notes];
}

// Does the subtree hold an await (or for await) that belongs to the module's top level?
function holdsTopLevelAwait(n, inFunction) {
  if (inFunction) return false;
  let found = false;
  const visit = x => {
    if (!x || typeof x.type !== 'string' || found) return;
    if (FUNCTION_TYPES_EARLY.has(x.type)) return;
    if (x.type === 'AwaitExpression' || (x.type === 'ForOfStatement' && x.await)) { found = true; return; }
    for (const k of evk.KEYS[x.type] || []) { const v = x[k]; if (Array.isArray(v)) v.forEach(visit); else visit(v); }
  };
  visit(n);
  return found;
}
const FUNCTION_TYPES_EARLY = new Set(['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression']);

// Effect-free by the full list: literals, templates without substitutions,
// function and arrow expressions, reads of bindings that are certainly
// initialized, ! void typeof on effect-free operands, - + ~ on number literals,
// === and !== on effect-free operands, logical and conditional operators on
// effect-free operands, array literals without spread and object literals with
// plain keys, all of effect-free parts. Returns the reasons it is not.
function effectFree(n, ctx) {
  const why = [];
  const visit = x => {
    if (!x) return;
    switch (x.type) {
      case 'Literal': return;
      case 'Identifier': {
        const v = ctx.initialized(x);
        if (!v.ok) why.push(x.name + ': ' + v.why);
        return;
      }
      case 'TemplateLiteral': if (x.expressions.length && !x.expressions.every(e => strictConst(e, ctx))) why.push('template substitution converts a value to a string'); x.expressions.forEach(visit); return;
      case 'ArrowFunctionExpression': case 'FunctionExpression': return;
      case 'UnaryExpression':
        if (x.operator === 'typeof' && x.argument.type === 'Identifier' && ctx.isGlobal(x.argument)) return;  // typeof of an unbound name does not throw
        if (['!', 'void', 'typeof'].includes(x.operator)) { visit(x.argument); return; }
        if (['-', '+', '~'].includes(x.operator) && x.argument.type === 'Literal' && typeof x.argument.value === 'number') return;
        why.push('operator ' + x.operator); visit(x.argument); return;
      case 'BinaryExpression': if (!['===', '!=='].includes(x.operator)) why.push('operator ' + x.operator); visit(x.left); visit(x.right); return;
      case 'LogicalExpression': visit(x.left); visit(x.right); return;
      case 'ConditionalExpression': visit(x.test); visit(x.consequent); visit(x.alternate); return;
      case 'ArrayExpression': x.elements.forEach(e => { if (e && e.type === 'SpreadElement') { why.push('spread'); visit(e.argument); } else visit(e); }); return;
      case 'ObjectExpression': x.properties.forEach(pp => { if (pp.type !== 'Property' || pp.computed) why.push('spread or computed key'); if (pp.type === 'Property') visit(pp.value); else visit(pp.argument); }); return;
      default: why.push(effectNotes(x, ctx).filter(t => !/^(binding|global) read/.test(t)).join(', ') || ('node ' + x.type));
    }
  };
  visit(n);
  return {ok: why.length === 0, why};
}

const STATEMENT_LISTS = new Set(['Program', 'BlockStatement', 'StaticBlock', 'SwitchCase']);
function inStatementList(node, parent) {
  if (!parent || !STATEMENT_LISTS.has(parent.type)) return false;
  const list = parent.type === 'SwitchCase' ? parent.consequent : parent.body;
  return Array.isArray(list) && list.includes(node);
}

// Structural comparison of two ASTs, ignoring positions.
const SKIP_KEYS = new Set(['start', 'end', 'range', 'loc', 'raw']);
function sameTree(x, y) {
  if (x === y) return true;
  if (typeof x !== typeof y) return false;
  if (typeof x === 'bigint') return x === y;
  if (x === null || y === null || typeof x !== 'object') return x === y || (Number.isNaN(x) && Number.isNaN(y));
  if (x instanceof RegExp || y instanceof RegExp) return String(x) === String(y);
  if (Array.isArray(x) !== Array.isArray(y)) return false;
  if (Array.isArray(x)) { if (x.length !== y.length) return false; for (let i = 0; i < x.length; i++) if (!sameTree(x[i], y[i])) return false; return true; }
  const kx = Object.keys(x).filter(k => !SKIP_KEYS.has(k)), ky = Object.keys(y).filter(k => !SKIP_KEYS.has(k));
  if (kx.length !== ky.length) return false;
  for (const k of kx) if (!sameTree(x[k], y[k])) return false;
  return true;
}
function parseQuiet(text) {
  try { return acorn.parse(text, {ecmaVersion: 'latest', sourceType: 'module', allowHashBang: true, allowAwaitOutsideFunction: true}); } catch (e) { return null; }
}

export function parseAll(text) {
  const tokens = [];
  const comments = [];
  const ast = acorn.parse(text, {
    ecmaVersion: 'latest', sourceType: 'module', allowHashBang: true, allowAwaitOutsideFunction: true,
    ranges: true, onToken: tokens,
    onComment: (block, value, start, end) => comments.push({block, value, start, end}),
  });
  return {ast, tokens, comments, text};
}

export function tokenKey(tok, text) {
  const t = tok.type;
  if (t === tt.name) return 'id:' + tok.value;
  if (t === tt.privateId) return '#' + tok.value;
  if (t === tt.string) return 's:' + JSON.stringify(tok.value);
  if (t === tt.num) {
    if (typeof tok.value === 'bigint') return 'bn:' + tok.value.toString();
    if (tok.value === null) return 'bn?:' + text.slice(tok.start, tok.end);
    return 'n:' + String(tok.value);
  }
  if (t === tt.regexp) return 'r:/' + tok.value.pattern + '/' + tok.value.flags;
  if (t === tt.template || t === tt.invalidTemplate) return 't:' + text.slice(tok.start, tok.end);
  if (t.keyword) return 'kw:' + t.keyword;
  if (t === tt.eof) return 'eof';
  return 'p:' + (typeof tok.value === 'string' && tok.value ? tok.value : t.label);
}

function walk(node, visit, parent = null) {
  if (!node || typeof node.type !== 'string') return;
  visit(node, parent);
  for (const k of evk.KEYS[node.type] || []) {
    const v = node[k];
    if (Array.isArray(v)) { for (const c of v) walk(c, visit, node); } else walk(v, visit, node);
  }
}

// ---------------------------------------------------------------------------
// Structural parts: imports and export clauses.

function isExportClause(node) {
  return (node.type === 'ExportNamedDeclaration' && !node.declaration) || node.type === 'ExportAllDeclaration';
}
function specName(n) { return n.type === 'Literal' ? n.value : n.name; }

function describeImport(node, text) {
  return {
    source: node.source.value,
    specs: node.specifiers.map(s => s.type === 'ImportDefaultSpecifier' ? ['default', s.local.name]
      : s.type === 'ImportNamespaceSpecifier' ? ['*', s.local.name] : [specName(s.imported), s.local.name]),
    attributes: (node.attributes || []).map(a => [specName(a.key), a.value.value]),
    text: text.slice(node.start, node.end).slice(0, 300), start: node.start, end: node.end,
  };
}

function describeExportClause(node, text) {
  if (node.type === 'ExportAllDeclaration') {
    return {source: node.source.value, specs: [['*', node.exported ? specName(node.exported) : null]], start: node.start, end: node.end};
  }
  return {source: node.source ? node.source.value : null,
          specs: node.specifiers.map(s => [specName(s.local), specName(s.exported)]), start: node.start, end: node.end};
}

function structural(P) {
  const imports = [], exports = [], excluded = [];
  for (const node of P.ast.body) {
    if (node.type === 'ImportDeclaration') { imports.push(describeImport(node, P.text)); excluded.push([node.start, node.end]); }
    else if (isExportClause(node)) { exports.push(describeExportClause(node, P.text)); excluded.push([node.start, node.end]); }
  }
  const defaults = P.ast.body.filter(n => n.type === 'ExportDefaultDeclaration')
    .map(n => ({type: n.declaration.type, text: P.text.slice(n.start, n.end).slice(0, 200)}));
  return {imports, exports, excluded, defaults};
}

// ---------------------------------------------------------------------------
// Canonical tokens for a few constant expressions (bookkeeping, counted).

function isNum(n, v) { return n && n.type === 'Literal' && typeof n.value === 'number' && n.value === v; }

function collapses(ast) {
  const map = new Map();
  walk(ast, n => {
    if (n.type === 'UnaryExpression' && n.operator === 'void' && isNum(n.argument, 0)) map.set(n.start, {end: n.end, keys: ['id:undefined'], cls: 'void 0'});
    else if (n.type === 'UnaryExpression' && n.operator === '!' && isNum(n.argument, 0)) map.set(n.start, {end: n.end, keys: ['kw:true'], cls: '!0'});
    else if (n.type === 'UnaryExpression' && n.operator === '!' && isNum(n.argument, 1)) map.set(n.start, {end: n.end, keys: ['kw:false'], cls: '!1'});
    else if (n.type === 'BinaryExpression' && n.operator === '/' && isNum(n.left, 1) && isNum(n.right, 0)) map.set(n.start, {end: n.end, keys: ['id:Infinity'], cls: '1/0'});
    else if (n.type === 'BinaryExpression' && n.operator === '/' && n.left.type === 'UnaryExpression' && n.left.operator === '-' && isNum(n.left.argument, 1) && isNum(n.right, 0))
      map.set(n.start, {end: n.end, keys: ['p:-', 'id:Infinity'], cls: '-1/0'});
  });
  return map;
}

// ---------------------------------------------------------------------------
// Token stream without the structural parts, with R3 and the canonical tokens.
//
// Two further bookkeeping steps apply to the side given `moves` (the original):
//   - a "," between the declarators of a top-level `var` statement becomes the
//     canonical pair "; var" (class "top-level var list split");
//   - a plain (not async, not generator) function declaration that is a direct
//     child of a block other than a function body is emitted at the start of
//     that block as "let NAME = function (...) {...};" (class "block-level
//     function declaration printed as let at block start").
// Every place where this bookkeeping was used and the rebuilt text agrees is
// counted as a class; where the rebuilt text does not agree, a hunk remains.

function lowerBound(toks, start) {
  let lo = 0, hi = toks.length;
  while (lo < hi) { const mid = (lo + hi) >> 1; if (toks[mid].start < start) lo = mid + 1; else hi = mid; }
  return lo;
}

function blockMoves(ast) {
  // Map: start of block's "{" -> [FunctionDeclaration nodes]
  const moves = new Map();
  const FN = new Set(['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression']);
  walk(ast, (n, parent) => {
    if (n.type !== 'BlockStatement' || !parent || FN.has(parent.type)) return;
    const fns = n.body.filter(c => c.type === 'FunctionDeclaration' && !c.async && !c.generator);
    if (fns.length) moves.set(n.start, fns);
  });
  return moves;
}

function topVarCommas(ast, toks) {
  const commas = new Set();
  for (const node of ast.body) {
    const decl = node.type === 'VariableDeclaration' ? node : null;
    if (!decl || decl.kind !== 'var' || decl.declarations.length < 2) continue;
    for (let k = 1; k < decl.declarations.length; k++) {
      // The "," token between declarator k-1 and k.
      let i = lowerBound(toks, decl.declarations[k - 1].end);
      while (i < toks.length && toks[i].start < decl.declarations[k].start && toks[i].type !== tt.comma) i++;
      if (i < toks.length && toks[i].type === tt.comma) commas.add(toks[i].start);
    }
  }
  return commas;
}


// Constant folding that the rebuild performs, emulated on the original so the
// diff aligns. Only folds that keep the value in every context are emulated:
// a conditional, &&, || or ?? whose deciding operand is a constant, and the
// dead branch of an if statement whose test is a constant (unless that branch
// declares a var). Each emulated fold is counted; a fold the rebuild did not
// make shows up as an insertion hunk.
function nullish(n) {
  const c = constValue(n);
  return c.known ? (c.value === null || c.value === undefined) : null;
}
function foldPlan(ast, toks, ctx) {
  const drops = [];    // [start, end, cls, info], token-exact positions
  const inserts = new Map();   // position -> {keys, end, info}
  const tokAfter = pos => toks[lowerBound(toks, pos)];
  const findTok = (from, pred) => { for (let i = lowerBound(toks, from); i < toks.length; i++) if (pred(toks[i])) return i; return -1; };
  const text = ctx.text;
  const clip = (a, b) => { const t = text.slice(a, b); return t.length > 240 ? t.slice(0, 120) + ' [...] ' + t.slice(-100) : t; };
  // Site record: what was treated as constant, what was dropped, and the strict verdict.
  const site = (kind, n, constant, evaluatedDropped, unevaluatedDropped, inFn) => {
    const strictWhy = [];
    if (!constCheck(constant, ctx)) strictWhy.push('constant part is not built from literals and operators alone' + (ctx.mode === 2 ? ' where it is evaluated' : ''));
    for (const d of [evaluatedDropped, unevaluatedDropped]) if (d && holdsTopLevelAwait(d, inFn)) strictWhy.push('dropped part holds a top-level await');
    return {kind, start: n.start, end: n.end, inFunction: inFn, form: formOf(constant, ctx), constantText: clip(constant.start, constant.end),
            constantNotes: effectNotes(constant, ctx),
            evaluatedDropped: evaluatedDropped ? {text: clip(evaluatedDropped.start, evaluatedDropped.end), notes: effectNotes(evaluatedDropped, ctx)} : null,
            unevaluatedDropped: unevaluatedDropped ? {type: unevaluatedDropped.type, text: clip(unevaluatedDropped.start, unevaluatedDropped.end)} : null,
            strictOk: strictWhy.length === 0, strictWhy, excerpt: excerpt(text, [n.start, n.end], 60),
            literalOnly: strictConst(constant, ctx), literalWhereEvaluated: strictEval(constant, ctx),
            unevaluatedLiteralOnly: unevaluatedDropped ? strictConst(unevaluatedDropped, ctx) : null};
  };
  const visit = (n, inFn) => {
    if (!n || typeof n.type !== 'string') return;
    if (n.type === 'ConditionalExpression') {
      const t = truthy(n.test);
      const q = t === null ? -1 : findTok(n.test.end, x => x.type === tt.question);
      const c = t === null ? -1 : findTok(n.consequent.end, x => x.type === tt.colon);
      if (t !== null && q >= 0 && c >= 0) {
        const info = t === true ? site('conditional with constant-true test', n, n.test, n.test, n.alternate, inFn)
                                : site('conditional with constant-false test', n, n.test, n.test, n.consequent, inFn);
        if (!ctx.strict || info.strictOk) {
          if (t === true) { drops.push([n.start, toks[q + 1].start, 'fold: conditional with constant-true test keeps the consequent', info]); drops.push([toks[c].start, n.end, null, null]); }
          else drops.push([n.start, toks[c + 1].start, 'fold: conditional with constant-false test keeps the alternate', info]);
        } else ctx.notFolded.push(info);
      }
    } else if (n.type === 'LogicalExpression') {
      const op = findTok(n.left.end, x => x.value === n.operator && (x.type === tt.logicalAND || x.type === tt.logicalOR || x.type === tt.coalesce));
      let keepLeft = null, label = null;
      if (op >= 0 && n.operator === '??') {
        const z = nullish(n.left);
        if (z !== null) { keepLeft = z === false; label = 'fold: ?? with constant ' + (z ? 'nullish' : 'non-nullish') + ' left'; }
      } else if (op >= 0) {
        const l = truthy(n.left);
        if (l !== null) {
          keepLeft = (n.operator === '&&') ? l === false : l === true;
          label = 'fold: ' + n.operator + ' with constant-' + (l ? 'true' : 'false') + ' left keeps the ' + (keepLeft ? 'left' : 'right');
        }
      }
      if (label) {
        const info = keepLeft ? site(label.slice(6), n, n.left, null, n.right, inFn) : site(label.slice(6), n, n.left, n.left, null, inFn);
        if (!ctx.strict || info.strictOk) {
          if (keepLeft) drops.push([toks[op].start, n.end, label, info]);
          else drops.push([n.start, toks[op + 1].start, label, info]);
        } else ctx.notFolded.push(info);
      }
    } else if (n.type === 'IfStatement') {
      const t = truthy(n.test);
      const dead = t === false ? n.consequent : t === true ? n.alternate : null;
      let hasSwitch = false;
      if (dead) walk(dead, x => { if (x.type === 'SwitchStatement') hasSwitch = true; });
      if (dead && !hasSwitch && !deadVarCheck(dead) && !(dead.type === 'BlockStatement' && dead.body.length === 0) && dead.type !== 'EmptyStatement') {
        const info = site('dead branch of if emptied (' + (t ? 'else branch' : 'consequent') + ')', n, n.test, null, dead, inFn);
        info.branchNotes = effectNotes(dead, ctx).filter(x => !/^(binding|global) read/.test(x));
        info.branchIsBlock = dead.type === 'BlockStatement';
        if (!ctx.strict || info.strictOk) inserts.set(dead.start, {keys: dead.type === 'BlockStatement' ? ['p:{', 'p:}'] : ['p:;'], end: dead.end, info});
        else ctx.notFolded.push(info);
      }
    }
    const fnHere = inFn || FUNCTION_TYPES_EARLY.has(n.type);
    for (const k of evk.KEYS[n.type] || []) {
      const v = n[k];
      if (Array.isArray(v)) { for (const c of v) visit(c, fnHere); } else visit(v, fnHere);
    }
  };
  visit(ast, false);
  return {drops, inserts};
}

function stream(P, excluded, collapse, bookkeeping = false, ctx = null) {
  const toks = P.tokens;
  const moves = bookkeeping ? blockMoves(P.ast) : new Map();
  // prevent review: COMPARE_NO_VARSPLIT=1 turns off the emulation of the top-level var split.
  const commas = bookkeeping && !process.env.COMPARE_NO_VARSPLIT ? topVarCommas(P.ast, toks) : new Set();
  const plan = bookkeeping ? foldPlan(P.ast, toks, ctx) : {drops: [], inserts: new Map()};
  const foldSites = [];
  // Drops: sorted by start; a token is dropped when it lies inside any drop range.
  const drops = plan.drops.slice().sort((x, y) => x[0] - y[0]);
  const dropStarts = new Map();
  for (const d of drops) if (!dropStarts.has(d[0]) || dropStarts.get(d[0])[1] < d[1]) dropStarts.set(d[0], d);
  const items = [];   // [key, [s, e], cls, tokStart, isSemi, isBraceR]
  const foldCounts = {};
  const applied = [];
  const appliedKinds = [];
  const isExcluded = tok => {
    let lo = 0, hi = excluded.length;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (excluded[mid][1] <= tok.start) lo = mid + 1; else hi = mid; }
    return lo < excluded.length && tok.start >= excluded[lo][0] && tok.end <= excluded[lo][1];
  };
  const push = (key, pos, cls, tokStart, tok) => items.push([key, pos, cls, tokStart, tok ? tok.type === tt.semi : key === 'p:;', tok ? tok.type === tt.braceR : key === 'p:}']);
  const emit = (lo, hi, skip) => {
    for (let i = lo; i < hi; i++) {
      const tok = toks[i];
      if (tok.type === tt.eof) continue;
      if (skip && skip.has(tok.start)) { const end = skip.get(tok.start); while (i + 1 < hi && toks[i + 1].start < end) i++; continue; }
      const ins = plan.inserts.get(tok.start);
      if (ins) {
        foldCounts['fold: dead branch of if with constant test emptied'] = (foldCounts['fold: dead branch of if with constant test emptied'] || 0) + 1;
        applied.push([tok.start, ins.end]);
        if (ins.info) { ins.info.itemIndex = items.length; foldSites.push(ins.info); }
        appliedKinds.push({kind: 'insert', start: tok.start, end: ins.end, block: ins.keys.length === 2});
        ins.keys.forEach(k => push(k, [tok.start, ins.end], null, -1, null));
        while (i + 1 < hi && toks[i + 1].start < ins.end) i++;
        continue;
      }
      const dr = dropStarts.get(tok.start);
      if (dr) {
        if (dr[2]) foldCounts[dr[2]] = (foldCounts[dr[2]] || 0) + 1;
        applied.push([dr[0], dr[1]]);
        if (dr[3]) { dr[3].itemIndex = items.length; foldSites.push(dr[3]); }
        appliedKinds.push({kind: 'drop', start: dr[0], end: dr[1]});
        // Skip every token inside the drop range, then continue.
        let j = i;
        while (j + 1 < hi && toks[j + 1].start < dr[1]) j++;
        i = j;
        continue;
      }
      if (isExcluded(tok)) continue;
      const c = collapse.get(tok.start);
      if (c) {
        c.keys.forEach((k, idx) => push(k, [tok.start, c.end], idx === 0 ? c.cls : null, -1, null));
        while (i + 1 < hi && toks[i + 1].end <= c.end) i++;
        continue;
      }
      if (commas.has(tok.start)) {
        push('p:;', [tok.start, tok.end], 'top-level var list split', -1, null);
        push('kw:var', [tok.start, tok.end], null, -1, null);
        continue;
      }
      push(tokenKey(tok, P.text), [tok.start, tok.end], null, tok.type === tt.name ? tok.start : -1, tok);
      const fns = tok.type === tt.braceL ? moves.get(tok.start) : null;
      if (fns) {
        const innerSkip = new Map(skip || []);
        for (const fn of fns) {
          const f0 = lowerBound(toks, fn.start), idI = lowerBound(toks, fn.id.start), f1 = lowerBound(toks, fn.end);
          push('id:let', [fn.start, fn.start + 8], 'block-level function declaration printed as let', -1, null);
          push(tokenKey(toks[idI], P.text), [toks[idI].start, toks[idI].end], null, toks[idI].start, toks[idI]);
          push('p:=', [fn.start, fn.end], null, -1, null);
          emit(f0, idI, null);
          emit(idI + 1, f1, null);
          push('p:;', [fn.end, fn.end], null, -1, null);
          innerSkip.set(fn.start, fn.end);
        }
        // Continue the enclosing range with the moved declarations skipped.
        skip = innerSkip;
      }
    }
  };
  emit(0, toks.length, null);
  // R3: drop ";" directly before "}" or at the end.
  const keys = [], pos = [], cls = [], tokStart = [];
  const keyIndexOfItem = new Int32Array(items.length + 1);
  for (let k = 0; k < items.length; k++) {
    keyIndexOfItem[k] = keys.length;
    const it = items[k];
    if (it[4] && (k + 1 === items.length || items[k + 1][5])) continue;
    keys.push(it[0]); pos.push(it[1]); cls.push(it[2]); tokStart.push(it[3]);
  }
  keyIndexOfItem[items.length] = keys.length;
  for (const site of foldSites) site.keyIndex = keyIndexOfItem[site.itemIndex];
  return {keys, pos, cls, tokStart, foldCounts, applied, appliedKinds, foldSites};
}

// ---------------------------------------------------------------------------
// Diff: patience anchors (tokens unique in both ranges, longest increasing
// subsequence), Myers O(ND) between anchors.

function myers(a, aLo, aHi, b, bLo, bHi, maxD) {
  const n = aHi - aLo, m = bHi - bLo;
  const max = Math.min(n + m, maxD);
  const off = max + 1;
  const v = new Int32Array(2 * max + 3);
  const trace = [];
  for (let d = 0; d <= max; d++) {
    trace.push(v.slice(off - d - 1, off + d + 2));
    for (let k = -d; k <= d; k += 2) {
      let x;
      if (k === -d || (k !== d && v[off + k - 1] < v[off + k + 1])) x = v[off + k + 1];
      else x = v[off + k - 1] + 1;
      let y = x - k;
      while (x < n && y < m && a[aLo + x] === b[bLo + y]) { x++; y++; }
      v[off + k] = x;
      if (x >= n && y >= m) return backtrack(trace, d, n, m, off);
    }
  }
  return null;
}

function backtrack(trace, dEnd, n, m, off) {
  const ops = [];
  let x = n, y = m;
  for (let d = dEnd; d > 0; d--) {
    const vv = trace[d];
    const base = off - d - 1;
    const get = k => vv[off + k - base];
    const k = x - y;
    const prevK = (k === -d || (k !== d && get(k - 1) < get(k + 1))) ? k + 1 : k - 1;
    const prevX = get(prevK);
    const prevY = prevX - prevK;
    while (x > prevX && y > prevY) { x--; y--; ops.push(['eq', x, y]); }
    if (x === prevX) { y--; ops.push(['ins', x, y]); } else { x--; ops.push(['del', x, y]); }
  }
  while (x > 0 && y > 0) { x--; y--; ops.push(['eq', x, y]); }
  ops.reverse();
  return ops;
}

function emit(ops, aLo, bLo, hunks) {
  let cur = null;
  for (const [op, x, y] of ops) {
    if (op === 'eq') { if (cur) { hunks.push(cur); cur = null; } continue; }
    if (!cur) cur = [aLo + x, aLo + x, bLo + y, bLo + y];
    if (op === 'del') cur[1] = aLo + x + 1; else cur[3] = bLo + y + 1;
  }
  if (cur) hunks.push(cur);
}

function diffRange(a, aLo, aHi, b, bLo, bHi, hunks) {
  while (aLo < aHi && bLo < bHi && a[aLo] === b[bLo]) { aLo++; bLo++; }
  while (aLo < aHi && bLo < bHi && a[aHi - 1] === b[bHi - 1]) { aHi--; bHi--; }
  if (aLo === aHi && bLo === bHi) return;
  if (aLo === aHi || bLo === bHi) { hunks.push([aLo, aHi, bLo, bHi]); return; }
  if (aHi - aLo + bHi - bLo < 20000) {
    const ops = myers(a, aLo, aHi, b, bLo, bHi, 4000);
    if (ops) { emit(ops, aLo, bLo, hunks); return; }
  }
  const ca = new Map(), cb = new Map();
  for (let i = aLo; i < aHi; i++) { const e = ca.get(a[i]); if (e === undefined) ca.set(a[i], i); else if (e >= 0) ca.set(a[i], -1); }
  for (let j = bLo; j < bHi; j++) { const e = cb.get(b[j]); if (e === undefined) cb.set(b[j], j); else if (e >= 0) cb.set(b[j], -1); }
  const pairs = [];
  for (let i = aLo; i < aHi; i++) {
    if (ca.get(a[i]) !== i) continue;
    const jb = cb.get(a[i]);
    if (jb !== undefined && jb >= 0) pairs.push([i, jb]);
  }
  if (pairs.length === 0) {
    const ops = myers(a, aLo, aHi, b, bLo, bHi, 4000);
    if (ops) { emit(ops, aLo, bLo, hunks); return; }
    hunks.push([aLo, aHi, bLo, bHi, 'unaligned']);
    return;
  }
  const tails = [], prev = new Int32Array(pairs.length), tailIdx = [];
  for (let p = 0; p < pairs.length; p++) {
    const y = pairs[p][1];
    let lo = 0, hi = tails.length;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (tails[mid] < y) lo = mid + 1; else hi = mid; }
    tails[lo] = y; tailIdx[lo] = p; prev[p] = lo > 0 ? tailIdx[lo - 1] : -1;
  }
  const chain = [];
  for (let p = tailIdx[tails.length - 1]; p >= 0; p = prev[p]) chain.push(pairs[p]);
  chain.reverse();
  let pa = aLo, pb = bLo;
  for (const [i, j] of chain) { diffRange(a, pa, i, b, pb, j, hunks); pa = i + 1; pb = j + 1; }
  diffRange(a, pa, aHi, b, pb, bHi, hunks);
}

export function diffKeys(keysA, keysB) {
  const ids = new Map();
  const conv = keys => Int32Array.from(keys, k => { let v = ids.get(k); if (v === undefined) { v = ids.size; ids.set(k, v); } return v; });
  const a = conv(keysA), b = conv(keysB);
  const hunks = [];
  diffRange(a, 0, a.length, b, 0, b.length, hunks);
  hunks.sort((x, y) => x[0] - y[0] || x[2] - y[2]);
  return {hunks, a, b};
}

// Slide a pure deletion (or insertion) along runs of equal tokens and return
// every equivalent placement, so that classification can pick one that
// starts and ends at statement boundaries.
function placements(h, a, b, hunks, idx) {
  const [i0, i1, j0, j1] = h;
  const out = [[i0, i1, j0, j1]];
  const prevEnd = idx > 0 ? hunks[idx - 1] : null, nextStart = idx + 1 < hunks.length ? hunks[idx + 1] : null;
  if (i1 > i0 && j1 === j0) {
    let s = i0, e = i1, j = j0;
    while (s > 0 && a[s - 1] === a[e - 1] && (!prevEnd || s - 1 >= prevEnd[1])) { s--; e--; j--; out.push([s, e, j, j]); }
    s = i0; e = i1; j = j0;
    while (e < a.length && a[s] === a[e] && (!nextStart || e + 1 <= nextStart[0])) { s++; e++; j++; out.push([s, e, j, j]); }
  } else if (j1 > j0 && i1 === i0) {
    let s = j0, e = j1, i = i0;
    while (s > 0 && b[s - 1] === b[e - 1] && (!prevEnd || s - 1 >= prevEnd[3])) { s--; e--; i--; out.push([i, i, s, e]); }
    s = j0; e = j1; i = i0;
    while (e < b.length && b[s] === b[e] && (!nextStart || e + 1 <= nextStart[2])) { s++; e++; i++; out.push([i, i, s, e]); }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Positions and excerpts.

function spanOf(S, lo, hi, textLen) {
  if (hi > lo) return [S.pos[lo][0], S.pos[hi - 1][1]];
  const at = lo < S.pos.length ? S.pos[lo][0] : textLen;
  return [at, at];
}

function excerpt(text, span, width = 90) {
  const [s, e] = span;
  const mid = text.slice(s, e);
  const shown = mid.length > 300 ? mid.slice(0, 150) + ' [...' + (mid.length - 300) + ' chars...] ' + mid.slice(-150) : mid;
  return text.slice(Math.max(0, s - width), s) + '<<<' + shown + '>>>' + text.slice(e, Math.min(text.length, e + width));
}

const FUNCTION_TYPES = new Set(['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression']);

function topLevelIndex(ast, s) {
  const body = ast.body;
  let lo = 0, hi = body.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (body[mid].end <= s) lo = mid + 1; else if (body[mid].start > s) hi = mid - 1; else return mid;
  }
  return -1;
}

// Innermost function that encloses [s, e), or null at top level.
function enclosingFunction(ast, s, e) {
  const k = topLevelIndex(ast, s);
  if (k < 0 || ast.body[k].end < e) return null;
  let node = ast.body[k], fn = null;
  for (let depth = 0; depth < 2000; depth++) {
    if (FUNCTION_TYPES.has(node.type) && !(node.start === s && node.end === e) && node.body.start <= s) fn = node;
    let next = null;
    for (const key of evk.KEYS[node.type] || []) {
      const v = node[key];
      const kids = Array.isArray(v) ? v : [v];
      for (const c of kids) if (c && typeof c.type === 'string' && c.start <= s && e <= c.end) { next = c; break; }
      if (next) break;
    }
    if (!next) break;
    node = next;
  }
  return fn;
}

// ---------------------------------------------------------------------------
// Removed code.

function declaredNames(node) {
  const names = [];
  const pat = p => {
    if (!p) return;
    if (p.type === 'Identifier') names.push(p.name);
    else if (p.type === 'ObjectPattern') p.properties.forEach(q => pat(q.type === 'RestElement' ? q.argument : q.value));
    else if (p.type === 'ArrayPattern') p.elements.forEach(pat);
    else if (p.type === 'RestElement') pat(p.argument);
    else if (p.type === 'AssignmentPattern') pat(p.left);
  };
  if (node.type === 'FunctionDeclaration' || node.type === 'ClassDeclaration') names.push(node.id && node.id.name);
  else if (node.type === 'VariableDeclarator') pat(node.id);
  else if (node.type === 'VariableDeclaration') node.declarations.forEach(dd => pat(dd.id));
  return names;
}

function exprKind(init) {
  if (!init) return 'no-init';
  let k = init.type;
  if (init.type === 'CallExpression' || init.type === 'NewExpression') k += ':' + init.callee.type + (init.callee.type === 'Identifier' ? '(' + init.callee.name + ')' : '');
  if (init.type === 'Literal') k += ':' + (init.regex ? 'regex' : typeof init.value);
  return k;
}

function partInfo(node, container) {
  let kind = node.type;
  if (node.type === 'VariableDeclarator') kind = container.kind + ' declarator, init ' + exprKind(node.init);
  else if (node.type === 'VariableDeclaration') kind = node.kind + ' statement, init ' + node.declarations.map(dd => exprKind(dd.init)).join(',');
  else if (node.type === 'ClassDeclaration') {
    const statics = node.body.body.filter(m => m.static || m.type === 'StaticBlock');
    kind = 'ClassDeclaration' + (node.superClass ? ' extends ' + node.superClass.type : '') +
      (statics.length ? ' static: ' + statics.map(m => m.type + (m.value ? '(' + m.value.type + ')' : '')).join(',') : '');
  } else if (node.type === 'FunctionDeclaration') kind = (node.async ? 'async ' : '') + (node.generator ? 'generator ' : '') + 'FunctionDeclaration';
  else if (node.type === 'ExpressionStatement') kind = 'ExpressionStatement: ' + node.expression.type;
  return {kind, names: declaredNames(node), start: node.start, end: node.end};
}

// The complete top-level statements and/or declarators that [s, e) covers, or null.
function removedParts(ast, s, e, text) {
  const parts = [];
  const body = ast.body;
  let k = topLevelIndex(ast, s);
  if (k < 0) return null;
  let cur = s;
  const gapOk = (from, to) => /^[\s;,]*$/.test(text.slice(from, to));
  while (k < body.length && body[k].start < e) {
    const node = body[k];
    if (node.start >= s && node.end <= e) {
      if (!gapOk(cur, node.start)) return null;
      parts.push(partInfo(node, node)); cur = node.end; k++; continue;
    }
    if (node.type === 'VariableDeclaration') {
      let any = false;
      for (const dd of node.declarations) {
        if (dd.start >= s && dd.end <= e) {
          if (!/^[\s;,]*(?:(?:var|let|const)\s)?[\s,]*$/.test(text.slice(cur, dd.start))) return null;
          parts.push(partInfo(dd, node)); any = true; cur = dd.end;
        } else if (dd.start < e && dd.end > s) return null;
      }
      if (!any) return null;
      k++; continue;
    }
    return null;
  }
  if (!gapOk(cur, e)) return null;
  return parts.length ? parts : null;
}

// ---------------------------------------------------------------------------
// Sub-classification of deletions inside code, from the original's AST.

function pathTo(ast, s, e) {
  const path = [ast];
  let node = ast;
  for (let depth = 0; depth < 4000; depth++) {
    let next = null;
    if (node.type === 'Program') {
      const k = topLevelIndex(ast, s);
      if (k >= 0 && ast.body[k].end >= e) next = ast.body[k];
    } else {
      for (const key of evk.KEYS[node.type] || []) {
        const v = node[key];
        for (const c of Array.isArray(v) ? v : [v]) if (c && typeof c.type === 'string' && c.start <= s && e <= c.end) { next = c; break; }
        if (next) break;
      }
    }
    if (!next) break;
    path.push(next); node = next;
  }
  return path;
}

// Truthiness of an expression when the parser can know it without running code.
function truthy(n) {
  if (!n) return null;
  switch (n.type) {
    case 'Literal': return n.regex ? true : Boolean(n.value);
    case 'Identifier': return n.name === 'undefined' ? false : null;
    case 'UnaryExpression': {
      if (n.operator === 'void') return false;
      if (n.operator === '!') { const t = truthy(n.argument); return t === null ? null : !t; }
      return null;
    }
    case 'LogicalExpression': {
      const l = truthy(n.left);
      if (n.operator === '&&') return l === false ? false : l === true ? truthy(n.right) : null;
      if (n.operator === '||') return l === true ? true : l === false ? truthy(n.right) : null;
      return null;
    }
    case 'ConditionalExpression': { const t = truthy(n.test); return t === null ? null : truthy(t ? n.consequent : n.alternate); }
    case 'BinaryExpression': {
      // Strict (in)equality of two primitive constants.
      if (!['===', '!==', '==', '!='].includes(n.operator)) return null;
      const l = constValue(n.left), r = constValue(n.right);
      if (!l.known || !r.known) return null;
      const eq = n.operator.length === 3 ? l.value === r.value : l.value == r.value;
      return n.operator[0] === '!' ? !eq : eq;
    }
    case 'ObjectExpression': case 'ArrayExpression': case 'FunctionExpression': case 'ArrowFunctionExpression': case 'ClassExpression': return true;
    case 'TemplateLiteral': return n.expressions.length === 0 ? Boolean(n.quasis[0].value.cooked) : null;
  }
  return null;
}

function constValue(n) {
  if (!n) return {known: false};
  if (n.type === 'Literal' && !n.regex) return {known: true, value: n.value};
  if (n.type === 'TemplateLiteral') {
    let out = '';
    for (let k = 0; k < n.quasis.length; k++) {
      out += n.quasis[k].value.cooked;
      if (k < n.expressions.length) { const c = constValue(n.expressions[k]); if (!c.known) return {known: false}; out += String(c.value); }
    }
    return {known: true, value: out};
  }
  if (n.type === 'UnaryExpression' && n.operator === 'void' && n.argument.type === 'Literal') return {known: true, value: undefined};
  if (n.type === 'Identifier' && n.name === 'undefined') return {known: true, value: undefined};
  if (n.type === 'BinaryExpression') { const t = truthy(n); return t === null ? {known: false} : {known: true, value: t}; }
  if (n.type === 'UnaryExpression' && n.operator === '!') { const t = truthy(n.argument); return t === null ? {known: false} : {known: true, value: !t}; }
  if (n.type === 'ConditionalExpression') { const t = truthy(n.test); return t === null ? {known: false} : constValue(t ? n.consequent : n.alternate); }
  if (n.type === 'LogicalExpression') {
    const l = constValue(n.left);
    if (!l.known) return {known: false};
    if (n.operator === '&&') return l.value ? constValue(n.right) : l;
    if (n.operator === '||') return l.value ? l : constValue(n.right);
    if (n.operator === '??') return l.value === null || l.value === undefined ? constValue(n.right) : l;
  }
  return {known: false};
}

// Can evaluating n have an effect other than reading bindings? Notes say why not pure.
function pure(n) {
  const notes = new Set();
  const visit = x => {
    if (!x) return;
    switch (x.type) {
      case 'Identifier': notes.add('reads a binding'); return;
      case 'Literal': return;
      case 'TemplateLiteral': x.expressions.forEach(visit); if (x.expressions.length) notes.add('template converts values to strings'); return;
      case 'UnaryExpression': if (!['!', 'void', 'typeof'].includes(x.operator)) notes.add('operator ' + x.operator + ' may call valueOf'); visit(x.argument); return;
      case 'BinaryExpression': if (!['===', '!=='].includes(x.operator)) notes.add('operator ' + x.operator + ' may call valueOf/toString'); visit(x.left); visit(x.right); return;
      case 'LogicalExpression': visit(x.left); visit(x.right); return;
      case 'ConditionalExpression': visit(x.test); visit(x.consequent); visit(x.alternate); return;
      case 'ArrayExpression': x.elements.forEach(e => { if (e && e.type === 'SpreadElement') notes.add('spread iterates'); visit(e && e.type === 'SpreadElement' ? e.argument : e); }); return;
      case 'ObjectExpression': x.properties.forEach(pp => { if (pp.type !== 'Property' || pp.computed) notes.add('spread or computed key'); visit(pp.value); }); return;
      case 'ArrowFunctionExpression': case 'FunctionExpression': return;
      case 'MemberExpression': notes.add('property read (a getter can run)'); visit(x.object); if (x.computed) visit(x.property); return;
      default: notes.add('node ' + x.type);
    }
  };
  visit(n);
  const impure = [...notes].filter(t => t !== 'reads a binding');
  return {pure: impure.length === 0, notes: [...notes]};
}

const TEST_PARENTS = new Set(['IfStatement', 'WhileStatement', 'DoWhileStatement', 'ForStatement', 'ConditionalExpression']);
function booleanContext(path, idx) {
  for (let k = idx; k > 0; k--) {
    const node = path[k], parent = path[k - 1];
    if (TEST_PARENTS.has(parent.type) && parent.test === node) return true;
    if (parent.type === 'UnaryExpression' && parent.operator === '!') return true;
    if (parent.type === 'LogicalExpression' && (parent.operator === '&&' || parent.operator === '||')) continue;
    return false;
  }
  return false;
}

function classifyDeletion(ast, text, s, e, applied = [], ctx = null) {
  for (let again = true; again;) { again = false; for (const d of applied) if (d[0] === e) { e = d[1]; again = true; } }
  const path = pathTo(ast, s, e);
  const gap = (a, b) => /^[\s;,?:]*$/.test(text.slice(a, b));
  // Strict verdicts: why the strict rules would not accept the class.
  const sc = (n, what) => constCheck(n, ctx) ? [] : [what + ' is not built from literals and operators alone'];
  const ef = (n, what) => { const v = effectFree(n, ctx); return v.ok ? [] : [what + ' may have an effect: ' + v.why.join('; ')]; };
  const done = (res, why) => { res.strict = {ok: why.length === 0, why}; return res; };
  for (let k = path.length - 1; k >= 1; k--) {
    const n = path[k];
    if (n.start === s && n.end === e) {
      const list = inStatementList(n, path[k - 1]) ? [] : ['the statement is the body of a ' + path[k - 1].type + ', so the next statement takes its place'];
      if (n.type === 'EmptyStatement') return done({kind: 'empty statement removed'}, list);
      if (n.type === 'ExpressionStatement') {
        const p = pure(n.expression);
        return done({kind: 'unused expression statement removed (' + (p.pure ? 'no effect apart from reading bindings' : 'MAY HAVE EFFECTS: ' + p.notes.join('; ')) + ')', expr: n.expression.type},
                    [...list, ...ef(n.expression, 'the statement')]);
      }
    }
  }
  // Exact statement plus its ";" (the ";" is part of ExpressionStatement in acorn, so look for statements in a block).
  for (let k = path.length - 1; k >= 0; k--) {
    const n = path[k];
    if (n.type === 'ConditionalExpression') {
      const t = truthy(n.test);
      if (t === true && s === n.start && e <= n.consequent.start && gap(n.test.end, n.consequent.start))
        return done({kind: 'conditional with constant-true test: test removed, consequent kept'}, sc(n.test, 'the test'));
      const tla = (part) => holdsTopLevelAwait(part, !!enclosingFunction(ast, n.start, n.end)) ? ['the removed part holds a top-level await'] : [];
      if (t === true && s >= n.consequent.end && e === n.end && gap(n.consequent.end, n.alternate.start))
        return done({kind: 'conditional with constant-true test: dead alternate removed'}, [...sc(n.test, 'the test'), ...tla(n.alternate)]);
      if (t === null && s >= n.consequent.end && e === n.end && k > 0 && path[k - 1].type === 'ExpressionStatement' && constValue(n.alternate).known && constValue(n.alternate).value === undefined)
        return done({kind: 'unused conditional a?b:undefined printed as a&&b (alternate removed)'}, sc(n.alternate, 'the alternate'));
      if (t === false && s === n.start && e <= n.alternate.start && e >= n.consequent.end)
        return done({kind: 'conditional with constant-false test: test and dead consequent removed'}, [...sc(n.test, 'the test'), ...tla(n.consequent)]);
      if (t !== null && s >= n.test.start && e <= n.test.end) continue;
    }
    if (n.type === 'LogicalExpression') {
      const l = truthy(n.left), r = truthy(n.right);
      const leftPart = s === n.start && e <= n.right.start && e >= n.left.end;
      const rightPart = s >= n.left.end && s <= n.right.start && e === n.end;
      if (leftPart && n.operator === '&&' && l === true) return done({kind: 'constant-true left operand of && removed'}, sc(n.left, 'the left operand'));
      if (leftPart && n.operator === '||' && l === false) return done({kind: 'constant-false left operand of || removed'}, sc(n.left, 'the left operand'));
      const tlaR = holdsTopLevelAwait(n.right, !!enclosingFunction(ast, n.start, n.end)) ? ['the removed operand holds a top-level await'] : [];
      if (rightPart && n.operator === '&&' && l === false) return done({kind: 'dead right operand of && removed (left is constant false)'}, [...sc(n.left, 'the left operand'), ...tlaR]);
      if (rightPart && n.operator === '||' && l === true) return done({kind: 'dead right operand of || removed (left is constant true)'}, [...sc(n.left, 'the left operand'), ...tlaR]);
      if (rightPart && n.operator === '&&' && r === true) {
        const test = booleanContext(path, k);
        return done({kind: 'constant-true right operand of && removed' + (test ? ' in a test (only truthiness is used)' : ' WHERE THE VALUE IS USED')},
                    [...sc(n.right, 'the right operand'), ...(test ? [] : ['the value is used'])]);
      }
      if (rightPart && n.operator === '||' && r === false) {
        const pr = pure(n.right);
        const test = booleanContext(path, k);
        return done({kind: 'constant-false right operand of || removed' + (test ? ' in a test (only truthiness is used)' : ' WHERE THE VALUE IS USED') + (pr.pure ? '' : '; removed operand MAY HAVE EFFECTS')},
                    [...sc(n.right, 'the right operand'), ...(test ? [] : ['the value is used'])]);
      }
      if (rightPart && k > 0 && path[k - 1].type === 'ExpressionStatement') {
        const pr = pure(n.right);
        return done({kind: 'unused right operand of ' + n.operator + ' removed in an expression statement (' + (pr.pure ? 'no effect' : 'MAY HAVE EFFECTS: ' + pr.notes.join('; ')) + ')'},
                    ef(n.right, 'the right operand'));
      }
    }
    if (n.type === 'IfStatement') {
      const t = truthy(n.test);
      const deadCheck = (dead) => {
        const why = sc(n.test, 'the test');
        if (deadVarCheck(dead)) why.push('the dead branch declares a var');
        if (holdsTopLevelAwait(dead, !!enclosingFunction(ast, n.start, n.end))) why.push('the dead branch holds a top-level await');
        if (!(dead.type === 'BlockStatement' && s > dead.start && e < dead.end)) why.push('the deletion is not inside the braces of a dead block, so the next statement can take its place');
        return why;
      };
      if (t === false && s >= n.consequent.start && e <= n.consequent.end) return done({kind: 'body of if with constant-false test removed', hoisting: deadVarCheck(n.consequent)}, deadCheck(n.consequent));
      if (t === true && n.alternate && s >= n.alternate.start && e <= n.alternate.end) return done({kind: 'else branch of if with constant-true test removed', hoisting: deadVarCheck(n.alternate)}, deadCheck(n.alternate));
    }
  }
  return done({kind: 'unclassified deletion', path: path.slice(-4).map(x => x.type)}, ['unclassified']);
}

// var declarations and function declarations inside dead code would still bind names.
function deadVarCheck(node) {
  const found = [];
  walk(node, x => { if (x.type === 'VariableDeclaration' && x.kind === 'var') found.push('var'); });
  return found.length ? 'dead code contains var declarations' : null;
}

// Template literal whose substitution was folded into its text.
function templateFold(A, B, oSpan, rSpan, ctxA = null, ctxB = null) {
  const pA = pathTo(A.ast, oSpan[0], oSpan[1]).reverse(), pB = pathTo(B.ast, rSpan[0], rSpan[1]).reverse();
  const iA = pA.findIndex(n => n.type === 'TemplateLiteral'), iB = pB.findIndex(n => n.type === 'TemplateLiteral');
  const tA = pA[iA], tB = pB[iB];
  if (!tA || !tB) return null;
  const strictWhy = [];
  const render = (t, ctx, side) => {
    const out = [];
    let cur = '';
    for (let k = 0; k < t.quasis.length; k++) {
      cur += t.quasis[k].value.cooked;
      if (k < t.expressions.length) {
        const c = constValue(t.expressions[k]);
        if (c.known) {
          cur += String(c.value);
          if (ctx && !constCheck(t.expressions[k], ctx)) strictWhy.push(side + ' substitution ' + formOf(t.expressions[k], ctx) + ' is not built from literals and operators alone');
        } else { out.push(cur); cur = ''; out.push(null); }
      }
    }
    out.push(cur);
    return out;
  };
  const ra = render(tA, ctxA, 'original'), rb = render(tB, ctxB, 'rebuilt');
  const taggedA = pA[iA + 1] && pA[iA + 1].type === 'TaggedTemplateExpression' && pA[iA + 1].quasi === tA;
  const taggedB = pB[iB + 1] && pB[iB + 1].type === 'TaggedTemplateExpression' && pB[iB + 1].quasi === tB;
  if (taggedA || taggedB) strictWhy.push('the template is tagged, so the tag sees the strings and the substitutions');
  return {equal: JSON.stringify(ra) === JSON.stringify(rb), tagged: false, strictWhy};
}

// ---------------------------------------------------------------------------
// Bindings.

function bindings(P) {
  const sm = eslintScope.analyze(P.ast, {ecmaVersion: 2022, sourceType: 'module', childVisitorKeys: evk.KEYS, fallback: 'iteration'});
  const map = new Map();   // identifier start -> {vars:Set, global:name}
  const add = (start, v) => { let e = map.get(start); if (!e) map.set(start, e = {vars: [], global: null}); if (!e.vars.includes(v)) e.vars.push(v); };
  const vid = new Map();
  for (const scope of sm.scopes) {
    for (const v of scope.variables) {
      vid.set(v, vid.size);
      for (const id of v.identifiers) add(id.start, v);
    }
  }
  for (const scope of sm.scopes) {
    for (const r of scope.references) {
      if (r.resolved) add(r.identifier.start, r.resolved);
      else { let e = map.get(r.identifier.start); if (!e) map.set(r.identifier.start, e = {vars: [], global: null}); e.global = r.identifier.name; }
    }
  }
  const special = [];
  for (const scope of sm.scopes) for (const v of scope.variables) if (['undefined', 'Infinity', 'NaN'].includes(v.name)) special.push(v.name);
  return {sm, map, vid, directEval: sm.scopes.some(s => s.directCallToEvalScope), special};
}

function isAnon(n) {
  return n && ((n.type === 'FunctionExpression' && !n.id) || n.type === 'ArrowFunctionExpression' || (n.type === 'ClassExpression' && !n.id));
}

// Identifier starts whose text becomes a function's or class's `name`.
function nameSites(ast) {
  const sites = new Map();
  walk(ast, n => {
    if ((n.type === 'FunctionDeclaration' || n.type === 'FunctionExpression' || n.type === 'ClassDeclaration' || n.type === 'ClassExpression') && n.id)
      sites.set(n.id.start, n.type + ' name');
    else if (n.type === 'VariableDeclarator' && n.id.type === 'Identifier' && isAnon(n.init)) sites.set(n.id.start, 'anonymous ' + n.init.type + ' bound by declarator');
    else if (n.type === 'AssignmentExpression' && ['=', '||=', '&&=', '??='].includes(n.operator) && n.left.type === 'Identifier' && isAnon(n.right))
      sites.set(n.left.start, 'anonymous ' + n.right.type + ' assigned');
    else if (n.type === 'AssignmentPattern' && n.left.type === 'Identifier' && isAnon(n.right)) sites.set(n.left.start, 'anonymous ' + n.right.type + ' as default value');
  });
  return sites;
}

// ---------------------------------------------------------------------------

function pushEx(obj, key, value, limit = 3) { (obj[key] ||= []).length < limit && obj[key].push(value); }

const KNOWN_GLOBALS = new Set(['undefined', 'NaN', 'Infinity', 'globalThis', 'Object', 'Array', 'String', 'Number', 'Boolean', 'Symbol',
  'BigInt', 'Math', 'JSON', 'Reflect', 'Proxy', 'Promise', 'Error', 'TypeError', 'RangeError', 'SyntaxError', 'ReferenceError',
  'Map', 'Set', 'WeakMap', 'WeakSet', 'Date', 'RegExp', 'ArrayBuffer', 'Uint8Array', 'DataView', 'console', 'process', 'Buffer', 'Bun']);

// Context for the strict rules: binding lookups for one side.
function makeCtx(P, strict) {
  const B = bindings(P);
  const refs = new Map();
  for (const scope of B.sm.scopes) for (const r of scope.references) refs.set(r.identifier.start, r);
  let parents = null;
  const parentOf = node => {
    if (!parents) { parents = new Map(); walk(P.ast, (n, parent) => parents.set(n, parent)); }
    return parents.get(node);
  };
  const isGlobal = n => { const r = refs.get(n.start); return !!r && r.identifier === n && !r.resolved; };
  const isRef = n => { const r = refs.get(n.start); return !!r && r.identifier === n; };
  // Is the binding that this read resolves to certainly initialized when the read runs?
  const initialized = n => {
    const r = refs.get(n.start);
    if (!r || r.identifier !== n) return {ok: false, why: 'not a resolved reference'};
    if (!r.resolved) return KNOWN_GLOBALS.has(n.name) ? {ok: true} : {ok: false, why: 'unbound global (a ReferenceError if it is not defined)'};
    const v = r.resolved, d = v.defs[0];
    if (!d) return {ok: true};
    if (d.type === 'Variable' && d.parent && d.parent.kind === 'var') return {ok: true};
    if (d.type === 'FunctionName' || d.type === 'CatchClause') return {ok: true};
    if (d.type === 'Parameter') return d.node.body && n.start >= d.node.body.start ? {ok: true} : {ok: false, why: 'read inside a parameter list'};
    if (d.type === 'ImportBinding') return {ok: false, why: 'import binding (uninitialized while an import cycle evaluates)'};
    if ((d.type === 'Variable' && d.parent && d.parent.kind !== 'var') || d.type === 'ClassName') {
      if (!(d.name.end <= n.start)) return {ok: false, why: 'read before the declaration (TDZ)'};
      if (n.start >= d.node.start && n.end <= d.node.end) return {ok: false, why: 'read inside its own declaration (TDZ)'};
      for (let sc = v.scope; sc; sc = sc.upper) { if (sc.type === 'switch') return {ok: false, why: 'declared in a switch (TDZ possible)'}; if (sc === v.scope.variableScope) break; }
      for (let x = parentOf(n); x && x !== v.scope.block; x = parentOf(x)) {
        if (FUNCTION_TYPES_EARLY.has(x.type) || x.type === 'StaticBlock' || x.type === 'PropertyDefinition' || x.type === 'MethodDefinition')
          return {ok: false, why: 'read inside a ' + x.type + ' that may run before the declaration (TDZ possible)'};
      }
      return {ok: true};
    }
    return {ok: false, why: 'binding kind ' + d.type};
  };
  return {strict, mode: Number(process.env.COMPARE_STRICT || 0), text: P.text, bindings: B, isGlobal, isRef, initialized, parentOf, notFolded: []};
}

// Text of one side with each canonical token replaced by a placeholder primary
// expression and, on the original, each emulated fold applied, so that a re-parse
// sees what the token comparison saw. Returns the text and a map from an original
// position (outside the replaced ranges) to its position in the new text.
function canonicalText(P, collapse, applied) {
  const reps = [];
  for (const [start, c] of collapse) reps.push([start, c.end, c.keys.length === 2 ? ' -$u ' : ' $u ']);
  for (const ap of applied || []) {
    if (ap.kind === 'drop') reps.push([ap.start, ap.end, ' ']);
    else reps.push([ap.start, ap.end, ap.block ? ' {} ' : ' ; ']);
  }
  reps.sort((x, y) => x[0] - y[0] || y[1] - x[1]);
  const kept = [];
  let lastEnd = -1;
  for (const r of reps) { if (r[0] >= lastEnd) { kept.push(r); lastEnd = r[1]; } }   // outermost replacement wins
  let out = '', cur = 0;
  const marks = [];   // [original position where an unreplaced stretch starts, its new position]
  for (const [st, en, ph] of kept) {
    marks.push([cur, out.length]);
    out += P.text.slice(cur, st) + ph;
    cur = en;
  }
  marks.push([cur, out.length]);
  out += P.text.slice(cur);
  const map = pos => {
    let lo = 0, hi = marks.length - 1;
    while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (marks[mid][0] <= pos) lo = mid; else hi = mid - 1; }
    return marks[lo][1] + (pos - marks[lo][0]);
  };
  return {text: out, map};
}

// Are the removed (or added) parentheses redundant? Blank them in the side that has them
// (after canonical tokens and, on the original, the emulated folds) and compare the parse trees.
function parenRedundant(P, canon, positions) {
  const base = parseQuiet(canon.text);
  if (!base) return {okPositions: new Set(), why: 'the canonical text does not parse'};
  const parenToks = P.tokens.filter(t => t.type === tt.parenL || t.type === tt.parenR);
  const partner = new Map(), stack = [];
  for (const t of parenToks) { if (t.type === tt.parenL) stack.push(t); else { const o = stack.pop(); if (o) { partner.set(o.start, t.start); partner.set(t.start, o.start); } } }
  const blank = list => { const c = canon.text.split(''); for (const p of list) c[canon.map(p)] = ' '; return c.join(''); };
  const all = parseQuiet(blank(positions));
  if (all && sameTree(base, all)) return {okPositions: new Set(positions), why: null};
  const ok = new Set();
  const set = new Set(positions);
  for (const p of positions) {
    const q = partner.get(p);
    if (q === undefined || !set.has(q) || ok.has(p)) continue;
    const t = parseQuiet(blank([p, q]));
    if (t && sameTree(base, t)) { ok.add(p); ok.add(q); }
  }
  return {okPositions: ok, why: 'removing them changes the parse tree'};
}

// Rule R1 drops line breaks. The token comparison then stands for a comparison of
// parse trees only if neither side's parse depends on a line break: join every
// inter-token gap that holds a line terminator into one space and parse again.
export function lineBreakCheck(P) {
  const t = P.tokens, text = P.text;
  let out = t.length ? text.slice(0, t[0].start) : text;
  for (let k = 0; k < t.length; k++) {
    out += text.slice(t[k].start, t[k].end);
    if (k + 1 < t.length) { const gap = text.slice(t[k].end, t[k + 1].start); out += /[\n\r\u2028\u2029]/.test(gap) ? ' ' : gap; }
  }
  const joined = parseQuiet(out);
  if (!joined) return {ok: false, why: 'the text with its line breaks joined does not parse'};
  try { return sameTree(P.ast, joined) ? {ok: true} : {ok: false, why: 'joining the line breaks changes the parse tree'}; }
  catch (e) { return {ok: false, why: 'not determinable: ' + String(e).slice(0, 80)}; }
}

const NODE_BUILTINS = new Set(require('node:module').builtinModules.flatMap(m => [m, 'node:' + m]));
function moduleRequests(ast) {
  const out = [];
  for (const n of ast.body) {
    const src = (n.type === 'ImportDeclaration' || n.type === 'ExportAllDeclaration' || (n.type === 'ExportNamedDeclaration' && n.source)) ? n.source.value : null;
    if (src !== null && !out.includes(src)) out.push(src);
  }
  return out;
}

export function analyze(name, ot, rt, {wantBindings = true} = {}) {
  const STRICT = process.env.COMPARE_STRICT === '1' || process.env.COMPARE_STRICT === '2';
  const MODE = Number(process.env.COMPARE_STRICT || 0);
  const A = parseAll(ot), B = parseAll(rt);
  const XA = structural(A), XB = structural(B);
  const ctxA = makeCtx(A, STRICT), ctxB = makeCtx(B, STRICT);
  const collA = collapses(A.ast), collB = collapses(B.ast);
  const SA = stream(A, XA.excluded, collA, !process.env.COMPARE_NO_BOOKKEEPING, ctxA), SB = stream(B, XB.excluded, collB, false, ctxB);
  // COMPARE_ABSTRACT_IDS: identifiers align as one token kind in the diff; the binding pass
  // still compares their text (used for the identifier-minified rebuild).
  const absKey = k => (k.startsWith('id:') ? 'id' : k);
  const {hunks, a, b} = process.env.COMPARE_ABSTRACT_IDS ? diffKeys(SA.keys.map(absKey), SB.keys.map(absKey)) : diffKeys(SA.keys, SB.keys);
  const BA = wantBindings ? ctxA.bindings : null, BB = wantBindings ? ctxB.bindings : null;
  const shorthand = new Set();
  walk(A.ast, n => { if (n.type === 'Property' && n.shorthand) shorthand.add(n.key.start); });

  // Alignment pairs (stream indices).
  const pairs = [];
  let ia = 0, jb = 0;
  const hunkClass = new Array(hunks.length).fill(null);
  const extraPairs = [];
  for (let x = 0; x < hunks.length; x++) {
    const [i0, i1, j0, j1] = hunks[x];
    while (ia < i0) pairs.push([ia++, jb++]);
    const del = SA.keys.slice(i0, i1), ins = SB.keys.slice(j0, j1);
    if (del.length === ins.length && del.length > 0 && del.every(k => k.startsWith('id:')) && ins.every(k => k.startsWith('id:'))) {
      for (let q = 0; q < del.length; q++) pairs.push([i0 + q, j0 + q, 'renamed']);
      hunkClass[x] = 'identifier-text';
    } else if (del.length === 0 && ins.length === 2 && ins[0] === 'p::' && ins[1].startsWith('id:') && i0 > 0 && SA.tokStart[i0 - 1] >= 0 && shorthand.has(SA.tokStart[i0 - 1])) {
      extraPairs.push([i0 - 1, j0 + 1]);
      hunkClass[x] = 'shorthand-property-expanded';
    }
    ia = i1; jb = j1;
  }
  while (ia < SA.keys.length) pairs.push([ia++, jb++]);

  // Instrumentation: the rebuilt text where each fold site's following token aligns.
  {
    const toB = new Map(pairs.map(([i, j]) => [i, j]));
    for (const site of SA.foldSites) {
      let k = site.keyIndex;
      while (k < SA.keys.length && !toB.has(k)) k++;
      const j = toB.get(k);
      site.rCtx = j === undefined ? '(end of the rebuilt module)' : excerpt(rt, [SB.pos[j][0], SB.pos[j][0]], 80);
      site.oNext = k < SA.keys.length ? excerpt(ot, [SA.pos[k][0], SA.pos[k][0]], 80) : '';
    }
  }

  // Canonical-token classes.
  const canon = {};
  const canonEx = {};
  const canonInFn = {};
  const canonSpecial = [];
  const canonSpecialOrig = [];
  for (const [i, j] of pairs) {
    const ci = SA.cls[i], cj = SB.cls[j];
    if (ci === cj) continue;
    const plain = (S, k, text) => S.pos[k] ? text.slice(S.pos[k][0], S.pos[k][1]) + (S.keys[k] === 'p:-' && S.keys[k + 1] === 'id:Infinity' ? 'Infinity' : '') : '';
    const key = (ci || plain(SA, i, ot)) + ' -> ' + (cj || plain(SB, j, rt));
    canon[key] = (canon[key] || 0) + 1;
    if (enclosingFunction(A.ast, SA.pos[i][0], SA.pos[i][1])) canonInFn[key] = (canonInFn[key] || 0) + 1;
    pushEx(canonEx, key, {o: excerpt(ot, SA.pos[i], 60), r: excerpt(rt, SB.pos[j], 60)}, 2);
    if (BB && SB.tokStart[j] >= 0 && (SB.keys[j] === 'id:undefined' || SB.keys[j] === 'id:Infinity')) {
      const info = BB.map.get(SB.tokStart[j]);
      if (!info || !info.global) canonSpecial.push({key, binding: info ? 'local' : 'none', r: excerpt(rt, SB.pos[j], 60)});
    }
    if (BA && SA.tokStart[i] >= 0 && (SA.keys[i] === 'id:undefined' || SA.keys[i] === 'id:Infinity')) {
      const info = BA.map.get(SA.tokStart[i]);
      if (!info || !info.global) canonSpecialOrig.push({key, binding: info ? 'local' : 'none', o: excerpt(ot, SA.pos[i], 60), r: excerpt(rt, SB.pos[j], 60), span: SA.pos[i]});
    }
  }

  // Binding check over aligned identifier pairs.
  const bind = {pairsChecked: 0, renamedOccurrences: 0, conflicts: [], captures: [], nonBindingTextChanges: [], renamedVars: []};
  if (BA && BB) {
    const o2r = new Map(), r2o = new Map();
    const renamedVar = new Map();
    const sitesA = nameSites(A.ast), sitesB = nameSites(B.ast);
    const nameChanges = [];
    for (const [i, j, tag] of [...pairs, ...extraPairs]) {
      const sa = SA.tokStart[i], sb = SB.tokStart[j];
      if (sa < 0 || sb < 0) continue;
      bind.pairsChecked++;
      const oi = BA.map.get(sa), ri = BB.map.get(sb);
      const on = SA.keys[i].slice(3), rn = SB.keys[j].slice(3);
      if (!oi && !ri) { if (on !== rn) bind.nonBindingTextChanges.push({o: excerpt(ot, SA.pos[i], 60), r: excerpt(rt, SB.pos[j], 60)}); continue; }
      if (!oi || !ri) { bind.captures.push({kind: 'binding on one side only', o: excerpt(ot, SA.pos[i], 60), r: excerpt(rt, SB.pos[j], 60)}); continue; }
      if (oi.global !== ri.global) {
        bind.captures.push({kind: 'unresolved name differs', o: excerpt(ot, SA.pos[i], 60), r: excerpt(rt, SB.pos[j], 60)});
        continue;
      }
      if (oi.global !== null && !oi.vars.length && !ri.vars.length) continue;
      const n = Math.min(oi.vars.length, ri.vars.length);
      if (oi.vars.length !== ri.vars.length) bind.conflicts.push({kind: 'different number of bindings', o: excerpt(ot, SA.pos[i], 60), r: excerpt(rt, SB.pos[j], 60)});
      for (let q = 0; q < n; q++) {
        const ov = oi.vars[q], rv = ri.vars[q];
        const prevR = o2r.get(ov), prevO = r2o.get(rv);
        if ((prevR && prevR !== rv) || (prevO && prevO !== ov)) {
          if (bind.conflicts.length < 20) bind.conflicts.push({kind: 'renaming not one-to-one', o: excerpt(ot, SA.pos[i], 60), r: excerpt(rt, SB.pos[j], 60)});
          continue;
        }
        o2r.set(ov, rv); r2o.set(rv, ov);
        if (ov.name !== rv.name) {
          let e = renamedVar.get(ov);
          if (!e) renamedVar.set(ov, e = {from: ov.name, to: rv.name, defs: ov.defs.map(d => d.type), scope: ov.scope.type, occurrences: 0, nameSite: null, example: null});
          e.occurrences++;
          if (!e.example) e.example = {o: excerpt(ot, SA.pos[i], 60), r: excerpt(rt, SB.pos[j], 60)};
        }
      }
      if (on !== rn) {
        bind.renamedOccurrences++;
        const site = sitesA.get(sa) || sitesB.get(sb);
        if (site) {
          const e = renamedVar.get(oi.vars[0]);
          if (e) e.nameSite = site;
          nameChanges.push({site, from: on, to: rn, o: excerpt(ot, SA.pos[i], 70), r: excerpt(rt, SB.pos[j], 70), inFunction: !!enclosingFunction(A.ast, sa, sa + on.length)});
        }
      }
    }
    // Which nested bindings share a name with a module-scope binding, and were they renamed?
    const moduleScopeA = BA.sm.globalScope.childScopes.find(sc => sc.type === 'module');
    const moduleNames = new Set(moduleScopeA ? [...moduleScopeA.set.keys()] : []);
    const unbound = new Set(BA.sm.globalScope.through.map(r => r.identifier.name));
    const shadow = {renamedShadowing: 0, renamedNotShadowing: 0, keptShadowing: 0, keptNotShadowingCount: 0, notRenamedExamples: [], renamedNotShadowingExamples: [],
                    renamedSameAsUnbound: 0, renamedNotUnbound: [], keptSameAsUnbound: 0, keptSameAsUnboundExamples: []};
    for (const sc of BA.sm.scopes) {
      if (sc.type === 'module' || sc.type === 'global') continue;
      for (const v of sc.variables) {
        if (v.name === 'arguments' && !v.defs.length) continue;
        const rv = o2r.get(v);
        if (!rv) continue;
        const renamed = rv.name !== v.name, sh = moduleNames.has(v.name);
        if (renamed && unbound.has(v.name)) shadow.renamedSameAsUnbound++;
        else if (renamed) { if (shadow.renamedNotUnbound.length < 5) shadow.renamedNotUnbound.push(v.name + '->' + rv.name); }
        else if (unbound.has(v.name)) { shadow.keptSameAsUnbound++; if (shadow.keptSameAsUnboundExamples.length < 5) shadow.keptSameAsUnboundExamples.push(v.name); }
        if (renamed && sh) shadow.renamedShadowing++;
        else if (renamed) { shadow.renamedNotShadowing++; if (shadow.renamedNotShadowingExamples.length < 3) shadow.renamedNotShadowingExamples.push(v.name + '->' + rv.name); }
        else if (sh) { shadow.keptShadowing++; if (shadow.notRenamedExamples.length < 3) shadow.notRenamedExamples.push(v.name); }
        else shadow.keptNotShadowingCount++;
      }
    }
    bind.shadow = shadow;
    bind.renamedVars = [...renamedVar.values()];
    bind.nameChanges = nameChanges;
    bind.directEval = {orig: BA.directEval, rebuilt: BB.directEval};
    bind.specialBindings = {orig: BA.special, rebuilt: BB.special};
  }

  // Classify hunks.
  const classes = {};
  const removed = [];
  const deletedSpans = SA.applied.slice();
  const out = [];
  const OK = {ok: true, why: []};
  const no = why => ({ok: false, why: [why]});
  // Strict check of parentheses-only hunks: the removed (added) parentheses must be redundant.
  const parenVerdict = new Map();
  {
    const idx = [], delPos = [], insPos = [];
    for (let x = 0; x < hunks.length; x++) {
      const h = hunks[x];
      const del = SA.keys.slice(h[0], h[1]), ins = SB.keys.slice(h[2], h[3]);
      if (hunkClass[x] || !(del.length + ins.length) || ![...del, ...ins].every(k => k === 'p:(' || k === 'p:)')) continue;
      idx.push(x);
      for (let q = h[0]; q < h[1]; q++) delPos.push(SA.pos[q][0]);
      for (let q = h[2]; q < h[3]; q++) insPos.push(SB.pos[q][0]);
    }
    if (idx.length) {
      const vA = delPos.length ? parenRedundant(A, canonicalText(A, collA, SA.appliedKinds), delPos) : {okPositions: new Set(), why: null};
      const vB = insPos.length ? parenRedundant(B, canonicalText(B, collB, null), insPos) : {okPositions: new Set(), why: null};
      for (const x of idx) {
        const h = hunks[x];
        const why = [];
        for (let q = h[0]; q < h[1]; q++) if (!vA.okPositions.has(SA.pos[q][0])) { why.push('original: ' + (vA.why || 'not checked')); break; }
        for (let q = h[2]; q < h[3]; q++) if (!vB.okPositions.has(SB.pos[q][0])) { why.push('rebuilt: ' + (vB.why || 'not checked')); break; }
        parenVerdict.set(x, {ok: why.length === 0, why});
      }
    }
  }
  for (let x = 0; x < hunks.length; x++) {
    const h = hunks[x];
    const del = SA.keys.slice(h[0], h[1]), ins = SB.keys.slice(h[2], h[3]);
    const d = del.join(' '), i = ins.join(' ');
    let cls = hunkClass[x], parts = null, place = h, sub = null;
    let strict = cls ? OK : no('not classified');
    if (!cls) {
      if (d === 'p:,' && /^p:; kw:(var|let|const)$/.test(i)) {
        const k = topLevelIndex(A.ast, SA.pos[h[0]][0]);
        const node = k >= 0 ? A.ast.body[k] : null;
        const top = node && node.type === 'VariableDeclaration' && node.declarations.some(dd => dd.start > SA.pos[h[0]][0]) && node.start < SA.pos[h[0]][0];
        cls = top ? 'top-level declaration list split (' + ins[1].slice(3) + ')' : 'declaration list split, not top level';
        const kw = ins[1].slice(3);
        if (top) strict = node.kind === kw ? OK : no('the declaration is ' + node.kind + ' and the rebuilt declares ' + kw);
        else {
          const pth = pathTo(A.ast, SA.pos[h[0]][0], SA.pos[h[0]][1]);
          const decl = pth[pth.length - 1];
          strict = decl && decl.type === 'VariableDeclaration' && decl.kind === kw && inStatementList(decl, pth[pth.length - 2]) ? OK
            : no(decl && decl.type === 'VariableDeclaration' ? 'the declaration is ' + decl.kind + ' and the rebuilt declares ' + kw : 'the comma is not between declarators');
        }
      } else if ([...del, ...ins].every(k => k === 'p:(' || k === 'p:)')) {
        strict = parenVerdict.get(x) || no('parentheses not checked');
        // Redundant when every removed or added pair encloses one stream item.
        const single = (S, lo, hi) => {
          for (let q = lo; q < hi; q++) {
            if (S.keys[q] === 'p:(' && S.keys[q + 2] !== 'p:)') return false;
            if (S.keys[q] === 'p:)' && S.keys[q - 2] !== 'p:(') return false;
          }
          return true;
        };
        cls = single(SA, h[0], h[1]) && single(SB, h[2], h[3]) ? 'parentheses around a single token' : 'parentheses only, around more than one token';
      } else if (del.length && !ins.length && del.includes('p:${') && !removedParts(A.ast, SA.pos[h[0]][0], SA.pos[h[1] - 1][1], ot)
                 && !placements(h, a, b, hunks, x).some(p => removedParts(A.ast, SA.pos[p[0]][0], SA.pos[p[1] - 1][1], ot))) {
        const f = templateFold(A, B, spanOf(SA, h[0], h[1], ot.length), spanOf(SB, h[2], h[3], rt.length), ctxA, ctxB);
        cls = f ? (f.equal ? 'template substitution folded into the template text (cooked value equal)' : 'template literal changed (VALUE DIFFERS)') : 'deletion with template tokens';
        strict = f && f.equal && !f.strictWhy.length ? OK : {ok: false, why: f ? (f.equal ? f.strictWhy : ['the value differs']) : ['not a template']};
      } else if (del.length && !ins.length) {
        for (const p of placements(h, a, b, hunks, x)) {
          const sp = [SA.pos[p[0]][0], SA.pos[p[1] - 1][1]];
          parts = removedParts(A.ast, sp[0], sp[1], ot);
          if (parts) { place = p; break; }
        }
        if (parts) {
          cls = 'removed top-level code'; removed.push(...parts);
          // Strict: each removed part must be free of effects when the module evaluates
          // (the reference check below adds the condition that nothing else refers to it).
          const why = [];
          for (const part of parts) {
            const k = topLevelIndex(A.ast, part.start);
            const node = A.ast.body[k];
            let nd = node;
            if (!(node.start === part.start && node.end === part.end) && node.type === 'VariableDeclaration') nd = node.declarations.find(dd => dd.start === part.start && dd.end === part.end);
            const inits = nd.type === 'VariableDeclaration' ? nd.declarations.map(dd => dd.init) : nd.type === 'VariableDeclarator' ? [nd.init] : null;
            if (nd.type === 'FunctionDeclaration') continue;
            if (nd.type === 'ClassDeclaration') {
              const bad = nd.superClass ? 'extends' : nd.body.body.some(m => m.computed) ? 'computed key' : nd.body.body.some(m => m.static || m.type === 'StaticBlock') ? 'static element' : (nd.decorators && nd.decorators.length) ? 'decorator' : null;
              if (bad) why.push('removed class ' + (nd.id && nd.id.name) + ' has an ' + bad + ' that runs when the class is defined');
              continue;
            }
            if (inits) { for (const init of inits) if (init) { const v = effectFree(init, ctxA); if (!v.ok) why.push('removed initializer of ' + part.names.join(',') + ' may have an effect: ' + v.why.join('; ')); } continue; }
            why.push('removed top-level ' + nd.type + ' (' + part.kind + ')');
          }
          strict = {ok: why.length === 0, why};
        }
        else {
          // Try each placement for a classified deletion.
          let best = null;
          for (const p of placements(h, a, b, hunks, x)) {
            const sp = [SA.pos[p[0]][0], SA.pos[p[1] - 1][1]];
            const c = classifyDeletion(A.ast, ot, sp[0], sp[1], SA.applied, ctxA);
            if (!best || (best.c.kind === 'unclassified deletion' && c.kind !== 'unclassified deletion')) best = {c, p};
          }
          place = best.p;
          sub = best.c;
          cls = 'deletion in code: ' + sub.kind;
          strict = sub.strict;
        }
        deletedSpans.push([SA.pos[place[0]][0], SA.pos[place[1] - 1][1]]);
      } else if (ins.length && !del.length) {
        cls = 'insertion';
      } else if (d === 'p:?' && i === 'p:&&') {
        const pth = pathTo(A.ast, SA.pos[h[0]][0], SA.pos[h[0]][1]);
        const cond = pth.reverse().find(nd => nd.type === 'ConditionalExpression');
        const stmt = cond && pth.find(nd => nd.type === 'ExpressionStatement' && nd.expression === cond);
        cls = stmt && constValue(cond.alternate).known && constValue(cond.alternate).value === undefined ? 'unused conditional a?b:undefined printed as a&&b' : 'other';
        if (cls !== 'other') strict = constCheck(cond.alternate, ctxA) ? OK : no('the alternate ' + formOf(cond.alternate, ctxA) + ' is not built from literals and operators alone');
      } else if (del.length === 3 && del[0] === 'p:?' && del[2] === 'p::' && i === 'p:||') {
        const pth = pathTo(A.ast, SA.pos[h[0]][0], SA.pos[h[1] - 1][1]);
        const cond = pth.reverse().find(nd => nd.type === 'ConditionalExpression');
        const stmt = cond && pth.find(nd => nd.type === 'ExpressionStatement' && nd.expression === cond);
        cls = stmt && pure(cond.consequent).pure ? 'unused conditional a?b:c with effect-free b printed as a||c' : 'other';
        if (cls !== 'other') { const v = effectFree(cond.consequent, ctxA); strict = v.ok ? OK : {ok: false, why: ['the consequent may have an effect: ' + v.why.join('; ')]}; }
      } else if (d === 'kw:export kw:default' && /^kw:var id:\S+ p:=$/.test(i)) {
        cls = 'export default printed as var';
        const node = A.ast.body[topLevelIndex(A.ast, SA.pos[h[0]][0])];
        const decl = node && node.type === 'ExportDefaultDeclaration' ? node.declaration : null;
        strict = !decl ? no('not an export default declaration')
          : (decl.type === 'FunctionDeclaration' || decl.type === 'ClassDeclaration') ? no('a ' + decl.type + ' is hoisted and named "default"; the var is neither')
          : isAnon(decl) ? no('an anonymous ' + decl.type + ' is named "default"; assigned to the var it is named after the var') : OK;
      } else if (del.some(k => k.startsWith('t:')) && ins.some(k => k.startsWith('t:'))) {
        const f = templateFold(A, B, spanOf(SA, h[0], h[1], ot.length), spanOf(SB, h[2], h[3], rt.length), ctxA, ctxB);
        cls = f ? (f.equal ? 'template substitution folded into the template text (cooked value equal)' : 'template literal changed (VALUE DIFFERS)') : 'other';
        if (cls !== 'other') {
          const tagged = pathTo(A.ast, SA.pos[h[0]][0], SA.pos[h[1] - 1][1]).some(n => n.type === 'TaggedTemplateExpression');
          if (tagged) cls += ' IN A TAGGED TEMPLATE';
        }
        strict = f && f.equal && !f.strictWhy.length ? OK : {ok: false, why: f ? (f.equal ? f.strictWhy : ['the value differs']) : ['not a template']};
      } else cls = 'other';
    }
    const oSpan = spanOf(SA, place[0], place[1], ot.length), rSpan = spanOf(SB, place[2], place[3], rt.length);
    out.push({cls, span: oSpan, delCount: h[1] - h[0], insCount: h[3] - h[2], flag: h[4] || null,
              del: SA.keys.slice(place[0], Math.min(place[1], place[0] + 40)), ins: SB.keys.slice(place[2], Math.min(place[3], place[2] + 40)),
              inFunction: !!enclosingFunction(A.ast, oSpan[0], oSpan[1]), parts, sub, strict,
              oCtx: excerpt(ot, oSpan), rCtx: excerpt(rt, rSpan)});
  }

  // TDZ check for removed code that would have run: every binding it reads
  // must be a var/param/function, or a let/const/class declared earlier in the
  // same function and not in a switch case.
  if (BA) {
    const fnOf = pos => enclosingFunction(A.ast, pos, pos + 1);
    for (const hk of out) {
      if (!hk.sub && !/^unused conditional/.test(hk.cls)) continue;
      if (hk.sub && !/unused|constant-false right operand|constant-true right operand/.test(hk.sub.kind)) continue;
      const span = hk.span;
      if (!span) continue;
      const verdicts = [];
      walk(pathTo(A.ast, span[0], span[1]).pop(), nd => {
        if (nd.type !== 'Identifier' || nd.start < span[0] || nd.end > span[1]) return;
        const info = BA.map.get(nd.start);
        if (!info || !info.vars.length) { if (info && info.global) verdicts.push(nd.name + ': unbound global read kept? CHECK'); return; }
        const v = info.vars[0], d = v.defs[0];
        if (!d) return;
        const lexical = (d.type === 'Variable' && d.parent && d.parent.kind !== 'var') || d.type === 'ClassName';
        if (!lexical) { verdicts.push(nd.name + ': ' + d.type + ' (no TDZ)'); return; }
        const before = d.name.end <= nd.start;
        const sameFn = fnOf(d.name.start) === fnOf(nd.start);
        let inSwitch = false;
        for (let sc = v.scope; sc; sc = sc.upper) { if (sc.type === 'switch') inSwitch = true; if (sc === v.scope.variableScope) break; }
        verdicts.push(nd.name + ': ' + (before && sameFn && !inSwitch ? 'let/const declared earlier in the same function (initialized)' : 'TDZ POSSIBLE'));
      });
      hk.tdz = verdicts;
    }
  }

  // Reference check for removed declarations.
  let refs = null;
  if (removed.length && BA) {
    const moduleScope = BA.sm.globalScope.childScopes.find(s => s.type === 'module');
    const inRemoved = pos => deletedSpans.some(p => pos >= p[0] && pos < p[1]);
    refs = removed.map(part => ({kind: part.kind, start: part.start, names: part.names.map(nm => {
      const v = moduleScope && moduleScope.set.get(nm);
      if (!v) return {name: nm, found: false};
      const outside = v.references.filter(r => !inRemoved(r.identifier.start));
      return {name: nm, found: true, refs: v.references.length, refsOutsideRemoved: outside.length,
              outsideExamples: outside.slice(0, 2).map(r => excerpt(ot, [r.identifier.start, r.identifier.end], 50))};
    }), text: ot.slice(part.start, part.end).slice(0, 240)}));
  }

  // Strict: removed declarations must not be referenced outside the removed code.
  if (refs) {
    for (const hk of out) {
      if (hk.cls !== 'removed top-level code') continue;
      for (const part of hk.parts) {
        const rr = refs.find(x => x.start === part.start);
        for (const n of (rr ? rr.names : [])) if (!n.found || n.refsOutsideRemoved) {
          hk.strict = {ok: false, why: [...hk.strict.why, 'removed name ' + n.name + (n.found ? ' is referenced outside the removed code' : ' was not found in the module scope')]};
        }
      }
    }
  }
  for (const hk of out) if (hk.cls === 'removed top-level code') for (const part of hk.parts) if (!part.names.length && /^Export/.test(part.kind))
    hk.strict = {ok: false, why: [...hk.strict.why, 'removed ' + part.kind + ' changes the module exports']};

  // Strict mode: rename the classes that the strict rules do not accept, and add a hunk
  // for every canonical-token pair whose identifier side is not the global binding.
  if (STRICT) {
    for (const hk of out) if (hk.strict && !hk.strict.ok && !/^(other|insertion)$/.test(hk.cls)) hk.cls = 'STRICT-REJECT: ' + hk.cls + ' [' + hk.strict.why.join('; ') + ']';
    for (const c of canonSpecialOrig) out.push({cls: 'STRICT-REJECT: canonical token pairs an original identifier that is not the global binding [' + c.key + ']', span: c.span, delCount: 1, insCount: 1, flag: null, del: [], ins: [], inFunction: !!enclosingFunction(A.ast, c.span[0], c.span[1]), parts: null, sub: null, strict: {ok: false, why: ['local ' + c.key]}, oCtx: c.o, rCtx: c.r});
    for (const c of canonSpecial) out.push({cls: 'STRICT-REJECT: canonical token pairs a rebuilt identifier that is not the global binding [' + c.key + ']', span: null, delCount: 1, insCount: 1, flag: null, del: [], ins: [], inFunction: null, parts: null, sub: null, strict: {ok: false, why: ['local ' + c.key]}, oCtx: '', rCtx: c.r});
  }
  // Module-level strict checks: line breaks, module request order, removed imports.
  const moduleChecks = [];
  if (process.env.COMPARE_LINEBREAKS !== '0') {
    const la = lineBreakCheck(A), lb = lineBreakCheck(B);
    if (!la.ok) moduleChecks.push('original: ' + la.why);
    if (!lb.ok) moduleChecks.push('rebuilt: ' + lb.why);
  }
  {
    const ra = moduleRequests(A.ast), rb = moduleRequests(B.ast);
    const added = rb.filter(x => !ra.includes(x)), dropped = ra.filter(x => !rb.includes(x));
    if (added.length) moduleChecks.push('the rebuilt requests modules the original does not: ' + added.join(', '));
    const droppedGraph = dropped.filter(x => !NODE_BUILTINS.has(x));
    if (droppedGraph.length) moduleChecks.push('the original requests modules the rebuilt does not, so they are no longer evaluated from here: ' + droppedGraph.join(', '));
    const graph = x => MODE !== 2 || !NODE_BUILTINS.has(x);
    const ca = ra.filter(x => rb.includes(x) && graph(x)), cb = rb.filter(x => ra.includes(x) && graph(x));
    if (JSON.stringify(ca) !== JSON.stringify(cb)) moduleChecks.push('the module requests (imports and re-exports)' + (MODE === 2 ? ' of graph modules' : '') + ' are in a different order');
  }
  const importRefs0 = {};
  {
    const moduleScope = BA && BA.sm.globalScope.childScopes.find(s => s.type === 'module');
    const inDeleted = pos => deletedSpans.some(p => pos >= p[0] && pos < p[1]);
    const keyOf = (src, sp) => JSON.stringify([src, sp]);
    const rebuiltSpecs = new Set(XB.imports.flatMap(imp => imp.specs.map(sp => keyOf(imp.source, sp))));
    for (const imp of XA.imports) for (const sp of imp.specs) {
      if (rebuiltSpecs.has(keyOf(imp.source, sp))) continue;
      const v = moduleScope && moduleScope.set.get(sp[1]);
      const live = v ? v.references.filter(r => !inDeleted(r.identifier.start)).length : null;
      if (live !== 0) moduleChecks.push('removed import ' + sp.join(' as ') + ' from ' + imp.source + ' is ' + (live === null ? 'not found' : 'referenced ' + live + ' times outside removed code'));
    }
  }
  if (STRICT) for (const why of moduleChecks) out.push({cls: 'STRICT-REJECT: module check [' + why + ']', span: null, delCount: 0, insCount: 0, flag: null, del: [], ins: [], inFunction: null, parts: null, sub: null, strict: {ok: false, why: [why]}, oCtx: '', rCtx: ''});
  for (const hk of out) classes[hk.cls] = (classes[hk.cls] || 0) + 1;

  // Unused-import check: an import local that the original never references.
  let importRefs = null;
  if (BA) {
    const moduleScope = BA.sm.globalScope.childScopes.find(s => s.type === 'module');
    importRefs = {};
    const inDeleted = pos => deletedSpans.some(p => pos >= p[0] && pos < p[1]);
    for (const imp of XA.imports) for (const [, local] of imp.specs) {
      const v = moduleScope && moduleScope.set.get(local);
      importRefs[local] = v ? [v.references.length, v.references.filter(r => !inDeleted(r.identifier.start)).length] : null;
    }
  }

  const commentText = c => (c.block ? '/*' + c.value + '*/' : '//' + c.value);
  const comments = P => P.comments.map(c => ({text: commentText(c).slice(0, 200), inFunction: !!enclosingFunction(P.ast, c.start, c.end)}));
  return {
    name, origTokens: A.tokens.length - 1, rebuiltTokens: B.tokens.length - 1,
    origCompared: SA.keys.length, rebuiltCompared: SB.keys.length, aligned: pairs.length,
    imports: {orig: XA.imports, rebuilt: XB.imports}, importRefs,
    exports: {orig: XA.exports, rebuilt: XB.exports}, defaults: {orig: XA.defaults, rebuilt: XB.defaults},
    classes, hunks: out, canon, canonInFn, canonEx, canonSpecial, canonSpecialOrig, bind, removedRefs: refs, folds: SA.foldCounts, rebuiltFolds: SB.foldCounts,
    foldSites: SA.foldSites, notFolded: ctxA.notFolded, strictMode: STRICT, moduleChecks,
    comments: {orig: comments(A), rebuilt: comments(B)},
    topLevelStatements: {orig: A.ast.body.length, rebuilt: B.ast.body.length},
  };
}

function summarize(res) {
  return {hunks: res.hunks.length, classes: res.classes, canon: res.canon, renamedVars: res.bind.renamedVars?.length,
          renamedOccurrences: res.bind.renamedOccurrences, conflicts: res.bind.conflicts.length, captures: res.bind.captures.length,
          nonBindingTextChanges: res.bind.nonBindingTextChanges.length, origTokens: res.origTokens, rebuiltTokens: res.rebuiltTokens};
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
const args = isMain ? process.argv.slice(2) : [];
if (args[0] === '--pair') {
  const [, of, rf, outFile] = args;
  const res = analyze(path.basename(of), fs.readFileSync(of, 'utf8'), fs.readFileSync(rf, 'utf8'));
  fs.writeFileSync(outFile, JSON.stringify(res) + '\n');
  console.log(JSON.stringify(summarize(res)));
} else if (args.length >= 2) {
  const [dir, outFile, ...only] = args;
  const index = JSON.parse(fs.readFileSync(path.join(dir, 'index.json'), 'utf8'));
  const fd = fs.openSync(outFile, 'w');
  let n = 0, failures = 0;
  const started = Date.now();
  for (const m of index.modules) {
    if (only.length && !only.includes(String(m.n))) continue;
    let res;
    try {
      res = analyze(m.name, fs.readFileSync(path.join(dir, 'orig', m.n + '.js'), 'utf8'),
                    fs.readFileSync(path.join(dir, 'rebuilt', m.n + '.js'), 'utf8'));
      res.n = m.n;
    } catch (error) {
      failures++;
      res = {n: m.n, name: m.name, error: String(error && error.stack || error).slice(0, 1500)};
    }
    fs.writeSync(fd, JSON.stringify(res) + '\n');
    n++;
  }
  fs.closeSync(fd);
  console.log(JSON.stringify({modules: n, failures, seconds: (Date.now() - started) / 1000}));
}
