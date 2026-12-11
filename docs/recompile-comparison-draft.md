# Recompile comparison draft

Status: the original R1 requirements are implemented by the ordered comparison
in `js/recompile_compare.mjs` and enforced by `recompile_graph.py` before
returning an executable. `recompile_compare.py` runs the actual printed-text
comparison inside the supplied executable's Bun and validates the returned
module identities and counts.
`compareModule` compares parsed syntax and bindings; `compareGraph` first checks
incoming static and literal synchronous-require edges before permitting default
export lowering. It reports nested binding/function-name changes and computed
requires. The shared parser and binding model remain in
[`js/facts.mjs`](javascript-analysis.md). The development reference in
[`tests/recompile-reference/`](../tests/recompile-reference/README.md) preserves
research code and cases; its inclusion does not select a production design.

## Required result

After a build, compare every module's input text, whether stored or edited, with
that module's actual printed output. Refuse a difference outside the allowed
list and identify the module and location. Each allowed transformation needs a
condition the checker can decide. A new class requires an explicit rule and a
planted negative pair that the rule still refuses. A later release needing a
new class remains refused until that class is examined.

Syntax-tree grouping, precedence and automatic semicolon insertion must be
preserved. A descriptive token-difference label is not sufficient to accept a
change. Binding conditions apply on both sides of a comparison.

## Graph build options

The current graph rebuild uses the R8 prevention options:

```json
{
  "minify": false,
  "treeShaking": false,
  "ignoreDCEAnnotations": true,
  "define": {
    "process.env.NODE_ENV": "process.env.NODE_ENV",
    "process.browser": "process.browser",
    "require": "require"
  }
}
```

On the four measured releases, 2.1.314, 2.1.316, 2.1.319 and 2.1.322, these
options prevent removal of top-level code, removal of built-in import specifiers,
movement of those built-in requests and splitting of top-level `var` lists.
Those changes therefore do not need acceptance rules.

## Allowed transformations

The fold and statement conditions in the next section further restrict this list.

1. **Printing.** Literals compare by value. `void 0`, `!0`, `!1`, `1/0` and
   `-1/0` may correspond to `undefined`, `true`, `false`, `Infinity` and
   `-Infinity`; an identifier in such a comparison must resolve to the global
   binding on its own side. Parentheses, line breaks and semicolons may differ
   only while preserving the syntax tree. Ordinary comments may be dropped;
   the shared leading banner is retained once per module. Bun's bytecode marker
   and generated path comments are permitted printing differences.
2. **Folds.** Conditional and `&&`/`||`/`??` folds, emptied dead `if` branches,
   a constant operand removed in a test, the unused-conditional rewrites and
   folded template substitutions are limited by the conditions below.
3. **Removed expressions and empty statements.** A removed part must be
   effect-free, and every identifier it reads must resolve to a binding declared
   in the module's source that is certainly initialized at that point. A possibly
   throwing read is refused, including a read before initialization or a read
   without a binding in the module. Bare `require;`, `module;`, `exports;` and
   `notDefined;` throw
   `ReferenceError` as verbatim text, although Bun can remove them.

   `typeof` does not justify removing these reads. Before a `let`, `const` or
   class binding is initialized, `typeof name` throws. If the identifier does
   not resolve to a binding in the module, the lookup can reach a global-object
   accessor and run its getter. Module text cannot establish that such a global
   lookup is effect-free, so removing that `typeof` is also refused. The current
   releases satisfy this requirement: their removed statements read `let` or
   `const` bindings declared earlier in the same function.
4. **Block functions.** A plain function declaration in a strict-code block may
   be printed as `let` at that block's entry, under the conditions below.
5. **Destructuring merge.** `var a=X.p,b=X.q` may become
   `var {p:a,q:b}=X` only when `X` resolves in that module to a local declaration,
   is not written elsewhere, and its scope does not have a direct `eval`. Keys
   must be the same noncomputed names in the same order. Global and live-import
   bindings do not meet this condition. The rule does not require a non-nullish
   value; changed TypeError text is a documented diagnostic effect. Preserve the
   Reflect/getter counterexample as a refusal case.
6. **Default-export lowering.** `export default <expression>` may become a
   `var` plus an export clause only when the expression is not a function or
   class definition, the module is not statically imported anywhere in the
   graph, and it is not a literal target of a synchronous require anywhere in
   the graph. Otherwise refuse it. Even when those conditions hold, report the
   number of synchronous requires with computed targets and state that they are
   unanalyzed. Absence of a literal edge does not establish whole-program safety.
7. **Nested renaming.** A one-to-one renaming of nested bindings is counted and
   reported, including the number of bindings and function names that change.
   Changed function names are observable; acceptance is not a claim that names
   remain identical.
8. **Module requests and exports.** Preserve the presence and order of every
   request, including built-ins and re-exports. Export sets must be equal apart
   from the narrowly permitted default-export lowering. A `node:` alias
   exception is not approved.

## Fold and statement conditions

These conditions preserve the relevant substance of the fold review's section 7,
with the later R1 restrictions applied. They are the production comparison requirements; the preserved research tool
has its own historical decisions.

- A conditional fold may discard a test only when every evaluated part is a
  literal, `void 0`, global `undefined`/`Infinity`/`NaN`, or an operator applied
  to those values. Parts skipped by short-circuiting may contain other syntax.
  The discarded branch must not contain top-level `await`.
- A logical fold that discards its left operand requires that operand to meet
  the conditional-fold evaluated-constant condition above and have the required
  truthiness or nullishness.
- A logical fold that keeps its left operand requires that operand's deciding
  truthiness or nullishness to be certain under the same conditional-fold
  evaluated-constant condition. The discarded right operand must not contain
  top-level `await`.
- Emptying a dead `if` branch keeps the test and compares it. Its truthiness must
  be certain under the conditional-fold evaluated-constant condition above; the
  branch must not contain a `var`, top-level `await` or a switch. `void` of an
  arbitrary expression is not currently an allowed test, even if its evaluation
  is retained.
- An empty or unused expression statement may be removed only from a statement
  list. An unused expression or right operand must be effect-free with certainly
  initialized reads, subject to the module-binding requirement above.
- Removing a constant operand from a test requires the removed operand to meet
  the conditional-fold evaluated-constant condition above, have the appropriate
  truthiness, and occur in a context using only the whole expression's truthiness.
  Truthiness alone does not permit dropping `[g()]`: the call to `g()` would be
  lost, as the `cls-and-true-right-call` negative pair demonstrates.
- `a?b:undefined` may become `a&&b` only as an expression statement, with an
  alternate of `void 0` or the global `undefined`.
- `a?b:c` may become `a||c` only as an expression statement, with an effect-free
  and certainly initialized `b`.
- Every folded template substitution must meet the conditional-fold
  evaluated-constant condition above. The cooked text must be equal and the
  template must be untagged. Raw text and substitution behavior of tagged
  templates must not be hidden by comparing only cooked text.
- A block-function rewrite applies only to a function declaration that is neither
  async nor a generator, directly in a non-function block of strict code. Its
  binding is initialized at block entry, so the replacement `let` must be there.
- Parenthesis and statement-boundary handling must preserve parsing, including
  precedence and automatic semicolon insertion. Reordering statements is not a
  printing difference.

Top-level declaration removal, built-in request removal/reordering and top-level
`var` splitting were accepted by parts of the research comparison. They are not
on this draft's allowed list under R8.

## Refused transformations

Refuse top-level `let`/`const` becoming `var`, anonymous default exports changing
form, `import.meta.main`, free `exports` or `module` rewrites, `__dirname` and
`__filename` rewrites, `process.platform`/`process.arch`/`process.versions.bun`
constants, changed raw template text, changed regular-expression source and
respelled `node:` specifiers. The measured unedited releases do not require these
exceptions. A newly observed class needs a deliberate rule and a planted negative
pair before it is permitted.

## Planted-pair outcomes

[`planted/pairs.mjs`](../tests/recompile-reference/planted/pairs.mjs) contains
82 preserved pairs: 73 meaning-changing pairs and nine harmless controls. This
specification determines the intended R1 outcomes, not the research output.

All 73 meaning-changing pairs must be refused at the planted location.

Seven controls must be accepted:

- `control-fold-short-circuit`
- `control-paren-redundant`
- `control-paren-after-fold`
- `control-paren-void0-chain`
- `control-unused-stmt`
- `control-empty-stmt`
- `control-template-fold`

Two harmless controls must be refused as unsupported:

- `control-top-removed-fn`: R8 retains unused top-level code. Removing it is
  outside the required transformation list. The research reference accepts this
  pair, while R1 refuses it.
- `control-fold-if-effect-test-kept`: `if(void g()){h()}` becoming
  `if(void g()){}` retains evaluation and is harmless, but the current rule does
  not permit `void` of an arbitrary expression as the test. Add such a rule only
  if a release needs it, with a negative pair it must still refuse.

Thus R1 requires seven accepted controls, not nine. The preserved strict-mode-2
reference reports all 73 changes and accepts eight controls; it refuses only
`control-fold-if-effect-test-kept`. Its behavior is deliberately unchanged.

## Additional required negative cases

Preserve these requirements beyond the original 82 pairs:

- Removal of bare `require;`, `module;` or `exports;`: verbatim ESM throws, while
  the observed rebuild can exit successfully.
- Removal of `typeof NAME;` when `NAME` is a module-unbound global accessor:
  the getter runs in the verbatim program and is lost by removal. An initialized
  local binding and a global-object property are different cases.
- `exports.value=1;` and `module.exports.value=1;` rewrites in edited ESM. These
  can change meaning without generating a separate helper chunk.
- A new `__commonJS` wrapper around free `require(...)`, `require.main`, a read
  of `module`/`module.exports`, or free `exports` beside ESM exports.
- The Reflect/getter pair: `var a=Reflect.p,b=Reflect.q` versus
  `var {p:a,q:b}=Reflect`. A getter can replace the global object between reads.
- Default-export lowering reached through a static import cycle or literal
  synchronous require, including self-require.

## Reference material and scope

The original review record names are `R1-RULES.md`, `fold-report.md`,
`prevent-report.md`, `body-report.md`, `body-followup-report.md`,
`verify5-report.md` and `verify5-supplement-report.md`. The specification above
preserves the latest R1 rules, the relevant fold conditions and the later
`typeof`/global-accessor and control-outcome corrections. Reports and transient
logs are not copied into this repository.

The preserved reference tool comes from `prevent/scripts/compare.mjs`. Its
strict switches, dependency versions, licences, reproduction commands and known
differences from this specification are documented in
[`tests/recompile-reference/README.md`](../tests/recompile-reference/README.md).
The matcher-specific probes remain data for the existing external matcher.
Their historical names and labels are not a replacement for this specification.

## Comparison checks

Run `/path/to/node --test tests/js/recompile-compare.test.mjs`. The suite includes
the 82 preserved pairs, the class examples, and negative cases for tagged raw
text, binding swaps, lexical initialization, discarded top-level await, default
export cycles/self-require, and global reads. The graph resolver can use the
embedded runtime's actual resolution; the standalone fallback handles absolute
and relative module names and an unambiguous `.js` suffix. A literal incoming
require is conservatively retained even when its callee is locally bound.

The direct comparison API has the strict ESM source goal. The compiler enforces
module format 1 before materialization and after the build; CJS graph rebuilding
is refused before this comparison. All nested code therefore inherits strict
mode. Property shorthands keep their public keys separately from binding names.
Truth-only transformations do not propagate through the left operand of a
nullish coalescing expression. Every discarded expression retains top-level-await
syntax, including computed method/accessor keys evaluated in the outer module;
await inside a nested function body stays inside that function.


A destructuring merge may cover a contiguous group within a longer var list.
The other declarators and all property keys keep their order. The current
printer emits this form when several reads of one previously declared local
occur between unrelated initializers.


A strict block function can occur later in the original statement list: its
binding is already initialized at block entry. The checker pairs these
declarations with the output's leading let/function initializers, then compares
the remaining evaluated statements in order. Async/generator declarations and
initialization after an evaluated statement remain outside this rule.
