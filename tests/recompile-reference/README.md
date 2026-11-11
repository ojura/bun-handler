# Recompile development reference

This directory preserves the rebuild review's research comparer and test inputs.
It is development tooling. `compile` and `recompile` do not import it, and its
Acorn/eslint-scope dependencies are not a decision about the production parser.
The planned R1 requirements are maintained in
[`docs/recompile-comparison-draft.md`](../../docs/recompile-comparison-draft.md).

## Contents

- `tools/compare.mjs`: the reference from `prevent/scripts/compare.mjs`, with
  repository-relative dependency paths and portable file-URL handling. Its
  comparison algorithms and decisions are unchanged.
- `planted/pairs.mjs`: all 82 original pair texts and labels. The header comment
  is corrected to distinguish 73 meaning-changing cases from nine controls.
- `planted/run.mjs`: the original research verdict runner. Only its explanatory
  comment, argument validation and file-URL import handling are adapted.
- `planted/literal-spelling/`: the additional string/number spelling example,
  module index and original expected literal-count report.
- `matcher/probes/`, `matcher/probes2/`, `matcher/r1pairs/`: every original and
  rebuilt case file and its source map from those three review directories.
- `matcher/definitions/`: the three original pair-definition modules, including
  the explanatory notes that are not present in the individual `.js` files.
- `matcher/tools/`: the review's optional scoring helpers for an existing
  ast-correspondence checkout. They are not an implementation of that matcher.
- `vendor/`: only the runtime dependency files, package metadata and licences
  needed by the Acorn/eslint-scope reference. See [THIRD_PARTY.md](THIRD_PARTY.md).

Source maps in the matcher cases identify `module.js` as a synthetic first-party
source, with one column-zero segment per line. They are matcher test inputs, not
compiler-produced source maps or evidence of a program's origin.

## Reproduce the research reference

Use a Node executable supporting ES modules and top-level await. The preserved
checks were run with Node 22.23.4. On the original host,
`/snap/node/current/bin/node` is the direct executable; avoid its snap
launcher. These commands run from the repository root:

```sh
NODE=/path/to/node
COMPARE_STRICT=2 "$NODE" tests/recompile-reference/planted/run.mjs \
  tests/recompile-reference/tools/compare.mjs
"$NODE" tests/recompile-reference/check.mjs
```

The runner prints each pair's research verdict and diagnostic classes. Expected
strict-mode-2 results are:

| Cases | Research result | Planned R1 result |
|---|---|---|
| 73 meaning-changing pairs | all reported/refused | all refused |
| Seven allowed controls | all accepted | all accepted |
| `control-top-removed-fn` | accepted | refused as unsupported under R8 |
| `control-fold-if-effect-test-kept` | reported/refused | refused as unsupported |

The reference therefore accepts **eight of nine controls**. Planned R1 accepts
**seven of nine**. A harmless transformation can be outside R1's allowed list.
The reference is deliberately not changed to make these counts equal.

`check.mjs` verifies the reference result, CLI invocation, package resolution and
preserved case structure. It also reports the two planned R1 control refusals as
specification data, not as a newly implemented comparison decision.

### Switches and pair/module input

- `COMPARE_STRICT=2` selects the refined research checks, including evaluated
  parts of short-circuit expressions.
- For comparisons of graph rebuilds using R8, also set `COMPARE_NO_VARSPLIT=1`.
  R8 retains top-level `var` lists, so the reference must not emulate splitting
  the input list before comparing it.
- `COMPARE_STRICT=1`, or the runner's legacy `--strict` argument, selects the
  earlier, more restrictive research mode. It reports
  `control-fold-if-effect-test-kept` and `control-fold-short-circuit`, while still
  accepting `control-top-removed-fn`. Its seven accepted controls therefore
  differ from the seven required by R1.
- Leaving `COMPARE_STRICT` unset selects the earlier permissive behavior.
  That behavior accepted 59 of the 73 planted meaning changes in the review.
- `COMPARE_NO_BOOKKEEPING`, `COMPARE_ABSTRACT_IDS` and `COMPARE_LINEBREAKS` are
  preserved research switches. Changing them changes the diagnostic experiment;
  they are not production acceptance settings.

Compare one text pair, writing detailed output to a path outside the fixture tree:

```sh
COMPARE_STRICT=2 "$NODE" tests/recompile-reference/tools/compare.mjs --pair \
  tests/recompile-reference/matcher/probes/probe-top-call-swap/orig.js \
  tests/recompile-reference/matcher/probes/probe-top-call-swap/rebuilt.js \
  /path/to/results/pair.jsonl
```

Compare prepared module directories:

```sh
COMPARE_STRICT=2 COMPARE_NO_VARSPLIT=1 "$NODE" \
  tests/recompile-reference/tools/compare.mjs /path/to/modules /path/to/results/modules.jsonl
```

The module directory contains `index.json` with
`{"modules":[{"n":0,"name":"module-name"}]}`, plus `orig/0.js` and
`rebuilt/0.js` for each entry. Optional trailing numeric arguments select entries.
The comparer writes analysis records; its exit status is not an R1 acceptance
verdict. Use the planted runner or inspect the diagnostic fields.

## Limits of the reference

This research comparer is not a production equivalence proof. It classifies
some token differences after alignment, retains historical import-removal and
built-in-order assumptions, and does not implement graph-wide default-export
preconditions. Its handling of unbound globals and removed `typeof` reads is
older than the draft's global-accessor correction. The review's R8 runs also
reported the new destructuring merges as unclassified differences; those need
the draft's separate conditions. Passing the original 82 pairs does not establish
compliance with the additional negative cases in the draft.

The case names under `matcher/r1pairs` preserve the original investigation's
labels. They are not an authoritative expected-result list. For example,
`refuse-nested-function-rename-name-read` records an observable name change that
R1 permits only with reporting, while `r1-banner-and-path-comment` predates the
requirement to retain the shared banner. Read their definition notes and apply
the current draft when deciding future outcomes.

The review's strict comparisons took 100-120 seconds and 4.3-5.3 GB peak memory
under Node. R8 option comparisons took 96-179 seconds and 5.1-5.7 GB. These are
measurements of the research implementation on full releases, not promises for a
future production checker. The small preserved tests do not repeat those builds
or full-release measurements.

## Optional external matcher reproduction

The matcher probes require an existing ast-correspondence checkout and its own
TypeScript dependency and Bun Rust printer profile. That project is not
vendored here. The review used the checkout at
`/media/juraj/Data/structural-matcher/ast-correspondence`; pass its current path
explicitly rather than depending on a review scratch directory.

```sh
AC_DIR=/path/to/ast-correspondence "$NODE" \
  tests/recompile-reference/matcher/tools/score_pair.js \
  tests/recompile-reference/matcher/probes/probe-top-call-swap/orig.js \
  tests/recompile-reference/matcher/probes/probe-top-call-swap/rebuilt.js \
  /path/to/results/matcher-pair.json
```

The optional runner was smoke-tested against structural-matcher commit
`e51332710614175702eb8b4bd722cbb59a7af05d`. The identical-global control and the
top-level call-swap probe both gave complete correspondence in both directions;
the latter is a known limitation, not evidence that the calls can be reordered.

The optional runner uses the checked-in source maps without rewriting them and
scores both directions. It requires `matcher.js`, `node_modules/typescript` and
`method/bun-rust-v1.json` in `AC_DIR`. It writes only the requested result file.
Set the result path outside the preserved inputs.

Raw complete correspondence is not R1 acceptance. The reviewed matcher can pair
reordered top-level statements as a set, direction affects removal results, and
its global-binding and printer-normalization limits affect these cases. Its
parser and environment behavior belong to that external checkout. Preserving the
probes does not approve the matcher or implement the proposed shared-front-end
plan.

## Import and maintenance

The sources were read from the bun-handler review directories on 2026-11-11:
`fold/planted`, `matcher/probes`, `matcher/probes2`, `matcher/r1pairs`,
`matcher/scripts`, `prevent/scripts/compare.mjs` and `body/vendor`. Every named
case and its source map is preserved. The literal-spelling output is kept as
`expected-literal-counts.json`. Review logs, executables, extracted application
modules and the rest of the scratch directories are excluded.

The original review files remain under the coordinator's control. Git records
this maintained copy. Future changes to the draft, expected results or reference
algorithms should be separate, explicit changes; do not silently make this
reference's verdicts equal the planned R1 requirements.
