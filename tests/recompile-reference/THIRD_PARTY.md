# Third-party reference dependencies

These files support only the development research tool in this directory. They
are separate from bun-handler's Python compiler execution. Package metadata and
runtime files are copied from the reviewed `body/vendor` distribution; upstream
runtime source and notices are unchanged. The scoped `.gitattributes` disables
Git's whitespace check only in the vendor tree: both original estraverse copies
include a whitespace-only line that is retained. Authored files keep the normal
checks.

| Package | Version | Used files | Licence |
|---|---|---|---|
| Acorn | 8.18.0 | `vendor/acorn/dist/acorn.mjs`, package metadata | [MIT](vendor/acorn/LICENSE) |
| eslint-scope | 7.2.2 | `vendor/node_modules/eslint-scope/dist/eslint-scope.cjs`, package metadata | [BSD-2-Clause](vendor/node_modules/eslint-scope/LICENSE) |
| eslint-visitor-keys | 3.4.3 | `vendor/node_modules/eslint-visitor-keys/dist/eslint-visitor-keys.cjs`, package metadata | [Apache-2.0](vendor/node_modules/eslint-visitor-keys/LICENSE) |
| esrecurse | 4.3.0 | `vendor/node_modules/esrecurse/esrecurse.js`, package metadata | [BSD-2-Clause](vendor/node_modules/esrecurse/LICENSE.BSD) |
| estraverse | 5.3.0 | `vendor/node_modules/estraverse/estraverse.js`, package metadata | [BSD-2-Clause](vendor/node_modules/estraverse/LICENSE.BSD) |
| estraverse, nested copy | 5.3.0 | `vendor/node_modules/esrecurse/node_modules/estraverse/estraverse.js`, package metadata | [BSD-2-Clause](vendor/node_modules/esrecurse/node_modules/estraverse/LICENSE.BSD) |

The comparer imports Acorn's ESM build directly and loads eslint-scope and
eslint-visitor-keys through CommonJS. eslint-scope loads Node's built-in `assert`,
estraverse and esrecurse. esrecurse loads its package metadata and its nested
estraverse copy. Both estraverse runtime files and licence files are identical,
but both copies are retained to preserve the original package resolution and
separate module instances.

The esrecurse distribution contains its complete BSD licence in the source-file
header rather than a separate licence file. `LICENSE.BSD` reproduces that actual
header text. The header remains in `esrecurse.js` too. estraverse's source retains
its copyright notices and its upstream comment identifying the `upperBound`
algorithm as based on MIT-licensed LLVM libc++ code. Acorn's supplied MIT notice
refers to contributors and an AUTHORS file; that distribution did not include
AUTHORS, and its supplied notice is retained as written.

Only the entrypoint builds and their runtime dependency closure are included.
Unused alternate builds, type declarations, command-line launchers, package build
scripts, development dependencies and package READMEs are omitted. The original
package.json files identify the versions and licences; their unused export paths
are not provided as a general-purpose installation of those packages.

Research comparer modifications are limited to relative import paths, portable
file-URL handling and an explanatory header. The planted runner has corresponding
path handling and usage text. Pair source strings and labels remain unchanged.
The optional external-matcher adapter requires an explicit `AC_DIR` and reads
preserved maps instead of rewriting them. Those adapter changes do not alter the
external matcher's algorithms.

The repository's [MIT licence](../../LICENSE) applies to its own code. It does
not replace the upstream licences linked above. Read those files for their full
notices and conditions.
