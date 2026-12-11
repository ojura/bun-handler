# bun-handler

`bun_handler.py` reads and rewrites the JavaScript inside Claude Code's native
executables built by `bun build --compile`. Graphs that contain an ahead-of-time
compiled program support read-only module and asset inspection. The reader,
writer and compiler orchestration use the Python standard library.
The repository also includes synthetic tests and runtime validation scripts.

```sh
git clone https://github.com/ojura/bun-handler.git
cd bun-handler
python3 bun_handler.py modules --strict /path/to/claude
```

## Command line

```sh
python3 bun_handler.py detect <binary>
python3 bun_handler.py modules [--strict] <binary>
python3 bun_handler.py extract [--strict] <binary> [out.js]
python3 bun_handler.py compile <runtime> <build.json> <new-output>
python3 bun_handler.py recompile <runtime> <new-output> [--source edited.js]
python3 bun_handler.py selftest <binary>
python3 bun_handler.py recover-tweakcc <binary> <new-output> [--reference <original>]
python3 bun_handler.py compact <binary> <reference> <new-output>
```

An output path must not exist yet; the handler never overwrites a file.

`modules` prints the parsed module table as tab-separated columns: index, name,
the byte lengths of contents, bytecode and source map, then loader, encoding,
module format and side. Use it instead of parsing the table by hand. Bun has used
36-byte and 52-byte module records, and the parser picks the size and
bounds-checks every field. A hand parser that assumes the wrong size reads
misaligned fields as offsets and lengths, and copying those ranges for every
record can need many times the binary's size in memory.

`selftest` first runs three byte-stability checks on the binary: a no-op repack
is byte-identical, a length-changing edit round-trips and drops the changed
modules' compiled state, and two identical edits produce identical bytes. When
they pass, it runs `test_bun_handler.py` on the same binary, which must sit next
to `bun_handler.py`, and passes only if the harness passes too. The harness runs
patched copies of the binary with `--version`; for 2.1.304 the whole command
takes about 13 seconds and 1.8 GB of memory.

## Library

```python
import bun_handler

digest, source = bun_handler.extract_js_with_digest(original)
modified = source.replace(b"(Claude Code)", b"(ClauDe Code)")
patched = bun_handler.repack_with_js(original, modified, expected_sha256=digest)
```

`extract_js()` returns a single module's source as it is, or every JavaScript
module joined with marker lines when the bundle has several. That text is for
editing, not for running as one script. `repack_with_js()` writes back only the
modules whose text changed. With `expected_sha256`, it refuses a binary that
changed since extraction. `split_extracted_js()`, `changed_js_modules()` and
`repack_module_sources()` work on individual modules.

`BunImage(data).source_modules()` lists the JavaScript module records, and
`read_source(record)` gives a module's source as strict UTF-8.

## Compile with the embedded runtime

`compile` and `recompile` execute a modified copy of the supplied Linux x64
executable. That copy calls its own `Bun.build()`; an untouched copy supplies the
native runtime for the output. Use a trusted executable and source project,
including any build-time macros. A separate Bun installation is not required.

To compile a source project, write a JSON-compatible `Bun.build` configuration:

```json
{
  "entrypoints": ["./src/cli.ts"],
  "root": ".",
  "format": "esm",
  "splitting": true
}
```

Then run:

```sh
python3 bun_handler.py compile original-claude build.json compiled-app
```

The virtual entrypoint of a project build is `/$bunfs/root/claude`; the output
file can have any name. This keeps the result within the reader's accepted
entrypoint names. Relative paths are resolved from the configuration file's
directory. The command sets `target: "bun"`, enables bytecode, and controls
`compile`, `outfile` and `outdir`; omit those output settings from the JSON.
Both ESM and CJS output are supported. Every output JavaScript module must have
bytecode; otherwise the build fails and names the module by its bunfs path.
Compiler failures include diagnostics in the error message. Successful builds
return diagnostics in `CompileResult.diagnostics`; the CLI labels them
`build diagnostic:` and prints them before its success line.

Project compilation uses Bun's build-time defaults unless the configuration
changes them. In the tested embedded runtimes, a dotted `process.env.NODE_ENV`
read becomes `"development"` with the default options, even if the resulting
program runs with `NODE_ENV=production`. To keep that read at runtime, add:

```json
"define": {"process.env.NODE_ENV": "process.env.NODE_ENV"}
```

Explicit caller definitions and options are kept, including `treeShaking` and
`ignoreDCEAnnotations`. With project defaults, Bun can remove unused declarations,
imports and calls marked `@__PURE__`, and rewrite `require` expressions.
It also substitutes some `process` properties and CommonJS globals. Free
`__dirname` and `__filename` references can embed the source project's absolute
path on the build machine. The source transformations described below also
matter when compiling a project.

To rebuild the executable's existing module graph:

```sh
python3 bun_handler.py recompile original-claude rebuilt-claude
```

To rebuild edited source, keep the module marker lines from `extract`:

```sh
python3 bun_handler.py extract --strict original-claude edited.js
# Edit the JavaScript inside the module records.
python3 bun_handler.py recompile original-claude patched-claude --source edited.js
```

`recompile` retains every original JavaScript module as an entrypoint so computed
imports can still use its name. Dependencies remain runtime imports, including
relative paths and runtime-provided packages. Tree shaking is disabled to retain
unused top-level declarations and built-in import specifiers. The bundler cannot
move the original module bodies into another chunk and change `import.meta.url`.
Separate compilation does not preserve every function name. Bun can rename
nested bindings that share a name with an unbound name elsewhere in the module;
this changes explicit or inferred function names, stack frames and function
source text even when references still resolve to the same binding.
A separate entrypoint includes resources without loading them in the main
program. Text resources are decoded according to their stored encoding, and
their input filenames are reconstructed so Bun emits the original resource
names. The result must retain every original module name, resource loader and
resource value.

For a graph with resources, the additional entrypoint is
`/$bunfs/root/.bun-handler-resources.js`, or an unused numbered name if that
name already exists. It is visible to bunfs directory listings and imports,
although `Bun.embeddedFiles` omits JavaScript modules. Recompiling a previous
rebuild retains its existing helper and adds another one. Use the original
executable with `--source` for successive source edits.

For an edited module, existing runtime dependencies are preserved. New imports
resolved by Bun must refer to existing graph entries, builtins or explicit
absolute filesystem paths. The latter remain runtime dependencies. An edit
cannot add a new bundled package; use `compile` from a source project for that.
Calls that Bun leaves for runtime, such as computed imports and
`import.meta.require`, retain that runtime behavior.

The compiler generates fresh bytecode, source hashes, module metadata and a
prelinked module graph, and reprints each JavaScript module. The output must have
exactly the original module names plus the declared resource entrypoint.
The native runtime, autoload settings, runtime-option bytes and embedded runtime
arguments are checked against the input. This includes `--zero-fill-buffers`
in current releases. The normal source repacker continues to invalidate caches
only for edited modules; compilation is an explicit operation.

### Additional generated modules

Exact-name validation rejects every extra module and reports its bunfs name.
Bun can generate additional chunks for runtime helpers. In tests on 2.1.314,
2.1.316, 2.1.319 and 2.1.322, an edited application module used the CommonJS
wrapper `__commonJS` while the generated text-resource module used `__require`.
The helpers were placed together in an additional chunk, which was refused.
The participating modules can need different helpers.

A single edited module can cause this refusal when a graph has text resources.
Observed examples include `require("fs");`, `require.main === module;`,
`console.log(typeof module);` and a read of `module.exports;`. Two modules that
combine free `exports` references with named ESM exports can also cause an extra
chunk without resources. Which modules use helpers in the final output does not
always determine whether Bun emits another chunk. In tests with
`ignoreDCEAnnotations: true` and without the `require` self-definition, Bun
emitted a chunk used only by the generated resource module. The
`process.env.NODE_ENV` and `process.browser` self-definitions remained enabled.

With a text resource, the current settings refuse `require.main === module;`.
Earlier settings accepted it after rewriting the expression, and the rebuilt
program exited successfully even though the verbatim source throws
`ReferenceError`. Without resources, the current settings accept the build and
preserve that `ReferenceError`. The `require("fs");` resource case was already
refused under the earlier settings.

For bare `require;` in a graph with a resource, earlier settings refused the
build. With the current options, Bun removes the statement and accepts a program
that exits successfully instead of throwing the verbatim `ReferenceError`.

The generic diagnostic does not identify a chunk as helper-only. Module names,
loader/format fields and helper-like identifiers do not establish its contents.
For additional JavaScript it explains helper generation as a possible cause;
non-JavaScript extras keep the generic error. For CommonJS module operations in
edited ESM, use ESM imports/exports or the module's existing `import.meta.require`
for loading modules.

Some CommonJS edits are accepted with changed behavior. For otherwise unbound
names in ESM, `exports.x = 1;` and `module.exports.x = 1;` throw verbatim but are
rewritten and accepted without an additional helper chunk. Bare `module;` and
`exports;` statements can disappear, turning a `ReferenceError` into successful
execution. The current checks validate layout, module names,
bytecode and resources; the planned comparison of JavaScript bodies is not
implemented. Helper-chunk refusal therefore does not detect all CommonJS changes.

### Source transformations

`recompile` runs every module, edited or not, through Bun's bundler with these
fixed options:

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

These options retain unused top-level declarations and built-in import specifiers,
and prevent splitting top-level `var` lists into separate statements.
Calls marked `@__PURE__` are kept, including unused annotated declarations and
standalone calls. The self-defines prevent the tested build-time substitutions
for `NODE_ENV`, `process.browser` and retained `require` operations, including
`typeof require`, `require(...)` and `require.resolve`.
Accepted fixtures without resources preserve the `ReferenceError` from unbound
`require` calls; resource graphs can instead refuse the extra helper chunk.
Project `compile` remains caller-configured.

Bun still folds constant conditions, removes unused expression statements and
operands, and applies other rewrites. Reprinting changes
`Function.prototype.toString()` results, error-message source snippets and stack
line/column positions. Position-based tools or vendor source maps may therefore
point at the wrong source after a rebuild. Other observed transformations include:

- On these Linux x64 runtimes, `process.platform` and `process.arch` become
  `"linux"` and `"x64"`, and `typeof process.versions.bun` becomes `"string"`.
  These substitutions are observable if code redefines those properties at runtime.
- Because every module is an entrypoint, Bun can replace `import.meta.main` with
  `true` even in modules that the application imports as dependencies.
- Free `exports` and `module` are still rewritten. Keeping `require` as a runtime
  reference prevents Bun from replacing `require.main === module` with a constant,
  but the free `module` operand can still be renamed. Free `__dirname`/`__filename`
  can become paths into a temporary build directory that is removed afterward.
- Top-level `let`/`const` declarations can become `var`, and unused reads before
  lexical initialization can disappear. This changes when a `ReferenceError`
  occurs. An assignment to a top-level `const` can make Bun refuse compilation,
  even when the source program would throw only if that assignment were executed.
- Adjacent property reads in a declaration list can become destructuring. For
  example, `var a = Reflect.p, b = Reflect.q` can become
  `var {p: a, q: b} = Reflect`. A getter that replaces the global `Reflect` between
  the reads changes which object supplies `q` in the original, but not in the
  destructuring. A nullish base also produces different TypeError text.
- Edited built-in imports can lose their `node:` prefix: for example,
  `from "node:path"` can be printed as `from "path"`.
- Anonymous default exports can receive a generated name instead of `"default"`.
- Escaping non-ASCII template or regular-expression text can change tagged
  templates' raw values or a regular expression's `.source`.

An edited module containing these constructs undergoes the same transformations
as an unedited module. The ordinary source repacker does not use the bundler:
`repack_with_js` retains unedited source/caches and lets the runtime compile edited
source. Use that interface when exact source preservation is required instead
of newly generated persistent bytecode.

Bun normally drops ordinary banner comments. `recompile` derives a canonical
shared leading-comment prefix from the stored original graph, independently of
source edits, and passes it through Bun's `banner` option. Bun generates its own
bytecode marker. An edit may omit all or part of the original shared header;
the rebuilt module still receives the original copyright/version metadata.

Banner preparation recognizes ECMAScript whitespace and all four line
terminators. It replaces matching shared comments in each temporary input's
leading region with whitespace, preserving line terminators and bytes outside
those spans. This prevents legal comments from being emitted both from the
source and from the banner. Unrelated edited or module-specific comments remain
in place, as do same-text comments and strings inside module bodies. An original
graph without a shared prefix gets neither a banner nor this preparation.

The assembled banner is rescanned to require comments and whitespace only.
Validation requires the canonical comments once, in their original order, in
the leading-comment region of every output JavaScript module, including the
resource helper. It does not count matching text inside bodies. An original
shared prefix that repeats a comment is refused because it cannot satisfy that
exact-once requirement. Other comments remain subject to Bun's printing rules.

Rebuilt modules are printed without minification and their text differs from
the vendor's. A consumer that matches vendor text should read the original
executable.

### Supported compiler templates

The graph rebuilder supports ESM graphs with an entrypoint at the bunfs root and
Bun-generated text-resource names. Unsupported layouts and runtime options that
the build API cannot preserve are reported as errors.

A runnable executable can still be unsuitable as a compiler template. Bun's
Linux x64 writer requires a replaceable `.bun` payload: it starts on a 4096-byte
page boundary immediately after the linked sections, and its page-rounded end
matches the end of the highest, fully file-backed LOAD segment. Program and
section headers must use the standard ELF64 record sizes, and the section-header
table must be in the file tail after that segment. A length-changing source
repack can violate the payload condition. The compiler checks the template before
building and explains the failed condition. For graph edits, use the original
executable plus `--source edited.js`, not a length-changing repack as the runtime.

These checks follow the public
[ELF writer at Bun commit `38acc20`](https://github.com/oven-sh/bun/blob/38acc2018d047cc7bcd0b5cfd2869bee169d7f5f/src/exe_format/elf.rs#L214-L579).
The exact private Bun revisions embedded in the tested Claude releases were not
retrievable. The page-alignment refusals were reproduced with those runtimes.
The extra section-table position and fixed-header-size checks follow the public
writer and were tested with unexecuted synthetic ELFs. The general reader accepts
some layouts that this compiler-template check refuses.
`BunSectionAlreadyWritten` reports a template-layout refusal, not necessarily an
attempt to use the running compiler as its own template.

The library interfaces return `CompileResult`, with `executable` bytes,
`runtime_version`, `runtime_revision` and `diagnostics`:

```python
from embedded_compiler import compile_with_embedded_runtime
from recompile_graph import recompile_with_embedded_runtime

compiled = compile_with_embedded_runtime(original, build_options,
                                         working_directory="/path/to/project")
rebuilt = recompile_with_embedded_runtime(original, modified_source)
```

Both functions accept a `timeout` in seconds, defaulting to 300. Their temporary
runtime copies and source directories are removed after the build.

## Use as a submodule

```sh
git submodule add https://github.com/ojura/bun-handler.git bun-handler
```

Existing checkouts initialize it with `git submodule update --init --recursive`.
A script in the superproject root can import the reader like this:

```python
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent / "bun-handler"))
import bun_handler
```

### Catalog integration

[claude-patches](https://github.com/ojura/claude-patches)'s `pfg/bundle.py`
reads module sources through this API. cc-env-overrides builds its catalog from
what pfg reads. When a change to source decoding (storage encodings,
single-module builds or module identity) changes what pfg extracts, the
claude-patches commit that updates its `bun-handler` submodule must also raise
`pfg/REVISION`. cc-env-overrides then rebuilds catalogs made before the change.

## Accepted executables

- Linux x86-64 ELF64 whose `.bun` section is writable and is the last mapped
  section.
- Windows x86-64 PE32+ whose `.bun` section is the last section, with a 4- or
  8-byte Bun wrapper. An unchanged repack keeps the Authenticode signature. A real
  edit removes the certificate table, clears the Security Directory entry and
  writes an unsigned file with CheckSum 0.
- Mach-O and the old ELF form that stored Bun data after the last section are
  refused.

Bun stores source as UTF-8, Latin-1 or UTF-16LE. The handler decodes all three to
UTF-8 for editing. An unchanged module keeps its original storage, and a changed
module with non-ASCII text is stored as UTF-8.

When a module's source changes, the handler drops that module's source hash,
bytecode, module info and source map, so Bun compiles the new source instead of
running stale bytecode or stale import/export data. Unchanged modules keep their
compiled state byte for byte, and an unchanged repack is byte-identical.

## Graph flags 0x800 and 0x1000

Claude Code 2.1.278 and the later builds checked here (2.1.292, 2.1.295,
2.1.296) set module-graph flags `0x1bff`. Two of those bits add records after the
module table and the earlier optional records, in flag order:

| Flag | Record |
|---|---|
| `0x800` | prelinked module graph: u32 payload offset, u32 payload length, u32 map count, then that many u32 file-table indices |
| `0x1000` | runtime options: two u32 words |

The prelinked payload is aligned to 128 bytes, and its map links cached graph
modules to file-table indices. The handler checks the descriptor's bounds, the
count and index limits, that the indices are unique, and that the payload lies
inside the blob; it does not interpret the cached bytecode. Unknown higher flag
bits are refused.

An unchanged repack keeps the prelinked graph. Any effective edit can make it
stale, so the writer sets the descriptor to `(0, 0, 0)`, keeps the flag, and
copies the eight runtime-option bytes unchanged right after the descriptor. The
old cache and map bytes stay in the file without anything pointing to them. Bun
then starts without the prelinked cache; the effect on startup time has not been
measured.

The layout comes from `StandaloneModuleGraph.rs` on Bun's `main` branch, read on
2026-09-21, and from the bytes of Claude Code 2.1.278 (Bun 1.4.3, revision
`8c28b3167`, runtime options `02 00 00 00 00 00 00 41`). The Bun source revision
that built Claude Code was not retrieved, and the later `main` declares the flags
differently, so the record layout rests on the binary and on running edited
copies of it. `reference/schema_reference_status.json` records the retrieval
attempts.

## Linked bytecode: graph flag 0x2000

Claude Code 2.1.310 sets flags `0x3bff`. Bit `0x2000` adds a 32-byte record
after runtime options and before `compile_exec_argv`: a u32 payload offset,
a u32 payload length, and six u32 region ends relative to that payload.
The ends must be nondecreasing, and the last must equal the payload length.
The handler requires a nonempty payload inside the blob and checks its
128-byte runtime alignment.

Module and builtin bytecode pointers refer to entries inside this shared
payload. Each pointer starts at its entry and extends to the payload's end,
so these ranges overlap and their starts can be unaligned. The handler checks
each entry against the descriptor and records the whole payload as one region
when checking overlaps with source, metadata and other data. It rejects
zero-length builtin entries: Bun selects these by offset regardless of length,
so treating them as inactive would change their meaning when the payload moves.
A zero-length module pointer is inactive and remains valid.

After a source edit, the changed module's bytecode pointer becomes `(0, 0)`
and Bun compiles that module from source. Other modules and builtins retain
their entries in the unchanged payload. The writer aligns the payload's start;
adding padding before individual entries would corrupt the shared bytecode.
The region ends stay relative to the payload. Disabling the prelinked graph
removes its map from the record sequence, so both runtime options and the
linked-bytecode descriptor move immediately after the empty prelink record.
Compaction checks the descriptor and payload against the reference binary.

The record is defined by `HAS_LINKED_BYTECODE_PAYLOAD` in Bun's
[`StandaloneModuleGraph.rs`](https://github.com/oven-sh/bun/blob/449877f3e088feb6cc2dd2704ffb803d59be3277/src/standalone_graph/StandaloneModuleGraph.rs),
with the count of six in
[`standalone_module_graph.rs`](https://github.com/oven-sh/bun/blob/449877f3e088feb6cc2dd2704ffb803d59be3277/src/resolver/standalone_module_graph.rs).
These references are at commit `449877f3e088feb6cc2dd2704ffb803d59be3277`.
The installed 2.1.310 identifies its Bun runtime as 1.4.4, revision `2c2ae6246`,
which could not be retrieved from the public repository. Its bytes agree with
the public record layout:

- The payload is 100,235,616 bytes at blob offset 21,499,768.
- The six ends are 6,739,996; 20,662,014; 20,662,014; 22,498,324;
  84,658,629; and 100,235,616.
- All 2,549 module entries and 133 builtin entries start inside that payload
  and end at its end.
- The descriptor ends at 176,155,081, where `compile_exec_argv` starts.

`validate_linked_bytecode.py` checks cached importers against edited exporters,
missing exports, top-level await, empty source and regrowth, builtin bytecode,
and restoration of the original caches after compaction. It runs edited copies
of the supplied executable. The synthetic tests cover ELF and PE, both wrapper
sizes and module-record sizes, malformed descriptors and entries, and edits
that move the payload.

The corresponding claude-patches integration keeps `pfg/REVISION` at 9:
linked-bytecode support adds an executable layout and leaves source decoding
unchanged. Extraction from 2.1.304, 2.1.305 and 2.1.309 matches the reader before
this addition.

## Compiled programs: read-only graph flag 0x4000

`HAS_COMPILED_PROGRAM` adds a record after the linked-bytecode record and before
`compile_exec_argv`. Bun defines the layout in
[`StandaloneModuleGraph.rs`](https://github.com/oven-sh/bun/blob/85c2214eea170664306544ebe1fc806fabeb804d/src/standalone_graph/StandaloneModuleGraph.rs)
and [`compiled_program.rs`](https://github.com/oven-sh/bun/blob/85c2214eea170664306544ebe1fc806fabeb804d/src/standalone_graph/compiled_program.rs):

| Field | Encoding |
|---|---|
| Header | u32 image offset, u32 image length, u32 entry count, u32 program flags |
| Entries | one record per entry: u32 file-table index, u32 engine module ID, source-path StringPointer |
| Source-path order | one u32 entry index per entry |
| Module paths | one StringPointer per entry |
| Package names | u32 count, u32 block size, records and path bytes |
| Path aliases | u32 count, fixed-size records and their strings |
| Optional fields | flag-selected roots, package names, resolver data and other length-delimited fields |

The reader checks record bounds and extent, strictly increasing file-table
indices, the source-order permutation, UTF-8 paths and their NUL terminators,
package references, alias flags, and the known program flags. The image must be
nonempty, have the `BUNAOT01` signature, meet the serializer's minimum eight-byte
storage alignment, and fit before the module table. The image and allocated path
strings participate in the ordinary region-conflict checks, so they must not
overlap source, assets, caches, other paths or metadata. Resolver lists and
length-delimited auxiliary data remain opaque; their bounds are checked. Unknown
graph flags, program flags, package flags and image signatures are refused.
The graph reader preserves the inner JavaScriptCore AOT image. The optional
`compiled_program_records` API checks the engine records described below.

```python
image = bun_handler.BunImage(original)
program = image.compiled_program_image  # read-only memoryview, or None for source graphs
entries = image.compiled_program_entries  # file_index, module_id, source_path, module_path
for module in image.modules:
    if module["side"] == 1:
        asset_bytes = image.read_field(module, "contents")
```

`compiled_program`, `compiled_program_flags`, `compiled_program_record_off`,
`compiled_program_record_end`, and `compiled_program_source_path_order` expose
the descriptor and its graph metadata. `modules --strict` lists the file table
and its stored content lengths. `read_field()` reads raw storage, including an
empty buffer when a record does not store source; it does not reconstruct source
from the compiled image.

`compiled_program_records` reads x86-64 JSC image format 5 through the definitions
in [AOTImageFormat.h](https://github.com/oven-sh/WebKit/blob/21a350edab3cbc4a789d6515e14213a408af6868/Source/JavaScriptCore/aot/image/AOTImageFormat.h)
and [AOTProgramTables.h](https://github.com/oven-sh/WebKit/blob/21a350edab3cbc4a789d6515e14213a408af6868/Source/JavaScriptCore/aot/object/AOTProgramTables.h).
It checks section extents and overlap, table bounds, record kinds, string storage,
allocation references, closure identities, and function-number/code ranges.
Source graphs return `None`; an unsupported image format raises
`NotImplementedError`, and a malformed requested record raises `BunFormatError`.

```python
records = image.compiled_program_records
allocation = records.allocation(allocation_row)
layout = records.record_layout(allocation['shape'])
for field in layout['fields']:
    print(field['name'], field['offset'], field['representation'])
closure = records.closure(closure_number)
function = records.function_at_code_offset(closure['code_offset'])
code = records.code[function['start']:function['end']]
```

Allocation rows select allocation forms and object shapes. `record_layout()`
returns an object's layout index separately from its shape; environment shapes
use a different record format and are reported as unsupported by this method.
`field_for_name(shape, name_number)` joins a compiled field-table row and column
with its referenced field record. It checks row extents, the compact record
index, and the matching retained name; absent fields or names without a column
return `None`. The result preserves `table_form`, `table_operand`, `table_entry`,
`table_index`, and `table_record_flags` separately from the field's representation
and offset. Consumers interpreting a fast table load must check that the form
and operand agree with that field's storage. The format is defined by
[`AOTFieldTable.h`](https://github.com/oven-sh/WebKit/blob/21a350edab3cbc4a789d6515e14213a408af6868/Source/JavaScriptCore/aot/object/AOTFieldTable.h).
`runtime_type()` reads field type tests, including exact closure-number tests.
`closure()` accepts a closure number and returns its distinct FunctionID, source
FunctionID, and code entry. `closure_cell_number()` decodes the retained sparse
singleton-cell map; zero denotes an uncached closure. `closure_facts()` returns
retained function-kind flags, declared length and capture counts, following the
compact and large-count forms in
[`AOTFunctionData.h`](https://github.com/oven-sh/WebKit/blob/21a350edab3cbc4a789d6515e14213a408af6868/Source/JavaScriptCore/aot/object/AOTFunctionData.h).
These describe construction metadata; current heap headers and properties are
separate consumer inputs when a closure can reify or mutate.
`key_order()` reads a retained field/extra-key order, with the object's active
prefix count supplied by the consumer. `identifier_kind()` distinguishes public
text keys from private names and symbols under the checked compiler ABI.
`functions()` returns every compiled entry and its
code interval. `stub_addresses()` returns recorded stub keys and code offsets.
`prologue_checks(function_index)` reads each retained stack-poll call/resume pair
from that function's bounded SideTables stream. It returns relative offsets and
compiled-code offsets, preserving the compiled function index separately from
its FunctionID. The decoder validates the prefix dictionary, variable-length
integers, shared stream bounds, ordered nonoverlapping calls and resume extents.
The caller checks the actual CALL and resume instruction boundaries. The format
and runtime mapping follow
[`AOTSideTableCodes.h`](https://github.com/oven-sh/WebKit/blob/21a350edab3cbc4a789d6515e14213a408af6868/Source/JavaScriptCore/aot/image/AOTSideTableCodes.h),
[`AOTPrefixCode.h`](https://github.com/oven-sh/WebKit/blob/21a350edab3cbc4a789d6515e14213a408af6868/Source/JavaScriptCore/aot/image/AOTPrefixCode.h)
and `AOTCallSiteTable.cpp::Image::prologueCheckAt`. This lookup requires the
checked compiler ABI. `BytesAllocatedAtPrologueCheck` names the adjacent native
runtime entry used by nonreturning prologue exits; its current arguments and
frame behavior belong to the machine-code consumer.
`fault_site(code_offset)` returns the exact retained `LoopPoll` or `NullCheck`
kind, caller-frame bit and three throw words, or `None` for an absent site.
It bounds the header, checkpoint directory and all eight prefix alphabets, then
checks the selected block's packed distances, throw-word references and padding
through its next checkpoint or the section end. Each block has its own repeated
word dictionary. This is a checked compiler-ABI lookup; opcode, instruction
length and runtime continuation are joined by the consumer. Its format follows
[`AOTFaultTable.cpp`](https://github.com/oven-sh/WebKit/blob/21a350edab3cbc4a789d6515e14213a408af6868/Source/JavaScriptCore/aot/image/AOTFaultTable.cpp)
and `ir/schema/image-tables.def::FaultStep`.
The instance view also exposes the x64 loop-poll page displacement, seven-byte
instruction length, four-byte word width, and framed/frameless/error offsets
from `AOTInstanceLayout.h` and `AOTCodeSites.h`. `PollSlow` names runtime operation
258 (byte offset `0x810`) beside the existing before-entry/prologue operations.
The explicit-address `BunImage.builtin_table_at(address)` view also exposes the
retained `locked_objects` and `locked_members` ID lists and each row's decoded
`flag_names`. Whole-object locking and member locking are separate facts; the
view reports them for a consumer that establishes runtime ownership and applies
the recorded admission/open-name policy.
`BunImage.native_class_info_at(address)` decodes a caller-selected native
ClassInfo, including its parent, public static-property table, type range and
method pointers. `native_property_table_at(address)` returns the declared ASCII
keys, attributes, intrinsic bytes, raw union values and bounded hash chains.
Both APIs check their full read-only ELF extents; `readonly_ranges` identifies
the bytes a current-runtime consumer must compare with the mapped image. A
consumer follows the current object's Structure/ClassInfo chain to establish
ownership and interprets each union only after checking its attributes. These
formats follow
[`ClassInfo.h`](https://github.com/oven-sh/WebKit/blob/21a350edab3cbc4a789d6515e14213a408af6868/Source/JavaScriptCore/runtime/ClassInfo.h),
[`Lookup.h`](https://github.com/oven-sh/WebKit/blob/21a350edab3cbc4a789d6515e14213a408af6868/Source/JavaScriptCore/runtime/Lookup.h)
and
[`PropertySlot.h`](https://github.com/oven-sh/WebKit/blob/21a350edab3cbc4a789d6515e14213a408af6868/Source/JavaScriptCore/runtime/PropertySlot.h).
`native_global_layout()` exposes the checked Structure and lazy-initializer
fields. `native_intrinsic_number()` names supported creation identities from
[`Intrinsic.h`](https://github.com/oven-sh/WebKit/blob/21a350edab3cbc4a789d6515e14213a408af6868/Source/JavaScriptCore/runtime/Intrinsic.h).
The creation intrinsic and a current executable's tag are separate: the
no-JIT trampoline in
[`VM.cpp`](https://github.com/oven-sh/WebKit/blob/21a350edab3cbc4a789d6515e14213a408af6868/Source/JavaScriptCore/runtime/VM.cpp)
can replace that tag with NoIntrinsic. These native accessors require the known
compiler compatibility identity and leave current function/callback joins to
the consumer.
The exposed code, sections and table bytes are immutable. These records support
static analysis; application-level parser semantics remain the consumer's task.

The code region must be nonempty and begin after the ordered image sections,
at a 16 KiB page boundary. Image size and executable size obey the same page
alignment; every section, including an empty one, has an ordered, aligned
offset before the code region. These rules follow
[`AOTImage.cpp`](https://github.com/oven-sh/WebKit/blob/21a350edab3cbc4a789d6515e14213a408af6868/Source/JavaScriptCore/aot/image/AOTImage.cpp).
Program-table payloads are individually bounded and may alias: the compiler's
[`AOTTableParts.cpp`](https://github.com/oven-sh/WebKit/blob/21a350edab3cbc4a789d6515e14213a408af6868/Source/JavaScriptCore/aot/image/AOTTableParts.cpp)
shares identical bytes when appending tables. Their offsets cannot point into
the program-table directory.

`site_name()` reads a materialized property-site name, including the escaped
32-bit identifier form in `NamesOfSites`. `site_number_from_instance_offset()`
converts a native index-of-site-answers displacement using the image's recorded
instance sizes. `instance_layout()` exposes the corresponding region offsets.
It also exposes the exact global-binding record count and 24-byte record size,
so a binding selector need not treat page-alignment padding as additional rows.
`global_binding(number)` joins that row number to the retained identifier,
materialized label, identifier kind and four lookup/store flags. It checks the
whole name table and its exact agreement with the instance count. The format
and flag meanings follow
[`AOTOperationData.h`](https://github.com/oven-sh/WebKit/blob/21a350edab3cbc4a789d6515e14213a408af6868/Source/JavaScriptCore/aot/runtime/AOTOperationData.h)
and [`AOTGlobalBindings.h`](https://github.com/oven-sh/WebKit/blob/21a350edab3cbc4a789d6515e14213a408af6868/Source/JavaScriptCore/aot/runtime/AOTGlobalBindings.h).
The current binding value and cache state remain instance observations.
`recorded_options()` decodes the retained compilation options, including the
`inspector` and `replaced_builtins` admission flags read by `Instance::options()`.
`native_array_layout()` exposes the checked cell header, dense boxed indexing modes,
pristine flag and butterfly length fields. `instance_layout()` also identifies the
256-entry single-character string cache separately from closure cells, plus the
`number_tag` and `not_undefined_or_null_mask` word offsets in
[InstanceHeader and InstancePrefix](https://github.com/oven-sh/WebKit/blob/21a350edab3cbc4a789d6515e14213a408af6868/Source/JavaScriptCore/aot/runtime/AOTInstance.h).
These checked-ABI offsets let callers read the current words explicitly.
`runtime_operation_offset()` exposes the decoded runtime operation byte offsets
used by allocation, conversion and property-definition helpers, including the
separate NumberOfAnyValue and StringOfAnyValue conversions. Selected Array
allocation/growth, Set insertion and String splitting slots use the same ordered
[base declarations](https://github.com/oven-sh/WebKit/blob/21a350edab3cbc4a789d6515e14213a408af6868/Source/JavaScriptCore/aot/ir/schema/runtime-operations.def),
[property declarations](https://github.com/oven-sh/WebKit/blob/21a350edab3cbc4a789d6515e14213a408af6868/Source/JavaScriptCore/aot/ir/schema/runtime-property-operations.def)
and builtin declarations. The literal
RegExp creation slots follow the ordered [runtime builtin definitions](https://github.com/oven-sh/WebKit/blob/21a350edab3cbc4a789d6515e14213a408af6868/Source/JavaScriptCore/aot/ir/schema/runtime-builtin-operations.def).
Current callee and result semantics remain with the consumer. Instance ABI and
runtime-operation lookups require the compiler compatibility identity retained
in the image; unfamiliar identities remain unsupported while generic record
reads stay available. The operation definitions follow `AOTSchema.def`'s include
order and [`AOTRuntimeTable.h`](https://github.com/oven-sh/WebKit/blob/21a350edab3cbc4a789d6515e14213a408af6868/Source/JavaScriptCore/aot/runtime/AOTRuntimeTable.h);
the instance regions follow [`AOTInstanceLayout.h`](https://github.com/oven-sh/WebKit/blob/21a350edab3cbc4a789d6515e14213a408af6868/Source/JavaScriptCore/aot/runtime/AOTInstanceLayout.h).
`stub_key()` and `stub_addresses()` also expose the key's family number, form,
argument count, caller frame, optional register and immediate. Recognized family
names and their `never_returns` property require that same compiler identity;
unsupported family semantics are `None`. The key bit fields and exception/call
families come from [`AOTStubKey.h`](https://github.com/oven-sh/WebKit/blob/21a350edab3cbc4a789d6515e14213a408af6868/Source/JavaScriptCore/aot/stubs/AOTStubKey.h)
and the ordered includes in `AOTStubFamilies.def`.

`slot_handler(table, kind)` and `answer_handler(table, form)` read the retained
handler code offsets; their corresponding `*_instance_offset()` methods give
the checked runtime pointer-table locations. Slot kinds and site-answer forms
are separate namespaces. Answer forms follow `SiteAnswers::bitsOf`: field-name
tables bias the form index, while further-answer tables keep that index and may
select a different target stub. All tables have 28 stored positions; the last
twelve positions in each answer table must contain the absent sentinel. The
accessors check the complete section extent and every non-absent code offset.
The format is defined by
[`AOTRuntimeRecords.h`](https://github.com/oven-sh/WebKit/blob/21a350edab3cbc4a789d6515e14213a408af6868/Source/JavaScriptCore/aot/runtime/AOTRuntimeRecords.h),
[`AOTStubsPropertyKeys.h`](https://github.com/oven-sh/WebKit/blob/21a350edab3cbc4a789d6515e14213a408af6868/Source/JavaScriptCore/aot/stubs/AOTStubsPropertyKeys.h)
and `AOTImageBuilder.cpp::encodeSlotHandlers`. Runtime-operation names also
include `StringImplsAreEqual` and `StringsAreEqual`; these identify table slots,
with the actual callee and its register preservation left to the consumer.

`can_handle()` returns false for compiled-program graphs because it tests
source patchability. `source_modules()`, `read_source()`, every JavaScript
extraction API, repacking, compaction and tweakcc recovery refuse these graphs
with `NotImplementedError`, including identity edits and graphs that retain
source bytes. The tweakcc recovery reader also refuses the compiled-program
flag when its record has been discarded. It must not turn missing source into
an empty JavaScript program or discard the AOT program as an ordinary cache.
`extract` reports the refusal before creating an output file.

The installed Claude Code 2.1.340 has graph flags `0x417f`, 155 file records,
and a 224-byte compiled-program record with seven entries and program flags 0.
Its image starts at blob offset 16,376 and is 206,520,320 bytes long. Five
executable JavaScript file records store empty contents. Two native-addon files
also have compiled entries; each shares an engine module ID with its JavaScript
wrapper, so module IDs are not required to be unique. Asset bytes remain readable
through the file table. Synthetic fixtures cover ELF and PE, both module-record
sizes and wrapper sizes, malformed records and rejected editing operations.

`closure_request()` decodes the allocation/capture request passed to
`NewClosureSlow`, including slim/full closure kind, closure number and capture
count. It follows
[`AOTConvention.h`](https://github.com/oven-sh/WebKit/blob/21a350edab3cbc4a789d6515e14213a408af6868/Source/JavaScriptCore/aot/stubs/AOTConvention.h)
under the same ABI guard. Reserved bits, out-of-range closure numbers and
unsupported capture counts are rejected.

`builtin_cell(number)` preserves the distinction between an image cell index
and a linked-runtime builtin ID, returning the retained key's object/getter/
setter/value kind and numeric ID. `builtin_member_policy()` returns the image's
constant members, members read by watch byte, explicitly unlocked members, and
pairs of opened holder/name IDs. Constants preserve their order by holder and
member; opened names preserve their pair structure. These layouts follow
[`AOTProgramTables.h`](https://github.com/oven-sh/WebKit/blob/21a350edab3cbc4a789d6515e14213a408af6868/Source/JavaScriptCore/aot/object/AOTProgramTables.h)
and [`AOTBuiltinTableRealm.h`](https://github.com/oven-sh/WebKit/blob/21a350edab3cbc4a789d6515e14213a408af6868/Source/JavaScriptCore/aot/builtins/AOTBuiltinTableRealm.h)
under the same compiler-identity guard. Names and semantics of a numeric builtin
ID require a separately established linked-runtime table relation.

## Repairing other tools' output

- `extract` and `modules` read a binary rebuilt by tweakcc's full serializer
  (main at `a806feb`) with a separate reader and say so on stderr. `extract` also
  recovers source that tweakcc stored as UTF-8 under a stale Latin-1 tag. With
  `--strict` both refuse such a binary. The library's strict entry points
  (`extract_js`, `repack_with_js` and the others) refuse it with an error that
  says to run `recover-tweakcc`; `extract_tweakcc_js()` reads it.
- `recover-tweakcc` with `--reference <original>` checks that everything except
  the edited sources matches the original, then replays the edited sources onto
  the original with the normal writer, which restores the optional records tweakcc
  dropped and keeps the caches of unedited modules. Without a reference it builds a
  graph with source and assets only and no compiled caches. tweakcc's serializer
  drops the runtime-options record, so a binary that had one can only be recovered
  with a reference; without it the command fails with `tweakcc discarded runtime
  options; a matching reference is required`.
- `compact` removes the space that append-style writers leave behind. It needs the
  original binary and accepts only an append history it can verify, or an exact
  replay. It returns the input unchanged when replay would not make the file
  smaller. After an external writer appends an empty source body and the normal
  writer then regrows it, compaction refuses with `binary is neither a verified
  append lineage nor canonical replay`.

## Tests

Run native checks on disposable copies, from `/`, with a clean environment and
fresh HOME, XDG, CLAUDE_CONFIG_DIR and TMPDIR directories. Use synthetic
credentials, `ANTHROPIC_BASE_URL=http://127.0.0.1:9`,
`CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL=1`,
`CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, `GIT_SSH_COMMAND=false`,
`GIT_ALLOW_PROTOCOL=file`, and `DBUS_SESSION_BUS_ADDRESS=disabled:`. Put
recording `ssh` and `gh` stubs first on PATH, and use the Node executable rather
than its snap launcher. Point the six uppercase/lowercase HTTP, HTTPS and ALL
proxy variables at the closed loopback port. Trace `execve`, `connect`, `sendto`,
`sendmsg` and `sendmmsg` with `strace -f --seccomp-bpf` and inspect the results.

From the repository root:

```sh
# Synthetic binary tests, compiler orchestration tests and real process-group checks.
python3 -I -B -m unittest discover -s . -v
```

The [development comparison reference](tests/recompile-reference/README.md)
preserves the research comparer, planted pairs, matcher probes and their
third-party licences. Its [draft R1 specification](docs/recompile-comparison-draft.md)
states the intended outcomes separately from the reference's results. These
Node tools are separate from `compile`/`recompile` and the Python test suite.

In the isolated environment described above, from `/`:

```sh
# 130 synthetic checks and runtime checks on patched copies of the binary.
# CLAUDE_PFG_STRICT_GATES=gate1,gate2,... turns a skipped check into a failure.
# bun_handler.py selftest also runs these checks.
python3 /path/to/bun-handler/test_bun_handler.py /path/to/disposable-claude-copy

# Additional runtime checks for linked bytecode.
python3 /path/to/bun-handler/validate_linked_bytecode.py /path/to/disposable-claude-copy

# Compile fixtures with the embedded runtime, then exercise their generated code.
python3 /path/to/bun-handler/validate_embedded_compiler.py /path/to/disposable-claude-copy

# Rebuild the application, compare startup and local-API behavior, then rebuild edited source.
python3 /path/to/bun-handler/validate_recompile.py /path/to/disposable-claude-copy
```

For randomized checks, set `handler` to the absolute clone path and run from a
disposable working directory. A failed run keeps its fixtures in a
`review-property-failure-*` directory there.

```sh
handler=/path/to/bun-handler
python3 -I -B "$handler/property_probe.py" "$handler"
python3 -I -B "$handler/pe_property_probe.py" "$handler"
python3 -I -B "$handler/run_review_probe.py" property --fixtures 1200
```

The `validate_*.py` scripts, `extra_windows_runtime.py`, `audit_pe_storage.py`
and `run_review_probe.py runtime` check edited binaries at run time. Some need
Node and TypeScript (`TYPESCRIPT_PATH`) to run the tweakcc helpers in
`reference/`, and the Windows checks need Wine. `reference/` holds the tweakcc
`nativeInstallation.ts` snapshots (main at `a806feb`, PR #987 at `db7f183`; MIT,
see `reference/TWEAKCC_LICENSE`) and the Node scripts that produce fixtures with
them. No test runs node-lief or the tweakcc installer. `review_probes/` holds an
independent review's probe scripts, unchanged.

Windows binaries have been run only as 2.1.263 under Wine; the new graph records
on PE, the other wrapper widths and the 36-byte module records are covered by
synthetic fixtures only.

The checked runtime operation map includes `NewArray` (58) and
`NewArrayOfHoles` (61), whose pointer-table offsets are `0x1d0` and `0x1e8`.
Their identities follow the ordered runtime declarations under the supported
compiler ABI; normal-return Array and allocator semantics belong to consumers.

The same checked runtime operation map exposes `GetGeneric` (373), at pointer-table
offset `0xba8`. The index follows 312 general operations and property-operation
index 61 in the pinned `aot/ir/schema/runtime-property-operations.def`. It is
subject to the same checked compiler-schema identity.

`HashStringImpl` is runtime operation 548, at pointer-table offset `0x1120`,
under the same checked compiler-schema identity. The ordered builtin runtime
declarations place it between the string equality and parsing leaves; its
current native target, result and preservation are consumer conditions.


`compiled_program_records.array_profile_layout()` decodes the checked compiler
schema's contiguous 8-byte ArrayAllocationProfile span and its adjacent
last-array words inside Statics. `offset` and `last_arrays_offset` are relative
to Statics; the corresponding `instance_offset` fields are signed instance
addresses. The retained distance equals the first, unmerged cleared-on-GC
range's size; all cleared ranges must be aligned, ordered and fully bounded.
Zero distance returns `None`. The view identifies typed storage, while current
profile values and runtime allocator behavior remain with semantic consumers.
The format relation is emitted by pinned `aot/image/AOTStaticsLayout.cpp`
(`placeArrayProfiles`, before the other cleared ranges) and
`aot/image/AOTStaticsTables.cpp` (`encodeStaticsTables`); record definitions are
in `aot/runtime/AOTOperationData.h` and `AOTArrayAllocationProfile.h` at WebKit
revision `21a350edab3cbc4a789d6515e14213a408af6868`.
