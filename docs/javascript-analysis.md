# JavaScript syntax and bindings

`js/facts.mjs` owns the TypeScript parser and JavaScript binding model used by
bun-handler's source analysis and the pfg adapter. The module exports `Facts`
for direct tree access and `runFactsProtocol(revision)` for pfg's existing
JSON-lines requests. Importing it does not start a process or read input.

Each `Facts` instance receives `{index, name, text}`. It exposes `sourceFile`,
`resolve(identifier)`, `reference(identifier)` and the existing syntax, binding,
occurrence and operation queries. Positions are UTF-16 offsets. Local bindings
have module/position IDs; unbound names retain their spelling; an implicit
`arguments` binding is identified separately. A binding that the model cannot
establish retains its refusal reason.

The TypeScript program reads one supplied source file through an in-memory
host. Module resolution, ambient libraries and project configuration are
excluded from that host, so the caller's directory and installed `@types`
packages do not change binding identities. The analysis does not evaluate
JavaScript modules.

The parser is the existing pfg TypeScript dependency. Reusing its binding model
keeps its JavaScript scope corrections, duplicate-declaration checks and
refusals in one implementation. Direct tree access avoids serializing complete
modules through the pfg protocol. The source-rebuild comparison will use that
interface and its separately specified transformation conditions.

## Protocol adapter

The pfg launcher imports `runFactsProtocol` and supplies the integer read from
`pfg/REVISION`. Its hello message, requests, replies and error records keep the
existing pfg format. The shared module does not assign a pfg revision.

```js
import { runFactsProtocol } from './bun-handler/js/facts.mjs';
await runFactsProtocol(revision);
```

`js/vendor/typescript` contains the runtime and its licences. The reader and
source writer continue to use Python's standard library. Direct JavaScript
analysis can run in Node or in a supplied source executable's embedded Bun.

## Verification

Run the shared protocol tests with a direct Node executable:

```sh
node --test tests/js/facts.test.mjs
```

`validate_javascript_facts.py SOURCE_EXECUTABLE` patches a temporary entrypoint,
uses the compiler's isolated environment and process cleanup, and checks the
same binding results through that executable's Bun runtime. It does not launch
the original application. Compiler/native validation requires the repository's
usual explicit source executable and isolation setup.

Parsed trees remain immutable during analysis. Sibling positions and each
spelling's resolved symbol groups are cached, so repeated short minified names
do not rescan every other scope. Public handles, occurrence order and refusal
records remain unchanged. The indexing tests also check that returned child
lists are independent and that separate modules keep distinct bindings.
