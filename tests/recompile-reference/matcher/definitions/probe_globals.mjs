// Probes written for this review: TypeScript gives `undefined`, `globalThis` and `arguments` a
// checker symbol without a declaration in the file, so the matcher treats them as lexical
// bindings (FREE) that its one-to-one map may pair with each other.
export const pairs = [
  ['probe-undefined-vs-arguments', 'export function f(){return undefined}', 'export function f(){return arguments}', 'returns undefined in the original and the arguments object in the rebuilt'],
  ['probe-undefined-vs-globalThis', 'export const v=undefined;', 'export const v=globalThis;', 'v is undefined in the original and the global object in the rebuilt'],
  ['probe-globalThis-vs-arguments', 'export function f(){return globalThis}', 'export function f(){return arguments}', 'the global object against the arguments object'],
  ['probe-swap-undefined-globalThis', 'export const a=undefined,b=globalThis;', 'export const a=globalThis,b=undefined;', 'a and b exchange values'],
  ['probe-undefined-vs-undefined', 'export const v=undefined;', 'export const v=undefined;', 'CONTROL, identical'],
  ['probe-undefined-vs-NaN', 'export const v=undefined;', 'export const v=NaN;', 'undefined against NaN'],
  ['probe-undefined-vs-local', 'export function f(){return undefined}', 'export function f(){let u;return u}', 'different event counts; control for the mechanism'],
];
