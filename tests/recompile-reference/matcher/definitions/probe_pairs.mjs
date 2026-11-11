// Extra probes written for this review (not part of the 82 planted pairs).
export const pairs = [
  ['probe-top-call-swap', 'g();h();export const v=1;', 'h();g();export const v=1;', 'g and h run in the other order'],
  ['probe-top-var-swap', 'export var a=g();export var b=h();', 'export var b=h();export var a=g();', 'g and h run in the other order'],
  ['probe-import-swap', 'import"./a.js";import"./b.js";export const v=1;', 'import"./b.js";import"./a.js";export const v=1;', 'b.js is evaluated before a.js'],
  ['probe-fn-body-swap', 'export function f(){g();h()}', 'export function f(){h();g()}', 'g and h run in the other order'],
  ['probe-top-use-before-def', 'export let a=1;export const b=a+1;', 'export const b=a+1;export let a=1;', 'the rebuilt throws a ReferenceError (TDZ)'],
  ['probe-top-dup', 'g();g();export const v=1;', 'g();export const v=1;', 'g runs once instead of twice'],
];
