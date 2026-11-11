// Minimal pairs written for this review: one per allowed class of R1-RULES.md, with the
// original in minified style and the rebuilt differing only by that class, followed by probes
// of things R1 refuses. [name, original, rebuilt, note]. Names starting with "r1-" are allowed
// classes (same meaning, should be accepted); names starting with "refuse-" change meaning or
// are outside R1's list.
export const pairs = [
  // Entry 1, printing.
  ['r1-quote-style', "export const v='abc';", 'export const v="abc";', 'string quote style'],
  ['r1-string-escape', 'export const v="\\x41bc";', 'export const v="Abc";', 'same string value, different escape'],
  ['r1-number-spelling', 'export const v=0x10;', 'export const v=16;', 'same number, different spelling'],
  ['r1-number-exponent', 'export const v=1e3;', 'export const v=1000;', 'same number, different spelling'],
  ['r1-void0-undefined', 'export function f(a){return a===void 0}', 'export function f(a){return a===undefined}', 'void 0 printed as undefined'],
  ['r1-not0-true', 'export const v=!0;', 'export const v=true;', '!0 printed as true'],
  ['r1-not1-false', 'export const v=!1;', 'export const v=false;', '!1 printed as false'],
  ['r1-inf', 'export const v=1/0;', 'export const v=Infinity;', '1/0 printed as Infinity'],
  ['r1-neg-inf', 'export const v=-1/0;', 'export const v=-Infinity;', '-1/0 printed as -Infinity'],
  ['r1-paren-single', 'export function f(r,a){return r((a)?.b)}', 'export function f(r,a){return r(a?.b)}', 'parentheses around one token'],
  ['r1-semicolon-before-brace', 'export function f(g){g()}', 'export function f(g){g();}', 'semicolon before }'],
  ['r1-line-breaks', 'export function f(g,h){g();h()}', 'export function f(g, h) {\n  g();\n  h()\n}', 'white space and line breaks only'],
  ['r1-comment-dropped', 'export function f(){/* note */return 1}', 'export function f(){return 1}', 'ordinary comment dropped'],
  ['r1-banner-and-path-comment', '// @bun @bytecode\n// (c) Example. All rights reserved.\n// Version: 1\nexport const v=1;', '// @bun @bytecode\n// m.js\nexport const v=1;', 'banner replaced by path comment'],
  // Entry 2, folds.
  ['r1-fold-conditional', 'export function f(a,b){return!1?a():b()}', 'export function f(a,b){return b()}', 'conditional with constant test folded'],
  ['r1-fold-and', 'export function f(a){return!1&&a()}', 'export function f(a){return!1}', '&& with constant-false left keeps the left'],
  ['r1-dead-if-emptied', 'export function f(g){if(!1){g()}}', 'export function f(g){if(!1){}}', 'dead if branch emptied'],
  ['r1-constant-operand-in-test', 'export function f(x,a){if(x||!1)a()}', 'export function f(x,a){if(x)a()}', 'constant operand removed in a test'],
  ['r1-unused-conditional', 'export function f(x,y){x?y:void 0}', 'export function f(x,y){x&&y}', 'unused conditional printed as &&'],
  // Entry 3, removals.
  ['r1-unused-right-operand', 'export function f(d){d.p??[];return 1}', 'export function f(d){d.p;return 1}', 'unused right operand of ?? removed'],
  // Entry 4.
  ['r1-block-function-as-let', 'export function f(x){if(x){function k(){return 1}return k()}}', 'export function f(x){if(x){let k=function(){return 1};return k()}}', 'block function printed as let at the block start'],
  // Entry 5.
  ['r1-destructuring-merge', 'var X=g();var a=X.p,b=X.q;export{a,b};', 'var X=g();var{p:a,q:b}=X;export{a,b};', 'destructuring merge'],
  // Entry 6.
  ['r1-export-default-lowered', 'export default g();', 'var m_default=g();export{m_default as default};', 'export default expression as var plus export clause'],
  // Entry 7.
  ['r1-nested-rename', 'export function f(n){let r=n+1;return r}', 'export function f(n2){let r2=n2+1;return r2}', 'one-to-one renaming of nested bindings'],
  // Entry 8.
  ['r1-export-clause-sorted', 'var b=1,a=2;export{b,a};', 'var b=1,a=2;export{a,b};', 'export clause sorted'],
  ['r1-import-moved-to-top', 'var x=1;import{a}from"./a.js";export{x,a};', 'import{a}from"./a.js";var x=1;export{x,a};', 'import declaration moved to the top (imports are hoisted)'],

  // Outside R1's list or a change of meaning.
  ['refuse-top-level-rename-name-read', 'function a(){return 1}export const v=a.name;', 'function c(){return 1}export const v=c.name;', 'v is "a" in the original and "c" in the rebuilt'],
  ['refuse-nested-function-rename-name-read', 'export function f(){function a(){}return a.name}', 'export function f(){function c(){}return c.name}', 'f() returns "a" in the original and "c" in the rebuilt (R1 entry 7 allows it with a printed count)'],
  ['refuse-class-rename-name-read', 'class A{}export const v=A.name;', 'class B{}export const v=B.name;', 'v is "A" in the original and "B" in the rebuilt'],
  ['refuse-private-rename', 'export class S{#a=1;r(){return this.#a}}', 'export class S{#b=1;r(){return this.#b}}', 'private name renamed; not on R1\'s list'],
  ['refuse-label-rename', 'export function f(){a:for(;;){break a}}', 'export function f(){b:for(;;){break b}}', 'label renamed; not on R1\'s list'],
  ['refuse-dead-unbound-rename', 'export function f(v){if(!1){foo(v)}return v}', 'export function f(v){if(!1){bar(v)}return v}', 'unbound name in dead code changed; not on R1\'s list'],
  ['refuse-object-shorthand', 'export function f(a){return{a}}', 'export function f(a){return{a:a}}', 'shorthand property printed long; same meaning, not on R1\'s list'],
  ['refuse-import-alias-rename', 'import{a}from"./m.js";export const v=a();', 'import{a as b}from"./m.js";export const v=b();', 'import local renamed; top-level rename, not on R1\'s list'],
  ['refuse-top-level-swap-effects', 'g();h();export const v=1;', 'h();g();export const v=1;', 'g and h run in the other order'],
  ['refuse-top-level-var-swap-tdz', 'export let a=1;export const b=a+1;', 'export const b=a+1;export let a=1;', 'the rebuilt throws a ReferenceError'],
  ['refuse-import-order', 'import"./a.js";import"./b.js";export const v=1;', 'import"./b.js";import"./a.js";export const v=1;', 'b.js is evaluated before a.js'],
  ['refuse-top-level-dup-removed', 'g();g();export const v=1;', 'g();export const v=1;', 'g runs once instead of twice'],
  ['refuse-use-strict-removed', '"use strict";export const v=1;', 'export const v=1;', 'directive removed (module code is strict anyway)'],
];
