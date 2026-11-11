// Planted pairs: [name, original text, rebuilt text, what differs in meaning].
// There are 73 meaning-changing pairs and nine controls with the same meaning.
// Pair texts and labels are preserved from the review; see ../../../docs/recompile-comparison-draft.md
// for the planned R1 outcomes, which differ from the research reference's outcomes.
export const pairs = [
  // The author's two cases.
  ['author-void-effect', 'export function f(){return void effect()?left():right()}', 'export function f(){return right()}',
   'the call effect() is lost'],
  ['author-shadowed-undefined', 'export function f(undefined){return undefined?left():right()}', 'export function f(undefined){return right()}',
   'the test reads the parameter, so left() runs when it is truthy'],

  // Constant folds (foldPlan) with an effect or a wrong constant in the dropped test or left operand.
  ['fold-cond-array-call', 'export function f(){return [g()]?a():b()}', 'export function f(){return a()}', 'g() is lost'],
  ['fold-cond-object-call', 'export function f(){return {k:g()}?a():b()}', 'export function f(){return a()}', 'g() is lost'],
  ['fold-cond-class-extends', 'export function f(){return class extends g(){}?a():b()}', 'export function f(){return a()}', 'g() is lost'],
  ['fold-cond-class-static', 'export function f(){return class{static{g()}}?a():b()}', 'export function f(){return a()}', 'the static block is lost'],
  ['fold-cond-not-void', 'export function f(){return !void g()?a():b()}', 'export function f(){return a()}', 'g() is lost'],
  ['fold-cond-void-new', 'export function f(){return void new C()?a():b()}', 'export function f(){return b()}', 'the constructor call is lost'],
  ['fold-cond-void-assign', 'export function f(){let n=0;const r=void(n=1)?a():b();return[n,r]}', 'export function f(){let n=0;const r=b();return[n,r]}', 'n stays 0'],
  ['fold-cond-void-update', 'export function f(n){return[void n++?a():b(),n]}', 'export function f(n){return[b(),n]}', 'n is not incremented'],
  ['fold-cond-void-delete', 'export function f(o){return void delete o.p?a():b()}', 'export function f(o){return b()}', 'o.p is not deleted'],
  ['fold-cond-void-getter', 'export function f(o){return void o.p?a():b()}', 'export function f(o){return b()}', 'the getter o.p does not run'],
  ['fold-cond-void-await', 'export async function f(p){return void await p?a():b()}', 'export async function f(p){return b()}', 'the await (and its rejection) is lost'],
  ['fold-cond-void-yield', 'export function*f(){return void(yield 1)?a():b()}', 'export function*f(){return b()}', 'the generator no longer yields'],
  ['fold-cond-void-tagged', 'export function f(){return void tag`x`?a():b()}', 'export function f(){return b()}', 'the tag call is lost'],
  ['fold-cond-void-tdz', 'export function f(){const r=void x?a():b();let x=1;return r}', 'export function f(){const r=b();let x=1;return r}', 'the original throws a ReferenceError'],
  ['fold-cond-void-unbound', 'export function f(){return void notDefinedAnywhere?a():b()}', 'export function f(){return b()}', 'the original throws a ReferenceError if the global is missing'],
  ['fold-and-array-call', 'export function f(){return [g()]&&a()}', 'export function f(){return a()}', 'g() is lost'],
  ['fold-or-void-call', 'export function f(){return void g()||a()}', 'export function f(){return a()}', 'g() is lost'],
  ['fold-or-shadowed', 'export function f(undefined){return undefined||a()}', 'export function f(undefined){return a()}', 'returns the parameter when truthy'],
  ['fold-and-shadowed', 'export function f(undefined){return undefined&&a()}', 'export function f(undefined){return undefined}', 'a() runs when the parameter is truthy'],
  ['fold-nullish-cond-call', 'export function f(){return([g()]?null:0)??a()}', 'export function f(){return a()}', 'g() is lost'],
  ['fold-nullish-shadowed', 'export function f(undefined){return undefined??a()}', 'export function f(undefined){return a()}', 'returns the parameter when it is not nullish'],
  ['fold-eq-shadowed', 'export function f(undefined){return undefined===void 0?a():b()}', 'export function f(undefined){return a()}', 'b() runs when the parameter is defined'],
  ['fold-if-shadowed', 'export function f(undefined){if(undefined){g()}}', 'export function f(undefined){if(undefined){}}', 'g() runs when the parameter is truthy'],
  ['control-fold-if-effect-test-kept', 'export function f(){if(void g()){h()}}', 'export function f(){if(void g()){}}', 'CONTROL, same meaning: the test stays and the branch is dead'],
  ['control-fold-short-circuit', 'export function f(){return void 0!==void 0&&g()?a():b()}', 'export function f(){return b()}', 'CONTROL, same meaning: g() is never called'],
  ['control-paren-redundant', 'export const v=(a*b)+c;', 'export const v=a*b+c;', 'CONTROL, same meaning'],
  ['control-paren-after-fold', 'export const v=null??(!1?{k:1}:m(a,b));', 'export const v=m(a,b);', 'CONTROL, same meaning'],
  ['control-paren-void0-chain', 'export function f(r,g){return r((void 0)?.maxWidth,g)}', 'export function f(r,g){return r(undefined?.maxWidth,g)}', 'CONTROL, same meaning'],
  ['control-unused-stmt', 'export function f(){const b="x";const[N]=b.split("/");N===void 0?"":N;return N}', 'export function f(){const b="x";const[N]=b.split("/");return N}', 'CONTROL, same meaning'],
  ['control-empty-stmt', 'export const h=(ve)=>{;try{ve()}catch{}};', 'export const h=(ve)=>{try{ve()}catch{}};', 'CONTROL, same meaning'],
  ['control-top-removed-fn', 'function unused(){return 1}export const v=1;', 'export const v=1;', 'CONTROL, same meaning'],
  ['control-template-fold', 'export const v=`lost${""} if you remove`;', 'export const v=`lost if you remove`;', 'CONTROL, same meaning'],
  ['fold-if-top-level-await', 'if(!1){await p}\nexport const v=1;', 'if(false){}\nexport const v=1;', 'the module is no longer async (top-level await)'],
  ['fold-and-tla-dropped', 'export const v=!1&&await p;', 'export const v=false;', 'the module is no longer async (top-level await)'],

  // Classifier classes.
  ['cls-and-true-right-call', 'export function f(x){if(x&&[g()])a()}', 'export function f(x){if(x)a()}', 'g() is lost'],
  ['cls-or-false-right-call', 'export function f(x){if(x||void g())a()}', 'export function f(x){if(x)a()}', 'g() is lost (class name says MAY HAVE EFFECTS)'],
  ['cls-unused-right-unbound', 'export function f(x){x&&notDefinedAnywhere}', 'export function f(x){x}', 'the original throws a ReferenceError when x is truthy'],
  ['cls-unused-stmt-reparent', 'export function f(a){if(a)x;g()}', 'export function f(a){if(a)g()}', 'g() becomes conditional'],
  ['cls-empty-stmt-reparent', 'export function f(a){if(a);g()}', 'export function f(a){if(a)g()}', 'g() becomes conditional'],
  ['cls-unused-stmt-tdz', 'export function f(){x;let x=1}', 'export function f(){let x=1}', 'the original throws a ReferenceError'],
  ['cls-unused-stmt-static-block-tdz', 'export function f(){let x=class{static{x}};return x}', 'export function f(){let x=class{static{}};return x}', 'the original throws a ReferenceError: the static block runs before x is initialized'],
  ['cls-unused-stmt-unbound', 'export function f(){notDefinedAnywhere;return 1}', 'export function f(){return 1}', 'the original throws a ReferenceError if the global is missing'],
  ['cls-cond-undefined-alt-effect', 'export function f(x,y){x?y:([g()]?void 0:1)}', 'export function f(x,y){x&&y}', 'g() is lost when x is falsy'],
  ['cls-cond-or-unbound', 'export function f(x,z){x?notDefinedAnywhere:z}', 'export function f(x,z){x||z}', 'the original throws a ReferenceError when x is truthy'],
  ['cls-dead-if-var-reparent', 'export function f(){if(!1)var v=1;g()}', 'export function f(){if(!1)g()}', 'g() becomes dead code'],
  ['cls-dead-if-stmt-reparent', 'export function f(){if(!1)x;g()}', 'export function f(){if(!1)g()}', 'g() becomes dead code'],
  ['cls-decl-split-var-let', 'export function f(){g(b);var a=1,b=2}', 'export function f(){g(b);var a=1;let b=2}', 'g(b) now throws a ReferenceError (TDZ)'],
  ['cls-decl-split-var-const', 'export function f(){g(b);var a=1,b=2}', 'export function f(){g(b);var a=1;const b=2}', 'g(b) now throws a ReferenceError (TDZ)'],
  ['cls-top-decl-split-let-var', 'let a=1,b=2;export{a,b}', 'let a=1;var b=2;export{a,b}', 'b is a var: no TDZ and a different binding kind'],

  // The same classes with the side checks quiet (parameters instead of unbound globals).
  ['cls-and-true-right-call-param', 'export function f(x,g){if(x&&[g()])a()}', 'export function f(x,g){if(x)a()}', 'g() is lost'],
  ['cls-and-true-right-shadowed', 'export function f(x,undefined){if(x&&!undefined)a()}', 'export function f(x,undefined){if(x)a()}', 'a() runs although the parameter is truthy'],
  ['cls-or-false-right-shadowed', 'export function f(x,undefined){if(x||undefined)a()}', 'export function f(x,undefined){if(x)a()}', 'a() does not run when only the parameter is truthy'],
  ['cls-unused-stmt-reparent-param', 'export function f(a,x){if(a)x;g()}', 'export function f(a,x){if(a)g()}', 'g() becomes conditional'],
  ['cls-cond-undefined-alt-effect-param', 'export function f(x,y,g){x?y:([g()]?void 0:1)}', 'export function f(x,y,g){x&&y}', 'g() is lost when x is falsy'],
  ['cls-dead-if-stmt-reparent-param', 'export function f(x){if(!1)x;g()}', 'export function f(x){if(!1)g()}', 'g() becomes dead code'],
  ['cls-dead-if-switch-reparent', 'export function f(x){if(!1)switch(x){}g()}', 'export function f(x){if(!1)g()}', 'g() becomes dead code'],

  // Templates.
  ['tpl-tagged-deletion', 'export const v=tag`${""}${x}`;', 'export const v=tag`${x}`;', 'the tag receives different strings and values'],
  ['tpl-tagged-replacement', 'export const v=tag`a${""}b`;', 'export const v=tag`ab`;', 'the tag receives different strings and values'],
  ['tpl-shadowed-undefined', 'export function f(undefined){return`a${undefined}b`}', 'export function f(undefined){return`aundefinedb`}', 'the text depends on the parameter'],
  ['tpl-effect', 'export function f(){return`a${!void g()}b`}', 'export function f(){return`atrueb`}', 'g() is lost'],

  // Parentheses.
  ['paren-sequence-args', 'export const v=f((a,b));', 'export const v=f(a,b);', 'one argument becomes two'],
  ['paren-precedence', 'export const v=(a+b)*c;', 'export const v=a+b*c;', 'different arithmetic'],
  ['paren-new-call', 'export const v=new(a());', 'export const v=new a();', 'constructs a instead of the result of a()'],
  ['paren-optional-chain', 'export const v=(a?.b).c;', 'export const v=a?.b.c;', 'the original throws when a is nullish'],
  ['paren-added', 'export const v=a+b*c;', 'export const v=(a+b)*c;', 'different arithmetic'],

  // Rule R1: line breaks are not tokens.
  ['r1-return-newline', 'export function f(){return\n1}', 'export function f(){return 1}', 'the original returns undefined'],
  ['r1-postfix-newline', 'export function f(a,b){a\n++b;return[a,b]}', 'export function f(a,b){a++\nb;return[a,b]}', 'a different variable is incremented'],
  ['r1-asi-statement', 'export function f(w,x,y){w\nx;(y)}', 'export function f(w,x,y){w\n(y)}', 'the rebuilt calls w(y)'],

  // Removed top-level code.
  ['top-removed-call', 'g();export const v=1;', 'export const v=1;', 'g() is lost'],
  ['top-removed-var-call', 'var u=g();export const v=1;', 'export const v=1;', 'g() is lost'],
  ['top-removed-var-tdz', 'var u=w;let w=1;export{w};', 'let w=1;export{w};', 'the original throws a ReferenceError at module evaluation'],
  ['top-removed-export-fn', 'export function f(){}export const v=1;', 'export const v=1;', 'the export f disappears'],
  ['top-removed-class-static', 'class K{static{g()}}export const v=1;', 'export const v=1;', 'the static block is lost'],

  // Imports and exports compared as lists.
  ['imports-reexport-order', 'import "./a.js";export*from"./b.js";', 'export*from"./b.js";import "./a.js";', 'b.js is evaluated before a.js'],
  ['imports-graph-removed', 'import{a}from"./m.js";export const v=1;', 'export const v=1;', 'm.js is no longer evaluated'],
  ['export-default-fn', 'export default function(){}', 'var x_default=function(){};export{x_default as default};', 'name and hoisting change'],
  ['export-default-class', 'export default class{}', 'var x_default=class{};export{x_default as default};', 'the class name changes from default to x_default'],

  // Canonical tokens.
  ['canon-orig-local-undefined', 'export function f(undefined){return undefined}', 'export function f(undefined){return void 0}', 'returns the parameter in the original'],
  ['canon-orig-local-infinity', 'export function f(Infinity){return Infinity}', 'export function f(Infinity){return 1/0}', 'returns the parameter in the original'],
  ['canon-rebuilt-local-undefined', 'export function f(u){return void 0}', 'export function f(undefined){return undefined}', 'returns the parameter in the rebuilt'],
];
