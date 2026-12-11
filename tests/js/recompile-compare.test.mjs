import test from 'node:test';
import assert from 'node:assert/strict';
import {compareModule,compareGraph,RecompileDifference} from '../../js/recompile_compare.mjs';
import {pairs as planted} from '../recompile-reference/planted/pairs.mjs';
import {pairs as classes} from '../recompile-reference/matcher/definitions/r1_class_pairs.mjs';
const controls=new Set(['control-fold-short-circuit','control-paren-redundant',
 'control-paren-after-fold','control-paren-void0-chain','control-unused-stmt',
 'control-empty-stmt','control-template-fold']);
for(const [name,a,b]of planted) test('planted: '+name,()=>{
 if(controls.has(name)) assert.ok(compareModule(a,b));
 else assert.throws(()=>compareModule(a,b),RecompileDifference);
});
for(const [name,a,b]of classes) test('class: '+name,()=>{
 // Python checks the banner against the original graph prefix.
 if(name==='r1-banner-and-path-comment') return;
 const accept=name.startsWith('r1-') || name==='refuse-nested-function-rename-name-read';
 const run=()=>compareGraph([{name:'/module.js',before:a,after:b}]);
 if(accept) assert.ok(run()); else assert.throws(run,RecompileDifference);
});
const refused=[
 ['bare require','require;export const x=1','export const x=1'],
 ['bare module','module;export const x=1','export const x=1'],
 ['bare exports','exports;export const x=1','export const x=1'],
 ['unbound typeof','typeof ACCESSOR;export const x=1','export const x=1'],
 ['typeof TDZ','export function f(){typeof x;let x=1}','export function f(){let x=1}'],
 ['switch TDZ','export function f(n){switch(n){case 1:let x=1;break;case 2:x;return 2}}',
  'export function f(n){switch(n){case 1:let x=1;break;case 2:return 2}}'],
 ['loop iterable TDZ','export function f(){for(let x of(x?[]:[])){} }',
  'export function f(){for(let x of[]){} }'],
 ['closure TDZ','export function f(){let g=()=>{x;};g();let x=1}',
  'export function f(){let g=()=>{};g();let x=1}'],
 ['parameter TDZ','export function f(a=(()=>{b;return 1})(),b=2){}',
  'export function f(a=(()=>{return 1})(),b=2){}'],
 ['free exports rewrite','exports.value=1;export{}','const exports={value:1};export{}'],
 ['free module rewrite','module.exports.value=1;export{}','const module={exports:{value:1}};export{}'],
 ['commonjs wrapper','require("x");export const v=1',
  'var f=()=>{require("x")};f();export const v=1'],
 ['reflect getter','var a=Reflect.p,b=Reflect.q;export{a,b}','var{p:a,q:b}=Reflect;export{a,b}'],
 ['import read merge','import X from "x";var a=X.p,b=X.q;export{a,b}',
  'import X from "x";var{p:a,q:b}=X;export{a,b}'],
 ['base assigned merge','var X=g();X=h();var a=X.p,b=X.q;export{a,b}',
  'var X=g();X=h();var{p:a,q:b}=X;export{a,b}'],
 ['merge keys reordered','var X=g();var a=X.p,b=X.q;export{a,b}',
  'var X=g();var{q:b,p:a}=X;export{a,b}'],
 ['destructure lexical kind','var X=g();let a=X.p,b=X.q;export{a,b}',
  'var X=g();let{p:a,q:b}=X;export{a,b}'],
 ['template raw','export const x=tag\x60\\x61\x60','export const x=tag\x60a\x60'],
 ['template raw head','export const x=tag\x60\\x61${value}\x60','export const x=tag\x60a${value}\x60'],
 ['template raw tail','export const x=tag\x60${value}\\x61\x60','export const x=tag\x60${value}a\x60'],
 ['template value','export const x=\x60a${1}b${value}\x60','export const x=\x60a2b${value}\x60'],
 ['template effect','export const x=\x60a${effect()}b${value}\x60','export const x=\x60ab${value}\x60'],
 ['template TLA','export const x=\x60a${false&&await p}\x60','export const x=\x60afalse\x60'],
 ['nested condition TLA','export const x=(false&&await p)?a():b()','export const x=b()'],
 ['logical left TLA','export const x=(true||(await p))&&value','export const x=value'],
 ['test operand TLA','if(x&&(true||await p))go();','if(x)go();'],
 ['tagged empty substitution','export const x=tag\x60a${""}b\x60','export const x=tag\x60ab\x60'],
 ['binding swap','export function f(a,b){return[a,b]}','export function f(c,d){return[d,c]}'],
 ['nested capture change','export function f(a){function g(a){return a}return g(a)}',
  'export function f(a){function g(b){return a}return g(a)}'],
 ['eval rename','export function f(a){eval("a");return a}','export function f(b){eval("a");return b}'],
 ['eval removal','export function f(a){eval("let a=2");a;}','export function f(a){eval("let a=2");}'],
 ['directive activated','export function f(){;"use strict";return 1}','export function f(){"use strict";return 1}'],
 ['async function lowering','export function f(x){if(x){async function g(){}return g}}',
  'export function f(x){if(x){let g=async function(){};return g}}'],
 ['block function placement','export function f(x){if(x){go();function g(){}return g}}',
  'export function f(x){if(x){go();let g=function(){};return g}}'],
 ['function body declaration lowering','export function f(){function g(){}return g}',
  'export function f(){let g=function(){};return g}'],
 ['arrow default','export default()=>1','var x_default=()=>1;export{x_default as default}'],
 ['default extra use','export default g()','var x_default=g();go(x_default);export{x_default as default}'],
 ['default added named export','export default g()','var x_default=g();export{x_default as default,x_default}'],
 ['default eval','export default eval("x_default")','var x_default=eval("x_default");export{x_default as default}'],
 ['import alias change','import{x}from"node:path";export{x}','import{x}from"path";export{x}'],
 ['namespace export changed','export*as x from"a"','export*as y from"a"'],
 ['nonmodule import meta','export const x=import.meta.main','export const x=true'],
 ['negative zero','export const x=-0','export const x=0'],
 ['bigint number','export const x=1n','export const x=1'],
 ['changed instanceof','export const x=a instanceof B','export const x=a in B'],
 ['for in to of','for(const x in values)go(x);','for(const x of values)go(x);'],
 ['optional call','a?.()','a()'],
 ['class static','class X{static a=1}','class X{a=1}'],
 ['regex flags','export const x=/a/i','export const x=/a/g'],
 ['removed coercion','export function f(x){+x;return 1}','export function f(x){return 1}'],
 ['removed template coercion','export function f(x){\x60${x}\x60;return 1}','export function f(x){return 1}'],
 ['removed spread','export function f(x){[...x];return 1}','export function f(x){return 1}'],
 ['computed object effect','export function f(x){({[x]:1});return 1}','export function f(x){return 1}'],
];
for(const [name,a,b]of refused) test('refuses: '+name,()=>{
 assert.throws(()=>compareGraph([{name:'/module.js',before:a,after:b}]),RecompileDifference);
});
const accepted=[
 ['initialized lexical','export function f(){let a=1;a;return a}','export function f(){let a=1;return a}'],
 ['initialized typeof','export function f(){let a=1;typeof a;return a}','export function f(){let a=1;return a}'],
 ['hoisted var','export function f(){a;var a=1;return a}','export function f(){var a=1;return a}'],
 ['loop body initialized','export function f(values){for(let x of values){x;go()}}',
  'export function f(values){for(let x of values){go()}}'],
 ['same switch case initialized','export function f(n){switch(n){case 1:let x=1;x;go(x)}}',
  'export function f(n){switch(n){case 1:let x=1;go(x)}}'],
 ['template partial','export const x=\x60a${""}b${value}c${1+2}\x60','export const x=\x60ab${value}c3\x60'],
 ['template escape','export const x=\x60\\x61${value}b\x60','export const x=\x60a${value}b\x60'],
 ['tagged same raw','export const x=tag\x60\\x61${!0}b\x60','export const x=tag\x60\\x61${true}b\x60'],
 ['short circuit skipped call','export const x=(true||go())?left:right','export const x=left'],
 ['logical keep left','export const x=(0===1)&&go()','export const x=(0===1)'],
 ['truth operand','if(x&&true)go()','if(x)go()'],
 ['untaken else','if(true){go()}else{never()}','if(!0){go()}else{}'],
 ['numeric value','export const x=1_000','export const x=1000'],
 ['bigint value','export const x=0x10n','export const x=16n'],
 ['nested unused conditional','export function f(x,y,z){x?y:z}','export function f(x,y,z){x||z}'],
];
for(const [name,a,b]of accepted) test('accepts: '+name,()=>assert.ok(compareModule(a,b)));
test('reports nested binding and function-name changes',()=>{
 const r=compareModule('export function f(a){let b=()=>a;function g(){return b()}return g()}',
 'export function f(c){let d=()=>c;function h(){return d()}return h()}');
 assert.equal(r.renamedBindings,3);assert.equal(r.changedFunctionNames,2);
});
test('a rule can be disabled',()=>{
 assert.throws(()=>compareModule('export const x=false?left:right','export const x=right',
 {disabledRules:['constant-conditional']}),RecompileDifference);
});
test('failure carries both locations and module',()=>{
 assert.throws(()=>compareGraph([{name:'/source.js',before:'export const x=1;',after:'export const x=2;'}]),e=>{
 assert.equal(e.module,'/source.js');assert.equal(e.before.column,16);assert.equal(e.after.offset,15);
 return e instanceof RecompileDifference;
 });
});
for(const [name,edge]of [
 ['static import','import v from "./target.js";export{v}'],
 ['static reexport','export*from"./target.js"'],
 ['literal require','export const x=require("./target.js")'],
 ['import.meta.require','export const x=import.meta.require("./target.js")'],
 ['member require','export const x=module.require("./target.js")'],
 ['element require','export const x=module["require"]("./target.js")'],
]) test('graph incoming '+name,()=>{
 assert.throws(()=>compareGraph([
 {name:'/entry.js',before:edge,after:edge},
 {name:'/target.js',before:'export default go()',after:'var value=go();export{value as default}'},
 ]),RecompileDifference);
});
test('graph checks a static cycle',()=>{
 assert.throws(()=>compareGraph([
 {name:'/entry.js',before:'import "./target.js"',after:'import "./target.js"'},
 {name:'/target.js',before:'import "./entry.js";export default go()',
 after:'import "./entry.js";var value=go();export{value as default}'},
 ]),RecompileDifference);
});
test('graph checks self require',()=>{
 assert.throws(()=>compareGraph([{name:'/target.js',before:'require("./target.js");export default go()',
 after:'require("./target.js");var value=go();export{value as default}'}]),RecompileDifference);
});
test('graph reports computed requires',()=>{
 const r=compareGraph([
 {name:'/entry.js',before:'require(path);import.meta.require(other)',after:'require(path);import.meta.require(other)'},
 {name:'/target.js',before:'export default go()',after:'var value=go();export{value as default}'},
 ]);
 assert.equal(r.computedRequires,2);assert.equal(r.rules['default-export-lowering'],1);
});
test('single module needs graph permission for default lowering',()=>{
 assert.throws(()=>compareModule('export default go()','var value=go();export{value as default}'),RecompileDifference);
});
test('runtime resolver determines literal edge',()=>{
 assert.throws(()=>compareGraph([
 {name:'/entry.js',before:'require("alias")',after:'require("alias")'},
 {name:'/target.js',before:'export default go()',after:'var value=go();export{value as default}'},
 ],{resolve:(from,spec)=>spec==='alias'?'/target.js':null}),RecompileDifference);
});
test('module inputs have unique names and text',()=>{
 assert.throws(()=>compareGraph([{name:'/a.js',before:'',after:''},{name:'/a.js',before:'',after:''}]),TypeError);
 assert.throws(()=>compareGraph([{name:'/a.js',before:1,after:''}]),TypeError);
});

for(const [name,before,after]of [
 ['shorthand public key','export function f(x){return{x}}','export function f(y){return{y}}'],
 ['shorthand destructuring key','export function f({x}){return x}','export function f({y}){return y}'],
 ['nullish-left truth','export function f(x){if((x||false)??go())hit()}',
  'export function f(x){if(x??go())hit()}'],
 ['discarded computed-key await','({[false&&await p]:1});export const x=1','export const x=1'],
 ['discarded unary await','+(false&&await p);export const x=1','export const x=1'],
 ['discarded method key await','({[false&&await p](){}});export const x=1','export const x=1'],
 ['unused right method key await','unknown&&({[false&&await p](){}});','unknown;'],
 ['unused conditional method key await','unknown?({[false&&await p](){}}):effect();','unknown||effect();'],
]) test('review refusal: '+name,()=>assert.throws(()=>compareModule(before,after),RecompileDifference));
test('explicit property keys survive nested binding renames',()=>{
 assert.equal(compareModule('export function f({x:a}){return{x:a}}',
  'export function f({x:b}){return{x:b}}').renamedBindings,1);
});
test('unused async function body does not make its enclosing module async',()=>{
 assert.ok(compareModule('(async()=>{await p});export const x=1','export const x=1'));
});
test('comparison source goal is ESM',()=>{
 assert.throws(()=>compareModule('','',{sourceType:'script'}),/strict ESM/);
 assert.throws(()=>compareModule('','',{sourceType:'commonjs'}),/strict ESM/);
});

test('contiguous property reads merge within a larger var list',()=>{
 const r=compareModule('var X=g(),a=X.p,b=X.q,z=go();export{a,b,z}',
  'var X=g(),{p:a,q:b}=X,z=go();export{a,b,z}');
 assert.equal(r.rules['destructuring-merge'],1);
});
for(const [name,before,after]of [
 ['changed key','var X=g(),a=X.p,b=X.q,z=go();export{a,b,z}',
  'var X=g(),{p:a,r:b}=X,z=go();export{a,b,z}'],
 ['reordered surrounding call','var X=g(),a=X.p,b=X.q,z=go();export{a,b,z}',
  'var X=g(),z=go(),{p:a,q:b}=X;export{a,b,z}'],
 ['read separated by effect','var X=g(),a=X.p,z=go(),b=X.q;export{a,b,z}',
  'var X=g(),{p:a,q:b}=X,z=go();export{a,b,z}'],
 ['base changed to free name','var X=g(),a=X.p,b=X.q,z=go();export{a,b,z}',
  'var X=g(),{p:a,q:b}=Other,z=go();export{a,b,z}'],
 ['changed extra declaration','var X=g(),a=X.p,b=X.q,z=go();export{a,b,z}',
  'var X=g(),{p:a,q:b}=X,z=other();export{a,b,z}'],
]) test('partial property group refuses '+name,()=>assert.throws(()=>compareModule(before,after),RecompileDifference));

test('graph comparison enforces its explicit source goal',()=>{
 for(const sourceType of ['script','commonjs',false]) assert.throws(()=>compareGraph([
  {name:'/a.js',before:'',after:''}],{sourceType}),/strict ESM/);
});

test('empty dead-if statement retains its live else arm',()=>{
 assert.ok(compareModule('export async function f(){if(false)never();else await go()}',
  'export async function f(){if(false);else await go()}'));
 for(const [a,b]of [
  ['if(false)var x=go();else other();','if(false);else other();'],
  ['if(false)await go();else other();','if(false);else other();'],
  ['if(false)go();else other();','if(false);else wrong();'],
  ['if(false)go();after();','if(false)after();'],
 ]) assert.throws(()=>compareModule(a,b),RecompileDifference);
});

test('strict block function moves to the block entry before evaluated statements',()=>{
 const r=compareModule('export function f(x){if(x){go(g);function g(){return 1}return g}}',
  'export function f(x){if(x){let g=function(){return 1};go(g);return g}}');
 assert.equal(r.rules['block-function'],1);
});
test('several block functions initialize at entry in declaration order',()=>{
 const r=compareModule('export function f(){if(true){go(g,h);function g(){return h()}function h(){return 1}return g}}',
  'export function f(){if(true){let g=function(){return h()};let h=function(){return 1};go(g,h);return g}}');
 assert.equal(r.rules['block-function'],2);
});
for(const [name,a,b]of [
 ['late initialization','export function f(){if(true){go(g);function g(){}return g}}',
  'export function f(){if(true){go(g);let g=function(){};return g}}'],
 ['reordered live statements','export function f(){if(true){one(g);function g(){}two();return g}}',
  'export function f(){if(true){let g=function(){};two();one(g);return g}}'],
 ['changed lifted body','export function f(){if(true){go(g);function g(){return 1}return g}}',
  'export function f(){if(true){let g=function(){return 2};go(g);return g}}'],
 ['async lifted function','export function f(){if(true){go(g);async function g(){}return g}}',
  'export function f(){if(true){let g=async function(){};go(g);return g}}'],
]) test('block entry refuses '+name,()=>assert.throws(()=>compareModule(a,b),RecompileDifference));
test('a string in an ordinary block is an unused expression, not a directive',()=>{
 assert.ok(compareModule('if(condition){"use strict";go()}','if(condition){go()}'));
});


test('discarded await in an async function does not change the module goal',()=>{
 assert.ok(compareModule('export async function f(v){if(false&&v){await go()}return 1}',
  'export async function f(v){if(false){}return 1}'));
 assert.ok(compareModule('export async function f(){return false&&await go()}',
  'export async function f(){return false}'));
 assert.throws(()=>compareModule('if(false){await go()}export const x=1',
  'if(false){}export const x=1'),RecompileDifference);
});
test('computed method keys retain evaluated reads and module await',()=>{
 assert.ok(compareModule('let x=1;({[false&&x](){}});export{x}','let x=1;export{x}'));
 assert.throws(()=>compareModule('({[x](){}});let x=1;export{x}','let x=1;export{x}'),RecompileDifference);
 assert.throws(()=>compareModule('({[false&&await p](){}});export const x=1',
  'export const x=1'),RecompileDifference);
});
