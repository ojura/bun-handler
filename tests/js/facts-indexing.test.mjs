import test from 'node:test';
import assert from 'node:assert/strict';
import {Facts,ts,handleOf,nodeAt,children} from '../../js/facts.mjs';

test('repeated short names keep distinct bindings with one resolution pass per spelling',()=>{
 const count=80;
 const text=Array.from({length:count},(_,i)=>'function f'+i+'(x){let y=x;return y+x}').join('\n');
 const facts=new Facts({index:4,name:'/same-names.js',text});
 const fn=facts.sourceFile.statements;
 const original=facts.resolve.bind(facts);
 let calls=0;
 facts.resolve=node=>{calls++;return original(node)};
 const symbols=fn.map(f=>original(f.parameters[0].name));
 for(let i=0;i<fn.length;i++) {
  const result=facts.examine(symbols[i]);
  assert.equal(result.refused.length,0);
  assert.equal(result.nodes.length,3);
  assert.ok(result.nodes.every(n=>n.getStart()>=fn[i].getStart() && n.end<=fn[i].end));
  assert.deepEqual(result.occurrences.map(o=>o.h),result.nodes.map(handleOf));
 }
 // Three x occurrences per function are resolved once, not once per binding.
 assert.equal(calls,count*3);
 for(const symbol of symbols) facts.examine(symbol);
 assert.equal(calls,count*3);
});

test('cached sibling positions retain the public handles and fresh child lists',()=>{
 const facts=new Facts({index:0,name:'/handles.js',text:'let a=1;let b=2;function f(x){return a+b+x}'});
 const file=facts.sourceFile;
 const nodes=[];
 function walk(n){nodes.push(n);ts.forEachChild(n,walk)}
 walk(file);
 for(const node of nodes) {
  const handle=handleOf(node);
  assert.equal(nodeAt(file,handle),node);
  if(node.parent) {
   const list=children(node.parent);list.reverse();list.length=0;
   assert.equal(nodeAt(file,handle),node);
   assert.equal(handleOf(node),handle);
  }
 }
 const other=new Facts({index:1,name:'/other.js',text:'let a=3;'});
 assert.equal(handleOf(other.sourceFile.statements[0]),'0');
 assert.notEqual(facts.resolve(file.statements[0].declarationList.declarations[0].name),
  other.resolve(other.sourceFile.statements[0].declarationList.declarations[0].name));
});
