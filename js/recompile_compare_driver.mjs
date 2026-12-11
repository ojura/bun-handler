import {readFile,writeFile} from 'node:fs/promises';
import {posix} from 'node:path';
import {compareGraph} from './recompile_compare.mjs';

// The Python caller runs this entrypoint inside the target's embedded runtime.
export async function run(configPath) {
  const config=JSON.parse(await readFile(configPath,'utf8'));
  let report;
  try {
    const modules=[];
    const decode=bytes=>new TextDecoder('utf-8',{fatal:true}).decode(bytes);
    for(const row of config.modules) modules.push({
      name:row.name,before:decode(await readFile(row.before)),after:decode(await readFile(row.after)),
    });
    const resolve=(from,spec)=>{
      try {return Bun.resolveSync(spec,posix.dirname(from));} catch {return null;}
    };
    const comparison=compareGraph(modules,{resolve});
    report={success:true,comparison};
  } catch(error) {
    report={success:false,error:{message:String(error.message??error),
      module:error.module??null,before:error.before??null,after:error.after??null}};
    process.exitCode=1;
  }
  await writeFile(config.report,JSON.stringify(report));
}
