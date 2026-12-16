#!/usr/bin/env node
// Independent verifier. The caller supplies a separate, authenticated trust file.
'use strict';
const fs=require('node:fs');
const api=require('./verify.cjs');
function read(file) {
  const {O_RDONLY,O_NOFOLLOW,O_NONBLOCK}=fs.constants;
  const fd=fs.openSync(file,O_RDONLY|(O_NOFOLLOW||0)|(O_NONBLOCK||0));
  try {
    const s=fs.fstatSync(fd);
    if (!s.isFile() || s.size>131072) throw Error('regular file <=128 KiB required');
    const bytes=Buffer.alloc(131073);
    let size=0;
    while(size<bytes.length) {
      const n=fs.readSync(fd,bytes,size,bytes.length-size,null);
      if(n===0)break;
      size+=n;
    }
    if(size!==s.size)throw Error('file changed while reading');
    return api.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes.subarray(0,size)));
  } finally { fs.closeSync(fd); }
}
async function main(args) {
  if(args.length!==3 || args[1]!=='--trust') throw Error('usage: node protocol/cli.cjs packet.json --trust trusted.json');
  const result=await api.verify(read(args[0]),read(args[2]));
  console.log(JSON.stringify(result,null,2));
}
main(process.argv.slice(2)).catch(err=>{
  console.error('REJECTED',err instanceof SyntaxError?'invalid JSON':err.message.slice(0,100));
  process.exitCode=1;
});
