// Public deterministic TEST KEYS. No user input or production keys, no real human approval.
'use strict';
const {createPrivateKey,createPublicKey,sign,createHash}=require('node:crypto');
const fs=require('node:fs');
const path=require('node:path');
const A=require('./verify.cjs');
const {register}=require('./register.cjs');
const hash=t=>createHash('sha256').update(t).digest();
function demoKeys() {
  const pins={mode:'synthetic',tenant:'demo',mandate:'al-07',revoked:[],minimumTime:1797379200};
  const signers={};
  for(const role of ['issuer','reviewer','log']) {
    const seed=hash('AuthzLedger 1.5.5 PUBLIC EXAMPLE ONLY '+role);
    const key=createPrivateKey({key:Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),seed]),format:'der',type:'pkcs8'});
    pins[role]=createPublicKey(key).export({format:'jwk'}).x;
    signers[role]=data=>sign(null,data,key);
  }
  return {pins,signers};
}
function input() {
  const resources=[['statement','allow','deny'],['export','allow'],['summary','allow','allow'],
    ['archive','allow','deny','allow'],['notice','unknown'],['ledger','allow','unknown']];
  const items=resources.map(([resource,...guests])=>({resource,remediation:guests.length>1?'claimed':'none',
    risk:'none',runs:guests.map((guest,i)=>({release:i+1,owner:'allow',guest,
      evidence:hash(['synthetic',resource,i,guest].join('/')).toString('hex')}))}));
  return {v:'1.5.5',tenant:'demo',mandate:'al-07',scope:'role-check',roe:hash('synthetic authorization').toString('hex'),
    origin:{kind:'tool',source:'offline-export'},items};
}
async function run(dir) {
  fs.mkdirSync(dir,{recursive:true});
  const write=(file,o)=>fs.writeFileSync(path.join(dir,file),A.json(o)+'\n',{flag:'wx',mode:0o600});
  const {pins,signers}=demoKeys();
  write('anchors.json',pins); write('observations.json',input());
  const packet=await register(fs.readFileSync(path.join(dir,'observations.json'),'utf8'),pins,pins.minimumTime,signers,
    entry=>write('register.json',entry));
  write('packet.json',packet);
  write('expected.json',await A.verify(packet,pins));
}
if(require.main===module)run(process.argv[2] || 'fixtures').catch(err=>{console.error(err.message);process.exitCode=1;});
module.exports={demoKeys,input,run};
