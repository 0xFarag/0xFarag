'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const A=require('./verify.cjs');
const {register}=require('./register.cjs');
const {run,demoKeys,input}=require('./example.cjs');
const read=f=>A.parse(fs.readFileSync(path.join(__dirname,'../fixtures/'+f+'.json'),'utf8'));
const copy=()=>read('packet'),trust=()=>read('anchors');
test('portable CLI, synthetic vectors, two-leaf root and state machine',async()=>{
  const out=fs.mkdtempSync(path.join(os.tmpdir(),'advance-'));
  try {
    await run(out);
    for(const f of ['packet','anchors','expected','observations','register'])
      assert.deepEqual(A.parse(fs.readFileSync(path.join(out,f+'.json'),'utf8')),read(f));
    const actual=await A.verify(copy(),trust());
    assert.deepEqual(actual,read('expected'));
    assert.equal(actual.root,read('register').root);
    assert.deepEqual(actual.decisions.map(s=>s.state),['fix_verified','not_retested','open','regression','observation','inconclusive']);
    const cmd=()=>require('node:child_process').spawnSync(process.execPath,[path.join(__dirname,'cli.cjs'),path.join(out,'packet.json'),'--trust',path.join(out,'anchors.json')]);
    assert.equal(cmd().status,0);
    fs.writeFileSync(path.join(out,'packet.json'),'x'.repeat(131073));assert.equal(cmd().status,1);
    await assert.rejects(run(out),/EEXIST/);
  } finally { fs.rmSync(out,{recursive:true,force:true}); }
});
test('CBOR known answers and independent RFC 8032 test vector',async()=>{
  assert.equal(A.hex(A.cbor({1:-19,395:1})),'a2013219018b01');
  const k=Buffer.from('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a','hex');
  const sig=Buffer.from('e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b','hex');
  const pub=await crypto.subtle.importKey('raw',k,'Ed25519',false,['verify']);
  assert(await crypto.subtle.verify('Ed25519',pub,sig,new Uint8Array()));
});
test('no receipt when registration fails or authorization is denied',async()=>{
  const {signers,pins}=demoKeys();let logged=false;
  signers.log=()=>{logged=true;throw Error('must not sign');};
  await assert.rejects(register(A.json(input()),pins,pins.minimumTime,signers,()=>{throw Error('registration denied');}),/denied/);
  assert.equal(logged,false);
  signers.reviewer=signers.issuer;
  await assert.rejects(register(A.json(input()),pins,pins.minimumTime,signers,()=>{}),/signature/);
});
test('unconfirmed without positive control, no automatic close from remediation or AI',()=>{
  const e=input(); e.items[1].remediation='claimed';e.origin.kind='ai';
  e.items[1].runs[0].owner='unknown';
  assert.equal(A.admission(e)[1].state,'observation');
  e.items[0].runs[0].owner='deny';
  assert.throws(()=>A.admission(e),/baseline/);
});
test('strict serialization, duplicate keys, limits and malformed input',()=>{
  for(const raw of ['{"a":0,"a":1}','{} ', '['.repeat(14)+']'.repeat(14),' '.repeat(131073)])assert.throws(()=>A.parse(raw));
  for(const x of ['','a+','AA=','BB']) assert.throws(()=>A.raw(x));
});
for (const [label,edit] of Object.entries({
  'evidence byte':p=>p.evidence.items[0].runs[0].evidence='a'.repeat(64),
  'unbound tenant':(p,t)=>t.tenant='other',
  'mismatched mandate':p=>p.evidence.mandate='al-08',
  'newer minimum time':(p,t)=>t.minimumTime++,
  'wrong registration time':p=>p.registeredAt++,
  'same reviewer as issuer':(p,t)=>t.reviewer=t.issuer,
  'untrusted reviewer':(p,t)=>{[t.log,t.reviewer]=[t.reviewer,t.log];},
  'arbitrary issuer':(p,t)=>t.issuer=A.b64(crypto.getRandomValues(new Uint8Array(32))),
  'demo keys outside demo':(p,t)=>t.mode='local',
  'missing review':p=>delete p.review,
  'extra raw field':p=>p.evidence.raw='forbidden',
  'unknown algorithm request':p=>p.alg='other',
  'future profile':p=>p.evidence.v='2',
  'duplicate evidence':p=>p.evidence.items[1].runs[0].evidence=p.evidence.items[0].runs[0].evidence,
  'invalid order':p=>p.evidence.items[0].runs[1].release=1,
  'mixed scope':p=>p.evidence.items[0].tenant='other',
  'duplicate resource':p=>p.evidence.items[0].resource='export',
  'AI self-approval':p=>p.evidence.origin.approved=true,
  'malformed role':p=>p.evidence.items[0].runs[1].owner='unchecked',
  'unsigned acceptance':p=>p.evidence.items[0].risk='accepted'
}))test('reject '+label,async()=>{const p=copy(),t=trust();edit(p,t);await assert.rejects(A.verify(p,t));});
for(const role of ['issuer','log','reviewer'])test('reject revoked '+role,async()=>{
  const t=trust();t.revoked=[A.hex(await A.sha(A.raw(t[role])))];await assert.rejects(A.verify(copy(),t),/revoked/);
});
for (const part of ['statement','review','receiptSignature'])test('reject changes across '+part,async()=>{
  for (const pos of [0,2,16,45,-1,-64,0.5]) {
    const p=copy(),array=A.raw(p[part]);const i=pos===0.5?Math.floor(array.length/2):pos<0?array.length+pos:pos;
    array[i]^=1; p[part]=A.b64(array);
    await assert.rejects(A.verify(p,trust()));
  }
});
