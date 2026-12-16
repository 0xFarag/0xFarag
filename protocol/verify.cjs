// AuthzLedger Advance 1.5.5. Offline, finite SCITT profile. No network or signing code.
// Reconstruct the single admissible CBOR representation, never decode attacker-chosen tags.
'use strict';
const Advance = (() => {
  const utf = new TextEncoder();
  const fail = reason => { throw new Error(reason); };
  const need = (ok, reason) => { if (!ok) fail(reason); };
  const bytes = (...a) => new Uint8Array(a);
  const cat = (...xs) => {
    const out = new Uint8Array(xs.reduce((n, x) => n + x.length, 0));
    let offset = 0;
    for (const x of xs) { out.set(x, offset); offset += x.length; }
    return out;
  };
  const hex = b => Array.from(b, x=>x.toString(16).padStart(2,'0')).join('');
  const sha = async x => new Uint8Array(await crypto.subtle.digest('SHA-256', x));
  const b64 = b => {
    let str = '';
    for (let i=0; i<b.length; i+=4096) str+=String.fromCharCode(...b.subarray(i,i+4096));
    return btoa(str).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
  };
  function raw(x, size) {
    need(typeof x==='string' && x.length<=32768 && /^[a-zA-Z0-9_-]+$/.test(x), 'base64url');
    const b = Uint8Array.from(atob(x.replaceAll('-','+').replaceAll('_','/')), c=>c.charCodeAt(0));
    need((!size || b.length===size) && b64(b)===x, 'byte length or spelling');
    return b;
  }
  function shape(o, keys) {
    need(o && Object.getPrototypeOf(o)===Object.prototype &&
      Object.keys(o).sort().join(' ')===keys.split(' ').sort().join(' ') &&
      keys.split(' ').every(k=>Object.hasOwn(o,k)), 'object fields');
  }
  const id = s=>need(typeof s==='string' && /^[a-z][a-z0-9-]{0,39}$/.test(s),'identifier');
  const oneOf = (s,opts)=>need(opts.split(' ').includes(s),'enum');
  function json(o, depth=0) {
    need(depth<=12,'nesting');
    if (o===null || typeof o!=='object') {
      need(typeof o==='string' || typeof o==='boolean' || Number.isSafeInteger(o) || o===null,'JSON type');
      return JSON.stringify(o);
    }
    if (Array.isArray(o)) return '['+o.map(x=>json(x,depth+1)).join(',')+']';
    return '{'+Object.keys(o).sort().map(k=>JSON.stringify(k)+':'+json(o[k],depth+1)).join(',')+'}';
  }
  function parse(s) {
    need(typeof s==='string' && utf.encode(s).length<=131072,'input limit');
    const o=JSON.parse(s);
    const c=json(o);
    need(s===c || s===c+'\n','noncanonical or duplicate fields');
    return o;
  }
  // Canonical subset: integers, byte/text strings, arrays, and integer-keyed maps.
  function head(major,n) {
    need(Number.isSafeInteger(n) && n>=0 && n<=4294967295,'CBOR range');
    const m = major*32;
    if(n<24) return bytes(m+n);
    if(n<256) return bytes(m+24,n);
    if(n<65536) return bytes(m+25,n>>8,n);
    return bytes(m+26,n>>>24,n>>>16,n>>>8,n);
  }
  function cbor(v) {
    if(v===null) return bytes(246);
    if(typeof v==='number') return v>=0?head(0,v):head(1,-v-1);
    if(v instanceof Uint8Array) return cat(head(2,v.length),v);
    if(typeof v==='string') { const b=utf.encode(v); return cat(head(3,b.length),b); }
    if(Array.isArray(v)) return cat(head(4,v.length),...v.map(cbor));
    const kv=Object.entries(v).map(([k,val])=>[cbor(Number(k)),cbor(val)]);
    kv.sort((a,b)=>a[0].length-b[0].length || (hex(a[0])<hex(b[0])?-1:1));
    return cat(head(5,kv.length),...kv.flat());
  }
  const signInput=(h,p)=>cbor(['Signature1',h,bytes(),p]);
  const envelope=(h,u,p,s)=>cat(bytes(210),cbor([h,u,p,s]));
  const leaf=x=>sha(cat(bytes(0),x));
  const root=(a,b)=>sha(cat(bytes(1),a,b));
  const subject=e=>'urn:authzledger:'+e.tenant+':'+e.mandate;
  async function header(role, key, e, timestamp) {
    const claims={1:'urn:authzledger:'+e.tenant+':'+role,2:subject(e),6:timestamp};
    return cbor({1:-19,4:await sha(key),15:claims,...(role==='log'?{395:1}:{3:'application/json'})});
  }
  function admission(e) {
    shape(e,'v tenant mandate scope roe origin items');
    need(e.v==='1.5.5','profile version');
    id(e.tenant); id(e.mandate); id(e.scope);
    need(typeof e.roe==='string' && /^[0-9a-f]{64}$/.test(e.roe),'authorization reference');
    shape(e.origin,'kind source');
    oneOf(e.origin.kind,'human tool ai'); id(e.origin.source);
    need(Array.isArray(e.items) && e.items.length>0 && e.items.length<=24,'case size');
    const seen=new Set(), digests=new Set();
    const results=e.items.map(item=>{
      shape(item,'resource runs remediation risk');
      id(item.resource); need(!seen.has(item.resource),'duplicate resource'); seen.add(item.resource);
      oneOf(item.remediation,'claimed none'); oneOf(item.risk,'requested none');
      need(Array.isArray(item.runs) && item.runs.length>=1 && item.runs.length<=8,'run count');
      let previous=0, fixed=false, state='observation';
      for (const [i,r] of item.runs.entries()) {
        shape(r,'release owner guest evidence');
        need(Number.isSafeInteger(r.release) && r.release>previous && r.release<=2147483647,'release order');
        previous=r.release;
        oneOf(r.owner,'allow deny unknown'); oneOf(r.guest,'allow deny unknown');
        need(typeof r.evidence==='string' && /^[0-9a-f]{64}$/.test(r.evidence),'evidence digest');
        need(!/^0+$/.test(r.evidence) && !digests.has(r.evidence),'reused or empty evidence');
        digests.add(r.evidence);
        const controlled=r.owner==='allow' && r.guest!=='unknown';
        if(i===0) {
          if(controlled && r.guest==='allow') state='confirmed';
          else need(item.runs.length===1,'retest needs a controlled baseline');
        } else {
          if(!controlled) state='inconclusive';
          else if(r.guest==='deny') { state='fix_verified'; fixed=true; }
          else state=fixed?'regression':'open';
        }
      }
      if(state==='confirmed') state='not_retested';
      return {resource:item.resource,baseline:state==='observation'?'observation':'confirmed',state};
    });
    return results;
  }
  async function document(e, pins, stamp) {
    const decisions=admission(e);
    shape(pins,'tenant mandate issuer reviewer log revoked minimumTime mode');
    need(pins.tenant===e.tenant && pins.mandate===e.mandate,'trust scope');
    oneOf(pins.mode,'synthetic local');
    if(pins.mode==='local') need(stamp<=Math.floor(Date.now()/1000)+300,'future registration');
    need(Array.isArray(pins.revoked) && pins.revoked.length<=100 &&
      pins.revoked.every(k=>typeof k==='string' && /^[a-f0-9]{64}$/.test(k)),'revocation list');
    need(Number.isInteger(pins.minimumTime) && pins.minimumTime>=1 && Number.isInteger(stamp) &&
      stamp>=pins.minimumTime && stamp<=4294967295,'checkpoint time');
    const keys={}, headers={};
    for(const role of ['issuer','reviewer','log']) {
      const k=raw(pins[role],32);
      const fp=hex(await sha(k));
      need(!/^0+$/.test(hex(k)) && !/^010{62}$/.test(hex(k)),'invalid key');
      need(!pins.revoked.includes(fp),'revoked key');
      need(pins.mode==='synthetic' || !DEMO_KEYS.includes(fp),'example key forbidden');
      keys[role]=k;
      headers[role]=await header(role,k,e,stamp);
    }
    need(new Set([pins.issuer,pins.reviewer,pins.log]).size===3,'separate keys');
    const record={v:e.v,subject:subject(e),evidence:hex(await sha(utf.encode(json(e)))),decisions};
    return {keys,headers,record,body:utf.encode(json(record))};
  }
  const endorsement=async (statement,record)=>utf.encode(json({
    subject:record.subject,statement:hex(await sha(statement)),decision:'reviewed',role:'human-reviewer'
  }));
  function attach(h,s,p,rs,lh,index,other) {
    const proof=cbor([2,index,[other]]);
    const receipt=envelope(lh,{396:{'-1':[proof]}},null,rs);
    return envelope(h,{394:[receipt]},p,s);
  }
  async function check(key,h,p,s) {
    const k=await crypto.subtle.importKey('raw',key,'Ed25519',false,['verify']);
    need(await crypto.subtle.verify('Ed25519',k,s,signInput(h,p)),'invalid signature');
  }
  async function verify(packet,pins) {
    shape(packet,'evidence registeredAt statement review receiptSignature');
    const {keys,headers:h,body,record}=await document(packet.evidence,pins,packet.registeredAt);
    const a=raw(packet.statement), b=raw(packet.review), s=raw(packet.receiptSignature,64);
    const sa=a.slice(-64), sb=b.slice(-64);
    await check(keys.issuer,h.issuer,body,sa);
    const clean=envelope(h.issuer,{},body,sa);
    const approval=await endorsement(clean,record);
    await check(keys.reviewer,h.reviewer,approval,sb);
    const left=await leaf(clean),right=await leaf(envelope(h.reviewer,{},approval,sb));
    const hash=await root(left,right);
    await check(keys.log,h.log,hash,s);
    need(packet.statement===b64(attach(h.issuer,sa,body,s,h.log,0,right)) &&
      packet.review===b64(attach(h.reviewer,sb,approval,s,h.log,1,left)),'inclusion proof or envelope mismatch');
    return {mode:pins.mode,subject:record.subject,root:hex(hash),decisions:record.decisions};
  }
  const DEMO_KEYS = ["f77c8a3431d80edbb2b6b4f47c54976e19ee0399eae7199803ad697d30f752ac","8f668ed85e10a102de8baf174acaa5a75fd7d54cc0bb05ba6ff190e0b3bb8e57","17172718db19023e250ec7c4e1b7714b309db92c160f4f926aa34140aac49977"];
  return {admission,verify,parse,json,cbor,document,endorsement,check,root,leaf,envelope,attach,
    sha,hex,b64,raw,signInput};
})();
if (typeof module!=='undefined' && module.exports) module.exports=Advance;
