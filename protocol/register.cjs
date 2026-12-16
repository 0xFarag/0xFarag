// Two ordered entries, local policy, append before issuing the detached-root receipt.
// Signers are callbacks. The caller controls keys and grants access to the log.
'use strict';
const A=require('./verify.cjs');
async function register(source,trust,time,sign,append) {
  const evidence=A.parse(source);
  const {keys,headers:h,record,body}=await A.document(evidence,trust,time);
  async function checked(role,payload) {
    const sig=await sign[role](A.signInput(h[role],payload));
    await A.check(keys[role],h[role],payload,sig);
    return sig;
  }
  const sa=await checked('issuer',body);
  const clean=A.envelope(h.issuer,{},body,sa);
  const approval=await A.endorsement(clean,record);
  const sb=await checked('reviewer',approval);
  const review=A.envelope(h.reviewer,{},approval,sb);
  const left=await A.leaf(clean),right=await A.leaf(review);
  const root=await A.root(left,right);
  await append({subject:record.subject,registeredAt:time,entries:[A.b64(clean),A.b64(review)],root:A.hex(root)});
  const signature=await checked('log',root);
  const result={evidence,registeredAt:time,statement:A.b64(A.attach(h.issuer,sa,body,signature,h.log,0,right)),
    review:A.b64(A.attach(h.reviewer,sb,approval,signature,h.log,1,left)),receiptSignature:A.b64(signature)};
  await A.verify(result,trust);
  return result;
}
module.exports={register};
