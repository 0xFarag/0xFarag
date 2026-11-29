// © Nasser Aldin Farag (0xFarag). All rights reserved.
'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const {Readable}=require('node:stream');
const {handler, readPayPalLicenses}=require('../lib/paypal');
const {configuration,annual,approval,apiFor,verifyEvent}=require('../lib/paypal-provider');

const owner='a'.repeat(43), other='b'.repeat(43), host='authzledger.com', origin='https://'+host;
const env={VERCEL_ENV:'production',PAYPAL_MODE:'live',PAYPAL_CLIENT_ID:'fixture-client',PAYPAL_CLIENT_SECRET:'fixture-secret',
  PAYPAL_MERCHANT_ID:'ABCDEFGHJKLMN',PAYPAL_WEBHOOK_ID:'WEBHOOK123',PAYPAL_PLAN_SOLO:'P-'+'A'.repeat(24),
  PAYPAL_PLAN_TEAM:'P-'+'B'.repeat(24),PAYPAL_PRODUCT_ID:'PROD-'+'A'.repeat(17),BLOB_READ_WRITE_TOKEN:'fixture',
  AUTHZLEDGER_ACCOUNT_SECRET:'S'.repeat(40)};
const input={plan:'solo',termsAccepted:true,requestId:'cc0d0b21-7075-4c49-9cc7-831f259a5b95'};
const config=configuration({headers:{host}},env);
const money=(value='1200.00')=>({currency_code:'CHF',value});
const now=Date.parse('2026-11-29T20:00:00Z'), paidAt=new Date(now).toISOString();
const id='I-ABCD12345678', payer='BCDEFGHJKLMNP';
const liveLink='https://www.paypal.com/webapps/billing/subscriptions?ba_token=example';
function planFor(name) {
  return {id:config.plans[name],product_id:config.product,status:'ACTIVE',quantity_supported:false,
    billing_cycles:[{tenure_type:'REGULAR',sequence:1,total_cycles:0,
      frequency:{interval_unit:'YEAR',interval_count:1},pricing_scheme:{fixed_price:money(name==='solo'?'1200.00':'4800.00')}}]};
}

function harness(opts={}) {
  const values=new Map(), creates=[];
  const store={get:async key=>values.get(key)||null,first:async(key,val)=>{
    if (!values.has(key)) values.set(key,val); return values.get(key);
  },bindings:async owner=>[...values.keys()].filter(key=>key.startsWith('licenses/'+owner+'/')).map(key=>key.split('/').pop())};
  let sub, transactions=[], sig=true;
  const api=async(path,data,headers)=>{
    if (path.includes('/notifications/webhooks/')) return {id:config.webhook,url:origin+'/api/paypal?action=webhook',event_types:[{name:'PAYMENT.SALE.COMPLETED'}]};
    if (path==='/v1/billing/plans/'+config.plans.solo) return planFor('solo');
    if (path==='/v1/billing/plans/'+config.plans.team) return planFor('team');
    if (path==='/v1/billing/subscriptions') {
      if (!sub) {
        creates.push(headers['PayPal-Request-Id']);
        sub={id,custom_id:data.custom_id,plan_id:data.plan_id,status:'APPROVAL_PENDING',
          links:[{rel:'approve',method:'GET',href:liveLink}]};
      }
      return sub;
    }
    if (path==='/v1/billing/subscriptions/'+id) return sub;
    if (path.includes('/transactions?')) return {transactions};
    if (path==='/v1/notifications/verify-webhook-signature') return {verification_status:sig?'SUCCESS':'FAILURE'};
    throw Error('unexpected endpoint: '+path);
  };
  let user=owner;
  const options={env,storage:()=>store,connect:async()=>api,authenticate:async()=>user,now:()=>now,...opts};
  const route=handler(options);
  async function request(action,{body,extraHeaders={},order,method=body?'POST':'GET'}={}) {
    const req=Readable.from(body?[Buffer.from(JSON.stringify(body))]:[]);
    Object.assign(req,{method,headers:{host,origin,'content-type':'application/json',...extraHeaders},query:{action,order}});
    const res={code:200,headers:{},setHeader(k,v){this.headers[k]=v;},status(c){this.code=c;return this;},json(v){this.body=v;return this;}};
    await route(req,res);
    return res;
  }
  function pay(){
    sub.status='ACTIVE'; sub.subscriber={payer_id:payer};
    sub.billing_info={last_payment:{amount:money(),time:paidAt},next_billing_time:'2027-11-29T20:00:00Z'};
    transactions=[{id:'SALE111122',time:paidAt,status:'COMPLETED',amount_with_breakdown:{gross_amount:money()}}];
  }
  return {request,values,creates,pay,options,sub:()=>sub,txn:()=>transactions[0],as:u=>{user=u;},sign:v=>{sig=v;}};
}
const headers={'paypal-auth-algo':'SHA256withRSA','paypal-cert-url':'https://api.paypal.com/v1/notifications/certs/CERT-abc',
  'paypal-transmission-id':'delivery-1','paypal-transmission-sig':'fixture','paypal-transmission-time':paidAt};
const event={event_type:'PAYMENT.SALE.COMPLETED',resource:{billing_agreement_id:id,id:'SALE111122',create_time:paidAt}};

test('availability rejects incomplete credentials and a mixed live/sandbox account',async()=>{
  assert.equal(configuration({headers:{host}},{...env,PAYPAL_MODE:'sandbox'}),null);
  assert.equal(configuration({headers:{host}},{...env,PAYPAL_PLAN_TEAM:env.PAYPAL_PLAN_SOLO}),null);
  assert.equal(configuration({headers:{host}},{...env,PAYPAL_MERCHANT_ID:''}),null);
  const r=await harness({env:{}}).request('status');
  assert.deepEqual(r.body,{available:false,plans:{solo:false,team:false}});
  assert.equal((await harness().request('status')).body.available,true);
});
test('checks exact price, yearly interval, no override/trial/setup/tax, verified destination',()=>{
  assert.ok(annual(planFor('team'),config,'team'));
  for(const change of [p=>{p.product_id='other';},p=>{p.billing_cycles.push(p.billing_cycles[0]);},
    p=>{p.billing_cycles[0].pricing_scheme.fixed_price=money('1000');},
    p=>{p.billing_cycles[0].frequency.interval_unit='MONTH';},p=>{p.payment_preferences={setup_fee:money('1')};},
    p=>{p.taxes={percentage:'8.1'};},p=>{p.quantity_supported=true;}]) {
    const p=planFor('solo'); change(p); assert.equal(annual(p,config,'solo'),false);
  }
  assert.equal(approval({links:[{rel:'approve',method:'GET',href:'https://example.org/path'}]},config),null);
});
test('authenticates merchant ID returned by PayPal and only posts signature to PayPal',async()=>{
  const urls=[];
  const response=data=>({ok:true,json:async()=>data});
  await assert.rejects(apiFor(config,async(url,req)=>{
    urls.push(url); return response(url.endsWith('/token')?{token_type:'Bearer',access_token:'fixture'}:{account_id:payer});
  }),/merchant mismatch/);
  assert.equal(urls.length,2);
  assert.equal(await verifyEvent(async()=>{throw Error('unexpected')},config,event,{...headers,'paypal-cert-url':'https://example.org/a'}),false);
});
test('checkout is same-origin, authenticated and buyer-bound, retries use one subscription', async()=>{
  const h=harness();
  h.as(null); assert.equal((await h.request('checkout',{body:input})).code,401);
  h.as(owner); assert.equal((await h.request('checkout',{body:input,extraHeaders:{origin:'https://external.example'}})).code,403);
  assert.equal((await h.request('checkout',{body:{...input,termsAccepted:false}})).code,400);
  for(let i=0;i<2;i++) assert.deepEqual((await h.request('checkout',{body:input})).body,{url:liveLink});
  assert.equal(h.creates.length,1);
  assert.equal((await h.request('result',{order:h.sub().custom_id})).body.state,'pending');
  h.as(other); assert.equal((await h.request('result',{order:h.sub().custom_id})).code,404);
});
test('signed webhook and return independently verify payment; replay/refresh stores one payment and licence',async()=>{
  const h=harness(); await h.request('checkout',{body:input}); h.pay();
  h.sign(false); assert.equal((await h.request('webhook',{body:event,extraHeaders:headers})).code,400);
  assert.equal([...h.values.keys()].filter(k=>k.startsWith('licenses/')).length,0);
  h.sign(true);
  for(let i=0;i<2;i++) assert.equal((await h.request('webhook',{body:event,extraHeaders:headers})).code,200);
  assert.equal((await h.request('result',{order:h.sub().custom_id})).body.state,'paid');
  assert.equal([...h.values.keys()].filter(k=>k.startsWith('licenses/')).length,1);
  assert.equal([...h.values.keys()].filter(k=>k.startsWith('sales/')).length,1);
  const read=()=>readPayPalLicenses({headers:{host}},env,owner,h.options);
  assert.deepEqual(await read(),[{plan:'solo',seats:1,validUntil:'2027-11-29T20:00:00.000Z',provider:'paypal'}]);
  h.txn().status='PARTIALLY_REFUNDED';
  assert.deepEqual(await read(),[]);
  h.txn().status='REFUNDED'; assert.equal((await h.request('webhook',{body:event,extraHeaders:headers})).code,200);
  h.txn().status='COMPLETED'; h.sub().subscriber.payer_id='CDEFGHJKLMNPQ'; await assert.rejects(read(),/binding/);
});
test('a delayed transaction asks the provider to retry, mismatched plan never grants',async()=>{
  const h=harness(); await h.request('checkout',{body:input}); h.pay(); h.txn().status='PENDING';
  assert.equal((await h.request('webhook',{body:event,extraHeaders:headers})).code,503);
  h.txn().status='COMPLETED'; h.sub().plan_overridden=true;
  assert.equal((await h.request('webhook',{body:event,extraHeaders:headers})).code,503);
  assert.equal([...h.values.keys()].filter(k=>k.startsWith('licenses/')).length,0);
});
test('checkout can be paused independently of a paid order and webhook',async()=>{
  const h=harness({env:{...env}});
  await h.request('checkout',{body:input}); h.pay();
  h.options.env.PAYPAL_CHECKOUT_PAUSED='true';
  assert.equal((await h.request('status')).body.available,false);
  assert.equal((await h.request('checkout',{body:input})).code,503);
  assert.equal((await h.request('webhook',{body:event,extraHeaders:headers})).code,200);
  assert.equal((await h.request('result',{order:h.sub().custom_id})).body.state,'paid');
  h.txn().status='PARTIALLY_REFUNDED';
  assert.equal((await h.request('result',{order:h.sub().custom_id})).body.state,'refunded');
});
test('private storage recovers a successful write after a timeout and rejects unreadable data',async()=>{
  const {storeFor}=require('../lib/paypal-store');
  const key='orders/az1-'+'a'.repeat(43);
  let putCount=0, reply;
  const sdk={put:async(path,json,options)=>{
    assert.equal(options.allowOverwrite,false);
    assert.equal(options.access,'private');
    if (++putCount===1) reply={statusCode:200,blob:{pathname:path,size:Buffer.byteLength(json)},stream:new Response(json).body};
    throw Error('write timeout');
  },get:async(path,options)=>{
    assert.equal(options.useCache,false); return reply;
  }};
  const store=storeFor(config,sdk);
  assert.deepEqual(await store.first(key,{owner}),{owner});
  reply=null;
  await assert.rejects(store.first(key,{owner}),/write timeout/);
});
