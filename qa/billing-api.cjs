// © Nasser Aldin Farag (0xFarag). All rights reserved.
'use strict';

const assert = require('node:assert/strict');
const {test} = require('node:test');
const {makeBilling} = require('../lib/billing');

const ID = 'c6fce282-d613-4080-ae49-61af16cb0012';
const origin = 'https://authzledger.com';
const testOrigin = 'https://authzledger-qa.example';
const offline = {state:'offline',checkout:{solo:false,team:false},portal:false,publishableKey:null};
function fixture({mode='live', env={}, merchant={}, override={}, products={}, host, now=()=>0, identify=async()=>"A".repeat(43)}={}) {
  const test = mode === 'test';
  const config = {
    AUTHZ_BILLING_MODE:mode, AUTHZ_BILLING_TEST_ORIGIN:testOrigin, VERCEL_ENV:test ? 'preview' : 'production',
    STRIPE_SECRET_KEY:'rk_'+mode+'_placeholder', STRIPE_PUBLISHABLE_KEY:'pk_'+mode+'_placeholder',
    STRIPE_MERCHANT_ACCOUNT_ID:'acct_own',STRIPE_PRICE_SOLO:'price_solo',STRIPE_PRICE_TEAM:'price_team',
    STRIPE_PORTAL_CONFIGURATION:'bpc_own', STRIPE_WEBHOOK_SECRET:'whsec_testFixtureValue',
    BLOB_READ_WRITE_TOKEN:'fixture', AUTHZLEDGER_ACCOUNT_SECRET:'S'.repeat(32),
    AUTHZ_BILLING_TEST_ACCOUNT_SECRET:'T'.repeat(32), AUTHZ_BILLING_TEST_ACCOUNT_BLOB_TOKEN:'preview-fixture', ...env
  };
  host ||= new URL(test ? testOrigin : origin).host;
  const calls = [];
  const sessions = new Map();
  function price(plan) {
    const amount = plan === 'team' ? 480000 : 120000;
    return {id:'price_'+plan,object:'price',active:true,product:{id:products[plan] ?? ('prod_'+plan),object:'product',active:true,livemode:!test},
      livemode:!test,currency:'chf',type:'recurring',billing_scheme:'per_unit',unit_amount:amount,unit_amount_decimal:String(amount),
      tax_behavior:'exclusive',recurring:{interval:'year',interval_count:1,usage_type:'licensed'}};
  }
  async function fetcher(url,options) {
    const parsed = new URL(url);
    assert.equal(parsed.origin,'https://api.stripe.com');
    assert.equal(options.headers.Authorization,'Bearer '+config.STRIPE_SECRET_KEY);
    assert.equal(options.headers['Stripe-Version'],'2026-11-18.endive');
    const path = parsed.pathname.replace(/^\/v1\//,'');
    const params = Object.fromEntries(options.body || []);
    calls.push({path,params,method:options.method,idempotency:options.headers['Idempotency-Key']});
    let response;
    if (path === 'account') response={object:'account', id:'acct_own', country:'CH', charges_enabled:true,payouts_enabled:true,...merchant};
    else if (path.startsWith('prices/')) response=price(path.endsWith('team') ? 'team' : 'solo');
    else if (path.startsWith('billing_portal/configurations/')) response={object:'billing_portal.configuration',id:'bpc_own',active:true,
      livemode:!test,features:{invoice_history:{enabled:true}},login_page:{enabled:true,url:'https://billing.stripe.com/p/login/'+(test?'test_':'')+'example'}};
    else if (path === 'checkout/sessions') {
      const plan=params['metadata[authzledger_plan]'];
      const p=price(plan);
      const sid='cs_'+mode+'_'+options.headers['Idempotency-Key'].slice(-24);
      const tax=params['automatic_tax[enabled]']==='true';
      const amountTax=tax ? Math.round(p.unit_amount*0.081) : 0;
      const total=p.unit_amount+amountTax;
      response={object:'checkout.session',id:sid,client_secret:'example-client-only',mode:'subscription',ui_mode:params.ui_mode,currency:'chf',
        amount_subtotal:p.unit_amount,amount_total:total,livemode:!test,status:'open',payment_status:'unpaid',automatic_tax:{enabled:tax,status:tax?'complete':null},
        total_details:{amount_discount:0,amount_shipping:0,amount_tax:amountTax},client_reference_id:params.client_reference_id,metadata:{authzledger_account_id:params['metadata[authzledger_account_id]'],authzledger_product:params['metadata[authzledger_product]'],authzledger_plan:plan},
        url:params.ui_mode==='hosted_page'?'https://checkout.stripe.com/c/pay/'+sid+'#encoded%2Fsample':null,
        success_url:params.success_url || null,return_url:params.return_url || null,cancel_url:params.cancel_url || null,
        line_items:{object:'list',has_more:false,data:[{id:'li_sample',object:'item',amount_subtotal:p.unit_amount,amount_total:total,
          amount_discount:0,amount_tax:amountTax,quantity:1,currency:'chf',price:{...p,product:p.product.id}}]}};
      sessions.set(sid,response);
    } else if (path.startsWith('checkout/sessions/')) response=sessions.get(path.split('/').at(-1));
    else throw Error('Unknown Stripe endpoint');
    const result=override[path]?.(structuredClone(response),params) ?? response;
    if (typeof result === 'number') return {ok:false,status:result};
    return {ok:true,status:200,json:async()=>result};
  }
  const handle = makeBilling({env:config,fetcher,now,identify});
  async function call(operation, params={}) {
    const req={method:operation==='checkout'?'POST':'GET',headers:{host,origin:'https://'+host,'content-type':'application/json',...params.headers},body:{plan:'solo',requestId:ID},...params};
    req.headers={host,origin:'https://'+host,'content-type':'application/json',...params.headers};
    const response = {headers:{},setHeader(k,v){this.headers[k]=v;},status(code){this.code=code;return this;},json(value){this.body=value;return this;},redirect(code,href){this.code=code;this.href=href;return this;}};
    await handle(operation)(req,response);
    assert.match(response.headers['Cache-Control'],/no-store/);
    return response;
  }
  return {calls,call,sessions,config};
}

test('unconfigured route is safe and issues no Stripe requests', async () => {
  const {calls,call}=fixture({env:{STRIPE_SECRET_KEY:''}});
  assert.deepEqual((await call('status')).body,offline);
  assert.equal((await call('checkout')).code,503);
  assert.equal((await call('portal')).code,503);
  assert.equal((await call('portal',{headers:{accept:'text/html'}})).href,'/konto/?status=unavailable');
  assert.deepEqual(calls,[]);
});

test('the status exposes capability flags only, coalesces concurrent safe reads',async()=>{
  const {calls,call}=fixture();
  const [first, second] = await Promise.all([call('status'),call('status')]);
  assert.deepEqual(first.body,{state:'live',checkout:{solo:true,team:true},portal:true,publishableKey:'pk_live_placeholder'});
  assert.deepEqual(first.body,second.body);
  assert.equal(calls.length,4);
  assert(!JSON.stringify(first.body).includes('rk_'));
});

for (const plan of ['solo','team']) test(plan+' purchases are quantity 1 in CHF under the verified account',async()=>{
  const {calls,call}=fixture();
  const args={body:{plan,requestId:ID}};
  const first=await call('checkout',args);
  assert.equal(first.code,200);
  assert.deepEqual(first.body,{clientSecret:'example-client-only'});
  const post=calls.find(x=>x.method==='POST');
  assert.equal(post.params['line_items[0][price]'],'price_'+plan);
  assert.equal(post.params['line_items[0][quantity]'],'1');
  assert.equal(post.params.currency,'chf');
  assert.equal(post.params.ui_mode,'embedded_page');
  assert.equal(post.params['consent_collection[terms_of_service]'],'required');
  assert.equal(post.params.return_url,origin+'/kasse/abschluss/?session_id={CHECKOUT_SESSION_ID}');
  assert(!Object.keys(post.params).some(k=>k.includes('transfer_data') || k.includes('application_fee')));
  await call('checkout',args);
  const posts=calls.filter(c=>c.method==='POST');
  assert.equal(posts[1].idempotency,posts[0].idempotency);
});

for (const [label,options] of Object.entries({
  'foreign merchant':{merchant:{id:'acct_foreign'}},
  'non-Swiss merchant':{merchant:{country:'DE'}},
  'test keys on live':{env:{STRIPE_SECRET_KEY:'sk_test_other'}},
  'test mode in production':{mode:'test',env:{VERCEL_ENV:'production'}},
  'test mode at public origin':{mode:'test',host:'authzledger.com',env:{AUTHZ_BILLING_TEST_ORIGIN:origin}},
  'live mode in preview':{env:{VERCEL_ENV:'preview'}},
  'live keys on unrelated hostname':{host:'other.example'},
  'unavailable Stripe API':{override:{account:()=>503}},
})) test(label+' fails closed',async()=>{
  const {call,calls}=fixture(options);assert.deepEqual((await call('status')).body,offline);
  assert.equal((await call('checkout')).code,503);assert.equal((await call('portal')).code,503);
  assert(!calls.some(item=>item.method==='POST'));
});

for(const field of ['charges_enabled','payouts_enabled'])test(field+' disabled preserves existing account access only',async()=>{
  const {call}=fixture({merchant:{[field]:false}});
  const status=(await call('status')).body;assert.equal(status.portal,true);
  assert.deepEqual(status.checkout,{solo:false,team:false});assert.equal(status.publishableKey,null);
  assert.equal((await call('checkout')).code,503);
  assert.equal((await call('portal')).href,'https://billing.stripe.com/p/login/example');
});

test('test mode is confined to the exact staging origin',async()=>{
  const {call,calls}=fixture({mode:'test',merchant:{payouts_enabled:false}});
  assert.equal((await call('status')).body.state,'test');
  assert.equal((await call('checkout')).code,200);
  assert.equal(calls.find(item=>item.method==='POST').params.return_url,testOrigin+'/kasse/abschluss/?session_id={CHECKOUT_SESSION_ID}');
  assert.match((await call('portal')).href,/\/test_/);
});

for (const [label, change] of Object.entries({
  currency:p=>({...p,currency:'usd'}), precision:p=>({...p,unit_amount_decimal:'120000.5'}),
  amount:p=>({...p,unit_amount:119999}), transformed:p=>({...p,transform_quantity:{divide_by:5}}),
  monthly:p=>({...p,recurring:{...p.recurring,interval:'month'}}), twoYears:p=>({...p,recurring:{...p.recurring,interval_count:2}}),
  metered:p=>({...p,recurring:{...p.recurring,usage_type:'metered'}}),oldProduct:p=>({...p,product:{...p.product,active:false}}),
  inactive:p=>({...p,active:false}),wrongMode:p=>({...p,livemode:false}),wrongPrice:p=>({...p,id:'price_wrong'})
})) test('ineligible price: '+label,async()=>{
  const {call,calls}=fixture({override:{'prices/price_solo':change}});
  assert.deepEqual((await call('status')).body.checkout,{solo:false,team:true});
  assert.equal((await call('checkout')).code,503);
  assert(!calls.some(r=>r.method==='POST'));
});

for(const addr of ['https://billing.stripe.com.evil.example/p/login/fake','https://billing.stripe.com/p/login/test_wrong',
  'https://billing.stripe.com/p/login/abc?redirect=foreign','https://billing.stripe.com@else.example/p/login/x'])test('portal rejects '+addr,async()=>{
    const {call}=fixture({override:{'billing_portal/configurations/bpc_own':p=>({...p,login_page:{enabled:true,url:addr}})}});
    assert.equal((await call('status')).body.portal,false);
    assert.equal((await call('portal')).code,503);
  });

test('stale account readiness is rechecked before any new checkout',async()=>{
  let ready=true;
  const {call,calls}=fixture({override:{account:p=>({...p,payouts_enabled:ready})}});
  assert.equal((await call('status')).body.checkout.solo,true);
  ready=false;assert.equal((await call('checkout')).code,503);
  assert(!calls.some(item=>item.method==='POST'));
});

test('invalid origin, payload, method or purchase amount have no effects',async()=>{
  const {call,calls}=fixture();
  for(const r of [
    {method:'GET'},{headers:{origin:'https://bad.example'}},{headers:{origin:''}}, {headers:{'sec-fetch-site':'cross-site'}},
    {headers:{'content-type':'text/plain'}},{body:{plan:'pilot',requestId:ID}},{body:{plan:'__proto__',requestId:ID}},
    {body:{plan:'solo',requestId:ID,amount:5}},{body:{plan:'solo',requestId:'not-uuid'}},
    {body:'}{'},{body:'X'.repeat(1025)},{headers:{'content-length':'1025'}},
  ]) assert((await call('checkout',r)).code>=400);
  assert.equal(calls.length,0);
});

test('per-instance burst limiter resets after one minute and Stripe errors stay opaque',async()=>{
  let stamp=0;
  const {call,calls}=fixture({now:()=>stamp});
  for(let i=0;i<10;i++) assert.equal((await call('checkout')).code,200);
  assert.equal((await call('checkout')).code,429);assert.equal(calls.length,30);
  stamp=60001;assert.equal((await call('checkout')).code,200);
  const limited=fixture({override:{account:()=>429}});
  const response=await limited.call('checkout');assert.equal(response.code,429);assert.deepEqual(response.body,{error:'rate_limited'});
});

async function startOrder(h, plan='solo', requestId=ID) {
  const created = await h.call('checkout',{body:{plan,requestId}});
  assert.equal(created.code,200);
  const header = created.headers['Set-Cookie'];
  assert.match(header,/^__Host-authz-order-/);
  assert.match(header,/; Path=\/; Max-Age=604800; Secure; HttpOnly; SameSite=Lax$/);
  assert.doesNotMatch(header,/Domain=|fixture|client-only|rk_live/);
  const id = [...h.sessions.keys()].at(-1);
  return {id, created, cookie:header.split(';')[0], url:'/api/checkout-result?session_id='+id};
}

for (const [label,env] of [
  ['missing public key',{STRIPE_PUBLISHABLE_KEY:''}],['explicit hosted choice',{AUTHZ_CHECKOUT_UI:'hosted'}]
]) test('Stripe-hosted checkout for '+label+' uses fixed destinations on the authenticated account hostname',async()=>{
  const host='authzledger.com';
  const h=fixture({env,host});
  assert.deepEqual((await h.call('status')).body,{state:'live',checkout:{solo:true,team:true},portal:true,publishableKey:null});
  const {id,created}=await startOrder(h,'team');
  assert.deepEqual(created.body,{url:'https://checkout.stripe.com/c/pay/'+id+'#encoded%2Fsample'});
  const {params}=h.calls.find(call=>call.method==='POST');
  assert.equal(params.ui_mode,'hosted_page');
  assert.equal(params.return_url,undefined);
  assert.equal(params.success_url,'https://'+host+'/kasse/abschluss/?session_id={CHECKOUT_SESSION_ID}');
  assert.equal(params.cancel_url,'https://'+host+'/kasse/?plan=team&checkout=cancelled');
  assert.equal(params['metadata[authzledger_product]'],'authzledger');
  assert.equal(params['subscription_data[metadata][authzledger_product]'],'authzledger');
  assert(!Object.keys(params).some(k=>k.includes('payment_method_types')));
});

test('malformed checkout settings retain portal-only access',async()=>{
  for (const env of [{STRIPE_PUBLISHABLE_KEY:'pk_test_wrongmode'},{AUTHZ_CHECKOUT_UI:'typo'},
      {AUTHZ_CHECKOUT_UI:'embedded',STRIPE_PUBLISHABLE_KEY:''}]) {
    const h=fixture({env});
    assert.deepEqual((await h.call('status')).body.checkout,{solo:false,team:false});
    assert.equal((await h.call('checkout')).code,503);
    assert.equal((await h.call('portal')).code,303);
    assert(!h.calls.some(call=>call.method==='POST'));
  }
});

test('bad hosted responses never issue a redirect URL or browser receipt',async()=>{
  for (const edit of [
    s=>{s.url=s.url.replace('checkout.stripe.com','checkout.stripe.com.example');},
    s=>{s.url='https://checkout.stripe.com@foreign.example/c/pay/'+s.id;},
    s=>{s.url='https://checkout.stripe.com/c/pay/cs_live_other';},
    s=>{s.url='https://checkout.stripe.com/c/pay/'+s.id+'?next=elsewhere';},
    s=>{s.metadata.authzledger_product='another';}, s=>{s.success_url='https://untrusted.example';},
    s=>{s.line_items.data[0].price.product='prod_foreign';}, s=>{s.ui_mode='embedded_page';}
  ]) {
    const h=fixture({env:{AUTHZ_CHECKOUT_UI:'hosted'},override:{'checkout/sessions':s=>{edit(s);return s;}}});
    const r=await h.call('checkout');
    assert.equal(r.code,503);
    assert.deepEqual(r.body,{error:'unavailable'});
    assert.equal(r.headers['Set-Cookie'],undefined);
  }
});

test('two independently bound tabs, an idempotent retry and a separately opened session',async()=>{
  const h=fixture();
  const first=await startOrder(h);
  const retried=await startOrder(h);
  assert.equal(first.cookie,retried.cookie);
  const second=await startOrder(h,'team','b4113a88-02ff-4a50-b3c5-997607eb6809');
  const both=first.cookie+'; '+second.cookie;
  assert.notEqual(first.cookie.split('=')[0],second.cookie.split('=')[0]);
  const call=(o,cookie)=>h.call('result',{url:o.url,headers:{cookie}});
  let seen=h.calls.length;
  for (const cookie of ['',second.cookie,first.cookie+'x',first.cookie+'; '+first.cookie]) {
    assert.equal((await call(first,cookie)).code,403);
  }
  assert.equal(h.calls.length,seen);
  for (const path of [first.url+'&extra=data',first.url+'&session_id='+first.id,
    '/api/checkout-result?session_id=cs_live_bad%2Fpath','/api/checkout-result?session_id=cs_test_other','/api/checkout-result']) {
    assert.equal((await h.call('result',{url:path,headers:{cookie:both}})).code,400);
  }
  assert.equal((await h.call('result',{url:first.url,headers:{cookie:both,'sec-fetch-site':'cross-site'}})).code,403);
  assert.equal(h.calls.length,seen);
  const [a,b]=await Promise.all([call(first,both),call(second,both)]);
  assert.deepEqual(a.body,{state:'pending'}); assert.deepEqual(b.body,{state:'pending'});
  assert(h.calls.slice(seen).every(c=>c.method==='GET'));
  const sameSidHost=h.call('result',{url:first.url,headers:{host:'www.authzledger.com',origin:'https://www.authzledger.com',cookie:both}});
  seen=h.calls.length;
  assert.equal((await sameSidHost).code,403);
  assert.equal(h.calls.length,seen);
});

test('no result after receipt expiry or merchant-key rotation',async()=>{
  let time=1000;
  const h=fixture({now:()=>time});
  const o=await startOrder(h);
  const params={url:o.url,headers:{cookie:o.cookie}};
  const calls=h.calls.length;
  time+=604800*1000;
  assert.equal((await h.call('result',params)).code,403);
  time=1000;
  h.config.STRIPE_SECRET_KEY='rk_live_rotated';
  assert.equal((await h.call('result',params)).code,403);
  assert.equal(h.calls.length,calls);
});

for(const mode of ['live','test']) test('verified '+mode+' paid subscription result contains only its state and original plan',async()=>{
  const h=fixture({mode,env:{STRIPE_AUTOMATIC_TAX:'true'}});
  const o=await startOrder(h,'team');
  const s=h.sessions.get(o.id);
  Object.assign(s,{status:'complete',payment_status:'unpaid',subscription:'sub_fixture',
    customer_details:{email:'private@example.invalid'},customer:'cus_private',invoice:'in_private'});
  const result=()=>h.call('result',{url:o.url,headers:{cookie:o.cookie}});
  assert.deepEqual((await result()).body,{state:'pending'});
  s.payment_status='paid';
  s.line_items.data[0].price.active=false;
  h.config.STRIPE_PRICE_TEAM='price_replacement';
  const r=await result();
  assert.deepEqual(r.body,{state:'paid',plan:'team'});
  assert.doesNotMatch(JSON.stringify(r.body),/cs_|subscription|private|secret/);
  s.status='expired';s.payment_status='unpaid';
  assert.deepEqual((await result()).body,{state:'expired'});
});

test('verify original order history, id, price, annual terms, product, tax, amount and sole line before confirming payment',async()=>{
  for (const edit of [
    s=>{s.id='cs_live_other';},s=>{s.livemode=false;},s=>{s.metadata.authzledger_plan='team';},s=>{s.return_url='https://untrusted.example/';},
    s=>{s.mode='payment';},s=>{s.currency='eur';},s=>{s.line_items.has_more=true;},s=>{s.line_items.data.push(s.line_items.data[0]);},
    s=>{s.line_items.data[0].quantity=2;},s=>{s.line_items.data[0].price.recurring.interval='month';},
    s=>{s.line_items.data[0].price.id='price_other';},s=>{s.line_items.data[0].price.product='prod_other';},
    s=>{s.amount_total=0;},s=>{s.amount_subtotal=0;},s=>{s.total_details.amount_discount=1;},
    s=>{s.line_items.data[0].amount_total=1;},s=>{s.total_details.amount_tax=1;},s=>{s.subscription=null;},
    s=>{s.payment_status='no_payment_required';},s=>{s.automatic_tax.enabled=true;}
  ]) {
    const h=fixture();const o=await startOrder(h);
    const s=h.sessions.get(o.id);
    Object.assign(s,{status:'complete',payment_status:'paid',subscription:'sub_fixture'});
    edit(s);
    const r=await h.call('result',{url:o.url,headers:{cookie:o.cookie}});
    assert.equal(r.code,503);assert.deepEqual(r.body,{error:'unavailable'});
  }
});

test('hosted checkout and paid result bind the exact merchant-defined solo product ID',async()=>{
  const h=fixture({env:{AUTHZ_CHECKOUT_UI:'hosted'},products:{solo:'authzledger_solo_annual_chf'}});
  const o=await startOrder(h);
  assert(o.created.body.url.startsWith('https://checkout.stripe.com/c/pay/'));
  const s=h.sessions.get(o.id);
  assert.equal(s.line_items.data[0].price.product,'authzledger_solo_annual_chf');
  Object.assign(s,{status:'complete',payment_status:'paid',subscription:'sub_fixture'});
  const result=()=>h.call('result',{url:o.url,headers:{cookie:o.cookie}});
  assert.deepEqual((await result()).body,{state:'paid',plan:'solo'});
  s.line_items.data[0].price.product='authzledger_team_annual_chf';
  assert.equal((await result()).code,503);
});
test('malformed opaque product identifiers cannot start a checkout',async()=>{
  for (const value of ['', '   ', 'x'.repeat(256), 'product\nname', true]) {
    const h=fixture({products:{solo:value},env:{AUTHZ_CHECKOUT_UI:'hosted'}});
    assert.equal((await h.call('checkout')).code,503);
    assert(!h.calls.some(call=>call.method==='POST'));
  }
});

test('guest cannot create a billable session; signed-in account exclusively determines the owner',async()=>{
  const guest=fixture({identify:async()=>null});
  assert.equal((await guest.call('checkout')).code,401);
  assert.equal(guest.calls.length,0);
  let owner='X'.repeat(43);
  const signed=fixture({identify:async()=>owner});
  assert.equal((await signed.call('checkout',{body:{plan:'team',requestId:ID,owner}})).code,400);
  assert.equal((await signed.call('checkout')).code,200);
  owner='Y'.repeat(43);
  assert.equal((await signed.call('checkout')).code,200);
  const [first,second]=signed.calls.filter(call=>call.method==='POST');
  for(const {params} of [first,second]) {
    assert.equal(params.client_reference_id,params['metadata[authzledger_account_id]']);
    assert.equal(params.client_reference_id,params['subscription_data[metadata][authzledger_account_id]']);
  }
  assert.notEqual(first.idempotency,second.idempotency);
  assert.notEqual(first.params.client_reference_id,second.params.client_reference_id);
});
test('unavailable account binding or signed delivery disables sales',async()=>{
  for(const env of [{STRIPE_WEBHOOK_SECRET:''},{BLOB_READ_WRITE_TOKEN:''},{AUTHZLEDGER_ACCOUNT_SECRET:'short'}]){
    const h=fixture({env});
    assert.equal((await h.call('status')).body.checkout.solo,false);
    assert.equal((await h.call('checkout')).code,503);
    assert(!h.calls.some(c=>c.method==='POST'));
  }
});
