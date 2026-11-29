// © Nasser Aldin Farag (0xFarag). All rights reserved.
'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const {createHmac} = require('node:crypto');
const {Readable} = require('node:stream');
const {makeFulfillment, persist} = require('../lib/stripe-fulfillment');

const stamp = 1800000000;
const signingSecret = 'whsec_syntheticfixture';
const types = ['checkout.session.completed', 'checkout.session.async_payment_succeeded'];

function signature(bytes, time=stamp, secret=signingSecret) {
  return `t=${time},v1=${createHmac('sha256', secret).update(String(time) + '.').update(bytes).digest('hex')}`;
}

function storage() {
  const blobs = new Map();
  const sdk = {
    puts:0, gets:0, fail:false, failAfterWrite:false,
    async put(path, bytes, options) {
      this.puts++;
      assert.equal(options.access, 'private');
      assert.equal(options.allowOverwrite, false);
      assert.equal(options.addRandomSuffix, false);
      assert.equal(options.token, 'fixture-store');
      if (this.fail) throw Error('STORAGE-PRIVATE-ERROR');
      if (blobs.has(path)) throw Error('Vercel Blob: This blob already exists.');
      blobs.set(path, Buffer.from(bytes));
      if (this.failAfterWrite) throw Error('timeout');
      return {pathname:path};
    },
    async get(path, options) {
      this.gets++;
      assert.equal(options.access, 'private');
      assert.equal(options.useCache, false);
      const raw = blobs.get(path);
      if (!raw) return null;
      return {statusCode:200, blob:{pathname:path,size:raw.length}, stream:new Blob([raw]).stream()};
    }
  };
  return {sdk, blobs};
}

function fixture({mode='test', plan='solo', ui='embedded_page'}={}) {
  const live = mode === 'live';
  const host = live ? 'authzledger.com' : 'authzledger-preview.example';
  const env = {AUTHZ_BILLING_MODE:mode, AUTHZ_BILLING_TEST_ORIGIN:'https://' + host, VERCEL_ENV:live ? 'production' : 'preview',
    STRIPE_MERCHANT_ACCOUNT_ID:'acct_fixture', STRIPE_SECRET_KEY:'rk_' + mode + '_fixture',
    STRIPE_PRICE_SOLO:'price_solo', STRIPE_PRICE_TEAM:'price_team', STRIPE_WEBHOOK_SECRET:signingSecret,
    BLOB_READ_WRITE_TOKEN:'fixture-store'};
  const amount = plan === 'solo' ? 120000 : 480000;
  const session = {object:'checkout.session', id:'cs_' + mode + '_example', livemode:live, mode:'subscription', status:'complete',
    subscription:'sub_fixture', currency:'chf', ui_mode:ui, amount_subtotal:amount, amount_total:amount,
    automatic_tax:{enabled:false,status:null}, total_details:{amount_discount:0,amount_shipping:0,amount_tax:0},
    payment_status:'paid', metadata:{authzledger_product:'authzledger', authzledger_plan:plan},
    customer_details:{email:'customer@example.invalid',address:{line1:'PRIVATE-FIXTURE'}}, customer:'cus_private',
    line_items:{object:'list',has_more:false,data:[{object:'item',quantity:1,currency:'chf',amount_subtotal:amount,
      amount_total:amount, amount_discount:0, amount_tax:0,price:{object:'price',id:'price_' + plan, type:'recurring',livemode:live,
        billing_scheme:'per_unit',unit_amount:amount,unit_amount_decimal:String(amount),currency:'chf',
        recurring:{usage_type:'licensed',interval:'year',interval_count:1}}}]}};
  const event = {object:'event',id:'evt_fixture',type:types[0],livemode:live,data:{object:structuredClone(session)}};
  const merchant = {object:'account',id:env.STRIPE_MERCHANT_ACCOUNT_ID,country:'CH'};
  const sub = {object:'subscription', id:session.subscription, customer:session.customer, livemode:live,
    metadata:{authzledger_product:'authzledger',authzledger_plan:plan}};
  const calls = [];
  const {sdk, blobs} = storage();
  const fetcher = async (url, options) => {
    calls.push(url);
    assert.equal(options.headers.Authorization, 'Bearer ' + env.STRIPE_SECRET_KEY);
    assert.equal(options.method, 'GET');
    assert.equal(options.redirect, 'error');
    const parsed = new URL(url);
    assert.equal(parsed.origin, 'https://api.stripe.com');
    if (parsed.pathname === '/v1/account') return {ok:true,json:async () => merchant};
    if (parsed.pathname === '/v1/subscriptions/' + sub.id) return {ok:true,json:async () => sub};
    assert.equal(parsed.pathname, '/v1/checkout/sessions/' + event.data.object.id);
    assert.deepEqual(parsed.searchParams.getAll('expand[]'), ['line_items']);
    return {ok:true,json:async () => session};
  };
  const handle = makeFulfillment({env, fetcher, now:() => stamp*1000, save:(record, token) => persist(record, token, sdk)});
  async function deliver({message=event, raw=Buffer.from(JSON.stringify(message)), sig=signature(raw), headers={}, method='POST'}={}) {
    const req = Readable.from([raw.subarray(0, 7), raw.subarray(7)]);
    req.method = method;
    req.headers = {host, 'content-type':'application/json', 'stripe-signature':sig, ...headers};
    const res = {setHeader(){}, status(code){this.code=code; return this;}, json(body){this.body=body; return this;}};
    await handle(req, res);
    return res;
  }
  return {env, session, event, merchant, sub, calls, blobs, sdk, deliver};
}

test('a paid embedded or hosted subscription creates one minimal private order in either environment', async () => {
  for (const mode of ['test','live']) for (const ui of ['embedded_page','hosted_page']) {
    const plan = ui === 'embedded_page' ? 'solo' : 'team';
    const f = fixture({mode,plan,ui});
    if (ui === 'hosted_page') {
      const tax = 100;
      f.session.automatic_tax = {enabled:true, status:'complete'};
      f.session.total_details.amount_tax = f.session.line_items.data[0].amount_tax = tax;
      f.session.amount_total += tax;
      f.session.line_items.data[0].amount_total += tax;
    }
    const accepted = await f.deliver();
    assert.equal(accepted.code, 200);
    assert.deepEqual(accepted.body, {received:true});
    const path = `authzledger/fulfillment/v1/${mode}/acct_fixture/${f.session.id}.json`;
    assert.deepEqual([...f.blobs.keys()], [path]);
    assert.deepEqual(JSON.parse(f.blobs.get(path)), {schema:'authzledger.manual-fulfillment.v1',
      state:'awaiting_manual_fulfillment',mode, merchant:'acct_fixture', session:f.session.id, plan, price:'price_' + plan,
      currency:'chf', subtotal:f.session.amount_subtotal, total_paid:f.session.amount_total});
    assert.doesNotMatch(String(f.blobs.get(path)), /example.invalid|PRIVATE-FIXTURE|cus_private|fixture-store|whsec_/);
  }
});

test('concurrent duplicate and alternate signed events deduplicate by session after durable creation', async () => {
  const f = fixture();
  const responses = await Promise.all([f.deliver(), f.deliver({message:{...f.event,id:'evt_other',type:types[1]}}), f.deliver()]);
  assert.deepEqual(responses.map(r => r.code), [200,200,200]);
  assert.equal(f.blobs.size, 1);
  assert.equal(f.sdk.gets, 2);
  const path = [...f.blobs.keys()][0];
  const original = f.blobs.get(path);
  const corrupt = Buffer.from(original);
  corrupt[0] ^= 1;
  f.blobs.set(path, corrupt);
  assert.equal((await f.deliver()).code, 503);
  assert.deepEqual(f.blobs.get(path), corrupt);
});

test('signature verification covers the original bytes, bounds input and rejects stale, future or duplicate timestamps', async () => {
  const f = fixture();
  const raw = Buffer.from(JSON.stringify(f.event));
  for (const sig of [signature(raw, stamp-301),signature(raw, stamp+301),signature(raw, stamp, 'whsec_wrongfixture'),
    'v1='+'0'.repeat(64),signature(raw)+',t='+stamp]) assert.equal((await f.deliver({sig})).code, 400);
  assert.equal((await f.deliver({raw:Buffer.concat([raw,Buffer.from(' ')]),sig:signature(raw)})).code, 400);
  assert.equal((await f.deliver({raw:Buffer.from('{')})).code, 400);
  assert.equal((await f.deliver({raw:Buffer.alloc(512*1024+1)})).code, 413);
  assert.equal((await f.deliver({headers:{'content-type':'text/plain'}})).code, 415);
  assert.equal((await f.deliver({method:'GET'})).code, 405);
  assert.equal(f.calls.length, 0);
  assert.equal((await f.deliver({sig:signature(raw)+',v1='+'0'.repeat(64)})).code, 200);
});

test('unrelated events, foreign account contexts and other merchant flows have no side effects', async () => {
  const f = fixture();
  for (const fields of [{type:'customer.subscription.updated'},{account:'acct_other'},{context:'acct_other'},{livemode:true}]) {
    assert.equal((await f.deliver({message:{...f.event,...fields}})).code, 200);
  }
  f.event.data.object.metadata = {authzledger_product:'other',authzledger_plan:'solo'};
  assert.equal((await f.deliver()).code, 200);
  f.event.data.object.metadata = {authzledger_plan:'solo'};
  f.event.data.object.return_url = 'https://elsewhere.invalid/kasse/abschluss/';
  assert.equal((await f.deliver()).code, 200);
  f.event.data.object.return_url = f.env.AUTHZ_BILLING_TEST_ORIGIN + '/kasse/abschluss/';
  f.event.data.object.ui_mode = 'hosted_page';
  assert.equal((await f.deliver()).code, 200);
  assert.equal(f.calls.length, 0);
  assert.equal(f.blobs.size, 0);
});

test('older checkout with only the plan marker needs the exact original return URL', async () => {
  const f = fixture();
  for (const session of [f.event.data.object, f.session]) {
    delete session.metadata.authzledger_product;
    session.return_url = f.env.AUTHZ_BILLING_TEST_ORIGIN + '/kasse/abschluss/';
  }
  assert.equal((await f.deliver()).code, 200);
  assert.equal(f.blobs.size, 1);
});

test('unpaid completion waits for asynchronous payment; a stale API view on success is retryable', async () => {
  const f = fixture();
  f.event.data.object.payment_status = f.session.payment_status = 'unpaid';
  assert.equal((await f.deliver()).code, 200);
  const paid = {...f.event,type:types[1]};
  assert.equal((await f.deliver({message:paid})).code, 503);
  assert.equal(f.blobs.size, 0);
  f.session.payment_status = 'paid';
  assert.equal((await f.deliver({message:paid})).code, 200);
  assert.equal(f.blobs.size, 1);
});

test('the authenticated account and session must match the configured merchant, mode, CHF annual plan and price', async () => {
  for (const change of [
    f => {f.merchant.id = 'acct_other';}, f => {f.merchant.country = 'XX';}, f => {f.session.id='cs_test_other';},
    f => {f.session.livemode=true;}, f => {f.session.metadata.authzledger_plan='team';},
    f => {f.session.metadata.authzledger_product='elsewhere';},
    f => {f.session.amount_total=125;}, f => {f.session.status='open';}, f => {f.session.total_details.amount_shipping=1;},
    f => {f.session.ui_mode='unknown';}, f => {f.session.payment_status=null;},
    f => {f.session.line_items.has_more=true;}, f => {f.session.line_items.data.push(f.session.line_items.data[0]);},
    f => {f.session.line_items.data[0].quantity=2;}, f => {f.session.line_items.data[0].price.currency='eur';},
    f => {f.session.line_items.data[0].price.id='price_wrong';},
    f => {f.session.line_items.data[0].price.unit_amount_decimal='120000.41';},
    f => {f.session.line_items.data[0].price.recurring.interval='month';},
    f => {f.session.line_items.data[0].price.recurring.usage_type='metered';},
    f => {f.session.line_items.data[0].price.livemode=true;}, f => {f.session.line_items.data[0].amount_discount=1;}
  ]) {
    const f = fixture();
    change(f);
    const res = await f.deliver();
    assert.equal(res.code, 503);
    assert.deepEqual(res.body, {error:'unavailable'});
    assert.equal(f.blobs.size, 0);
  }
});

test('unconfigured secrets and failed durable writes never acknowledge a paid order prematurely', async () => {
  const f = fixture();
  delete f.env.STRIPE_WEBHOOK_SECRET;
  assert.equal((await f.deliver()).code, 503);
  assert.equal(f.calls.length, 0);
  f.env.STRIPE_WEBHOOK_SECRET = signingSecret;
  delete f.env.BLOB_READ_WRITE_TOKEN;
  assert.equal((await f.deliver()).code, 503);
  f.env.BLOB_READ_WRITE_TOKEN = 'fixture-store';
  f.sdk.fail = true;
  const response = await f.deliver();
  assert.deepEqual(response.body, {error:'unavailable'});
  assert.equal(response.code, 503);
  assert.equal(f.blobs.size, 0);
  f.sdk.fail = false;
  assert.equal((await f.deliver()).code, 200);
  assert.equal(f.blobs.size, 1);
});

test('a storage timeout just after the create is acknowledged only after reading back the exact order', async () => {
  const f = fixture();
  f.sdk.failAfterWrite = true;
  assert.equal((await f.deliver()).code, 200);
  assert.equal(f.blobs.size, 1);
  assert.equal(f.sdk.gets, 1);
});

test('authenticated paid checkout writes one immutable binding for the signed-in buyer, including webhook retries', async () => {
  const f = fixture();
  const owner = 'x'.repeat(43);
  f.sub.metadata.authzledger_account_id = owner;
  for (const session of [f.session, f.event.data.object]) {
    session.metadata.authzledger_account_id = owner;
    session.client_reference_id = owner;
  }
  const results = await Promise.all([f.deliver(), f.deliver()]);
  assert.deepEqual(results.map(r => r.code), [200,200]);
  const path = `authzledger/licenses/v1/test/acct_fixture/${owner}/sub_fixture.json`;
  assert.deepEqual([...f.blobs.keys()], [path]);
  assert.deepEqual(JSON.parse(f.blobs.get(path)), {schema:'authzledger.subscription-binding.v1', accountId:owner,
    mode:'test',merchant:'acct_fixture',session:f.session.id,subscription:f.sub.id});
});

test('partial, mismatched, and foreign account bindings never grant a licence', async () => {
  for (const corrupt of [
    f => {delete f.session.metadata.authzledger_account_id;}, f => {delete f.session.client_reference_id;},
    f => {f.session.client_reference_id = 'z'.repeat(43);}, f => {f.sub.metadata.authzledger_account_id = 'z'.repeat(43);},
    f => {f.sub.customer = 'cus_other';}, f => {f.sub.metadata.authzledger_plan = 'team';}, f => {f.sub.livemode = true;}
  ]) {
    const f = fixture();
    const owner = 'm'.repeat(43);
    f.session.metadata.authzledger_account_id = f.session.client_reference_id = f.sub.metadata.authzledger_account_id = owner;
    corrupt(f);
    assert.equal((await f.deliver()).code, 503);
    assert.equal(f.blobs.size, 0);
  }
});
