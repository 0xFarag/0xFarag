// © Nasser Aldin Farag (0xFarag). All rights reserved.
'use strict';

const {test} = require('node:test');
const assert = require('node:assert/strict');
const {readLicenses} = require('../lib/stripe-license');

function fixture(plan='solo') {
  const owner = 'a'.repeat(43);
  const mode = 'test';
  const stamp = 1800000000;
  const start = stamp - 86400;
  const end = start + 365 * 86400;
  const amount = plan === 'solo' ? 120000 : 480000;
  const config = {accountId:'acct_example', mode,live:false, secret:'dummy', prices:{solo:'price_solo',team:'price_team'}};
  const price = {object:'price',id:config.prices[plan],livemode:false,billing_scheme:'per_unit',type:'recurring',
    unit_amount:amount,unit_amount_decimal:String(amount),currency:'chf',product:'prod_example',
    recurring:{usage_type:'licensed',interval:'year',interval_count:1}};
  const item = {object:'subscription_item', id:'si_example',subscription:'sub_example',price,
    current_period_start:start,current_period_end:end,quantity:1};
  const list = value => ({object:'list',has_more:false,data:[value]});
  const line = {object:'line_item',livemode:false,period:{start,end},quantity:1,amount,currency:'chf',
    pricing:{type:'price_details',price_details:{price:price.id,product:price.product}},
    parent:{type:'subscription_item_details',subscription_item_details:{subscription_item:item.id,proration:false}}};
  const invoice = {object:'invoice', id:'in_example', status:'paid', livemode:false,customer:'cus_example', currency:'chf',
    parent:{type:'subscription_details',subscription_details:{subscription:'sub_example'}}, lines:list(line),
    subtotal:amount,total:amount,amount_paid:amount,amount_remaining:0,pre_payment_credit_notes_amount:0,
    post_payment_credit_notes_amount:0};
  const sub = {object:'subscription',id:'sub_example', livemode:false, customer:invoice.customer, status:'active',
    metadata:{authzledger_product:'authzledger',authzledger_account_id:owner,authzledger_plan:plan},
    latest_invoice:invoice,items:list(item)};
  const charge = {object:'charge',id:'ch_example',livemode:false,customer:invoice.customer, status:'succeeded',
    currency:'chf',paid:true,captured:true,refunded:false,amount_refunded:0,disputed:false,amount_captured:amount,
    payment_intent:'pi_example'};
  const pi = {object:'payment_intent',id:'pi_example',livemode:false,customer:invoice.customer,status:'succeeded',currency:'chf',
    latest_charge:charge};
  const entry = {object:'invoice_payment',livemode:false,invoice:invoice.id,amount_paid:amount,status:'paid', currency:'chf',
    payment:{type:'payment_intent',payment_intent:pi}};
  const payments = list(entry);
  const dispute = {object:'dispute', livemode:false, charge:charge.id, status:'under_review'};
  const fetcher = async (raw) => {
    const url = new URL(raw);
    let result;
    switch (url.pathname) {
      case '/v1/account': result={object:'account',id:'acct_example',country:'CH'}; break;
      case '/v1/subscriptions/sub_example':
        assert.deepEqual(url.searchParams.getAll('expand[]'), ['latest_invoice']);
        result=sub; break;
      case '/v1/disputes':
        assert.equal(url.searchParams.get('charge'),charge.id);
        result=list(dispute); break;
      case '/v1/invoice_payments':
        assert.equal(url.searchParams.get('invoice'), invoice.id);
        assert.deepEqual(url.searchParams.getAll('expand[]'), ['data.payment.payment_intent.latest_charge','data.payment.charge']);
        result=payments; break;
      default: throw Error('Unexpected URL ' + url.pathname);
    }
    return {ok:true,json:async()=>structuredClone(result)};
  };
  const prefix = 'authzledger/licenses/v1/test/acct_example/' + owner + '/';
  const sdk = {async list(options) {
    assert.equal(options.token,'fake');
    return {hasMore:false,blobs:options.prefix === prefix ? [{pathname:prefix+sub.id+'.json'}] : []};
  }};
  const args = {accountId:owner,config,sdk,now:()=>stamp*1000,fetcher,token:'fake'};
  return {sub,item,invoice,line,charge,pi,entry,payments,dispute,stamp,owner,end,read:() => readLicenses(args),args};
}

test('buyer sees the paid annual licence attached to their own account and current period', async () => {
  for (const plan of ['solo','team']) {
    const f = fixture(plan);
    const result = await f.read();
    assert.deepEqual(result,[{plan,seats:plan === 'solo' ? 1 : 5,validUntil:new Date(f.end * 1000).toISOString()}]);
    f.args.accountId = 'b'.repeat(43);
    assert.deepEqual(await f.read(), []);
  }
});

test('expired, unpaid, paused, refunded, credited, disputed, different-price or wrong-owner orders cannot grant access', async () => {
  for (const corrupt of [
    f => {f.sub.status='canceled';}, f=>{f.sub.status='past_due';}, f=>{f.sub.status='unpaid';},
    f=>{f.sub.pause_collection={behavior:'void'};}, f=>{f.sub.metadata.authzledger_account_id='z'.repeat(43);},
    f=>{f.item.current_period_end=f.stamp;}, f=>{f.item.price.id='price_other';}, f=>{f.invoice.status='open';},
    f=>{f.invoice.customer='cus_other';}, f=>{f.invoice.amount_remaining=1;}, f=>{f.line.period.end-=1;},
    f=>{f.line.parent.subscription_item_details.subscription_item='si_another';}, f=>{f.invoice.post_payment_credit_notes_amount=10;},
    f=>{f.charge.amount_refunded=2;}, f=>{f.charge.refunded=true;}, f=>{f.charge.disputed=true;},
    f=>{f.charge.captured=false;}, f=>{f.charge.livemode=true;}, f=>{f.pi.customer='cus_another';},
    f=>{f.entry.amount_paid-=5;}, f=>{f.payments.data=[];}, f=>{f.payments.data.push(f.entry);},
    f=>{f.entry.payment={type:'payment_record',payment_record:'pyr_other'};}
  ]) {
    const f = fixture();
    corrupt(f);
    assert.deepEqual(await f.read(), []);
  }
});

test('renewal and scheduled cancellation use the verified paid term, rechecked on every request', async () => {
  const f = fixture();
  f.sub.cancel_at_period_end = true;
  f.sub.cancel_at = f.stamp + 8000;
  assert.equal((await f.read())[0].validUntil, new Date(f.sub.cancel_at * 1000).toISOString());
  f.args.now = () => f.sub.cancel_at * 1000;
  assert.deepEqual(await f.read(), []);
  f.sub.cancel_at = null;
  f.sub.cancel_at_period_end = false;
  f.args.now = () => (f.end + 600) * 1000;
  f.line.period.start = f.item.current_period_start = f.end;
  f.line.period.end = f.item.current_period_end = f.end + 365*86400;
  f.invoice.id = f.entry.invoice = 'in_renewal';
  f.invoice.status = 'open';
  assert.deepEqual(await f.read(), []);
  f.invoice.status='paid';
  assert.equal((await f.read())[0].validUntil,new Date(f.line.period.end * 1000).toISOString());
  f.charge.disputed=true;
  assert.deepEqual(await f.read(), []);
  f.dispute.status='won';
  assert.equal((await f.read())[0].plan,'solo');
});

test('provider/store outage is distinguishable from no licence, and invalid account paths never read storage',async () => {
  const f=fixture();
  const list=f.args.sdk.list;
  f.args.sdk.list = async()=>{throw Error('unavailable');};
  await assert.rejects(f.read);
  f.args.sdk.list = list;
  f.args.fetcher=async()=>({ok:false,status:503});
  await assert.rejects(f.read);
  f.args.accountId='../foreign';
  await assert.rejects(f.read,/Invalid license account/);
});
