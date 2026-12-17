// © Nasser Aldin Farag (0xFarag). All rights reserved.
'use strict';

const {createHash} = require('node:crypto');
const {configuration,PRICES,price,apiFor,readiness,approval,verifyEvent,orderId,subscriptionId,merchantId,txId} = require('./paypal-provider');
const {storeFor} = require('./paypal-store');
const DAY = 86400000;
const accountId = /^[A-Za-z0-9_-]{43}$/;
const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i;
const own = (object,key) => typeof key === 'string' && Object.hasOwn(object,key);
const httpError = status => Object.assign(new Error('request'),{status});
const buyer = (req,env,now) => require('./customer-account').buyerAccountId(req,env,now);

async function requestBody(req, limit) {
  if (!/^application\/json(?:\s*;|$)/i.test(req.headers['content-type'] || '')) throw httpError(415);
  if (Number(req.headers['content-length']) > limit) throw httpError(413);
  let size = 0;
  const chunks=[];
  for await (const chunk of req) {
    const bytes = Buffer.from(chunk);
    size += bytes.length;
    if (size > limit) throw httpError(413);
    chunks.push(bytes);
  }
  try { return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks))); }
  catch { throw httpError(400); }
}

async function immutable(store, key, data) {
  const found = await store.first(key,data);
  if (Object.keys(data).length !== Object.keys(found).length ||
      Object.entries(data).some(([key,value])=>found[key] !== value)) throw Error('order conflict');
  return found;
}

function bound(order, sub, ref, id) {
  if (!order || !orderId.test(ref) || !subscriptionId.test(id) || sub.id !== id || sub.custom_id !== ref ||
      sub.plan_id !== order.priceId || sub.plan_overridden === true || !own(PRICES,order.plan) ||
      order.amount !== PRICES[order.plan] || !accountId.test(order.owner) ||
      (sub.quantity != null && sub.quantity !== '1') || (sub.shipping_amount && !price(sub.shipping_amount,0))) throw Error('binding');
}

async function createOrder(api, config, store, owner, input, now) {
  const {plan,termsAccepted,requestId} = input || {};
  if (!own(PRICES,plan) || !uuid.test(requestId || '') || termsAccepted !== true) throw httpError(400);
  if (!(await readiness(api,config))[plan]) throw httpError(503);
  const ref = 'az1-'+createHash('sha256').update(JSON.stringify([config.mode,config.merchant,owner,plan,requestId])).digest('base64url');
  const proposal={owner,plan,priceId:config.plans[plan],amount:PRICES[plan],created:now()};
  const order = await store.first('orders/'+ref,proposal);
  if (order.owner!==owner || order.plan!==plan || order.priceId!==proposal.priceId || order.amount!==proposal.amount) throw Error('conflict');
  const key='subscriptions/'+ref;
  const existing=await store.get(key);
  let sub;
  if (existing) {
    if (!subscriptionId.test(existing.id)) throw Error('subscription');
    sub = await api('/v1/billing/subscriptions/'+existing.id);
  } else {
    // Never retry an unresolved creation outside the provider's idempotency window.
    if (!Number.isSafeInteger(order.created) || now()-order.created>60*60000) throw httpError(409);
    sub = await api('/v1/billing/subscriptions',{
      plan_id:order.priceId,custom_id:ref,
      application_context:{brand_name:'AuthzLedger',shipping_preference:'NO_SHIPPING',user_action:'SUBSCRIBE_NOW',
        return_url:config.origin+'/kasse/abschluss/?provider=paypal&order='+ref,
        cancel_url:config.origin+'/kasse/?plan='+plan+'&cancelled=paypal'}
    },{'PayPal-Request-Id':ref,Prefer:'return=representation'});
  }
  bound(order,sub,ref,existing?.id || sub.id);
  await immutable(store,key,{id:sub.id});
  const url = approval(sub,config);
  if (sub.status!=='APPROVAL_PENDING' || !url) throw httpError(409);
  return {url};
}

async function details(api,store,ref,sub) {
  const order=await store.get('orders/'+ref);
  const subscription=await store.get('subscriptions/'+ref);
  if (!subscription || !order) throw Error('binding unavailable');
  if (!sub) sub=await api('/v1/billing/subscriptions/'+subscription.id);
  bound(order,sub,ref,subscription.id);
  return {order,sub};
}

async function transaction(api, sub, stamp, now, id, order) {
  const at=Date.parse(stamp);
  if (!Number.isFinite(at) || at>now()+60000) throw Error('payment date');
  const query = new URLSearchParams({start_time:new Date(at-DAY).toISOString(),end_time:new Date(Math.min(at+DAY,now())).toISOString()});
  const result=await api('/v1/billing/subscriptions/'+sub.id+'/transactions?'+query);
  if (!Array.isArray(result.transactions)) throw Error('transactions');
  const matches=result.transactions.filter(row=>id ? row.id===id :
    Math.abs(Date.parse(row.time)-at)<60000 && price(row.amount_with_breakdown?.gross_amount,order.amount));
  if (matches.length !== 1) return null;
  const row=matches[0];
  if (!txId.test(row.id || '') || !price(row.amount_with_breakdown?.gross_amount,order.amount) ||
      !Number.isFinite(Date.parse(row.time)) || Date.parse(row.time)<order.created-60000) throw Error('transaction');
  return row;
}

function entitlement(row, sub, order, now) {
  if (!row || row.status!=='COMPLETED' || !['ACTIVE','CANCELLED','SUSPENDED'].includes(sub.status) ||
      !merchantId.test(sub.subscriber?.payer_id || '')) return null;
  const start = new Date(row.time), end = new Date(row.time);
  end.setUTCFullYear(end.getUTCFullYear()+1);
  if (end.getUTCMonth()!==start.getUTCMonth()) end.setUTCDate(0);
  const next = Date.parse(sub.billing_info?.next_billing_time);
  const expiry = Number.isFinite(next) && next > start.getTime() ? Math.min(next,end.getTime()) : end.getTime();
  if (!Number.isFinite(expiry) || expiry<=now()) return null;
  return {plan:order.plan,seats:order.plan==='team'?5:1,validUntil:new Date(expiry).toISOString(),provider:'paypal'};
}

async function current(api, sub, order, now) {
  const last=sub.billing_info?.last_payment;
  if (!last || !price(last.amount,order.amount)) return null;
  return entitlement(await transaction(api,sub,last.time,now,null,order),sub,order,now);
}

async function recordSale(store, config, ref, row, sub, order) {
  if (!row || row.status !== 'COMPLETED' || !merchantId.test(sub.subscriber?.payer_id || '')) throw Error('unconfirmed payment');
  await immutable(store,'sales/'+row.id,{order:ref,subscription:sub.id,payer:sub.subscriber.payer_id,
    merchant:config.merchant,owner:order.owner,plan:order.plan,amount:order.amount,currency:'CHF',time:row.time});
  await immutable(store,'licenses/'+order.owner+'/'+sub.id,{order:ref,payer:sub.subscriber.payer_id});
}

async function notification(api,config,store,event,headers,now) {
  if (!event || !(await verifyEvent(api,config,event,headers))) throw httpError(400);
  if (event.event_type!=='PAYMENT.SALE.COMPLETED') return;
  const sale=event.resource;
  if (!subscriptionId.test(sale?.billing_agreement_id || '')) return; // Account-wide one-off sale.
  if (!txId.test(sale.id || '')) throw httpError(400);
  const sub=await api('/v1/billing/subscriptions/'+sale.billing_agreement_id);
  if (sub.id!==sale.billing_agreement_id) throw Error('subscription');
  if (!orderId.test(sub.custom_id || '')) return; // Other applications' subscriptions.
  const {order}=await details(api,store,sub.custom_id,sub);
  const row=await transaction(api,sub,sale.create_time,now,sale.id,order);
  if (row && ['REFUNDED','PARTIALLY_REFUNDED','DECLINED','FAILED'].includes(row.status)) return;
  await recordSale(store,config,sub.custom_id,row,sub,order);
}

async function receipt(api,config,store,owner,ref,now) {
  if (typeof ref!=='string' || !orderId.test(ref)) throw httpError(400);
  const order=await store.get('orders/'+ref);
  if (!order || order.owner!==owner) throw httpError(404);
  const {sub}=await details(api,store,ref);
  const last=sub.billing_info?.last_payment;
  if (last && price(last.amount,order.amount)) {
    const row=await transaction(api,sub,last.time,now,null,order);
    if (row && ['REFUNDED','PARTIALLY_REFUNDED'].includes(row.status)) return {state:'refunded'};
    const licence=entitlement(row,sub,order,now);
    if (licence) {
      await recordSale(store,config,ref,row,sub,order);
      return {state:'paid',plan:order.plan,mode:config.mode,validUntil:licence.validUntil};
    }
  }
  return {state:['CANCELLED','EXPIRED'].includes(sub.status)?'closed':'pending'};
}

async function readPayPalLicenses(req, env, owner, {connect=apiFor,fetcher=globalThis.fetch,storage=storeFor,now=Date.now}={}) {
  const config=configuration(req,env);
  if (env.PAYPAL_MODE !== 'live') return [];
  if (!config || !config.live) throw Error('PayPal configuration unavailable');
  if (!accountId.test(owner || '')) throw Error('buyer');
  const store=storage(config);
  const ids=await store.bindings(owner);
  if (!ids.length) return [];
  const api=await connect(config,fetcher);
  const active=[];
  for (const id of ids) {
    const binding=await store.get('licenses/'+owner+'/'+id);
    if (!orderId.test(binding?.order || '')) throw Error('binding');
    const {order,sub}=await details(api,store,binding.order);
    if (order.owner!==owner || sub.id!==id || sub.subscriber?.payer_id!==binding.payer) throw Error('binding');
    const licence=await current(api,sub,order,now);
    if (licence) active.push(licence);
  }
  return active;
}

function handler({env=process.env,fetcher=globalThis.fetch,storage=storeFor,connect=apiFor,
  authenticate=buyer,now=Date.now}={}) {
  return async function paypal(req,res) {
    res.setHeader('Cache-Control','private, no-store');
    res.setHeader('X-Content-Type-Options','nosniff');
    const action=req.query?.action;
    const methods={status:'GET',checkout:'POST',result:'GET',webhook:'POST'};
    if (!own(methods,action)) return res.status(404).json({error:'unknown'});
    if (req.method!==methods[action]) {
      res.setHeader('Allow',methods[action]);
      return res.status(405).json({error:'method'});
    }
    const unavailable={available:false,plans:{solo:false,team:false}};
    try {
      const config=configuration(req,env);
      if (!config || (env.PAYPAL_CHECKOUT_PAUSED === 'true' && ['status','checkout'].includes(action))) throw httpError(503);
      const store=storage(config);
      if (action==='status') {
        const plans=await readiness(await connect(config,fetcher),config);
        return res.json({available:plans.solo || plans.team,plans,mode:config.mode});
      }
      if (action==='webhook') {
        const event=await requestBody(req,256*1024);
        if (typeof req.headers['paypal-transmission-sig']!=='string') throw httpError(400);
        await notification(await connect(config,fetcher),config,store,event,req.headers,now);
        return res.json({received:true});
      }
      if (action==='checkout' && req.headers.origin!==config.origin) throw httpError(403);
      const owner=await authenticate(req,env,now);
      if (!accountId.test(owner || '')) throw httpError(401);
      if (action==='checkout') {
        const input=await requestBody(req,2048);
        return res.json(await createOrder(await connect(config,fetcher),config,store,owner,input,now));
      }
      return res.json(await receipt(await connect(config,fetcher),config,store,owner,req.query.order,now));
    } catch (err) {
      if (action==='status') return res.json(unavailable);
      return res.status(err.status || 503).json({error:err.status===401?'authentication_required':'unavailable'});
    }
  };
}

module.exports={handler,readPayPalLicenses};
