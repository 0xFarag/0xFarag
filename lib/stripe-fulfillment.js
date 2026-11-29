// © Nasser Aldin Farag (0xFarag). All rights reserved.
'use strict';

const {createHmac, timingSafeEqual} = require('node:crypto');
const {readConfig, account, stripe, matchesAnnualPrice, paidTotal, AMOUNTS} = require('./billing');

const {licensePrefix, bindPaidCheckout} = require('./stripe-license');

const TYPES = new Set(['checkout.session.completed', 'checkout.session.async_payment_succeeded']);
const BODY_LIMIT = 512 * 1024;
const TOLERANCE_SECONDS = 300;

async function rawBody(req) {
  if (Number(req.headers['content-length']) > BODY_LIMIT) throw Error('size');
  // Vercel Node IncomingMessage. Never reserialise a parsed JSON object.
  if (typeof req[Symbol.asyncIterator] !== 'function') throw Error('body');
  const chunks = [];
  let bytes = 0;
  for await (const chunk of req) {
    if (!(chunk instanceof Uint8Array)) throw Error('body');
    bytes += chunk.byteLength;
    if (bytes > BODY_LIMIT) throw Error('size');
    chunks.push(chunk);
  }
  if (!bytes) throw Error('body');
  return Buffer.concat(chunks, bytes);
}

function verifySignature(header, body, secret, now) {
  if (typeof header !== 'string' || header.length > 4096) return false;
  const fields = header.split(',').map(field => field.trim());
  const stamps = fields.filter(field => field.startsWith('t='));
  if (stamps.length !== 1 || !/^t=\d{1,12}$/.test(stamps[0])) return false;
  const stamp = stamps[0].slice(2);
  if (Math.abs(Math.floor(now() / 1000) - Number(stamp)) > TOLERANCE_SECONDS) return false;
  const expected = createHmac('sha256', secret).update(stamp + '.').update(body).digest();
  return fields.some(field => /^v1=[0-9a-f]{64}$/.test(field) && timingSafeEqual(expected, Buffer.from(field.slice(3), 'hex')));
}

function ownProduct(session, config) {
  const tag = session.metadata?.authzledger_product;
  if (tag !== undefined) return tag === 'authzledger';
  // Older website sessions carry only the plan. The earlier return destination
  // and embedded mode distinguish those from other checkout flows on the account.
  return Object.hasOwn(AMOUNTS, session.metadata?.authzledger_plan ?? '') &&
    session.ui_mode === 'embedded_page' && session.return_url === config.returnOrigin + '/kasse/abschluss/';
}

function orderRecord(session, id, config) {
  if (session?.object !== 'checkout.session' || session.id !== id || session.livemode !== config.live) throw Error('session');
  if (session.mode !== 'subscription' || !ownProduct(session, config)) throw Error('ownership');
  if (session.payment_status === 'unpaid' || session.payment_status === 'no_payment_required') return null;
  if (session.payment_status !== 'paid') throw Error('payment');
  const plan = session.metadata.authzledger_plan;
  if (!Object.hasOwn(AMOUNTS, plan)) throw Error('plan');
  const amount = AMOUNTS[plan];
  const priceId = config.prices[plan];
  const lines = session.line_items;
  if (session.status !== 'complete' || !['hosted_page','embedded_page'].includes(session.ui_mode) || session.currency !== 'chf' ||
      typeof session.automatic_tax?.enabled !== 'boolean' || !/^price_[a-zA-Z0-9]+$/.test(priceId ?? '') ||
      config.prices.solo === config.prices.team || session.amount_subtotal !== amount ||
      lines?.object !== 'list' || lines.has_more !== false || !Array.isArray(lines.data) || lines.data.length !== 1) throw Error('order');
  const line = lines.data[0];
  if (line?.object !== 'item' || line.quantity !== 1 || line.currency !== 'chf' || line.amount_subtotal !== amount ||
      !matchesAnnualPrice(line.price, config, priceId, amount) ||
      !paidTotal(session,{amount, tax:session.automatic_tax.enabled})) throw Error('line');
  return {schema:'authzledger.manual-fulfillment.v1', state:'awaiting_manual_fulfillment',
    mode:config.mode, merchant:config.accountId, session:id, plan, price:priceId, currency:'chf',
    subtotal:amount, total_paid:session.amount_total};
}

async function persist(record, token, sdk = require('@vercel/blob')) {
  const path = record.schema === 'authzledger.subscription-binding.v1'
    ? licensePrefix({mode:record.mode, live:record.mode === 'live', accountId:record.merchant}, record.accountId) + record.subscription + '.json'
    : `authzledger/fulfillment/v1/${record.mode}/${record.merchant}/${record.session}.json`;
  const json = JSON.stringify(record);
  const options = () => ({access:'private', token, abortSignal:AbortSignal.timeout(8000)});
  try {
    const created = await sdk.put(path, json, {...options(), contentType:'application/json', addRandomSuffix:false, allowOverwrite:false});
    if (created.pathname !== path) throw Error('storage');
  } catch {
    // This may be a duplicate, or a write that succeeded just before a timeout.
    // A direct private read must prove this exact order exists before either is acknowledged.
    const existing = await sdk.get(path, {...options(), useCache:false});
    if (existing?.statusCode !== 200 || existing.blob?.pathname !== path ||
        existing.blob.size !== Buffer.byteLength(json) || !existing.stream) {
      await existing?.stream?.cancel();
      throw Error('storage');
    }
    const reader = existing.stream.getReader();
    const expected = Buffer.from(json);
    let offset = 0;
    try {
      while (true) {
        const {value, done} = await reader.read();
        if (done) break;
        if (!Buffer.from(value).equals(expected.subarray(offset, offset + value.byteLength))) {
          await reader.cancel();
          throw Error('storage');
        }
        offset += value.byteLength;
      }
    } finally { reader.releaseLock(); }
    if (offset !== expected.length) throw Error('storage');
  }
}

function makeFulfillment({env=process.env, fetcher=globalThis.fetch, now=Date.now, save=persist}={}) {
  return async function fulfillment(req, res) {
    res.setHeader('Cache-Control', 'private, no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    const done = () => res.status(200).json({received:true});
    const reject = code => res.status(code).json({error:code >= 500 ? 'unavailable' : 'invalid_request'});
    if (req.method !== 'POST') {
      res.setHeader('Allow', 'POST');
      return reject(405);
    }
    const config = readConfig(env, req);
    const secret = env.STRIPE_WEBHOOK_SECRET;
    if (!config || typeof secret !== 'string' || !/^whsec_[A-Za-z0-9+/=_-]{8,256}$/.test(secret)) return reject(503);
    if (!/^application\/json(?:\s*;|$)/i.test(req.headers['content-type'] || '')) return reject(415);
    let event;
    try {
      const body = await rawBody(req);
      if (!verifySignature(req.headers['stripe-signature'], body, secret, now)) return reject(400);
      event = JSON.parse(new TextDecoder('utf-8', {fatal:true}).decode(body));
    } catch (error) { return reject(error.message === 'size' ? 413 : 400); }
    if (event?.object !== 'event' || typeof event.type !== 'string' || typeof event.livemode !== 'boolean') return reject(400);
    if (!TYPES.has(event.type) || event.livemode !== config.live ||
        (event.account != null && event.account !== config.accountId) ||
        (event.context != null && event.context !== config.accountId)) return done();
    const snapshot = event.data?.object;
    const id = snapshot?.id;
    if (snapshot?.object !== 'checkout.session' || typeof id !== 'string' ||
        !new RegExp('^cs_' + config.mode + '_[a-zA-Z0-9]{1,180}$').test(id)) return reject(400);
    // Limit account-wide notifications to the website's own signed session snapshots.
    if (snapshot.mode !== 'subscription' || !ownProduct(snapshot, config)) return done();
    try {
      await account(config, fetcher);
      const session = await stripe(config, fetcher, 'checkout/sessions/' + id + '?expand[]=line_items');
      const order = orderRecord(session, id, config);
      // A signed success notification and a not-yet-paid API view can arrive
      // out of order. Ask Stripe to retry rather than discarding that payment.
      if (!order) return snapshot.payment_status === 'paid' || event.type === 'checkout.session.async_payment_succeeded'
        ? reject(503) : done();
      if (!env.BLOB_READ_WRITE_TOKEN) return reject(503);
      // Only a server-authenticated buyer account can receive an automatic licence.
      // Anonymous orders created by earlier versions retain their manual fulfilment path.
      const binding = await bindPaidCheckout(session, config, fetcher);
      await save(binding ?? order, env.BLOB_READ_WRITE_TOKEN);
      return done();
    } catch { return reject(503); }
  };
}

module.exports = {makeFulfillment, persist};
