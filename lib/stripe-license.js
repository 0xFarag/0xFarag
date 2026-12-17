// © Nasser Aldin Farag (0xFarag). All rights reserved.
'use strict';

const {account, stripe, AMOUNTS, matchesAnnualPrice} = require('./billing');

const ownerPattern = /^[A-Za-z0-9_-]{43}$/;
const subscriptionPattern = /^sub_[A-Za-z0-9]{1,180}$/;

function licensePrefix(config, accountId) {
  if (!config || !['live', 'test'].includes(config.mode) || config.live !== (config.mode === 'live') ||
      !/^acct_[A-Za-z0-9]+$/.test(config.accountId) || !ownerPattern.test(accountId ?? '')) {
    throw Error('Invalid license account');
  }
  return `authzledger/licenses/v1/${config.mode}/${config.accountId}/${accountId}/`;
}

function subscriptionOwner(sub, config, subscriptionId, owner) {
  return sub?.object === 'subscription' && sub.id === subscriptionId && sub.livemode === config.live &&
    sub.metadata?.authzledger_product === 'authzledger' && sub.metadata.authzledger_account_id === owner;
}

// A binding only locates the subscription. It is never itself proof of a current paid licence.
async function bindPaidCheckout(session, config, fetcher) {
  const owner = session.metadata?.authzledger_account_id;
  if (owner == null && session.client_reference_id == null) return null; // Historical anonymous order.
  licensePrefix(config, owner);
  if (session.client_reference_id !== owner || !subscriptionPattern.test(session.subscription ?? '') ||
      !/^cus_[A-Za-z0-9]+$/.test(session.customer ?? '')) throw Error('Invalid checkout owner');
  const sub = await stripe(config, fetcher, 'subscriptions/' + session.subscription);
  if (!subscriptionOwner(sub, config, session.subscription, owner) || sub.customer !== session.customer ||
      sub.metadata.authzledger_plan !== session.metadata.authzledger_plan) throw Error('Invalid subscription owner');
  return {schema:'authzledger.subscription-binding.v1', mode:config.mode, merchant:config.accountId,
    accountId:owner, subscription:sub.id, session:session.id};
}

function onlyItem(list) {
  return list?.object === 'list' && list.has_more === false && Array.isArray(list.data) &&
    list.data.length === 1 ? list.data[0] : null;
}

function checkAnnualInvoice(invoice, config, sub, item, amount) {
  const line = onlyItem(invoice?.lines);
  if (invoice?.object !== 'invoice' || !/^in_[A-Za-z0-9]+$/.test(invoice.id ?? '') || invoice.livemode !== config.live ||
      invoice.customer !== sub.customer || invoice.parent?.type !== 'subscription_details' ||
      invoice.parent.subscription_details?.subscription !== sub.id || invoice.currency !== 'chf' ||
      invoice.status !== 'paid' || invoice.amount_remaining !== 0 || invoice.subtotal !== amount ||
      !Number.isSafeInteger(invoice.total) || invoice.total < amount || invoice.amount_paid !== invoice.total ||
      invoice.post_payment_credit_notes_amount !== 0 || invoice.pre_payment_credit_notes_amount !== 0 ||
      line?.object !== 'line_item' || line.livemode !== config.live || line.quantity !== 1 ||
      line.currency !== 'chf' || line.amount !== amount || line.pricing?.type !== 'price_details' ||
      line.pricing.price_details?.price !== item.price.id || line.pricing.price_details.product !== item.price.product ||
      line.parent?.type !== 'subscription_item_details' ||
      line.parent.subscription_item_details?.subscription_item !== item.id ||
      line.parent.subscription_item_details.proration !== false) return false;
  return line.period?.start === item.current_period_start && line.period?.end === item.current_period_end;
}

async function chargeCleared(charge, config, fetcher) {
  if (charge.disputed === false) return true;
  if (charge.disputed !== true) return false;
  // The charge's disputed flag also stays set after a dispute is resolved.
  const disputes = await stripe(config, fetcher, 'disputes?charge=' + charge.id + '&limit=100');
  return disputes?.object === 'list' && disputes.has_more === false && Array.isArray(disputes.data) &&
    disputes.data.length > 0 && disputes.data.every(d => d.object === 'dispute' && d.charge === charge.id &&
      d.livemode === config.live && ['won','warning_closed','prevented'].includes(d.status));
}

async function collectedInvoice(invoice, config, fetcher) {
  // Paid out of band and payment records without a settled Stripe charge cannot
  // establish an automatic entitlement. They remain available for manual review.
  const query = new URLSearchParams({invoice:invoice.id, status:'paid', limit:'100'});
  query.append('expand[]', 'data.payment.payment_intent.latest_charge');
  query.append('expand[]', 'data.payment.charge');
  const list = await stripe(config, fetcher, 'invoice_payments?' + query);
  if (list?.object !== 'list' || !Array.isArray(list.data) || list.has_more !== false) return false;
  let settled = 0;
  const chargeIds = new Set();
  for (const entry of list.data) {
    if (entry?.object !== 'invoice_payment' || entry.invoice !== invoice.id || entry.livemode !== config.live ||
        entry.currency !== 'chf' || entry.status !== 'paid' || !Number.isSafeInteger(entry.amount_paid) ||
        entry.amount_paid <= 0) return false;
    let charge;
    if (entry.payment?.type === 'payment_intent') {
      const intent = entry.payment.payment_intent;
      if (intent?.object !== 'payment_intent' || intent.status !== 'succeeded' || intent.livemode !== config.live ||
          intent.customer !== invoice.customer || intent.currency !== 'chf') return false;
      charge = intent.latest_charge;
      if (charge?.payment_intent !== intent.id) return false;
    } else if (entry.payment?.type === 'charge') {
      charge = entry.payment.charge;
    }
    if (charge?.object !== 'charge' || !/^(?:ch|py)_[A-Za-z0-9]+$/.test(charge.id ?? '') ||
        chargeIds.has(charge.id) || charge.livemode !== config.live || charge.customer !== invoice.customer ||
        charge.currency !== 'chf' || charge.status !== 'succeeded' || charge.paid !== true || charge.captured !== true ||
        charge.refunded !== false || charge.amount_refunded !== 0 || !Number.isSafeInteger(charge.amount_captured) ||
        charge.amount_captured < entry.amount_paid || !await chargeCleared(charge, config, fetcher)) return false;
    chargeIds.add(charge.id);
    settled += entry.amount_paid;
  }
  return settled === invoice.total;
}

async function activeLicense(config, fetcher, owner, id, now) {
  const sub = await stripe(config, fetcher, 'subscriptions/' + id + '?expand[]=latest_invoice');
  if (!subscriptionOwner(sub, config, id, owner)) return null;
  const item = onlyItem(sub.items);
  const plan = sub.metadata.authzledger_plan;
  const amount = AMOUNTS[plan];
  if (sub.status !== 'active' || sub.pause_collection != null || !Object.hasOwn(AMOUNTS, plan) ||
      !/^cus_[A-Za-z0-9]+$/.test(sub.customer ?? '') || item?.object !== 'subscription_item' ||
      item.subscription !== id || item.quantity !== 1 || !matchesAnnualPrice(item.price, config, config.prices[plan], amount) ||
      !Number.isSafeInteger(item.current_period_start) || !Number.isSafeInteger(item.current_period_end)) return null;
  const expires = sub.cancel_at == null ? item.current_period_end : Math.min(sub.cancel_at, item.current_period_end);
  const current = Math.floor(now() / 1000);
  if (!Number.isSafeInteger(expires) || item.current_period_start > current || expires <= current ||
      !checkAnnualInvoice(sub.latest_invoice, config, sub, item, amount) ||
      !await collectedInvoice(sub.latest_invoice, config, fetcher)) return null;
  return {plan, seats:plan === 'team' ? 5 : 1, validUntil:new Date(expires * 1000).toISOString()};
}

async function readLicenses({config, fetcher=globalThis.fetch, accountId, token, now=Date.now, sdk}) {
  const prefix = licensePrefix(config, accountId);
  if (!token) throw Error('License storage unavailable');
  sdk ??= require('@vercel/blob');
  const ids = new Set();
  let cursor;
  const cursors = new Set();
  do {
    const page = await sdk.list({token, prefix, cursor, limit:100, abortSignal:AbortSignal.timeout(8000)});
    if (!Array.isArray(page?.blobs)) throw Error('Invalid license index');
    for (const blob of page.blobs) {
      const path = blob?.pathname;
      if (typeof path !== 'string' || !path.startsWith(prefix) || !path.endsWith('.json')) throw Error('Invalid license index');
      const id = path.slice(prefix.length, -5);
      if (!subscriptionPattern.test(id)) throw Error('Invalid license binding');
      ids.add(id);
    }
    cursor = page.hasMore ? page.cursor : null;
    if (page.hasMore && (!cursor || cursors.has(cursor))) throw Error('Invalid license index');
    cursors.add(cursor);
  } while (cursor);
  if (!ids.size) return [];
  await account(config, fetcher);
  const licenses = [];
  for (const id of ids) {
    const active = await activeLicense(config, fetcher, accountId, id, now);
    if (active) licenses.push(active);
  }
  return licenses.sort((a,b) => a.plan.localeCompare(b.plan) || b.validUntil.localeCompare(a.validUntil));
}

module.exports = {licensePrefix, bindPaidCheckout, readLicenses};
