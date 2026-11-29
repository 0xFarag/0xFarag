// © Nasser Aldin Farag (0xFarag). All rights reserved.
'use strict';

const { isIP } = require('node:net');
const { createHash, randomBytes } = require('node:crypto');

const {sessionId, issueReceipt, readReceipt} = require('./billing-receipt');
const {supportsAdvertisedTaxBehavior, hasInvoiceHistory} = require('./billing-readiness');

const {accountSettings, buyerAccountId} = require('./customer-account');

const API_VERSION = '2026-11-18.endive';
const AMOUNTS = Object.freeze({solo: 120000, team: 480000});
const LIVE_ORIGINS = ['https://authzledger.com', 'https://www.authzledger.com'];
const OFFLINE = Object.freeze({state:'offline', checkout:{solo:false, team:false}, portal:false, publishableKey:null});

class BillingError extends Error {
  constructor(status = 503, code = 'unavailable') {
    super(code);
    this.status = status;
  }
}

function exactHttpsOrigin(input) {
  try {
    const url = new URL(input);
    return url.protocol === 'https:' && url.origin === input && !url.username && !url.password;
  } catch { return false; }
}

function readConfig(env, req) {
  const mode = env.AUTHZ_BILLING_MODE;
  const host = req.headers.host;
  if (mode !== 'live' && mode !== 'test') return null;
  // Vercel owns the routing host. Never construct a Stripe return URL from a forwarded header.
  let origin;
  if (mode === 'live') {
    if (env.VERCEL_ENV !== 'production') return null;
    origin = LIVE_ORIGINS.find(value => new URL(value).host === host);
  } else {
    const testOrigin = env.AUTHZ_BILLING_TEST_ORIGIN;
    if (env.VERCEL_ENV === 'production' || !exactHttpsOrigin(testOrigin) ||
        LIVE_ORIGINS.includes(testOrigin) || new URL(testOrigin).host !== host) return null;
    origin = testOrigin;
  }
  if (!origin || !/^acct_[a-zA-Z0-9]+$/.test(env.STRIPE_MERCHANT_ACCOUNT_ID || '')) return null;
  if (!(new RegExp('^(sk|rk)_' + mode + '_[a-zA-Z0-9]+$')).test(env.STRIPE_SECRET_KEY || '')) return null;
  const pk = (new RegExp('^pk_' + mode + '_[a-zA-Z0-9]+$')).test(env.STRIPE_PUBLISHABLE_KEY || '')
    ? env.STRIPE_PUBLISHABLE_KEY : null;
  const wanted = env.AUTHZ_CHECKOUT_UI || 'auto';
  let ui = null;
  if (wanted === 'hosted' || (wanted === 'auto' && !env.STRIPE_PUBLISHABLE_KEY)) ui = 'hosted_page';
  else if (pk && (wanted === 'auto' || wanted === 'embedded')) ui = 'embedded_page';
  return {
    mode, live:mode === 'live', origin, ui,
    // Historical embedded orders returned to the apex host, including orders started on www.
    returnOrigin:mode === 'live' ? LIVE_ORIGINS[0] : origin,
    canDeliver:Boolean(accountSettings(req,env) && env.BLOB_READ_WRITE_TOKEN && /^whsec_[A-Za-z0-9+/=_-]{8,256}$/.test(env.STRIPE_WEBHOOK_SECRET || '')),
    accountId:env.STRIPE_MERCHANT_ACCOUNT_ID, secret:env.STRIPE_SECRET_KEY, pk,
    prices:{solo:env.STRIPE_PRICE_SOLO,team:env.STRIPE_PRICE_TEAM}, portalId:env.STRIPE_PORTAL_CONFIGURATION,
    automaticTax:env.STRIPE_AUTOMATIC_TAX === 'true',
  };
}

async function stripe(config, fetcher, path, form, key) {
  const headers = {Authorization:'Bearer ' + config.secret, 'Stripe-Version':API_VERSION};
  const options = {method:form ? 'POST' : 'GET', headers, signal:AbortSignal.timeout(6000), redirect:'error'};
  if (form) {
    headers['Content-Type'] = 'application/x-www-form-urlencoded';
    headers['Idempotency-Key'] = key;
    options.body = new URLSearchParams(form);
  }
  const response = await fetcher('https://api.stripe.com/v1/' + path, options);
  if (response.status === 429) throw new BillingError(429,'rate_limited');
  if (!response.ok) throw new BillingError();
  return response.json();
}

async function account(config, fetcher) {
  // /account identifies the account that owns the API key; never query a caller-supplied Connect account.
  const data = await stripe(config, fetcher, 'account');
  if (data.object !== 'account' || data.id !== config.accountId || data.country !== 'CH') throw new BillingError();
  return data;
}

function canCharge(config, merchant) {
  return Boolean(config.canDeliver && config.ui && (!config.live || (merchant.charges_enabled === true && merchant.payouts_enabled === true)));
}

function matchesAnnualPrice(p, config, id, amount) {
  return p?.object === 'price' && p.id === id && p.livemode === config.live &&
    p.type === 'recurring' && p.billing_scheme === 'per_unit' && p.currency === 'chf' &&
    p.unit_amount === amount && Number(p.unit_amount_decimal) === amount &&
    !p.transform_quantity && !p.custom_unit_amount && p.recurring?.usage_type === 'licensed' &&
    p.recurring.interval === 'year' && p.recurring.interval_count === 1;
}

async function verifiedPrice(config, fetcher, plan) {
  const id = config.prices[plan];
  if (!/^price_[a-zA-Z0-9]+$/.test(id || '') || config.prices.solo === config.prices.team) return null;
  const p = await stripe(config, fetcher, 'prices/' + id + '?expand[]=product');
  const productId = p?.product?.id;
  // Stripe also supports merchant-defined product IDs; this opaque value is never used in a URL.
  if (!matchesAnnualPrice(p,config,id,AMOUNTS[plan]) || p.active !== true || p.product?.object !== 'product' ||
      typeof productId !== 'string' || !productId.trim() || Buffer.byteLength(productId) > 255 ||
      /[\u0000-\u001f\u007f-\u009f]/u.test(productId) || p.product.active !== true || p.product.livemode !== config.live) return null;
  const taxSettings = p.tax_behavior === null || p.tax_behavior === 'unspecified'
    ? await stripe(config,fetcher,'tax/settings') : null;
  return supportsAdvertisedTaxBehavior(p,taxSettings) ? p : null;
}

function checkoutUrls(origin, plan) {
  return {result:origin+'/kasse/abschluss/?session_id={CHECKOUT_SESSION_ID}', cancel:origin+'/kasse/?plan='+plan+'&checkout=cancelled'};
}

function hostedUrl(url, id) {
  if (typeof url !== 'string' || url.length > 8192 || /[\s\\]/.test(url)) return false;
  const prefix = 'https://checkout.stripe.com/c/pay/'+id;
  return url === prefix || url.startsWith(prefix+'#');
}

function validSession(s, config, id, terms) {
  if (s?.object !== 'checkout.session' || s.id !== id || !sessionId(id,config.mode) || s.livemode !== config.live ||
      s.mode !== 'subscription' || s.ui_mode !== terms.ui || s.currency !== 'chf' || s.amount_subtotal !== terms.amount ||
      s.automatic_tax?.enabled !== terms.tax || s.metadata?.authzledger_product !== 'authzledger' ||
      s.metadata.authzledger_plan !== terms.plan) return false;
  const urls = checkoutUrls(config.origin,terms.plan);
  const returned = terms.ui === 'hosted_page' ? s.success_url : s.return_url;
  if (returned !== urls.result && returned !== urls.result.replace('{CHECKOUT_SESSION_ID}',id)) return false;
  if (terms.ui === 'hosted_page' && s.cancel_url !== urls.cancel) return false;
  const lines = s.line_items;
  if (lines?.object !== 'list' || lines.has_more !== false || !Array.isArray(lines.data) || lines.data.length !== 1) return false;
  const item = lines.data[0];
  return item?.object === 'item' && item.quantity === 1 && item.currency === 'chf' && item.amount_subtotal === terms.amount &&
    matchesAnnualPrice(item.price,config,terms.price,terms.amount) && item.price.product === terms.product;
}

function paidTotal(s,terms) {
  const details = s.total_details;
  const item = s.line_items.data[0];
  return details?.amount_discount === 0 && details.amount_shipping === 0 && Number.isSafeInteger(details.amount_tax) &&
    details.amount_tax >= 0 && (terms.tax ? s.automatic_tax.status === 'complete' : details.amount_tax === 0) &&
    Number.isSafeInteger(s.amount_total) && s.amount_total === terms.amount + details.amount_tax &&
    item.amount_total === s.amount_total && item.amount_tax === details.amount_tax && item.amount_discount === 0 &&
    typeof s.subscription === 'string' && /^sub_[a-zA-Z0-9]+$/.test(s.subscription);
}

async function portalLogin(config, fetcher) {
  if (!/^bpc_[a-zA-Z0-9]+$/.test(config.portalId || '')) return null;
  const portal = await stripe(config, fetcher, 'billing_portal/configurations/' + config.portalId);
  if (portal.object !== 'billing_portal.configuration' || portal.id !== config.portalId ||
      portal.livemode !== config.live || !portal.active || !portal.login_page?.enabled || !hasInvoiceHistory(portal)) return null;
  const address = portal.login_page.url;
  if (typeof address !== 'string' || !/^https:\/\/billing\.stripe\.com\/p\/login\/(?:test_)?[a-zA-Z0-9]+$/.test(address)) return null;
  const sample = new URL(address).pathname.startsWith('/p/login/test_');
  return sample !== config.live ? address : null;
}

function send(res,status,body) {
  return res.status(status).json(body);
}

function responseHeaders(res) {
  res.setHeader('Cache-Control','private, no-store, max-age=0');
  res.setHeader('X-Content-Type-Options','nosniff');
  res.setHeader('Referrer-Policy','no-referrer');
}

function parsePurchase(req) {
  if (!/^application\/json(?:\s*;|$)/i.test(req.headers['content-type'] || ''))
    throw new BillingError(415,'invalid_request');
  if (Number(req.headers['content-length'] || 0) > 1024) throw new BillingError(413,'invalid_request');
  let b = req.body;
  if (typeof b === 'string' || Buffer.isBuffer(b)) {
    if (Buffer.byteLength(b) > 1024) throw new BillingError(413,'invalid_request');
    try { b = JSON.parse(b.toString()); } catch { throw new BillingError(400,'invalid_request'); }
  }
  if (!b || typeof b !== 'object' || Array.isArray(b) || Object.keys(b).length !== 2 ||
      !Object.hasOwn(b,'plan') || !Object.hasOwn(b,'requestId') || typeof b.plan !== 'string' ||
      !Object.hasOwn(AMOUNTS,b.plan) || typeof b.requestId !== 'string' ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(b.requestId))
    throw new BillingError(400,'invalid_request');
  return b;
}

// Supplemental per-instance burst limit. The Vercel WAF owns the distributed limit.
function burstLimiter(now) {
  let until = 0;
  const slots = new Map();
  const salt = randomBytes(24);
  return req => {
    const time = now();
    if (time >= until) { slots.clear(); until = time + 60000; }
    // Vercel sets this header at its trusted edge. Ignore arbitrary fallback forwarding headers.
    const value = req.headers['x-vercel-forwarded-for'];
    const address = typeof value === 'string' && isIP(value) ? value : (req.socket?.remoteAddress || 'unknown');
    const ip = createHash('sha256').update(salt).update(address).digest('hex');
    const hits = slots.get(ip) || 0;
    if (hits >= 10 || (!hits && slots.size >= 4096)) throw new BillingError(429,'rate_limited');
    slots.set(ip,hits+1);
  };
}

function makeBilling({env=process.env, fetcher=globalThis.fetch, now=Date.now, identify=buyerAccountId}={}) {
  const limit = burstLimiter(now);
  let statusCache;

  async function status(config) {
    if (!config) return OFFLINE;
    // The public GET can be coalesced briefly per warm instance. Mutating calls always recheck Stripe.
    if (statusCache && statusCache.origin === config.origin && statusCache.until > now()) return statusCache.pending;
    const pending = (async () => {
      try {
        const merchant = await account(config, fetcher);
        const check = plan => canCharge(config, merchant) ? verifiedPrice(config, fetcher, plan).catch(() => false) : false;
        const [solo,team,portal] = await Promise.all([
          check('solo'),check('team'),portalLogin(config, fetcher).catch(() => null)
        ]);
        if (!solo && !team && !portal) return OFFLINE;
        return {state:config.mode, checkout:{solo:Boolean(solo),team:Boolean(team)}, portal:Boolean(portal), publishableKey:(solo || team) && config.ui === 'embedded_page' ? config.pk : null};
      } catch { return OFFLINE; }
    })();
    statusCache = {origin:config.origin,until:now()+15000,pending};
    return pending;
  }

  async function checkout(config,req,res) {
    const requestOrigin = req.headers.origin;
    if (!requestOrigin || (req.headers['sec-fetch-site'] && req.headers['sec-fetch-site'] !== 'same-origin') ||
      !exactHttpsOrigin(requestOrigin) || new URL(requestOrigin).host !== req.headers.host)
      throw new BillingError(403,'forbidden');
    const {plan,requestId} = parsePurchase(req);
    if (!config || requestOrigin !== config.origin) throw new BillingError();
    limit(req);
    if (!config.canDeliver) throw new BillingError();
    const owner = await identify(req, env, now);
    if (!owner || !/^[A-Za-z0-9_-]{43}$/.test(owner)) throw new BillingError(401,'unauthenticated');
    const merchant = await account(config, fetcher);
    if (!canCharge(config,merchant)) throw new BillingError();
    const price = await verifiedPrice(config,fetcher,plan);
    if (!price) throw new BillingError();
    const terms = {plan,price:price.id,product:price.product.id,amount:price.unit_amount,ui:config.ui,tax:config.automaticTax};
    const urls = checkoutUrls(config.origin,plan);
    const session = await stripe(config,fetcher,'checkout/sessions',{
      mode:'subscription',ui_mode:config.ui,currency:'chf','expand[]':'line_items',
      'adaptive_pricing[enabled]':'false', 'automatic_tax[enabled]':String(config.automaticTax),
      'line_items[0][price]':config.prices[plan], 'line_items[0][quantity]':'1',
      client_reference_id:owner, 'metadata[authzledger_account_id]':owner,
      'subscription_data[metadata][authzledger_account_id]':owner, 'metadata[authzledger_plan]':plan, 'subscription_data[metadata][authzledger_plan]':plan,
      'metadata[authzledger_product]':'authzledger','subscription_data[metadata][authzledger_product]':'authzledger',
      billing_address_collection:'required','consent_collection[terms_of_service]':'required',
      ...(config.ui === 'embedded_page' ? {return_url:urls.result} : {success_url:urls.result,cancel_url:urls.cancel}),
    },'authzledger-'+createHash('sha256').update(JSON.stringify([config.origin,config.ui,owner,plan,requestId.toLowerCase()])).digest('hex'));
    if (!validSession(session,config,session.id,terms) || session.status !== 'open' ||
        session.client_reference_id !== owner || session.metadata?.authzledger_account_id !== owner) throw new BillingError();
    let answer;
    if (config.ui === 'hosted_page') {
      if (!hostedUrl(session.url,session.id)) throw new BillingError();
      answer = {url:session.url};
    } else {
      if (typeof session.client_secret !== 'string' || !session.client_secret) throw new BillingError();
      answer = {clientSecret:session.client_secret};
    }
    res.setHeader('Set-Cookie',issueReceipt(config,session.id,[plan,terms.price,terms.product,terms.amount,terms.ui,terms.tax],now()));
    return send(res,200,answer);
  }

  async function result(config,req,res) {
    if (!config) throw new BillingError();
    if ((req.headers.origin && req.headers.origin !== config.origin) ||
        (req.headers['sec-fetch-site'] && req.headers['sec-fetch-site'] !== 'same-origin')) throw new BillingError(403,'forbidden');
    const url = new URL(req.url || '',config.origin);
    const query = [...url.searchParams];
    if (url.origin !== config.origin || query.length !== 1 || query[0][0] !== 'session_id' ||
        !sessionId(query[0][1],config.mode)) throw new BillingError(400,'invalid_request');
    const id = query[0][1];
    const terms = readReceipt(config,id,req.headers.cookie,now());
    if (!terms) throw new BillingError(403,'forbidden');
    limit(req);
    await account(config,fetcher);
    const session = await stripe(config,fetcher,'checkout/sessions/'+id+'?expand[]=line_items');
    if (!validSession(session,config,id,terms)) throw new BillingError();
    if (session.status === 'expired') return send(res,200,{state:'expired'});
    if (session.status === 'open' || (session.status === 'complete' && session.payment_status === 'unpaid'))
      return send(res,200,{state:'pending'});
    if (session.status !== 'complete' || session.payment_status !== 'paid' || !paidTotal(session,terms)) throw new BillingError();
    return send(res,200,{state:'paid',plan:terms.plan});
  }

  return operation => async (req,res) => {
    responseHeaders(res);
    const method = operation === 'checkout' ? 'POST' : 'GET';
    if (req.method !== method) {
      res.setHeader('Allow',method);
      return send(res,405,{error:'method_not_allowed'});
    }
    try {
      const config = readConfig(env,req);
      if (operation === 'status') return send(res,200,await status(config));
      if (operation === 'checkout') return await checkout(config,req,res);
      if (operation === 'result') return await result(config,req,res);
      if (!config) throw new BillingError();
      await account(config,fetcher);
      const url = await portalLogin(config,fetcher);
      if (!url) throw new BillingError();
      return res.redirect(303,url);
    } catch (err) {
      const status = err instanceof BillingError ? err.status : 503;
      if (operation === 'portal' && /\btext\/html\b/.test(req.headers.accept || '')) return res.redirect(303,'/konto/?status=unavailable');
      if (status === 429) res.setHeader('Retry-After','60');
      return send(res,status,{error:err instanceof BillingError ? err.message : 'unavailable'});
    }
  };
}

module.exports = {makeBilling, readConfig, account, stripe, matchesAnnualPrice, paidTotal, AMOUNTS};
