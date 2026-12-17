// © Nasser Aldin Farag (0xFarag). All rights reserved.
'use strict';

const PRICES = {solo:1200, team:4800};
const merchantId = /^[2-9A-HJ-NP-Z]{13}$/;
const subscriptionId = /^I-[A-Z0-9]{8,30}$/;
const orderId = /^az1-[A-Za-z0-9_-]{43}$/;
const txId = /^[A-Za-z0-9]{3,50}$/;

function configuration(req, env) {
  const live = env.PAYPAL_MODE === 'live';
  if (!live && env.PAYPAL_MODE !== 'sandbox') return null;
  if (env.VERCEL_ENV !== (live ? 'production' : 'preview') || !require('./customer-account').accountSettings(req,env)) return null;
  let origin;
  try { origin = new URL(live ? 'https://authzledger.com' : env.AUTHZ_BILLING_TEST_ORIGIN); } catch { return null; }
  if (origin.protocol !== 'https:' || origin.href !== origin.origin+'/' || origin.username || origin.password ||
      (!live && (origin.hostname === 'authzledger.com' || origin.hostname === 'www.authzledger.com')) ||
      req.headers.host !== origin.host) return null;
  const plans = {solo:env.PAYPAL_PLAN_SOLO, team:env.PAYPAL_PLAN_TEAM};
  const token = live ? env.BLOB_READ_WRITE_TOKEN : env.AUTHZ_BILLING_TEST_ACCOUNT_BLOB_TOKEN;
  if (!token || !merchantId.test(env.PAYPAL_MERCHANT_ID || '') ||
      !/^[A-Za-z0-9_-]{8,250}$/.test(env.PAYPAL_CLIENT_ID || '') ||
      !/^[\x21-\x7E]{8,250}$/.test(env.PAYPAL_CLIENT_SECRET || '') ||
      !/^[A-Z0-9]{8,50}$/.test(env.PAYPAL_WEBHOOK_ID || '') ||
      !/^PROD-[A-Z0-9]{17}$/.test(env.PAYPAL_PRODUCT_ID || '') || plans.solo === plans.team ||
      !Object.values(plans).every(value => /^P-[A-Z0-9]{24}$/.test(value || ''))) return null;
  return {mode:env.PAYPAL_MODE, live, origin:origin.origin, merchant:env.PAYPAL_MERCHANT_ID,
    webhook:env.PAYPAL_WEBHOOK_ID, product:env.PAYPAL_PRODUCT_ID, plans, token,
    credentials:Buffer.from(env.PAYPAL_CLIENT_ID+':'+env.PAYPAL_CLIENT_SECRET).toString('base64'),
    base: live ? 'https://api-m.paypal.com' : 'https://api-m.sandbox.paypal.com',
    checkoutOrigin:live ? 'https://www.paypal.com' : 'https://www.sandbox.paypal.com'};
}

function price(value, amount) {
  return value?.currency_code === 'CHF' && typeof value.value === 'string' &&
    [String(amount),amount.toFixed(1),amount.toFixed(2)].includes(value.value);
}

function annual(plan, config, name) {
  const cycles = plan?.billing_cycles;
  if (plan?.id !== config.plans[name] || plan.product_id !== config.product || plan.status !== 'ACTIVE' ||
      plan.quantity_supported === true || !Array.isArray(cycles) || cycles.length !== 1) return false;
  const c = cycles[0], setup = plan.payment_preferences?.setup_fee;
  return c.tenure_type === 'REGULAR' && c.sequence === 1 && c.total_cycles === 0 &&
    c.frequency?.interval_unit === 'YEAR' && c.frequency.interval_count === 1 &&
    !c.pricing_scheme?.pricing_model && !c.pricing_scheme?.tiers?.length &&
    price(c.pricing_scheme?.fixed_price, PRICES[name]) && (!setup || price(setup,0)) &&
    (!plan.taxes || /^0(?:\.0+)?$/.test(plan.taxes.percentage));
}

async function apiFor(config, fetcher) {
  const call = async (path, options) => {
    const res = await fetcher(config.base+path,{redirect:'error',signal:AbortSignal.timeout(7000),...options});
    if (!res.ok) throw Error('provider unavailable');
    return res.json();
  };
  const result = await call('/v1/oauth2/token',{method:'POST',headers:{Authorization:'Basic '+config.credentials,
    'Content-Type':'application/x-www-form-urlencoded'},body:'grant_type=client_credentials'});
  if (result.token_type?.toLowerCase() !== 'bearer' || typeof result.access_token !== 'string' || !result.access_token) throw Error('token');
  const api = (path, body, headers={}) => call(path,{method:body===undefined?'GET':'POST',
    headers:{Authorization:'Bearer '+result.access_token,'Content-Type':'application/json',...headers},
    ...(body===undefined ? {} : {body:JSON.stringify(body)})});
  const merchant = await api('/v1/reporting/balances?currency_code=CHF');
  if (merchant.account_id !== config.merchant) throw Error('merchant mismatch');
  return api;
}

async function readiness(api, config) {
  const [hook,solo,team] = await Promise.all([api('/v1/notifications/webhooks/'+config.webhook),
    ...Object.values(config.plans).map(id=>api('/v1/billing/plans/'+id))]);
  const hookReady = hook.id === config.webhook && hook.url === config.origin+'/api/paypal?action=webhook' &&
    hook.event_types?.some(item=>['*','PAYMENT.SALE.COMPLETED'].includes(item.name));
  return {solo:!!hookReady && annual(solo,config,'solo'),team:!!hookReady && annual(team,config,'team')};
}

async function verifyEvent(api, config, event, headers) {
  const fields = {auth_algo:'paypal-auth-algo',cert_url:'paypal-cert-url',transmission_id:'paypal-transmission-id',
    transmission_sig:'paypal-transmission-sig',transmission_time:'paypal-transmission-time'};
  const body = {webhook_id:config.webhook,webhook_event:event};
  for (const [field, key] of Object.entries(fields)) {
    const value = headers[key];
    if (typeof value !== 'string' || !value || value.length > 2048) return false;
    body[field] = value;
  }
  const cert = new URL(body.cert_url);
  const hosts = config.live ? ['api.paypal.com','api-m.paypal.com'] : ['api.sandbox.paypal.com','api-m.sandbox.paypal.com'];
  if (cert.protocol !== 'https:' || !hosts.includes(cert.host) || cert.username || cert.password ||
      cert.search || cert.hash || !/^\/v1\/notifications\/certs\/CERT-[a-zA-Z0-9-]+$/.test(cert.pathname)) return false;
  return (await api('/v1/notifications/verify-webhook-signature',body)).verification_status === 'SUCCESS';
}

function approval(subscription, config) {
  const link = subscription.links?.find(item=>item.rel==='approve' && item.method==='GET');
  if (!link) return null;
  const url = new URL(link.href);
  if (url.origin !== config.checkoutOrigin || url.username || url.password ||
      !/^\/(?:webapps\/billing\/subscriptions|agreements\/approve)\/?$/.test(url.pathname)) return null;
  return url.href;
}

module.exports = {PRICES,merchantId,subscriptionId,orderId,txId,configuration,price,annual,apiFor,readiness,verifyEvent,approval};
