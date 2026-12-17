// © Nasser Aldin Farag (0xFarag). All rights reserved.
'use strict';
const {createAccountStore} = require('./account-store');
const {makeSessionReader} = require('./passkeys');

function accountSettings(req, env) {
  // A checkout alias cannot see the apex host-only session cookie. Preview uses
  // a different RP, secret and private store from the merchant's live accounts.
  let origin, secret, token;
  if (env.VERCEL_ENV === 'production' && req.headers.host === 'authzledger.com') {
    origin = 'https://authzledger.com';
    secret = env.AUTHZLEDGER_ACCOUNT_SECRET;
    token = env.BLOB_READ_WRITE_TOKEN;
  } else if (env.VERCEL_ENV === 'preview' && (env.AUTHZ_BILLING_MODE === 'test' || env.PAYPAL_MODE === 'sandbox')) {
    origin = env.AUTHZ_BILLING_TEST_ORIGIN;
    if (!origin || !/^[a-z0-9.-]+$/.test(req.headers.host || '') ||
        origin !== 'https://' + req.headers.host || ['authzledger.com','www.authzledger.com'].includes(req.headers.host)) return null;
    secret = env.AUTHZ_BILLING_TEST_ACCOUNT_SECRET;
    token = env.AUTHZ_BILLING_TEST_ACCOUNT_BLOB_TOKEN;
  }
  return origin && token && typeof secret === 'string' && Buffer.byteLength(secret) >= 32
    ? {origin, secret, token} : null;
}

async function buyerAccountId(req, env=process.env, now=Date.now) {
  const config = accountSettings(req, env);
  if (!config) throw new Error('Account service unavailable');
  const store = createAccountStore({token:config.token});
  const session = await makeSessionReader({...config, store}).getSession(req, now());
  return session?.entry.value.id ?? null;
}
module.exports = {accountSettings, buyerAccountId};
