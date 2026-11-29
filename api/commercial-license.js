// © Nasser Aldin Farag (0xFarag). All rights reserved.
'use strict';
const {buyerAccountId} = require('../lib/customer-account');
const {readConfig} = require('../lib/billing');

function makeLicenseHandler({env=process.env, identify=buyerAccountId, fetcher=globalThis.fetch,
    stripeLicenses, paypalLicenses, now=Date.now} = {}) {
  return async function(req,res) {
    res.setHeader('Cache-Control','private, no-store, max-age=0');
    res.setHeader('Vary','Cookie');
    res.setHeader('X-Content-Type-Options','nosniff');
    if (req.method !== 'GET') {
      res.setHeader('Allow','GET');
      return res.status(405).json({error:'method_not_allowed'});
    }
    if (req.headers['sec-fetch-site'] === 'cross-site' ||
        (req.headers.origin && req.headers.origin !== 'https://' + req.headers.host)) {
      return res.status(403).json({error:'forbidden'});
    }
    try {
      const accountId = await identify(req, env, now);
      if (!accountId) return res.status(401).json({error:'unauthenticated'});
      const requests = [];
      if (env.AUTHZ_BILLING_MODE) {
        requests.push(async () => {
          const config = readConfig(env, req);
          if (!config || !env.BLOB_READ_WRITE_TOKEN) throw new Error('unavailable');
          const read = stripeLicenses || require('../lib/stripe-license').readLicenses;
          return read({config, fetcher, accountId, token:env.BLOB_READ_WRITE_TOKEN, now});
        });
      }
      if (env.PAYPAL_MODE) requests.push(async () => {
        const read = paypalLicenses || require('../lib/paypal').readPayPalLicenses;
        return read(req,env,accountId);
      });
      const results = await Promise.allSettled(requests.map(read=>read()));
      const verified = results.filter(result=>result.status === 'fulfilled');
      if (!verified.length) return res.status(503).json({error:'unavailable'});
      const licenses = verified.flatMap(result=>result.value.map(({plan,seats,validUntil})=>({plan,seats,validUntil})));
      return res.status(200).json({licenses, partial:verified.length !== results.length});
    } catch {
      return res.status(503).json({error:'unavailable'});
    }
  };
}
module.exports = makeLicenseHandler();
module.exports.makeLicenseHandler = makeLicenseHandler;
