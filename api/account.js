// © Nasser Aldin Farag (0xFarag). All rights reserved.
'use strict';
const {makeHandler} = require('../lib/passkeys');
const {createAccountStore} = require('../lib/account-store');
const {accountSettings} = require('../lib/customer-account');

module.exports = function(req, res) {
  const settings = accountSettings(req, process.env);
  if (!settings) {
    res.setHeader('Cache-Control','private, no-store');
    return res.status(503).json({error:'unavailable'});
  }
  const store = createAccountStore({token:settings.token});
  return makeHandler({...settings, store})(req, res);
};
