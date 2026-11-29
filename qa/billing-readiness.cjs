// © Nasser Aldin Farag (0xFarag). All rights reserved.
'use strict';

const assert = require('node:assert/strict');
const {test} = require('node:test');
const {supportsAdvertisedTaxBehavior, hasInvoiceHistory} = require('../lib/billing-readiness');

const price = tax_behavior => ({object:'price', currency:'chf', livemode:false, tax_behavior});
const settings = tax_behavior => ({object:'tax.settings', livemode:false, defaults:{tax_behavior}});

test('an explicit CHF price takes precedence over any account default', () => {
  assert.equal(supportsAdvertisedTaxBehavior(price('exclusive')), true);
  assert.equal(supportsAdvertisedTaxBehavior(price('exclusive'), settings('inclusive')), true);
  assert.equal(supportsAdvertisedTaxBehavior(price('inclusive')), false);
  assert.equal(supportsAdvertisedTaxBehavior(price('inclusive'), settings('exclusive')), false);
});

for (const inherited of ['unspecified', null]) {
  test('inherited CHF tax behavior ' + String(inherited) + ' requires a verifiable exclusive default', () => {
    const p = price(inherited);
    assert.equal(supportsAdvertisedTaxBehavior(p, settings('exclusive')), true);
    for (const unsupported of ['inferred_by_currency', 'inclusive', null, undefined, 'invalid']) {
      assert.equal(supportsAdvertisedTaxBehavior(p, settings(unsupported)), false);
    }
    for (const unverified of [null, {}, {defaults:{tax_behavior:'exclusive'}},
      {...settings('exclusive'), livemode:true}, {...settings('exclusive'), defaults:null}]) {
      assert.equal(supportsAdvertisedTaxBehavior(p, unverified), false);
    }
  });
}

test('absent, corrupt or unexpected Price tax data cannot identify an exclusive CHF price', () => {
  for (const bad of [null, {}, price('unknown'), price(undefined), price(false)]) {
    assert.equal(supportsAdvertisedTaxBehavior(bad, settings('exclusive')), false);
  }
});

test('a working invoice history is sufficient without enabling other portal features', () => {
  const features = {
    invoice_history:{enabled:true}, subscription_cancel:{enabled:false}, payment_method_update:{enabled:false},
  };
  assert.equal(hasInvoiceHistory({features}), true);
  assert.equal(hasInvoiceHistory({features:{invoice_history:{enabled:true}}}), true);
});

test('an active login link cannot substitute for missing or disabled invoice history', () => {
  for (const invoice_history of [undefined, null, {}, {enabled:false}, {enabled:'true'}, {enabled:1}]) {
    const portal = {active:true, login_page:{enabled:true}, features:{invoice_history, subscription_cancel:{enabled:true}}};
    assert.equal(hasInvoiceHistory(portal), false);
  }
  assert.equal(hasInvoiceHistory({active:true, login_page:{enabled:true}}), false);
  assert.equal(hasInvoiceHistory(null), false);
});

test('billing-status only advertises verified CHF checkout and a portal with invoices', async () => {
  const {makeBilling} = require('../lib/billing');
  const env = {
    VERCEL_ENV:'preview', AUTHZ_BILLING_MODE:'test', AUTHZ_BILLING_TEST_ORIGIN:'https://billing.example',
    STRIPE_MERCHANT_ACCOUNT_ID:'acct_demo', STRIPE_PRICE_SOLO:'price_solo', STRIPE_PORTAL_CONFIGURATION:'bpc_demo',
    STRIPE_SECRET_KEY:'rk_test_fixture', STRIPE_PUBLISHABLE_KEY:'pk_test_fixture',
    STRIPE_WEBHOOK_SECRET:'whsec_testFixtureValue', BLOB_READ_WRITE_TOKEN:'fixture',
    AUTHZ_BILLING_TEST_ACCOUNT_SECRET:'T'.repeat(32), AUTHZ_BILLING_TEST_ACCOUNT_BLOB_TOKEN:'preview-fixture',
  };
  const basePrice = {
    object:'price', id:'price_solo', active:true, currency:'chf', livemode:false,
    product:{object:'product', id:'prod_solo', active:true, livemode:false},
    type:'recurring', billing_scheme:'per_unit', unit_amount:120000, unit_amount_decimal:'120000',
    recurring:{usage_type:'licensed', interval:'year', interval_count:1},
  };
  for (const [behavior, fallback, invoices, expectedCheckout, settingsCalls] of [
    ['exclusive', settings('inclusive'), false, true, 0],
    ['inclusive', settings('exclusive'), true, false, 0],
    ['unspecified', settings('exclusive'), true, true, 1],
    [null, settings('inferred_by_currency'), true, false, 1],
    ['unspecified', null, true, false, 1],
  ]) {
    const calls = [];
    const offline = async (url, options) => {
      assert.equal(options.method, 'GET');
      const path = new URL(url).pathname;
      calls.push(path);
      let data;
      switch (path) {
        case '/v1/account':
          data = {object:'account', id:env.STRIPE_MERCHANT_ACCOUNT_ID, country:'CH'};
          break;
        case '/v1/prices/price_solo':
          data = {...basePrice, tax_behavior:behavior};
          break;
        case '/v1/tax/settings':
          data = fallback;
          break;
        case '/v1/billing_portal/configurations/bpc_demo':
          data = {object:'billing_portal.configuration', id:'bpc_demo', livemode:false, active:true,
            login_page:{enabled:true, url:'https://billing.stripe.com/p/login/test_fixture'},
            features:{invoice_history:{enabled:invoices}}};
          break;
        default: throw Error('Unexpected endpoint');
      }
      return {ok:Boolean(data), status:data ? 200 : 403, json: async () => data};
    };
    const handle = makeBilling({env, fetcher:offline})('status');
    const req = {method:'GET', headers:{host:'billing.example'}};
    const res = {setHeader(){}, status(code){this.code=code;return this;}, json(data){this.data=data;}};
    await handle(req,res);
    assert.equal(res.code, 200);
    assert.deepEqual(res.data.checkout, {solo:expectedCheckout, team:false}, 'checkout: ' + behavior);
    assert.equal(res.data.portal, invoices);
    assert.equal(calls.filter(path => path === '/v1/tax/settings').length, settingsCalls);
  }
});
