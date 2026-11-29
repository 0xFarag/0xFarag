// © Nasser Aldin Farag (0xFarag). All rights reserved.
'use strict';
const assert = require('node:assert/strict');
const test = require('node:test');
const {createHash} = require('node:crypto');
const {makeLicenseHandler} = require('../api/commercial-license');
const {accountSettings} = require('../lib/customer-account');
const {makeSessionReader} = require('../lib/passkeys');

const domain = 'authzledger.com';
const env = {VERCEL_ENV:'production', AUTHZ_BILLING_MODE:'live', PAYPAL_MODE:'live',
  AUTHZLEDGER_ACCOUNT_SECRET:'A'.repeat(32), STRIPE_SECRET_KEY:'rk_live_fixture', STRIPE_MERCHANT_ACCOUNT_ID:'acct_own',
  STRIPE_PRICE_SOLO:'price_S', STRIPE_PRICE_TEAM:'price_T', BLOB_READ_WRITE_TOKEN:'localfixture'};
const owner = 'B'.repeat(43);
const license = {plan:'solo',seats:1,validUntil:'2027-11-29T00:00:00.000Z'};
async function inspect({method='GET',headers={},...deps}={}) {
  const handler = makeLicenseHandler({env,identify:async()=>owner,...deps});
  const req={method,headers:{host:domain,...headers}};
  const res={headers:{},setHeader(k,v){this.headers[k]=v;},status(code){this.code=code;return this;},json(body){this.body=body;return this;}};
  await handler(req,res);
  assert.match(res.headers['Cache-Control'],/private, no-store/);
  assert.equal(res.headers.Vary,'Cookie');
  return res;
}

test('a live session must match the passkey account in private storage', async()=>{
  const now = Date.now(), key='C'.repeat(43), token='T'.repeat(43);
  let sessionHash=createHash('sha256').update(token).digest('base64url');
  const store={async read(path){assert.equal(path,'credentials/'+key); return {etag:'1',value:{id:owner,sessionHash}};}};
  const config=accountSettings({headers:{host:domain}},env);
  const {signedCookie,getSession}=makeSessionReader({...config,store});
  const cookie=signedCookie('__Host-authz-account',{key,token,exp:now+60000},60000).split(';')[0];
  assert.equal((await getSession({headers:{cookie}},now)).entry.value.id,owner);
  assert.equal(await getSession({headers:{cookie}},now+60000),null);
  sessionHash=null;
  assert.equal(await getSession({headers:{cookie}},now),null);
});

test('preview credentials use an explicitly separated store and exact relying party',()=>{
  const req={headers:{host:'billing-qa.example'}};
  const config={...env,VERCEL_ENV:'preview',AUTHZ_BILLING_MODE:'test',AUTHZ_BILLING_TEST_ORIGIN:'https://billing-qa.example'};
  assert.equal(accountSettings(req,config),null);
  config.AUTHZ_BILLING_TEST_ACCOUNT_SECRET='P'.repeat(32);
  config.AUTHZ_BILLING_TEST_ACCOUNT_BLOB_TOKEN='separate-fixture';
  assert.deepEqual(accountSettings(req,config),{origin:config.AUTHZ_BILLING_TEST_ORIGIN,secret:'P'.repeat(32),token:'separate-fixture'});
  assert.equal(accountSettings({headers:{host:'other.example'}},config),null);
  for(const host of [domain,'www.'+domain]) assert.equal(accountSettings({headers:{host}},{...config,AUTHZ_BILLING_TEST_ORIGIN:'https://'+host}),null);
});

test('licence ownership always comes from the signed-in account, only public fields leave the server',async()=>{
  const result=await inspect({headers:{'x-account-id':'someone-else'}, stripeLicenses:async opts=>{
    assert.equal(opts.accountId,owner);
    return [{...license,customerId:'internal',transactionId:'private'}];
  },paypalLicenses:async(req,env,id)=>{assert.equal(id,owner);return [];}});
  assert.deepEqual(result.body,{licenses:[license],partial:false});
});

test('unauthenticated, cross-site and non-GET requests cannot read licences',async()=>{
  let calls=0;
  const deps={stripeLicenses:async()=>{calls++;return[];},paypalLicenses:async()=>{calls++;return[];}};
  assert.equal((await inspect({...deps,identify:async()=>null})).code,401);
  assert.equal((await inspect({...deps,headers:{origin:'https://foreign.example'}})).code,403);
  assert.equal((await inspect({...deps,headers:{'sec-fetch-site':'cross-site'}})).code,403);
  assert.equal((await inspect({...deps,method:'POST'})).code,405);
  assert.equal(calls,0);
});

test('provider unavailability cannot present an unverified licence and preserves verified licences from the other provider',async()=>{
  const unavailable=async()=>{throw Error('upstream error');};
  assert.deepEqual((await inspect({stripeLicenses:unavailable,paypalLicenses:async()=>[license]})).body,{licenses:[license],partial:true});
  assert.equal((await inspect({stripeLicenses:unavailable,paypalLicenses:unavailable})).code,503);
  assert.deepEqual((await inspect({stripeLicenses:async()=>[],paypalLicenses:async()=>[]})).body,{licenses:[],partial:false});
  assert.equal((await inspect({env:{...env,AUTHZ_BILLING_MODE:'',PAYPAL_MODE:''}})).code,503);
});
