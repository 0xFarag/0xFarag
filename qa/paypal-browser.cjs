// © Nasser Aldin Farag (0xFarag). All rights reserved.
'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs/promises');
const path=require('node:path');
const {chromium}=require('playwright');
const root=path.resolve(__dirname,'../public');
const origin='https://authzledger.com';
const checkout='https://www.paypal.com/webapps/billing/subscriptions?ba_token=fixture';
let browser;
test.before(async()=>{browser=await chromium.launch({executablePath:process.env.CHROMIUM_BIN || undefined});});
test.after(async()=>{await browser?.close();});

async function setup(t,{authenticated=true,enabled=true}={}) {
  const context=await browser.newContext({viewport:{width:390,height:800}});
  t.after(()=>context.close());
  const page=await context.newPage();
  const posts=[],errors=[];
  page.on('pageerror',error=>errors.push(String(error)));
  await context.route('**/*',async route=>{
    const url=new URL(route.request().url());
    if (url.href===checkout) return route.fulfill({contentType:'text/html',body:'PayPal checkout fixture'});
    if (url.origin!==origin) return route.abort();
    if(url.pathname==='/api/paypal'){
      if (url.searchParams.get('action')==='checkout') {
        posts.push(route.request().postDataJSON());return route.fulfill({json:{url:checkout}});
      }
      if (url.searchParams.get('action')==='result') return route.fulfill({json:{state:'paid',mode:'live',plan:'team'}});
      return route.fulfill({json:{available:enabled,plans:{solo:enabled,team:enabled},mode:'live'}});
    }
    if(url.pathname==='/api/account') return route.fulfill({json:{authenticated}});
    if(url.pathname==='/api/billing-status') return route.fulfill({json:{state:'offline',checkout:{solo:false,team:false},portal:false,publishableKey:null}});
    const file=path.resolve(root,'.'+url.pathname+(url.pathname.endsWith('/')?'index.html':''));
    if (!file.startsWith(root+path.sep)) return route.abort();
    try {
      const mime={'.html':'text/html','.js':'text/javascript','.css':'text/css','.png':'image/png'};
      return await route.fulfill({contentType:mime[path.extname(file)]||'text/plain',body:await fs.readFile(file)});
    } catch {return route.fulfill({status:404,body:''});}
  });
  return {page,posts,errors};
}

test('independent PayPal route when Stripe offline; consent, redirect, confirmed return',async t=>{
  const {page,posts,errors}=await setup(t);
  await page.goto(origin+'/abos/');
  await page.locator('#team').getByRole('link',{name:'Mit PayPal bezahlen'}).click();
  const consent=page.getByRole('checkbox',{name:'Ich wähle Team für CHF 4’800 pro Jahr mit jährlicher Verlängerung.'});
  const proceed=page.getByRole('button',{name:'Weiter zu PayPal'});
  await consent.waitFor();
  assert.equal(await proceed.isDisabled(),true);
  await consent.check(); await proceed.click(); await page.waitForURL(checkout);
  assert.equal(posts.length,1);assert.equal(posts[0].plan,'team');assert.equal(posts[0].termsAccepted,true);
  const id='az1-'+'a'.repeat(43);
  await page.goto(origin+'/kasse/abschluss/?provider=paypal&order='+id+'&token=untrusted');
  await page.getByText('PayPal-Zahlung bestätigt. Ihre Jahreslizenz finden Sie im Kundenkonto.').waitFor();
  assert.equal(page.url(),origin+'/kasse/abschluss/');
  await page.reload(); await page.getByText('PayPal-Zahlung bestätigt. Ihre Jahreslizenz finden Sie im Kundenkonto.').waitFor();
  assert.deepEqual(errors,[]);
});
test('guest signs in before ordering; unavailable PayPal creates no purchase entry',async t=>{
  const guest=await setup(t,{authenticated:false});
  await guest.page.goto(origin+'/kasse/?plan=solo');
  const entry=guest.page.getByRole('link',{name:'Für PayPal mit Passkey anmelden'});
  await entry.waitFor();assert.equal(await entry.getAttribute('href'),'/anmeldung/?purchase=solo');assert.deepEqual(guest.posts,[]);
  const off=await setup(t,{enabled:false});
  await off.page.goto(origin+'/abos/');
  await off.page.getByText('Eine persönliche Offerte erhalten Sie per E-Mail.').waitFor();
  assert.equal(await off.page.getByRole('link',{name:'Mit PayPal bezahlen'}).count(),0);
});
