// © Nasser Aldin Farag (0xFarag). All rights reserved.
'use strict';
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const { chromium } = require('playwright');
const root = path.resolve(__dirname, '../public');
const origin = 'https://authzledger.com';
const mime = {'.html':'text/html','.css':'text/css','.js':'text/javascript','.png':'image/png'};
const offline = {state:'offline',checkout:{solo:false,team:false},portal:false,publishableKey:null};
const live = {state:'live',checkout:{solo:true,team:true},portal:true,publishableKey:'pk_live_fixture'};
let browser;
before(async()=>{browser=await chromium.launch({executablePath:process.env.CHROMIUM_BIN || undefined});});
after(async()=>{if(browser) await browser.close();});
async function openPage(t, status, width=1100, fixtures={}){
  const context=await browser.newContext({viewport:{width,height:900}});
  t.after(()=>context.close());
  const page=await context.newPage();
  const hosts=[], posts=[], errors=[], checks=[];
  page.on('pageerror',e=>errors.push(String(e)));
  await context.route('**/*',async route=>{
    const request=route.request(), url=new URL(request.url());
    hosts.push(url.host);
    if(request.url()==='https://js.stripe.com/endive/stripe.js'){
      return route.fulfill({contentType:mime['.js'],body:`window.Stripe=()=>({async createEmbeddedCheckoutPage({fetchClientSecret}){const secret=await fetchClientSecret();if(secret!=='mock-secret')throw new Error('test session');return {mount(target){document.querySelector(target).textContent='Stripe fixture mounted';}}}});`});
    }
    if (url.hostname === 'checkout.stripe.com') return route.fulfill({contentType:'text/html',body:'Test Checkout'});
    if(url.origin!==origin) return route.abort();
    if (url.pathname === '/api/checkout-result') {
      checks.push({session:url.searchParams.get('session_id'), referrer:request.headers().referer});
      return route.fulfill(fixtures.results?.shift() || {status:503,json:{error:'unavailable'}});
    }
    if(url.pathname==='/api/account') return route.fulfill(fixtures.profile || {json:{authenticated:true}});
    if(url.pathname==='/api/paypal') return route.fulfill({json:{available:false,plans:{solo:false,team:false}}});
    if(url.pathname==='/api/commercial-license') return route.fulfill(fixtures.licenses || {json:{licenses:[],partial:false}});
    if(url.pathname==='/api/billing-status') return route.fulfill({json:status});
    if(url.pathname==='/api/create-checkout'){posts.push(request.postDataJSON());return route.fulfill({json:fixtures.created || {clientSecret:'mock-secret'}});}
    const file=path.resolve(root,'.'+url.pathname+(url.pathname.endsWith('/')?'index.html':''));
    if(!file.startsWith(root+path.sep)) return route.abort();
    try{return await route.fulfill({contentType:mime[path.extname(file)]||'text/plain',body:await fs.readFile(file)});}
    catch{return route.fulfill({status:404,body:'Not found'});}
  });
  return {page,hosts,posts,errors,checks};
}
for(const width of [320,1280]) test('offline customer navigation and responsive layout at '+width+' px',async t=>{
  const {page,hosts,posts,errors}=await openPage(t,offline,width);
  await page.goto(origin+'/abos/');
  await page.getByRole('status').filter({hasText:'persönliche Offerte'}).waitFor();
  for (const [key, name] of [['solo','Solo'], ['team','Team']]) {
    const card = page.locator('#' + key);
    const offer = card.getByRole('link',{name:'Offerte per E-Mail anfragen'});
    assert.equal(await offer.getAttribute('href'),'mailto:contact@authzledger.com?subject=AuthzLedger%20' + name);
    assert.equal(await card.getByRole('link',{name:name + ' auswählen'}).count(),0);
  }
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  await page.goto(origin+'/kasse/?plan=solo');
  await page.getByRole('status').filter({hasText:'noch nicht freigeschaltet'}).waitFor();
  assert.equal(await page.getByRole('button',{name:'Zahlungsformular öffnen'}).count(),0);
  assert.equal(await page.locator('#price').innerText(),'CHF 1’200 / Jahr');
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  await page.getByRole('link',{name:'Kundenkonto',exact:true}).click();
  await page.getByRole('status').filter({hasText:'noch nicht freigeschaltet'}).waitFor();
  assert.equal(await page.locator('input,form').count(),0);
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  assert.deepEqual(posts,[]);assert.deepEqual([...new Set(hosts)],['authzledger.com']);assert.deepEqual(errors,[]);
});
test('partially enabled pricing only offers checkout for that tariff', async t => {
  const {page,hosts,posts} = await openPage(t, {...live, checkout:{solo:false,team:true}});
  await page.goto(origin+'/abos/');
  await page.getByRole('status').filter({hasText:'Online erhältlich: Team.'}).waitFor();
  assert.equal(await page.locator('#solo').getByRole('link',{name:'Offerte per E-Mail anfragen'}).count(),1);
  const team = page.locator('#team').getByRole('link',{name:'Team auswählen'});
  assert.equal(await team.getAttribute('href'),'/kasse/?plan=team');
  await team.click();
  await page.getByRole('button',{name:'Zahlungsformular öffnen'}).waitFor();
  assert.equal(await page.locator('#price').innerText(),'CHF 4’800 / Jahr');
  assert.deepEqual(posts,[]); assert.deepEqual([...new Set(hosts)],[new URL(origin).host]);
});
test('enabled checkout asks for an intentional start, sends one plan, then mounts Stripe',async t=>{
  const {page,hosts,posts,errors}=await openPage(t,live);
  await page.goto(origin+'/kasse/?plan=team&amount=10');
  const start=page.getByRole('button',{name:'Zahlungsformular öffnen'});
  await start.waitFor();assert.deepEqual(posts,[]);assert.equal(hosts.includes('js.stripe.com'),false);
  await start.click();await page.getByText('Stripe fixture mounted').waitFor();
  assert.equal(posts.length,1);assert.equal(posts[0].plan,'team');assert.deepEqual(Object.keys(posts[0]).sort(),['plan','requestId']);
  assert.equal(await start.count(),0);assert.deepEqual(errors,[]);
});
test('portal access requires the verified status and stays behind the server redirect',async t=>{
  const {page,posts,errors}=await openPage(t,live);
  await page.goto(origin+'/konto/');
  const portal=page.getByRole('link',{name:'Zum Kundenportal'});
  await portal.waitFor();assert.equal(await portal.getAttribute('href'),'/api/customer-portal');
  await page.goto(origin+'/konto/?status=unavailable');await page.getByRole('status').filter({hasText:'nicht erreichbar'}).waitFor();
  assert.equal(await portal.count(),0);assert.deepEqual(posts,[]);assert.deepEqual(errors,[]);
});
const hosted = {...live, publishableKey:null};
test('hosted checkout uses server readiness and an explicit click without loading Stripe.js',async t=>{
  const target='https://checkout.stripe.com/c/pay/cs_live_hostedFixture#opaque';
  const {page,hosts,posts,errors}=await openPage(t,hosted,420,{created:{url:target}});
  await page.goto(origin+'/kasse/?plan=solo');
  const start=page.getByRole('button',{name:'Zahlungsformular öffnen'});
  await start.waitFor(); assert.deepEqual(posts,[]);
  await start.click();await page.waitForURL(target);
  assert.deepEqual(posts.map(p=>p.plan),['solo']);assert.equal(hosts.includes('js.stripe.com'),false);
  assert.deepEqual(errors,[]);
});
test('hosted checkout rejects spoofed or mismatched URLs and retains retry',async t=>{
  const fixtures={created:{}};
  const {page,hosts,posts}=await openPage(t,hosted,420,fixtures);
  await page.goto(origin+'/kasse/?plan=team&checkout=cancelled');
  await page.getByText(/aus dem Zahlungsformular zurückgekehrt/).waitFor();
  for (const address of ['https://checkout.stripe.com.example.test/c/pay/cs_live_key', 'https://attacker@checkout.stripe.com/c/pay/cs_live_key',
                          'https://checkout.stripe.com/c/pay/cs_test_key','javascript:alert(1)']) {
    fixtures.created.url=address;
    await page.getByRole('button',{name:'Zahlungsformular öffnen'}).click();
    await page.getByRole('status').filter({hasText:'konnte nicht geöffnet werden'}).waitFor();
    assert.equal(new URL(page.url()).origin,origin);
  }
  assert.equal(posts.length,4);assert.equal(new Set(posts.map(p=>p.requestId)).size,1);
  assert.deepEqual([...new Set(hosts)],[new URL(origin).host]);
});
test('return verifies with the backend, removes URL identifiers and rechecks on refresh',async t=>{
  const fixtures={results:[{json:{state:'pending'}},{json:{state:'paid',plan:'team'}},{json:{state:'paid',plan:'team'}}]};
  const {page,checks,hosts,errors}=await openPage(t,live,375,fixtures);
  await page.goto(origin+'/kasse/abschluss/?session_id=cs_live_good&plan=solo&paid=1#ignore');
  await page.getByRole('status').filter({hasText:'noch offen'}).waitFor();
  assert.equal(page.url(),origin+'/kasse/abschluss/');assert.equal(await page.locator('#product-next').isVisible(),false);
  await page.getByRole('button',{name:'Status erneut prüfen'}).click();
  await page.getByRole('status').filter({hasText:'AuthzLedger Team bestätigt'}).waitFor();
  assert.equal(await page.getByRole('link',{name:'Downloads',exact:true}).getAttribute('href'),'/downloads/');
  assert.equal(await page.getByRole('link',{name:'Meine Jahreslizenzen'}).isVisible(),true);
  await page.reload();await page.getByRole('status').filter({hasText:'AuthzLedger Team bestätigt'}).waitFor();
  assert.deepEqual(checks.map(c=>c.session),Array(3).fill('cs_live_good'));
  assert.equal(checks.some(c=>c.referrer),false);assert.deepEqual([...new Set(hosts)],[new URL(origin).host]);
  assert.deepEqual(errors,[]);
});
test('missing, duplicated or malformed references never cause verification or a paid action',async t=>{
  const {page,checks}=await openPage(t,live);
  for (const query of ['?state=paid&plan=team','?session_id=invalid','?session_id=cs_live_a&session_id=cs_live_b']) {
    await page.goto(origin+'/kasse/abschluss/'+query);
    await page.getByRole('status').filter({hasText:'gültige Bestellreferenz'}).waitFor();
    assert.equal(page.url(),origin+'/kasse/abschluss/'); assert.equal(await page.locator('#product-next').isVisible(),false);
  }
  assert.deepEqual(checks,[]);
});
test('expired, unverifiable, malformed and verified test payments keep the purchase handover hidden',async t=>{
  const fixtures={results:[{json:{state:'expired'}},{status:429,json:{error:'private'}},{json:{state:'paid',plan:'fake'}},{json:{state:'paid',plan:'solo'}}]};
  const {page}=await openPage(t,live,320,fixtures);
  for(const [session,message] of [['cs_live_a','abgelaufen'],['cs_live_b','noch nicht bestätigt'],['cs_live_c','noch nicht bestätigt'],['cs_test_d','Testzahlung']]) {
    await page.goto(origin+'/kasse/abschluss/?session_id='+session);
    await page.getByRole('status').filter({hasText:message}).waitFor();
    assert.equal(await page.locator('#product-next').isVisible(),false);
    assert.equal(await page.locator('#select-plan').isVisible(),message==='abgelaufen');
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  }
});

test('guest is offered the selected plan after signing in instead of an unbound payment',async t=>{
  const {page,posts}=await openPage(t,live,420,{profile:{status:401,json:{authenticated:false}}});
  await page.goto(origin+'/kasse/?plan=team');
  const login=page.getByRole('link',{name:'Mit Passkey zur Kasse'});
  await login.waitFor();
  assert.equal(await login.getAttribute('href'),'/anmeldung/?purchase=team');
  assert.equal(await page.locator('#checkout-start').isVisible(),false);
  assert.deepEqual(posts,[]);
});

test('customer page shows the verified annual plan and keeps licence errors distinct from an empty account',async t=>{
  const fixtures={licenses:{json:{licenses:[{plan:'team',seats:5,validUntil:'2099-11-29T23:00:00Z'}],partial:false}}};
  const {page}=await openPage(t,offline,420,fixtures);
  await page.goto(origin+'/konto/');
  await page.locator('#licenses li').filter({hasText:'AuthzLedger Team · bis fünf Personen'}).waitFor();
  assert.equal(await page.locator('#license-downloads').isVisible(),true);
  fixtures.licenses={status:503,json:{error:'unavailable'}};
  await page.reload();
  await page.locator('#license-status').filter({hasText:'momentan nicht geprüft'}).waitFor();
  assert.equal(await page.locator('#license-downloads').isVisible(),false);
});
