// © Nasser Aldin Farag (0xFarag). All rights reserved.
'use strict';
(async () => {
  const page = new URL(location.href);
  const translate = key => window.AuthzI18n?.t(key) ?? key;
  const labels = new Map();
  function label(node,key) {
    labels.set(node,key);
    node.textContent = translate(key);
    return node;
  }
  window.addEventListener('authzlanguage',()=>{for (const [node,key] of labels) node.textContent=translate(key);});
  function link(text,url) {
    const node=label(document.createElement('a'),text);
    node.className='secondary';
    node.href=url;
    return node;
  }
  function button(text) {
    const node=label(document.createElement('button'),text);
    node.type='button'; node.className='secondary';
    return node;
  }
  async function json(action, options={}) {
    const res=await fetch('/api/paypal?action='+action,{cache:'no-store',credentials:'same-origin',redirect:'error',
      referrerPolicy:'no-referrer',signal:AbortSignal.timeout(25000),...options});
    if (!res.ok) throw Object.assign(new Error('unavailable'),{status:res.status});
    return res.json();
  }
  const result=document.querySelector('[data-paypal-result]');
  if (result) {
    const ref = page.searchParams.get('provider')==='paypal' ? page.searchParams.get('order') : history.state?.authzPayPalOrder;
    if (typeof ref!=='string' || !/^az1-[A-Za-z0-9_-]{43}$/.test(ref)) return;
    history.replaceState({...history.state,authzPayPalOrder:ref},'',page.pathname);
    const message=document.getElementById('order-status');
    const retry=button('Status erneut prüfen');
    result.append(retry);
    async function verify() {
      retry.disabled=true;
      label(message,'Der Zahlungsstatus wird geprüft …');
      try {
        const data=await json('result&order='+encodeURIComponent(ref));
        if (data.state==='paid') {
          label(message,data.mode==='live'?'PayPal-Zahlung bestätigt. Ihre Jahreslizenz finden Sie im Kundenkonto.':'PayPal-Testzahlung bestätigt.');
          document.getElementById('product-next').hidden=data.mode!=='live';
          retry.hidden=true;
        } else if (data.state==='pending') {
          label(message,'Die Zahlung ist noch offen. Prüfen Sie den Status später erneut, bevor Sie nochmals bestellen.');
        } else if (data.state==='refunded') {
          label(message,'PayPal meldet eine vollständige oder teilweise Rückerstattung.');
          retry.hidden=true;
        } else if (data.state==='closed') {
          label(message,'Diese PayPal-Bestellung ist beendet.');
          retry.hidden=true;
        } else throw Error('state');
      } catch (err) {
        label(message,err.status===401?'Melden Sie sich mit dem Passkey Ihres Kaufs an.':'Die Zahlung konnte noch nicht bestätigt werden. Prüfen Sie den Status erneut oder öffnen Sie das Kundenkonto.');
      } finally {retry.disabled=false;}
    }
    retry.addEventListener('click',verify);
    await verify();
    return;
  }
  const cards=[...document.querySelectorAll('[data-paypal-plan]')];
  const checkout=document.querySelector('[data-paypal-checkout]');
  if (!cards.length && !checkout) return;
  let status;
  try {status=await json('status');} catch {return;}
  if (status?.available!==true) return;
  for (const card of cards) {
    const plan=card.dataset.paypalPlan;
    if (['solo','team'].includes(plan) && status.plans?.[plan]===true) card.append(link('Mit PayPal bezahlen','/kasse/?plan='+plan));
  }
  const plan=page.searchParams.get('plan');
  if (!checkout || !['solo','team'].includes(plan) || status.plans?.[plan]!==true) return;
  let profile;
  try {
    const response=await fetch('/api/account',{credentials:'same-origin',cache:'no-store',redirect:'error',signal:AbortSignal.timeout(10000)});
    if (response.status!==401 && !response.ok) return;
    profile=response.ok ? await response.json() : null;
  } catch {return;}
  if (profile?.authenticated!==true) {
    checkout.append(link('Für PayPal mit Passkey anmelden','/anmeldung/?purchase='+plan)); return;
  }
  const terms=document.createElement('label');
  const check=document.createElement('input');
  check.type='checkbox';
  const description=label(document.createElement('span'),plan==='solo'?'Ich wähle Solo für CHF 1’200 pro Jahr mit jährlicher Verlängerung.':'Ich wähle Team für CHF 4’800 pro Jahr mit jährlicher Verlängerung.');
  terms.append(check,' ',description);
  const start=button('Weiter zu PayPal');
  const note=document.createElement('p');
  note.setAttribute('role','status');
  if (status.mode==='sandbox') label(note,'PayPal-Testumgebung. Verwenden Sie ein Sandbox-Käuferkonto.');
  start.disabled=true;
  check.addEventListener('change',()=>{start.disabled=!check.checked;});
  checkout.append(terms,start,note);
  const key='authzPayPalAttempt_'+plan;
  let request=history.state?.[key];
  start.addEventListener('click',async()=>{
    if (!check.checked || start.disabled) return;
    start.disabled=true;
    try {
      if (!request) { request=crypto.randomUUID(); history.replaceState({...history.state,[key]:request},''); }
      const data=await json('checkout',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify({plan,requestId:request,termsAccepted:true})});
      const url=new URL(data.url);
      const expected=status.mode==='sandbox'?'https://www.sandbox.paypal.com':'https://www.paypal.com';
      if (url.origin!==expected || url.username || url.password) throw Error('destination');
      location.assign(url.href);
    } catch (error) {
      label(note,error.status===409?'Prüfen Sie Ihre bestehende PayPal-Bestellung im Kundenkonto.':'Das Zahlungsformular ist gerade nicht verfügbar.');
      start.disabled=false;
    }
  });
  window.addEventListener('pageshow',event=>{if(event.persisted) start.disabled=!check.checked;});
})();
