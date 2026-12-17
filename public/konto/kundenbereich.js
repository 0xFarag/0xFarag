// © Nasser Aldin Farag (0xFarag). All rights reserved.
'use strict';
(async () => {
  const el = id => document.getElementById(id);
  const t = (text, params = {}) => window.AuthzI18n?.t(text, params)
    ?? text.replace(/\{(\w+)\}/g, (match, key) => params[key] ?? match);
  let notice, availablePlans, planPrice;
  function render() {
    if (planPrice) el('price').textContent = t(planPrice);
    if (!notice) return;
    const lang = window.AuthzI18n?.lang || 'de';
    const plans = availablePlans ? new Intl.ListFormat(lang).format(availablePlans) : '';
    el('status').textContent = t(notice, {plans});
  }
  function message(text) {
    notice = text;
    render();
  }
  window.addEventListener?.('authzlanguage', render);
  const plan = new URL(location.href).searchParams.get('plan');
  const plans = new Map([['solo', ['Solo', 'CHF 1’200 / Jahr']], ['team', ['Team', 'CHF 4’800 / Jahr']]]);
  const isStorefront = ['authzledger.com', 'www.authzledger.com', 'authzledger.vercel.app'].includes(location.hostname);
  const page = document.body.dataset.page;
  let attempt, stripeLoader;
  function loadStripe() {
    if (!stripeLoader) {
      stripeLoader = new Promise((resolve, reject) => {
        const script = document.createElement('script');
        script.src = 'https://js.stripe.com/endive/stripe.js';
        const failed = () => { script.remove(); reject(new Error('stripe_load')); };
        const timeout = setTimeout(failed, 15000);
        script.onload = () => {
          clearTimeout(timeout);
          if (typeof window.Stripe === 'function') resolve(window.Stripe);
          else failed();
        };
        script.onerror = () => { clearTimeout(timeout); failed(); };
        document.head.append(script);
      }).catch(error => { stripeLoader = null; throw error; });
    }
    return stripeLoader;
  }
  async function jsonRequest(path, options = {}) {
    const response = await fetch(path, {
      cache: 'no-store', credentials: 'same-origin', redirect: 'error',
      signal: AbortSignal.timeout(15000), ...options
    });
    if (!response.ok) throw new Error(response.status === 401 ? 'unauthenticated' : response.status === 429 ? 'rate_limited' : 'unavailable');
    return response.json();
  }
  function accessible(status) {
    return status.state === 'live' || (status.state === 'test' && !isStorefront);
  }
  if (page === 'kasse') {
    if (new URL(location.href).searchParams.get('checkout') === 'cancelled') el('cancel-return').hidden = false;
    if (!plans.has(plan)) {
      message('Bitte wählen Sie zuerst Solo oder Team auf der Tarifseite.');
      return;
    }
    const [name, price] = plans.get(plan);
    el('plan-title').textContent = 'AuthzLedger ' + name;
    planPrice = price;
    render();
    el('price').hidden = false;
  }
  let status;
  try {
    status = await jsonRequest('/api/billing-status');
    if (!status || !['offline', 'test', 'live'].includes(status.state)) throw new Error('invalid_status');
  } catch {
    message('Die Verfügbarkeit ist momentan nicht abrufbar. Laden Sie die Seite erneut oder kontaktieren Sie Nasser Aldin Farag.');
    return;
  }
  const keyMode = typeof status.publishableKey === 'string'
    ? /^pk_(live|test)_[a-zA-Z0-9]+$/.exec(status.publishableKey)?.[1]
    : null;
  const hosted = status.publishableKey === null;
  function canCheckout(key) {
    return accessible(status) && (keyMode === status.state || hosted) && status.checkout?.[key] === true;
  }
  if (page === 'abos') {
    const labels = [];
    for (const [key, [name]] of plans) {
      if (canCheckout(key)) {
        el('enquiry-' + key).hidden = true;
        el('checkout-' + key).hidden = false;
        labels.push(name);
      }
    }
    let availabilityNotice = 'Eine persönliche Offerte erhalten Sie per E-Mail.';
    availablePlans = labels;
    if (labels.length) availabilityNotice = status.state === 'test' ? 'Testumgebung für die Tarifauswahl.' : 'Online erhältlich: {plans}.';
    message(availabilityNotice);
    return;
  }
  if (page === 'konto') {
    if (new URL(location.href).searchParams.get('status') === 'unavailable') {
      message('Das Kundenportal ist momentan nicht erreichbar. Versuchen Sie es später erneut oder nutzen Sie den persönlichen Kontakt.');
      return;
    }
    if (!accessible(status) || status.portal !== true) {
      message('Der Zugang zum Kundenportal ist noch nicht freigeschaltet. Fragen zur Abrechnung beantwortet Nasser Aldin Farag persönlich.');
      return;
    }
    const portal = el('portal');
    portal.href = '/api/customer-portal';
    portal.hidden = false;
    message(status.state === 'test' ? 'Testumgebung für das Kundenportal.' : 'Die Anmeldung öffnet sich im geschützten Stripe-Kundenportal.');
    return;
  }
  if (!canCheckout(plan)) {
    message('Die Stripe-Kasse ist noch nicht freigeschaltet. Sie können eine Offerte anfragen.');
    return;
  }
  const readyNotice = status.state === 'test' ? 'Testumgebung. Verwenden Sie ausschliesslich Stripe-Testdaten.' : 'Das Zahlungsformular zeigt den fälligen Betrag vor dem verbindlichen Abschluss.';
  const start = el('checkout-start');
  function requireLogin() {
    start.hidden = true;
    const login = el('checkout-login');
    const locale = location.pathname.match(/^\/(de|en|fr|it|ar)(?=\/)/)?.[0] || '';
    login.href = locale + '/anmeldung/?purchase=' + plan;
    login.hidden = false;
    message('Für den Kauf wird die Lizenz Ihrem Passkey-Konto zugeordnet.');
  }
  try {
    const profile = await jsonRequest('/api/account');
    if (profile?.authenticated !== true) { requireLogin(); return; }
  } catch (error) {
    if (error.message === 'unauthenticated') requireLogin();
    else message('Der Kontodienst ist gerade nicht erreichbar. Versuchen Sie es erneut.');
    return;
  }
  message(readyNotice);
  start.hidden = false;
  async function createSession() {
    attempt ||= crypto.randomUUID();
    return jsonRequest('/api/create-checkout', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({plan, requestId: attempt})
    });
  }
  window.addEventListener?.('pageshow', event => {
    if (event.persisted && hosted) {
      start.disabled = false;
      message(readyNotice);
    }
  });
  start.addEventListener('click', async () => {
    if (start.disabled) return;
    start.disabled = true;
    message('Das Zahlungsformular wird geladen …');
    let checkout;
    try {
      if (hosted) {
        const session = await createSession();
        if (typeof session.url !== 'string' || session.url.length > 8192 || /[\s\\]/.test(session.url)) throw new Error('checkout_url');
        const url = new URL(session.url);
        const prefix = '/c/pay/cs_' + status.state + '_';
        if (url.origin !== 'https://checkout.stripe.com' || url.username || url.password || url.search ||
            !url.pathname.startsWith(prefix) || !/^[a-zA-Z0-9]{1,200}$/.test(url.pathname.slice(prefix.length))) {
          throw new Error('checkout_url');
        }
        location.assign(url.href);
        return;
      }
      const Stripe = await loadStripe();
      const stripe = Stripe(status.publishableKey, { locale: window.AuthzI18n?.lang || 'de' });
      checkout = await stripe.createEmbeddedCheckoutPage({
        fetchClientSecret: async () => {
          const result = await createSession();
          if (typeof result.clientSecret !== 'string' || !result.clientSecret) throw new Error('unavailable');
          return result.clientSecret;
        }
      });
      checkout.mount('#embedded');
      start.hidden = true;
      message(status.state === 'test' ? 'Testumgebung. Verwenden Sie ausschliesslich Stripe-Testdaten.' : 'Füllen Sie das Zahlungsformular von Stripe aus.');
    } catch (error) {
      if (checkout) checkout.destroy();
      start.disabled = false;
      if (error.message === 'unauthenticated') { requireLogin(); return; }
      message(error.message === 'rate_limited'
        ? 'Zu viele Versuche. Warten Sie einen Moment, bevor Sie das Zahlungsformular erneut öffnen.'
        : 'Das Zahlungsformular konnte nicht geöffnet werden. Versuchen Sie es erneut oder fordern Sie eine Offerte an.');
    }
  });
})();
