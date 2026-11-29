// © Nasser Aldin Farag (0xFarag). All rights reserved.
'use strict';
(() => {
  const page = new URL(location.href);
  if (page.searchParams.get('provider') === 'paypal' || history.state?.authzPayPalOrder) return;
  const ids = page.searchParams.getAll('session_id');
  const candidate = ids.length ? (ids.length === 1 ? ids[0] : null) : history.state?.authzOrderSession;
  const session = typeof candidate === 'string' && /^cs_(live|test)_[A-Za-z0-9]{1,200}$/.test(candidate) ? candidate : null;
  // The credential is scoped to this history entry so refresh re-verifies with Stripe.
  if (page.search || page.hash) {
    history.replaceState({...history.state, authzOrderSession: session}, '', page.pathname);
  }
  const el = id => document.getElementById(id);
  const retry = el('verify-again');
  let message = 'Ohne gültige Bestellreferenz lässt sich die Zahlung hier nicht prüfen.';
  let plan;
  function render() {
    el('order-status').textContent = window.AuthzI18n?.t(message, {plan}) ?? message.replace('{plan}', plan || '');
  }
  window.addEventListener('authzlanguage', render);
  async function verify() {
    if (!session || retry.disabled) return;
    retry.disabled = true;
    retry.hidden = true;
    el('product-next').hidden = true;
    el('select-plan').hidden = true;
    message = 'Der Zahlungsstatus wird geprüft …';
    render();
    try {
      const response = await fetch('/api/checkout-result?session_id=' + encodeURIComponent(session), {
        method: 'GET', credentials: 'same-origin', redirect: 'error', cache: 'no-store', referrerPolicy: 'no-referrer',
        signal: AbortSignal.timeout(15000)
      });
      if (!response.ok) throw new Error('unavailable');
      const order = await response.json();
      switch (order.state) {
        case 'paid': {
          if (!['solo', 'team'].includes(order.plan)) throw new Error('invalid_plan');
          plan = order.plan === 'solo' ? 'Solo' : 'Team';
          const test = session.startsWith('cs_test_');
          message = test ? 'Testzahlung für AuthzLedger {plan} bestätigt.' : 'Zahlung für AuthzLedger {plan} bestätigt.';
          el('product-next').hidden = test;
          break;
        }
        case 'pending':
          message = 'Die Zahlung ist noch offen. Prüfen Sie den Status später erneut, bevor Sie nochmals bestellen.';
          retry.hidden = false;
          break;
        case 'expired':
          message = 'Diese Bestellsitzung ist abgelaufen. Für eine neue Bestellung wählen Sie den Tarif erneut aus.';
          el('select-plan').hidden = false;
          break;
        default: throw new Error('unknown_state');
      }
    } catch {
      message = 'Die Zahlung konnte noch nicht bestätigt werden. Prüfen Sie den Status erneut oder öffnen Sie das Kundenkonto.';
      retry.hidden = false;
    } finally {
      retry.disabled = false;
      render();
    }
  }
  retry.addEventListener('click', verify);
  render();
  if (session) verify();
})();
