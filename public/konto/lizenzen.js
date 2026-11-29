// © Nasser Aldin Farag (0xFarag). All rights reserved.
'use strict';
(() => {
  const message = document.getElementById('license-status');
  const list = document.getElementById('licenses');
  const login = document.getElementById('license-login');
  const downloads = document.getElementById('license-downloads');
  const t = (key, values={}) => window.AuthzI18n?.t(key,values) ??
    key.replace(/\{(\w+)\}/g, (_, name)=>values[name] ?? '');
  let state = 'Lizenzen werden geprüft …', licenses = [], pending;
  function render() {
    message.textContent = t(state);
    list.replaceChildren();
    for (const {plan, validUntil, seats} of licenses) {
      const item = document.createElement('li');
      const date = new Intl.DateTimeFormat(document.documentElement.lang,{dateStyle:'long',timeZone:'Europe/Zurich'}).format(new Date(validUntil));
      item.textContent = t('AuthzLedger {plan} · {seats} · gültig bis {date}', {
        plan:plan === 'team' ? 'Team' : 'Solo', seats:t(seats === 1 ? 'eine Person' : 'bis fünf Personen'), date});
      list.append(item);
    }
    list.hidden = downloads.hidden = licenses.length === 0;
  }
  function reset() {
    pending?.abort();
    licenses = [];
    login.hidden = true;
    state = 'Lizenzen werden geprüft …';
    render();
  }
  async function refresh() {
    reset();
    const operation = new AbortController();
    pending = operation;
    try {
      const reply = await fetch('/api/commercial-license',{cache:'no-store',credentials:'same-origin',redirect:'error',
        signal:AbortSignal.any([operation.signal,AbortSignal.timeout(20000)])});
      if (operation.signal.aborted) return;
      if (reply.status === 401) {
        state = 'Melden Sie sich mit dem Passkey Ihres Kaufs an.';
        login.hidden = false;
      } else {
        if (!reply.ok) throw new Error();
        const data = await reply.json();
        if (operation.signal.aborted) return;
        if (!Array.isArray(data.licenses) || typeof data.partial !== 'boolean') throw new Error();
        licenses = data.licenses.filter(l=>l && ((l.plan === 'team' && l.seats === 5) ||
          (l.plan === 'solo' && l.seats === 1)) && Date.parse(l.validUntil)>Date.now());
        state = data.partial ? 'Ein Zahlungsanbieter ist momentan nicht erreichbar. Weitere Lizenzen können fehlen.' :
          licenses.length ? 'Aktive Jahreslizenzen' : 'Für dieses Konto ist keine aktive Jahreslizenz bestätigt.';
      }
    } catch {
      if (operation.signal.aborted) return;
      licenses = [];
      state = 'Ihre Lizenzen können momentan nicht geprüft werden.';
    }
    render();
  }
  window.addEventListener('authzlanguage', render);
  window.addEventListener('pageshow', refresh);
  window.addEventListener('pagehide', reset);
  document.addEventListener('visibilitychange',()=>document.hidden ? reset() : refresh());
})();
