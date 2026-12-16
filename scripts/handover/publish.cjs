// © Nasser Aldin Farag (0xFarag). All rights reserved.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const editions = require('./editions.json');
const answers = require('./buyerdata.json');
const languages = ['de', 'en', 'fr', 'it', 'ar'];
const read = file => fs.readFileSync(file, 'utf8');
const escape = s => String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;');
const version = data => crypto.createHash('sha256').update(data).digest('hex').slice(0,12);

function replaceOnce(html, pattern, replacement) {
  let count = 0;
  const result = html.replace(pattern, (...m) => { count++; return typeof replacement === 'function' ? replacement(...m) : replacement; });
  if (count !== 1) throw Error('Unexpected template for ' + pattern + ' (' + count + ')');
  return result;
}

function publish(dir) {
  const copy = structuredClone(editions);
  const root = path.resolve(dir);
  const file = (...args) => path.join(root, ...args);
  const catalogFile = file('i18n/catalog.js');
  const raw = read(catalogFile);
  const start = raw.indexOf('window.AuthzLocaleData=');
  if(start < 0) throw Error('Missing locale catalog');
  const data = JSON.parse(raw.slice(start+'window.AuthzLocaleData='.length).trim().replace(/;$/, ''));
  if(Object.keys(data.names).join(',') !== languages.join(',')) throw Error('Unexpected language order');
  if(!fs.existsSync(file('workbench/index.html'))) throw Error('Missing workbench');
  const hosted = fs.existsSync(file('pruefen/index.html')) && fs.existsSync(file('pilot/index.html'));
  const ids = new Map();
  const keys = Object.keys(copy.de);
  for (const lang of languages) {
    if(answers[lang]?.length !== 10 || Object.keys(copy[lang]).join() !== keys.join()) throw Error('Incomplete translation: ' + lang);
    answers[lang].forEach(([question,answer],i) => {
      copy[lang]['question'+i] = question;
      copy[lang]['answer'+i] = answer;
    });
    copy[lang].pageTitle = 'AuthzLedger · ' + copy[lang].eyebrow;
  }
  for (const key of Object.keys(copy.de)) {
    const row = languages.map(lang=>copy[lang][key]);
    if(row.some(v=>!v?.trim())) throw Error('Missing text for '+key);
    ids.set(key, data.rows.length);
    data.rows.push(row);
  }
  const output = file('handover');
  fs.mkdirSync(output, {recursive:true});
  const catalog = raw.slice(0,start) + 'window.AuthzLocaleData=' + JSON.stringify(data) + ';\n';
  const assets = {};
  for (const name of ['report.css','review.js','pilot-sow-de.pdf']) {
    const bytes = fs.readFileSync(path.join(__dirname,name));
    fs.writeFileSync(path.join(output,name),bytes);
    assets[name] = '/handover/'+name+'?v='+version(bytes);
  }
  const stylesheet = '<link rel="stylesheet" href="'+assets['report.css']+'">';
  const script = '<script defer src="'+assets['review.js']+'"></script>';
  const patched = new Map();
  for (const prefix of ['', ...languages]) {
    const lang = prefix || 'de';
    const l = copy[lang];
    const tr = key => {
      if (!ids.has(key)) throw Error('Unknown key: ' + key);
      return '<!--az:'+ids.get(key)+'-->'+escape(l[key]);
    };
    const base = prefix ? '/'+prefix : '';
    const publicSite = hosted ? '' : 'https://authzledger.com';
    const pilot = publicSite + (lang==='de' ? '/pilot/' : '/pilot/'+lang+'/');
    const verifier = publicSite + '/pruefen/' + (lang==='de' ? '' : '?lang='+lang);
    const nav = (url,key,cls='')=>'<a class="al-link '+cls+'" data-az-link="1" href="'+escape(url)+'">'+tr(key)+'</a>';
    const arrow = '<svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true"><path d="M3 12h17m-7-7 7 7-7 7" fill="none" stroke="currentColor" stroke-width="2"/></svg>';
    const sheet = '<svg width="29" height="33" viewBox="0 0 30 34" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M3 2h16l8 8v21H3zM18 2v9h9M8 14h6m-6 5h4m-4 5h3M15 23l3 3 6-8"/></svg>';
    const stages = [['before','original'],['control','expected'],['after','checked']];
    const steps = [['case','scope'],['control','compare'],['finding','confirm'],['retest','newtest'],['handover','freeze']];
    const hero = `
      <div class="al-hero"><div class="wrap al-grid">
        <div class="al-intro"><p class="al-label">${tr('eyebrow')}</p>
        <h1 id="produkt-titel">${tr('title')} <em>${tr('accent')}</em></h1>
        <p class="al-lead">${tr('lead')}</p>
        <div class="al-actions"><a class="al-primary" data-az-link="1" href="${verifier}">${tr('verify')}${arrow}</a>
        ${nav(pilot,'pilot','al-alt')}</div>
        <div class="al-help">${nav('#recipient-guide','handbook')}${nav('#security-review','procure')}</div></div>
        <article class="al-folio" id="dossier-caption" aria-labelledby="sample-caption">
          <div class="al-paper">
            <div class="al-meta"><span>${tr('sample')}</span><bdi dir="ltr">AL-07 / R2</bdi></div>
            <div class="al-title">${sheet}<h2 id="sample-caption">${tr('caseTitle')}</h2></div>
            <fieldset class="al-switch"><legend>${tr('step')}</legend>
              ${stages.map(([label],i)=>`<input type="radio" class="al-choice" id="sample-${i}" name="review-stage" value="${i}" ${i===2?'checked':''}><label for="sample-${i}">${tr(label)}</label>`).join('')}
              <div class="al-annotation" aria-live="polite">${stages.map(([,key])=>`<p>${tr(key)}</p>`).join('')}</div>
            </fieldset>
            <p class="al-caption">${tr('decision')}</p>
            <dl class="al-decisions">
              <div><dt>${tr('statement')}</dt><dd class="is-verified"><span aria-hidden="true">✓</span>${tr('fixed')}</dd></div>
              <div><dt>${tr('export')}</dt><dd class="is-pending"><span aria-hidden="true">–</span>${tr('unseen')}</dd></div>
            </dl>
          </div>
        </article>
      </div></div>
      <div class="al-ledger"><dl class="wrap">
        ${[['formats','JSON / HTML / PDF'],['signed','Ed25519'],['fee','CHF 0']].map(([k,v])=>`<div><dt>${tr(k)}</dt><dd dir="ltr">${v}</dd></div>`).join('')}
      </dl></div>`;
    const flow = `<section class="al-section al-work" id="workflow" aria-labelledby="al-work-title"><div class="wrap">
      <p class="al-label">${tr('role')}</p><h2 id="al-work-title">${tr('workflow')}</h2>
      <ol>${steps.map(([title,desc],i)=>`<li><bdi>0${i+1}</bdi><h3>${tr(title)}</h3><p>${tr(desc)}</p></li>`).join('')}</ol>
      <a class="al-link al-open" data-az-link="1" href="${base}/workbench/">Workbench ${arrow}</a>
    </div></section>`;
    const guide = `<section id="recipient-guide" class="al-section al-guide" aria-labelledby="al-guide-title"><div class="wrap al-columns">
      <div><p class="al-label">${tr('handbook')}</p><h2 id="al-guide-title">${tr('check')}</h2>
      <p>${tr('trust')}</p><div class="al-actions">${nav(verifier,'proof','al-primary')}${nav(base+'/downloads/#cli','download')}</div>
      <p class="al-fine">${tr('copyNote')}</p></div>
      <div><ol>${[1,2,3,4].map(n=>`<li>${tr('guide'+n)}</li>`).join('')}</ol>
      <details class="al-formats"><summary>${tr('formatsTitle')}</summary>
      <a data-az-link="1" href="${verifier}">Proof Studio · ZIP + JWK</a>
      <a href="#beweis-cockpit">Team · JSON / proof.json + JWK</a>
      <a href="/downloads/stable/">Workbench · verify_bundle.py + PEM</a></details>
      </div></div></section>`;
    const sow = `<a class="al-link" href="${assets['pilot-sow-de.pdf']}" download="AuthzLedger-Pilot-SOW-DE.pdf">${tr('sow')}</a>`;
    const faq = `<section id="security-review" class="al-section al-review" aria-labelledby="al-review-title">
      <div class="wrap al-columns"><div><p class="al-label">AuthzLedger</p>
      <h2 id="al-review-title">${tr('faq')}</h2><p>${tr('printTip')}</p>
      <div class="al-actions"><button type="button" hidden id="al-print">${tr('print')}</button></div>
      <div class="al-pilot-note"><strong>${tr('plan')}</strong><p><bdi dir="ltr">CHF 2’400</bdi> · ${tr('price')}</p>
      <p>${tr('terms')}</p><div class="al-actions">${nav(pilot,'pilot')}${sow}</div></div></div>
      <div class="al-qa">${answers[lang].map((_,i)=>`<details><summary>${tr('question'+i)}</summary><p>${tr('answer'+i)}</p></details>`).join('')}</div>
      <p class="al-print-only">authzledger.com/#security-review · contact@authzledger.com</p></div></section>`;
    const homePath = file(prefix,'index.html');
    let html = read(homePath);
    if(html.includes('id="security-review"')) throw Error('Rebuild the original localised pages before publishing');
    // Only change the introductory stage. Leave existing verifiers, file inputs and post-payment routes intact.
    html = replaceOnce(html, /<div class="hero-stage">[\s\S]*?(?=<(?:nav|div) class="hero-paths")/g, hero);
    html = replaceOnce(html, /<section class="section workflow" id="workflow">[\s\S]*?<\/section>/g, '');
    html = replaceOnce(html, /<section class="section tools" id="werkzeuge"[^>]*>/g, start=>flow+guide+faq+start);
    html = replaceOnce(html, /<title[^>]*>[^<]*<\/title>/g, '<title data-az-title="'+ids.get('pageTitle')+'">'+escape(l.pageTitle)+'</title>');
    html = html.replace(/<meta (name="description"|property="og:description"|property="og:title")[^>]*>/g,(_,name)=>{
      const key=name.endsWith('title"')?'pageTitle':'lead';
      return '<meta '+name+' content="'+escape(l[key])+'" data-az-attrs="content:'+ids.get(key)+'">';
    });
    const enhance = (text,js) => replaceOnce(text.replace('src="/i18n/catalog.js"', 'src="/handover/catalog.js?v='+version(catalog)+'"'), /<\/head>/g,stylesheet+(js?script:'')+'</head>');
    patched.set(homePath,enhance(html,true));
    const pricingPath = file(prefix,'abos/index.html');
    const banner = `<aside class="al-strip"><div class="wrap"><strong>${tr('recipient')} · <bdi dir="ltr">CHF 0</bdi></strong>
      ${nav(verifier,'verify')}${nav(base+'/#security-review','procure')}${sow}</div></aside>`;
    const price = replaceOnce(read(pricingPath), /<div class="wrap content offer-content">/g, tag=>banner+tag);
    patched.set(pricingPath,enhance(price,false));
    if (hosted && prefix !== 'de') {
      const pilotPath = file('pilot',lang==='de'?'':lang,'index.html');
      const simple = `<aside class="al-strip"><div class="wrap"><strong>${escape(l.recipient)} · <bdi dir="ltr">CHF 0</bdi></strong>
        <a href="${base}/#security-review">${escape(l.procure)}</a><a href="${assets['pilot-sow-de.pdf']}" download="AuthzLedger-Pilot-SOW-DE.pdf">${escape(l.sow)}</a></div></aside>`;
      patched.set(pilotPath,enhance(replaceOnce(read(pilotPath),/<section class="wrap pilot-section evidence-layout"[^>]*>/g,tag=>simple+tag),false));
    }
  }
  for(const [name,html] of patched) {
    if(!html.includes('</html>') || (html.match(/<h1\b/g)||[]).length!==1) throw Error('Invalid output '+name);
    fs.writeFileSync(name,html);
  }
  fs.writeFileSync(path.join(output,'catalog.js'),catalog);
  console.log('AuthzLedger handover pages built: '+patched.size);
}
if(require.main===module) publish(process.argv[2] || 'dist');
module.exports={publish};
