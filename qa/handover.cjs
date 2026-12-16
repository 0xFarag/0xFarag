// © Nasser Aldin Farag (0xFarag). All rights reserved.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const copy = require('../scripts/handover/editions.json');
const qa = require('../scripts/handover/buyerdata.json');

function verify(root) {
  const read = f => fs.readFileSync(path.join(root, f), 'utf8');
  const hosted = fs.existsSync(path.join(root, 'pilot/index.html'));
  const standalone = hosted ? '' : 'https://authzledger.com';
  const pdf = fs.readFileSync(path.join(root, 'handover/pilot-sow-de.pdf'));
  assert.deepEqual(pdf, fs.readFileSync(path.join(__dirname, '../scripts/handover/pilot-sow-de.pdf')));
  assert.equal(pdf.subarray(0,5).toString(), '%PDF-');
  assert.doesNotMatch(read('handover/review.js'), /fetch\(|localStorage|sendBeacon|XMLHttpRequest/);
  assert.notEqual(read('handover/catalog.js'), read('i18n/catalog.js'));
  for (const prefix of ['', 'de/', 'en/', 'fr/', 'it/', 'ar/']) {
    const lang = prefix.slice(0,-1) || 'de';
    const home = read(prefix + 'index.html');
    const price = read(prefix + 'abos/index.html');
    const text = copy[lang];
    assert.equal((home.match(/<h1\b/g) || []).length, 1);
    for (const id of ['workflow','recipient-guide','security-review','beweis-cockpit','pilotbrief','werkzeuge']) {
      assert.equal(home.split('id="' + id + '"').length, 2, prefix + id);
    }
    const spec = home.split('id="security-review"')[1].split('</section>')[0];
    assert.equal(spec.split('<details>').length, 11);
    assert.equal(qa[lang].length, 10);
    for (const value of [text.title,text.unseen,text.fixed,...qa[lang].flat()]) {
      assert(home.includes(value.replaceAll('&','&amp;').replaceAll('"','&quot;')), value);
    }
    for (const page of [home,price]) {
      assert(page.includes('href="' + standalone + '/pruefen/'));
      assert(page.includes('href="/handover/pilot-sow-de.pdf?v='));
      assert(page.includes('src="/handover/catalog.js?v='));
      assert(page.includes('href="/handover/report.css?v='));
    }
    assert(price.includes('id="solo"') && price.includes('id="team"'));
    assert(home.includes('href="' + standalone + '/pilot/' + (lang==='de' ? '' : prefix) + '"'));
    if (hosted) {
      assert(price.includes('id="invoice-solo"'));
      assert(read('pilot/' + (lang==='de' ? '' : prefix) + 'index.html').includes('pilot-sow-de.pdf?v='));
    }
  }
  console.log('Handover pages, review copy and pilot PDF verified for five languages and the default route.');
}
if (require.main === module) verify(path.resolve(process.argv[2] || path.join(__dirname,'../dist')));
module.exports = {verify};
