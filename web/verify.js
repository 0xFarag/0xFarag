// The static builder prepends the offline verifier and public synthetic fixtures.
(() => {
  'use strict';
  const app=document.getElementById('verify-app');
  const languages={
    de:['Muster prüfen','Veränderte Kopie prüfen','Eigenes Paket','Paket','Unabhängig bestätigte Vertrauensdatei','Lokal prüfen','Prüfung läuft …','Signaturen und Aufnahme stimmen überein.','Abgelehnt. Dateien, Schlüssel und Format prüfen.','Beispiel mit öffentlichen Testschlüsseln. Keine echte Freigabe.','Nur für getrennt bestätigte Schlüssel. Das Ergebnis belegt weder Berechtigung noch fachliche Richtigkeit.','Ed25519 erfordert einen geeigneten Browser und eine sichere Umgebung oder localhost.','Behoben','Nicht erneut geprüft','Offen','Regression','Beobachtung','Unklar','Entfernen','Pro Datei höchstens 128 KiB. Der Prüfer sendet keine Daten.'],
    en:['Verify sample','Check altered copy','Your own package','Package','Independently confirmed trust file','Verify locally','Checking …','Signatures and inclusion match.','Rejected. Check files, keys and format.','Public test keys. This example carries no real approval.','Confirm keys separately. A match cannot establish authority or factual accuracy.','Ed25519 requires a supported browser and a secure context or localhost.','Fix verified','Not retested','Open','Regression','Observation','Inconclusive','Clear','Up to 128 KiB per file. The verifier sends no data.'],
    fr:['Vérifier l’exemple','Tester la copie modifiée','Votre dossier','Dossier','Fichier de confiance confirmé séparément','Vérifier localement','Vérification …','Signatures et inclusion concordent.','Refusé. Vérifiez les fichiers, les clés et le format.','Clés de test publiques. Cet exemple ne vaut pas validation réelle.','Confirmez les clés séparément. La concordance ne prouve ni l’autorisation ni la justesse du constat.','Ed25519 exige un navigateur compatible et un contexte sécurisé ou localhost.','Correction vérifiée','Non retesté','Ouvert','Régression','Observation','Non concluant','Effacer','128 Kio par fichier au maximum. Aucune donnée transmise.'],
    it:['Verifica esempio','Verifica copia modificata','Il tuo pacchetto','Pacchetto','File di fiducia confermato separatamente','Verifica in locale','Verifica …','Firme e inclusione corrispondono.','Rifiutato. Controlla file, chiavi e formato.','Chiavi di prova pubbliche. L’esempio non costituisce una vera approvazione.','Conferma le chiavi separatamente. La corrispondenza non prova né il mandato né la correttezza del contenuto.','Ed25519 richiede un browser compatibile e un contesto sicuro o localhost.','Correzione verificata','Non verificato di nuovo','Aperto','Regressione','Osservazione','Inconcludente','Cancella','Massimo 128 KiB per file. Nessun dato viene trasmesso.'],
    ar:['تحقق من النموذج','افحص النسخة المعدّلة','حزمتك','الحزمة','ملف الثقة المؤكّد بصورة مستقلة','تحقّق محلياً','جارٍ التحقّق …','تطابقت التوقيعات وأدلة الإدراج.','مرفوض. راجع الملفات والمفاتيح والتنسيق.','مفاتيح اختبار علنية. لا يمثل المثال موافقة حقيقية.','أكّد المفاتيح بصورة منفصلة. التطابق لا يثبت التفويض أو صحة الاستنتاج.','يتطلب Ed25519 متصفحاً متوافقاً واتصالاً آمناً أو localhost.','تم التحقق من الإصلاح','لم يُعَد اختباره','مفتوح','تراجع','ملاحظة','غير حاسم','مسح','الحد الأقصى 128 KiB لكل ملف. لا يرسل المدقّق أي بيانات.']
  };
  const l=languages[document.documentElement.lang.split('-')[0]]||languages.en;
  function el(tag,parent,text) {
    const n=document.createElement(tag);
    if(text!==undefined)n.textContent=text;
    parent.append(n);return n;
  }
  const actions=el('div',app);actions.className='proof-actions';
  const demo=el('button',actions,l[0]),changed=el('button',actions,l[1]);
  const panel=el('details',app);el('summary',panel,l[2]);el('p',panel,l[19]);
  const fields=[3,4].map((i,j)=>{
    const label=el('label',panel,l[i]+' · '+(j?'anchors.json':'packet.json'));
    const input=el('input',label);input.type='file';input.accept='.json';
    return input;
  });
  const local=el('button',panel,l[5]);local.disabled=true;
  const clear=el('button',panel,l[18]);
  const result=el('section',app);result.setAttribute('aria-live','polite');
  const explain=el('p',app,l[10]);explain.className='proof-note';
  let generation=0;
  function reset() {
    generation++;result.replaceChildren();delete result.dataset.verdict;
    local.disabled=fields.some(i=>i.files.length!==1);
  }
  async function file(input) {
    const f=input.files[0];if(!f || f.size>131072) throw Error('size');
    return Advance.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(await f.arrayBuffer()));
  }
  async function perform(mode) {
    reset();const ticket=generation;result.textContent=l[6];
    try {
      if(!window.crypto?.subtle)throw new DOMException('crypto','NotSupportedError');
      const [packet,trust]=mode==='local'?await Promise.all(fields.map(file)):[structuredClone(sample),pins];
      if(mode==='changed')packet.evidence.items[0].runs[1].guest='allow';
      const out=await Advance.verify(packet,trust);
      if(ticket!==generation)return;
      result.replaceChildren();result.dataset.verdict='match';
      if(out.mode==='synthetic')el('p',result,l[9]);
      el('strong',result,l[7]);
      el('code',result,out.subject);
      const table=el('dl',result);
      const status=['fix_verified','not_retested','open','regression','observation','inconclusive'];
      for(const row of out.decisions) {
        el('dt',table,row.resource).dir='ltr';
        el('dd',table,l[12+status.indexOf(row.state)]);
      }
      el('code',result,'SHA-256 · '+out.root);
    } catch(e) {
      if(ticket!==generation)return;
      result.dataset.verdict='reject';
      result.textContent=e.name==='NotSupportedError'?l[11]:l[8];
    }
  }
  fields.forEach(f=>f.addEventListener('change',reset));
  clear.onclick=()=>{fields.forEach(f=>{f.value='';});reset();};
  local.onclick=()=>perform('local');demo.onclick=()=>perform('sample');changed.onclick=()=>perform('changed');
})();
