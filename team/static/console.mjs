// © Nasser Aldin Farag (0xFarag). All rights reserved.
const navGlyphs={
 proof:'M3 6 12 2 21 6 12 10Z M3 11 12 15 21 11 M3 16 12 20 21 16',
 reputation:'M13 3H5v18h9M13 3l5 5h-5V3 M8 12h2M8 16h2 M20 16a3.5 3.5 0 1 1-7 0 3.5 3.5 0 1 1 7 0 M19 19l3 3',
 members:'M15 21v-2a5 5 0 0 0-5-5H7a5 5 0 0 0-5 5v2M12.5 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0M16 4a4 4 0 0 1 0 7 M18 14a5 5 0 0 1 4 5v2',
 cases:'M3 5h7l2 3h9v12H3z M3 11h18',
 audit:'M9 4h6v4H9z M8 6H5v15h14V6h-3 M8 12h8 M8 16h5'
};
function motif(kind) {
  // All SVG markup is static. Dossier data is inserted separately as plain text.
  const art=document.createElement('div');
  art.className='ledger-art';
  art.setAttribute('aria-hidden','true');
  const id='stack-'+kind;
  const grid=Array.from({length:15},(_,i)=>'<path d="M'+(i*34-195)+' 0l460 230 M'+(i*34+149)+' 0l-460 230"/>').join('');
  const face='M-104 0 -9-49 Q0-54 9-49L104 0Q112 5 104 10L9 59Q0 64-9 59L-104 10Q-112 5-104 0Z';
  const stack=[132,103,74].map((y,i)=>`<g transform="translate(200 ${y})">
   <path d="M-108 5v8q0 3 5 6l94 49Q0 73 9 68l94-49q5-3 5-6V5Z" fill="url(#${id}-edge)" stroke="#307b89"/>
   <path d="${face}" stroke="${['#22878e','#43c5bb','#9dfff3'][i]}" stroke-width="1.3" fill="url(#${id}-tile)"/>
   <path d="${face}" transform="translate(0 .6) scale(.88)" stroke="#7ceade" stroke-opacity=".36" fill="none"/>
   <path d="M-95 18l20 10 M-71 30l5 2.5 M72 30l19-10" stroke="${i===2?'#ffcf76':'#70fbee'}" stroke-width="2.4" stroke-linecap="round"/>
   </g>`).join('');
  art.innerHTML=`<svg viewBox="0 0 400 214" xmlns="http://www.w3.org/2000/svg">
   <defs>
    <radialGradient id="${id}-halo"><stop stop-color="#18d5c4" stop-opacity=".29"/><stop offset="1" stop-color="#18d5c4" stop-opacity="0"/></radialGradient>
    <linearGradient id="${id}-tile" x2=".9" y2="1"><stop stop-color="#1e707e"/><stop offset=".55" stop-color="#122e45"/><stop offset="1" stop-color="#256674"/></linearGradient>
    <linearGradient id="${id}-edge"><stop stop-color="#175564"/><stop offset=".45" stop-color="#15324a"/><stop offset=".5" stop-color="#297483"/><stop offset=".56" stop-color="#0d2a3c"/><stop offset="1" stop-color="#21737e"/></linearGradient>
    <linearGradient id="${id}-au" x2=".68" y2="1"><stop stop-color="#ffe0a4"/><stop offset="1" stop-color="#edab45"/></linearGradient>
   </defs>
   <ellipse cx="200" cy="115" rx="200" ry="106" fill="url(#${id}-halo)"/>
   <g fill="none" stroke="#50929e" stroke-width=".55" opacity=".22">${grid}</g>
   <g fill="none" stroke="#50cbc7" stroke-width="1.1"><path d="M6 73l36 18h29l39 20m-73 57 38-20h43m155-64 42-21h33l34-17M255 147l37 19h36l40 20M64 33l70 36m185 41h58" opacity=".67"/><path stroke-dasharray="3 6" d="M12 123h74m211 14h75M231 50l67-34M148 154 53 201"/></g>
   <g fill="#65eee0"><circle cx="37" cy="168" r="3"/><circle cx="348" cy="63" r="3"/><circle cx="377" cy="110" r="3"/><circle cx="42" cy="91" r="3"/></g>
   <g fill="#EBB962"><circle cx="328" cy="166" r="3"/><circle cx="64" cy="33" r="3"/></g>${stack}
   <g transform="translate(199 76) scale(.133 .101) translate(-457 -460)">
    <path fill="url(#${id}-au)" fill-rule="evenodd" d="M450.2 163 C514.7 279.3 569.5 395.7 629.4 512.2 H779.2 V560.3 H566.5 L577.7 583.8 H779.2 V631.3 H600.7 L649.8 734.8 H547.5 L481.4 594.8 H320.3 L252.6 734.8 H147.4 C241.6 544.3 342.5 353.7 450.2 163 Z M446.4 340.7 L361.1 512.2 H531.5 Z"/>
   </g></svg>`;
  return art;
}
export function mountShell(){
  document.querySelector('#gate-art')?.append(motif('gate'));
  for(const el of document.querySelectorAll('button[data-view]')){
    const key=el.dataset.key, label=document.createElement('span');
    if(!key || !navGlyphs[el.dataset.view])continue;
    delete el.dataset.key;
    label.dataset.key=key;
    el.innerHTML='<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="'+navGlyphs[el.dataset.view]+'"/></svg>';
    el.append(label);
  }
}
export function summaryPanel(active,lang,stage){
  if(!active)return motif('lab');
  const terms=({
    de:['Quellen','Beobachtungen','Bestätigt','Retest durchgeführt','Pakete','Testdossier','Mandat','Revision'],
    fr:['Sources','Observations','Confirmées','Retests effectués','Paquets','Dossier de test','Mandat','Révision']
  })[lang] || ['Sources','Observations','Confirmed','Retested','Packages','Test case','Engagement','Revision'];
  const rows=active.report?.findings || [];
  const eligible=new Set(rows.filter(v=>v.status==='confirmed').map(v=>v.id));
  const tested=new Set((active.retests||[]).filter(v=>eligible.has(v.id)&&!['not_retested','not_applicable','inconclusive'].includes(v.status)).map(v=>v.id));
  const node=(tag,classname,value)=>{
    const el=document.createElement(tag);el.className=classname;
    if(value!=null)el.textContent=value;return el;
  };
  const box=node('div','run-board');
  const meta=node('div','run-meta');
  meta.append(node('div','eyebrow',terms[active.mode==='lab'?5:6]+'   /   '+terms[7]+' '+active.version));
  const hosts=active.scope?.hosts||[];
  const title=node('div','run-host',hosts.length ? hosts[0]+(hosts.length>1?' +'+(hosts.length-1):'') : active.id);
  title.dir='auto';meta.append(title);
  const stats=node('dl','run-stats');
  const vals=[(active.sources||[]).length,rows.length,eligible.size,tested.size+' / '+eligible.size,(active.signed||[]).length];
  vals.forEach((value,i)=>{
    const pair=node('div','run-stat');
    pair.append(node('dt','',terms[i]),node('dd','',value));stats.append(pair);
  });
  meta.append(stats);
  box.append(meta,motif('active'));
  return box;
}
