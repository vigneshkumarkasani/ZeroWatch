const nvdUrl = 'https://nvd.nist.gov/vuln/detail/';
const epssUrl = 'https://www.first.org/epss/';
const noticeIndex = new Map();
let notices = [], noticeLimit = 30;
function feedHealth() {
 return [feeds.zero, feeds.kev, feeds.nvd, feeds.epss, ...Object.values(feeds.vendors||{})].filter(Boolean);
}
function percent(value) {
 if (value == null) return '—';
 if (value > 0 && value < .0001) return '<0.01%';
 return (value*100).toFixed(2) + '%';
}
function cvssLabel(score) {
 if (score == null) return '—';
 return `<span class="cvss ${score>=9?'critical':score>=7?'high':''}">${score.toFixed(1)}</span>`;
}
function indexNotices() {
 noticeIndex.clear();
 notices = Object.entries(feeds.vendors||{}).flatMap(([vendor,feed]) =>
    feed.items.map((row,order)=>({...row,vendor,order}))).sort((a,b)=>b.date.localeCompare(a.date)||a.order-b.order);
 for (const a of notices) {
   for (const id of a.ids) {
     if (!noticeIndex.has(id)) noticeIndex.set(id,[]);
     noticeIndex.get(id).push(a);
   }
 }
 const names=Object.keys(feeds.vendors||{}).sort((a,b)=>a.localeCompare(b));
 options($('#publisher'),names.map(n=>[n,n]),'All publishers');
}
function noticeCard(a) {
 const idLinks = a.ids.slice(0,6).map(id=>feeds.zero.rows[id]||feeds.kev.rows[id] ?
   `<button class="idChip matched" data-detail="${id}" title="Open tracker record">${id}</button>` :
   `<a class="idChip" href="${nvdUrl+id}" target="_blank" rel="noreferrer">${id}${icon('arrow')}</a>`).join('');
 return `<article class="notice">
   <div>${vendorName(a.vendor)}<time>${dateText(a.date)}</time></div>
   <div><a class="noticeTitle" href="${escapeText(a.link)}" target="_blank" rel="noreferrer">${escapeText(a.title)} ${icon('arrow')}</a>
   ${a.fixed?`<p class="smallNote">Fixed releases · ${escapeText(a.fixed)}</p>`:''}
   ${a.ids.length?`<div class="noticeIDs">${idLinks}${a.ids.length>6?`<span>+${a.ids.length-6} more in notice</span>`:''}</div>`:''}</div>
   <button class="square" data-follow="${escapeText(a.vendor)}" title="Follow ${escapeText(a.vendor)}" aria-label="Follow ${escapeText(a.vendor)}">${icon('bell')}</button>
 </article>`;
}
function showNotices(reset=true) {
 if (reset) noticeLimit=30;
 const vendor = $('#publisher').value;
 const terms = $('#noticeQuery').value.trim().toLowerCase().split(/\s+/);
 const found = notices.filter(a=>{
   if (vendor && vendor!==a.vendor) return false;
   const text = [a.vendor,a.title,...a.ids].join(' ').toLowerCase();
   return terms.every(t=>text.includes(t));
 });
 $('#noticeStats').textContent = `${fmt(found.length)} notices · ${new Set(found.map(a=>a.vendor)).size} feeds`;
 $('#notices').innerHTML = found.slice(0,noticeLimit).map(noticeCard).join('') ||
   '<p class="emptyNote">No matching notices. Try a different search term or publisher.</p>';
 $('#moreNotices').hidden = noticeLimit >= found.length;
}
$('#noticeQuery').oninput = $('#publisher').onchange = ()=>showNotices();
$('#moreNotices').onclick = ()=>{noticeLimit+=30;showNotices(false);};
$('#notices').onclick = e=>{
 const b=e.target.closest('button');
 if (b?.dataset.detail) openDetail(b.dataset.detail);
 if (b?.dataset.follow) alertCenter(b.dataset.follow);
};
function historyFor({id,zero,kev}) {
 const dates = [...(feeds.events?.[id]||[])];
 const nvd=feeds.nvd?.rows?.[id];
 if (nvd?.published) dates.push({date:nvd.published,name:'CVE published in NVD',label:'NVD',source:nvdUrl+id});
 if (zero?.discovered) dates.push({date:zero.discovered,name:'Discovery recorded',label:'Project Zero',source:sheet+'&range=A'+zero.row});
 if (zero?.patched) dates.push({date:zero.patched,name:'Patch released',label:zero.patchSource?'Patch guidance':'Project Zero',source:zero.patchSource||sheet+'&range=A'+zero.row});
 if (kev?.added) dates.push({date:kev.added,name:'Exploitation listed in KEV',label:'CISA',source:catalog+'?search_api_fulltext='+id});
 for (const item of noticeIndex.get(id)||[]) {
   dates.push({date:item.date,name:'Security bulletin',label:item.vendor,source:item.link});
 }
 return dates.sort((a,b)=>a.date.localeCompare(b.date));
}
function intelPanel(r) {
 const n=feeds.nvd?.rows?.[r.id], e=feeds.epss?.rows?.[r.id], dates=historyFor(r);
 const extra=(n?.advisories||[]).filter(url=>url!==r.zero?.advisory);
 const related = noticeIndex.get(r.id)||[];
 const missing = [];
 if (!dates.some(d=>/exploitation/i.test(d.name) && d.label!=='CISA')) missing.push('first exploitation');
 if (!r.zero?.patched && !dates.some(d=>/firmware update/.test(d.name))) missing.push('patch release');
 return `<div class="scores">
   <div><span>CVSS ${escapeText(n?.version||'')}</span><b>${cvssLabel(r.cvss)}</b><small>${escapeText(n?.authority||'Score unavailable')}</small></div>
   <div><span>EPSS · 30 days</span><b>${percent(r.epss)}</b><small>${e?'Percentile '+percent(e[1]):'Score unavailable'}</small></div></div>
   <div class="scoreLinks">${external(nvdUrl+r.id,'NVD record')}${external(epssUrl,e?'FIRST · '+dateText(feeds.epss.date):'FIRST EPSS')}</div>
   <div class="detailGroup" id="trend">${trend(r,30)}</div>
   <section class="detailGroup">
     <h3>Evidence timeline</h3>
     <ol class="timeline">${dates.map(t=>`<li><time>${escapeText(t.approx||dateText(t.date))}</time><div>${escapeText(t.name)}
       <a href="${escapeText(t.source)}" target="_blank" rel="noreferrer">${escapeText(t.label)} ${icon('arrow')}</a></div></li>`).join('')}</ol>
     ${missing.length?`<p class="smallNote">No verified date here for ${missing.join(' or ')}.</p>`:''}
     ${extra.length||related.length?`<div class="refs">${extra.map((url,i)=>external(url,'Advisory · '+new URL(url).hostname)).join('')}
       ${related.length?`<button class="button" id="seeNotices">Related notices (${related.length}) ${icon('right')}</button>`:''}</div>`:''}
   </section>`;
}
$('#drawer').addEventListener('click',e=>{
 if (e.target.closest('#seeNotices')) {
   const id = $('#detailTitle').textContent;
   $('#drawer').close();
   $('#noticeQuery').value=id;
   $('#publisher').value='';
   location.hash='advisories';
   showNotices();
 }
});
function intelSources() {
 const vendors=Object.entries(feeds.vendors||{});
 const info = (title,record,message,url) => `<article class="panel source">
   <div class="sourceTitle"><h2>${title}</h2>${badge(record?.error||isOld(record)?'zero':'fixed',
     record?.error?'Cached':!record?.checked?'Unavailable':isOld(record)?'Overdue':'Loaded')}</div>
   <p>${message}</p><div style="width:100%">${line('Matched records',fmt(Object.keys(record?.rows||{}).length))}
   ${line('Last successful check',timeText(record?.checked))}</div>${external(url,'Source details')}</article>`;
 return `<div class="sourceGrid">
   ${info('NIST NVD',feeds.nvd,'NVD publication and CVSS base scores. Individual metric providers are named in each record. This product uses data from the NVD API but is not endorsed or certified by the NVD.','https://nvd.nist.gov/developers/vulnerabilities')}
   ${info('FIRST EPSS',feeds.epss,`Daily snapshot for ${dateText(feeds.epss?.date)}. EPSS estimates the probability of exploitation in the next 30 days. It cannot prove exploitation.`,epssUrl+'data')}
   </div>
   <article class="panel source directory">
     <h2>Publisher directory</h2>
     <p>${fmt(notices.length)} notices across ${vendors.length} public feeds and indexes. Each provides up to 25 notices. The date is the publisher’s publication or update date. A CVE mentioned in a notice may only be a reference. Bulletins provide context. A bulletin match alone cannot establish zero-day status.</p>
     <details><summary>Inspect feed status and latest notices</summary>
     ${vendors.map(([key,v])=>`<div class="sourceRow">
       <a href="${escapeText(v.url)}" target="_blank" rel="noreferrer">${escapeText(key)} ${icon('arrow')}</a>
       <span>${v.items.length} notices</span><span>${dateText(v.items[0]?.date)}</span>
       <span>${v.fallback?escapeText(v.fallback)+' · ':''}${v.error?'Refresh failed':(isOld(v)?'Overdue · ':'Checked ')+timeText(v.checked)}</span></div>`).join('')}</details>
   </article>`;
}
const defaultRules = {terms:[],watch:true,desktop:false};
let alerts = readLocal('alerts',{rules:defaultRules,seen:{},messages:[]});
function updateBell() {
 const count = alerts.messages.filter(a=>a.unread).length;
 $('#unread').hidden = !count;
 $('#alertButton').title = count ? `${count} unread alerts` : 'Product alerts';
}
function matchedUpdates(rules) {
 const terms = rules.terms.map(term=>term.toLowerCase());
 const match = (text,ids) => rules.watch && ids.some(id=>watch.has(id)) ||
   terms.some(term=>text.toLowerCase().includes(term));
 const results=[];
 for (const r of records) {
   const {id,zero:z,kev:k}=r;
   if (!match([id,z?.vendor,z?.product,k?.vendor,k?.product,k?.title].join(' '),[id])) continue;
   const version = [z?.row?'P0':z?.authority,z?.patched,k?.added,k?.due,k?.action,r.cvss].join('|')+(k?.ransomware?'|ransomware':'');
   results.push({key:id,version,title:`${id} · ${(z||k).vendor} ${(z||k).product}`,id,
     source:z?(z.row?'Project Zero':z.authority)+(k?' + KEV':''):'CISA KEV'});
 }
 for (const a of notices) {
   if (!match([a.vendor,a.title,...a.ids].join(' '),a.ids)) continue;
   results.push({key:a.vendor+'|'+a.link,version:a.date+'|'+a.title+'|'+a.ids.join(','),
     title:a.title,source:a.vendor,link:a.link});
 }
 return results;
}
function checkAlerts(baseline=false) {
 const updates=matchedUpdates(alerts.rules);
 const next={}, incoming=[];
 for (const {key,version,...a} of updates) {
   next[key]=version;
   if (!baseline && alerts.seen[key]!==version) {
     incoming.push({...a,change:alerts.seen[key]?'Updated':'New',time:new Date().toISOString(),unread:true});
   }
 }
 alerts.seen=next;
 alerts.messages=[...incoming,...alerts.messages].slice(0,100);
 saveLocal('alerts',alerts);
 updateBell();
 if (incoming.length) {
   const text=`${fmt(incoming.length)} new or updated matches`;
   notify(text);
   if (alerts.rules.desktop && window.Notification?.permission==='granted') {
     try { new Notification('ZeroWatch',{body:text,tag:'zerowatch'}); }
     catch { /* Browser may require a service worker. The inbox still works. */ }
   }
 }
}
function alertCenter(follow='') {
 const drawer=$('#drawer'), rules=alerts.rules;
 drawer.innerHTML=`
   <div class="detailBar"><h2 id="detailTitle">Product alerts</h2>
   <button class="square" id="close" aria-label="Close alerts">${icon('close')}</button></div>
   <p class="detailText">Match vendor names, product names or CVE IDs in tracker records and bulletin headlines. Enter one phrase per line.</p>
   <label class="detailLabel rulesLabel">Products and keywords
     <textarea id="rules" rows="4" maxlength="1800" placeholder="Chrome&#10;Microsoft Office&#10;Cisco"></textarea></label>
   <label class="tick"><input type="checkbox" id="watchAlerts" ${rules.watch?'checked':''}> Include my watchlist</label>
   <label class="tick"><input type="checkbox" id="desktopAlerts" ${rules.desktop?'checked':''} ${!onlineMode||!window.Notification?'disabled':''}> Desktop notifications ${onlineMode?'':'(web version only)'}</label>
   <div class="rulePreview" id="rulePreview" role="status"></div>
   <div class="detailBar"><button class="button primary" id="saveRules">Save alerts</button><span class="smallNote" id="savedRules" role="status"></span></div>
   <p class="smallNote">Saving starts with future changes. Alerts run when this dashboard loads or refreshes. Your last 100 alerts stay in this browser.</p>
   <section class="detailGroup">
     <h3>Telegram watchlist</h3>
     <p class="detailText">Only the bot owner can configure the Telegram chat. Copy these terms and saved CVEs to the ZEROWATCH_WATCHLIST secret. Browser settings stay local.</p>
     <div class="refs"><button id="copyTerms" class="button">Copy watchlist</button><a class="button" href="https://github.com/vigneshkumarkasani/ZeroWatch/blob/main/zerowatch/README.md" target="_blank" rel="noreferrer">Bot setup</a></div>
   </section>
   <section class="detailGroup"><div class="detailBar"><h3>Inbox</h3><button class="textButton" id="readAlerts">Mark all read</button></div>
     <div id="inbox"></div>
   </section>`;
 const field=$('#rules');
 field.value=[...new Set([...rules.terms,...(follow?[follow]:[])])].join('\n');
 $('#copyTerms').onclick=async()=>{
   const values=[...new Set([...field.value.split('\n'),...($('#watchAlerts').checked?[...watch]:[])].map(v=>v.trim()).filter(Boolean))];
   try {
     if (!values.length) throw Error();
     await navigator.clipboard.writeText(values.join('\n'));
     $('#copyTerms').textContent='Copied '+values.length;
   } catch { $('#copyTerms').textContent=values.length?'Copy unavailable':'Add a term first'; }
 };
 const current = () => ({terms:[...new Set(field.value.split('\n').map(t=>t.trim()).filter(Boolean))],
   watch:$('#watchAlerts').checked,desktop:$('#desktopAlerts').checked});
 function preview() {
   const updated=matchedUpdates(current());
   const cves=updated.filter(x=>x.id).length;
   $('#rulePreview').textContent = `Currently matches ${fmt(cves)} CVEs and ${fmt(updated.length-cves)} notices`;
   $('#savedRules').textContent='';
 }
 function inbox() {
   $('#readAlerts').disabled=!alerts.messages.some(m=>m.unread);
   $('#inbox').innerHTML=alerts.messages.map((item,i)=>
     `<button class="message" data-message="${i}"><span>${item.unread?'● ':''}${escapeText(item.change)} · ${escapeText(item.source)} · ${timeText(item.time)}</span>${escapeText(item.title)}</button>`
   ).join('') || '<p class="smallNote">No new matches yet.</p>';
 }
 $('#inbox').onclick=e=>{
   const btn=e.target.closest('[data-message]');
   if (!btn) return;
   const item=alerts.messages[Number(btn.dataset.message)];
   item.unread=false;
   saveLocal('alerts',alerts);updateBell();inbox();
   if (item.id) {
     drawer.close();
     if (records.some(r=>r.id===item.id)) openDetail(item.id);
     else notify('Record no longer present in this snapshot.');
   } else if (/^https:\/\//.test(item.link)) window.open(item.link,'_blank','noopener,noreferrer');
 };
 $('#readAlerts').onclick=()=>{
   alerts.messages.forEach(a=>a.unread=false);
   saveLocal('alerts',alerts);updateBell();inbox();
 };
 $('#saveRules').onclick=async ()=>{
   const rules=current();
   let denied=false;
   if (rules.desktop && window.Notification?.permission!=='granted') {
     try { denied=(await Notification.requestPermission())!=='granted'; }
     catch { denied=true; }
     if (denied) rules.desktop=false;
   }
   alerts.rules=rules;
   checkAlerts(true);
   if ($('#savedRules')) {
     $('#desktopAlerts').checked=rules.desktop;
     $('#savedRules').textContent=denied?'Saved in-app only. Browser permission unavailable.':'Saved in this browser';
   }
 };
 field.oninput=$('#watchAlerts').onchange=$('#desktopAlerts').onchange=preview;
 $('#close').onclick=()=>drawer.close();
 preview();inbox();drawer.showModal();drawer.scrollTop=0;
}
$('#alertButton').onclick=()=>alertCenter();
