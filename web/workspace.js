// These panels share the same public snapshot as the tracker, including offline.
const priorityNames = ['Review','High','Urgent'];
const noFix = r=>r.zero && !r.zero.patched && !r.zero.fixed;
const dayMs=86400000;
const dayKey=ms=>new Date(ms).toISOString().slice(0,10);
const lastVisit=readLocal('visit',null);
const lookup=new Map();
let changesList=[], pulseKind='', changeKind='', listLimit=35, reportMonth='';
let calendarMonth=dayKey(Date.now()).slice(0,7), calendarDay='', calendarType='';
const monthlyName=m=>english(new Date(m+'-01T00:00:00Z'),{month:'long',year:'numeric',timeZone:'UTC'});
const countCard=(caption,n,detail='')=>`<div><span>${escapeText(caption)}</span><strong>${escapeText(n)}</strong><small>${escapeText(detail)}</small></div>`;
const emptyNote=text=>`<p class="emptyNote">${escapeText(text)}</p>`;

function prioritize(r) {
 const signals = [];
 let weight = 0;
 if (r.kev) {signals.push('CISA KEV');weight+=2;}
 if (r.zero) {signals.push('Zero-day evidence');weight++;}
 if (r.kev?.ransomware) {signals.push('Known ransomware use');weight+=3;}
 if (r.cvss>=7) {signals.push('CVSS '+r.cvss.toFixed(1));weight+=r.cvss>=9?2:1;}
 if (noFix(r)) {signals.push('No recorded fix');weight+=2;}
 r.priority=weight>=5?2:weight>=3?1:0;
 r.reason=signals.join(' · ');
}
function reviewPanel(r) {
 const vendor=(r.zero||r.kev).vendor;
 return `<section class="detailGroup"><h3>Remediation priority · <span class="level${r.priority}">${priorityNames[r.priority]}</span></h3>
   <p class="detailText">${escapeText(r.reason)}</p>
   <details class="smallNote"><summary>How priority works</summary>
   Review priority uses KEV (+2), zero-day evidence (+1), known ransomware use (+3), CVSS 7–8.9 (+1) or 9+ (+2), and missing zero-day fix evidence (+2). High starts at 3 and urgent at 5. Verify applicability and local remediation separately.</details>
   <div class="refs">${external('https://vigneshkumarkasani.github.io/threat-intel-monitor/#cve/'+r.id,'Threat Intel Monitor')}
   ${r.zero?`<button class="button" data-profile="${escapeText(vendor)}">Vendor profile</button>`:''}</div>
   <p class="smallNote">The monitor opens the CVE when it has recent coverage.</p></section>`;
}
// Stable fingerprints keep the last visit compact and independent of sort order.
function fingerprint(fields) {
 const text=JSON.stringify(fields);
 let h=2166136261;
 for (let i=0;i<text.length;i++) h=Math.imul(h^text.charCodeAt(i),16777619);
 return (h>>>0).toString(36);
}
function indexUpdates() {
 lookup.clear();
 const at=feeds.generated||feeds.zero.checked;
 const current={at,cv:{},bulletins:{}}, old=lastVisit?.at<=at?lastVisit:null;
 changesList=[];
 for (const r of records) {
   lookup.set(r.id,r);prioritize(r);
   const {id,zero:z,kev:k}=r, nvd=feeds.nvd?.rows?.[id];
   const stamps=[z&&fingerprint({...z,row:null}),k&&fingerprint(k),
     fingerprint([nvd?.published,nvd?.score,nvd?.advisories,feeds.events?.[id]]),r.epss??null];
   current.cv[id]=stamps;
   if (!old) continue;
   const prev=old.cv[id], labels=['Zero-day','KEV','Evidence / CVSS','EPSS'];
   const diff=prev?labels.filter((_,i)=>stamps[i]!==prev[i] && !(i===0&&!stamps[i]&&!prev[i]) && !(i===1&&!stamps[i]&&!prev[i])):['New CVE'];
   if (diff.length) changesList.push({id,kind:!prev?'new':diff.length===1&&diff[0]==='EPSS'?'epss':'updated',label:diff.join(' · ')});
 }
 for (const a of notices) {
   const key=fingerprint([a.vendor,a.link]), value=fingerprint([a.title,a.date,a.ids,a.fixed]);
   const prev=old?.bulletins[key];
   if (old&&prev!==value) changesList.push({...a,kind:'notice',label:prev?'Advisory revised':'New advisory'});
   current.bulletins[key]=value;
 }
 // Do not roll the baseline back if an older offline file is opened.
 const latest=readLocal('visit',null)?.at;
 if (at && (!latest || latest<=at)) saveLocal('visit',current);
}
function recentEvents() {
 return (feeds.pulse?.events||[]).filter(e=>Date.now()-e.at*1000<dayMs && e.at*1000<=Date.now()+300000).reverse();
}
function shortcuts() {
 const entries=[
   ['pulse','24h pulse',recentEvents().length],['changes','What’s changed',changesList.length],
   ['unpatched','Unpatched',records.filter(noFix).length],['calendar','Calendar'],['vendors','Vendors'],
   ['reports','Reports'],['status','Status']
 ];
 $('#shortcuts').innerHTML=entries.map(([id,label,count])=>
   `<a href="#${id}" ${state.view===id?'aria-current="page"':''}>${id==='pulse'?icon('activity'):''}${label}${count==null?'':`<b>${fmt(count)}</b>`}</a>`).join('');
}
function caseItem(id,label,meta='') {
 const r=lookup.get(id), v=r?.zero||r?.kev;
 if (!v) return '';
 return `<button class="item" data-record="${id}"><span><b>${id}</b><small>${escapeText(v.vendor)} · ${escapeText(v.product)}</small></span>
  <span>${escapeText(label)}<small>${escapeText(meta)}</small></span>${icon('right')}</button>`;
}
function eventList(pulse) {
 const entries=pulse?recentEvents():changesList;
 const labels=pulse?{zero:'New zero-days',patch:'Patches recorded',advisory:'New advisories'}:
   {new:'New CVEs',updated:'Revised CVEs',notice:'Advisories',epss:'EPSS only'};
 const category=pulse?pulseKind:changeKind;
 const items=entries.filter(x=>!category||x.kind===category);
 const button=(key,title,n)=>`<button data-kind="${key}" aria-pressed="${key===category}"><span>${title}</span><strong>${fmt(n)}</strong></button>`;
 const since=feeds.pulse?.since;
 const description=pulse?
   (since?`First observed in the past 24 hours · Tracking since ${timeText(since*1000)}. A new listing can also include a fix.`:'Waiting for the first refresh to start tracking additions.'):
   lastVisit?.at?`Compared with the snapshot from ${timeText(lastVisit.at)} on this browser. Daily score-only changes are grouped separately.`:
    'This visit sets your starting point. Return after a refresh to see new and revised records.';
 const rows=items.slice(0,listLimit).map(e=>{
   const stamp=e.at?timeText(e.at*1000):'';
   if (e.id) return caseItem(e.id,e.label|| (e.kind==='patch'?'Patch recorded':'New zero-day'),stamp);
   return `<a class="item" href="${escapeText(e.link)}" target="_blank" rel="noreferrer"><span><b>${escapeText(e.vendor)}</b><small>${escapeText(e.title)}</small></span>
     <span>${e.label||'New advisory'}<small>${stamp||dateText(e.date)}</small></span>${icon('arrow')}</a>`;
 }).join('');
 return `<p class="subline">${description}</p><div class="panel stats clickable">${button('','All changes',entries.length)}
   ${Object.entries(labels).map(([k,name])=>button(k,name,entries.filter(x=>x.kind===k).length)).join('')}</div>
   <div class="panel itemList">${rows||emptyNote('No matching changes in this period.')}</div>
   ${items.length>listLimit?'<button class="button more" data-more-events>Show more</button>':''}`;
}
function trend(r,windowDays) {
 const end=feeds.epss?.date, s=feeds.scores;
 const index=s?.ids.indexOf(r.id)??-1;
 const data=[];
 if (end) for(let i=0;i<windowDays;i++) {
   const date=dayKey(Date.parse(end)-(windowDays-i-1)*dayMs);
   const value=date===end?r.epss:s?.days?.[date]?.[index];
   if (Number.isFinite(value)) data.push({i,date,value});
 }
 const head=`<div class="panelHeading"><h3>EPSS trend</h3><div class="trendRange">${[7,30,90].map(n=>
    `<button data-days="${n}" aria-pressed="${n===windowDays}">${n}D</button>`).join('')}</div></div>`;
 if (!data.length) return head+'<p class="smallNote">No scores available for this period.</p>';
 const values=data.map(d=>d.value), high=Math.max(...values), low=Math.min(...values);
 const x=d=>8+324*d.i/(windowDays-1), y=d=>high===low?46:82-(d.value-low)/(high-low)*72;
 const start=data[0],last=data.at(-1), change=(last.value-start.value)*100;
 const path=data.map((d,i)=>`${data[i-1]?.i===d.i-1?'L':'M'}${x(d)} ${y(d)}`).join(' ');
 const label=`${percent(start.value)} to ${percent(last.value)}, ${data.length} daily scores`;
 return head+`<p class="smallNote">${data.length} of ${windowDays} days · ${data.length>1?`${change>0?'+':''}${change.toFixed(3)} percentage points between observations`:'Waiting for another score'}</p>
 <svg class="spark" viewBox="0 0 340 92" role="img" aria-label="${escapeText(label)}">
 <path d="M8 10h324M8 46h324M8 82h324" stroke="var(--border)" stroke-dasharray="4 3"/>
 <path d="${path}" stroke="var(--accent)" stroke-width="2" fill="none"/>
 ${data.map(d=>`<circle cx="${x(d)}" cy="${y(d)}" r="2.3" fill="var(--accent)"><title>${d.date} · ${escapeText(percent(d.value))}</title></circle>`).join('')}</svg>
 <div class="panelHeading"><small>${start.date} · ${escapeText(percent(start.value))}</small><small>${last.date} · ${escapeText(percent(last.value))}</small></div>
 <details class="smallNote"><summary>Daily scores · gaps mean missing data</summary>${data.slice().reverse().map(d=>line(d.date,(100*d.value).toFixed(3)+'%')).join('')}</details>`;
}
function showProfile(name,pool) {
 const target=$('#vendorProfile');
 target.hidden=!name && state.view!=='vendors';
 if (target.hidden) return;
 if (!name) {
   const names=new Map();
   for (const {zero:z} of pool) names.set(z.vendor,(names.get(z.vendor)||0)+1);
   target.innerHTML=`<div class="panel profiles">${[...names].sort((a,b)=>b[1]-a[1]).map(([v,n])=>
     `<button data-profile="${escapeText(v)}">${vendorName(v)}<strong>${n}</strong></button>`).join('')}</div>`;
   return;
 }
 const fixes=pool.map(r=>r.zero.patched).filter(Boolean).sort();
 const products=new Map();
 for (const {zero:z} of pool) products.set(z.product,(products.get(z.product)||0)+1);
 target.innerHTML=`<article class="panel inset"><div class="panelHeading"><h2>${vendorName(name)}</h2>
 <button class="textButton" data-vendor-notices="${escapeText(name)}">Find advisories ${icon('right')}</button></div>
 <p class="subline">All time · ${cveCount(pool.length)} · ${pool.filter(r=>r.kev).length} in KEV · ${pool.filter(noFix).length} without a recorded fix</p>
 <p class="subline">${fixes.length?`Recorded fixes from ${dateText(fixes[0])} to ${dateText(fixes.at(-1))}`:'No dated fixes'}</p>
 <div class="chips">${[...products].sort((a,b)=>b[1]-a[1]).slice(0,8).map(([p,n])=>`<span>${escapeText(p)} · ${n}</span>`).join('')}</div></article>`;
}
function calendar() {
 const today=dayKey(Date.now()), first=Date.parse(calendarMonth+'-01'), start=new Date(first);
 const entries=[];
 const add=(r,day,type)=>{if (day&&(!calendarType||type===calendarType)) entries.push({id:r.id,day,type});};
 for (const r of records) {
   add(r,r.zero?.patched,'Release');add(r,r.kev?.due,'CISA due');
 }
 entries.sort((a,b)=>a.day.localeCompare(b.day));
 const within=entries.filter(e=>e.day.startsWith(calendarMonth));
 const upcoming=entries.filter(e=>e.day>=today&&e.type==='CISA due').slice(0,5);
 const days=new Date(Date.UTC(start.getUTCFullYear(),start.getUTCMonth()+1,0)).getUTCDate();
 const grid=Array.from({length:days},(_,i)=>{
    const day=dayKey(first+dayMs*i), hits=within.filter(e=>e.day===day);
    const patch=hits.filter(e=>e.type==='Release').length, due=hits.length-patch;
    return `<button data-day="${day}" ${i===0?'style="grid-column-start:'+(start.getUTCDay()+1)+'"':''}
     aria-pressed="${day===calendarDay}" aria-label="${day}, ${patch} releases, ${due} due" class="${day===today?'today':''}">
     ${i+1}<span>${patch?`<b>${patch}</b>`:''}${due?`<em>${due}</em>`:''}</span></button>`;
 }).join('');
 const items=calendarDay?within.filter(e=>e.day===calendarDay):within;
 const render=e=>caseItem(e.id,e.type,dateText(e.day));
 return `<div class="panelHeading calTools"><div class="refs">
    <button class="square" data-shift="-1" aria-label="Previous month">${icon('left')}</button><h2>${monthlyName(calendarMonth)}</h2>
    <button class="square" data-shift="1" aria-label="Next month">${icon('right')}</button><button class="textButton" data-shift="0">Today</button></div>
    <select id="calendarType" aria-label="Calendar event type">${[['','All events'],['Release','Patch releases'],['CISA due','CISA deadlines']].map(([v,t])=>`<option value="${v}" ${v===calendarType?'selected':''}>${t}</option>`).join('')}</select></div>
   <div class="calLayout"><div class="panel inset"><div class="calGrid">${['Sun','Mon','Tue','Wed','Thu','Fri','Sat'].map(d=>`<small>${d}</small>`).join('')}${grid}</div>
   <p class="legend"><b>Patch releases</b> · <em>CISA due dates</em> · UTC</p></div>
   <div class="panel itemList"><h2>${calendarDay?dateText(calendarDay):'This month'} · ${items.length}</h2>
   ${items.map(render).join('')||emptyNote('No events found. Select another date.')}</div></div>
   ${calendarType!=='Release'?`<div class="panel itemList"><h2>Next CISA deadlines</h2>${upcoming.map(render).join('')||emptyNote('No upcoming deadlines in this snapshot.')}</div>`:''}`;
}
const sourceLabels={zero:'Project Zero',kev:'CISA KEV',epss:'FIRST EPSS',nvd:'NIST NVD'};
const triggers={workflow_dispatch:'External or manual',schedule:'GitHub schedule',push:'Code update',backup:'Backup',local:'Local'};
function recentRuns() {
 return (feeds.health?.runs||[]).filter(run=>run.at*1000>Date.now()-30*dayMs);
}
function reliability() {
 const runs=recentRuns(), sources={zero:feeds.zero,kev:feeds.kev,nvd:feeds.nvd,epss:feeds.epss,...feeds.vendors};
 const rows=Object.entries(sources).map(([key,feed])=>{
   const i=feeds.health?.names.indexOf(key)??-1;
   const samples=runs.map(r=>r.ms[i]).filter(Number.isFinite);
   const fails=samples.filter(s=>s<0).length;
   const ms=samples.length?Math.round(samples.reduce((n,s)=>n+Math.abs(s),0)/samples.length):null;
   return {name:sourceLabels[key]||key,feed,total:samples.length,ms,fails,rate:samples.length?1-fails/samples.length:-1};
 }).sort((a,b)=>b.rate-a.rate||a.ms-b.ms||a.name.localeCompare(b.name));
 return `<section class="panel inset reliability"><div class="panelHeading"><h2>Source reliability · 30 days</h2>
   <button id="byFailures" class="textButton" aria-pressed="false">Failures first</button></div>
   <p class="subline">Ranked by successful checks, then average response time including parsing, retries and fallback. Skipped checks are excluded. Freshness uses the last successful check.</p>
   <div class="reliableRows"><div><b>Source</b><span>Uptime</span><span>Checks</span><span>Failed</span><span>Avg time</span><span>Last success</span></div>
   ${rows.map((r,i)=>`<div data-failures="${r.fails}"><b>${i+1} · ${escapeText(r.name)}</b>
     <span class="${r.rate===1?'ok':''}">${r.rate<0?'—':(r.rate*100).toFixed(2)+'%'}</span>
     <span>${fmt(r.total)}</span><span>${r.fails}</span><span>${r.ms==null?'—':fmt(r.ms)+' ms'}</span>
     <span class="${isOld(r.feed)?'level2':''}">${timeText(r.feed?.checked)}</span></div>`).join('')}</div></section>`;
}
function statusPage() {
 const runs=recentRuns(), checked=snapshotTime(feeds);
 const mins=checked?Math.max(0,Math.floor((Date.now()-checked)/60000)):null;
 const gap=(run,i)=>i?Math.round((run.at-runs[i-1].at)/60):null;
 const delayed=runs.filter((r,i)=>gap(r,i)>45).length;
 const bad=feedHealth().filter(f=>f.error).length;
 const hours=runs.filter(r=>r.at*1000>Date.now()-dayMs);
 const jobs=feeds.deployments?.rows||[];
 const dispatch=jobs.find(j=>j.source==='workflow_dispatch'&&j.result==='success');
 const dispatchAge=dispatch?Math.floor((Date.now()-dispatch.at*1000)/60000):null;
 const attempts=jobs.filter(j=>j.at*1000>Date.now()-dayMs);
 const incomplete=attempts.filter(j=>j.result!=='success').length;
 const jobHistory=jobs.length?`<details class="deployments"><summary>GitHub Actions · ${attempts.length} completed in 24h · ${incomplete} unsuccessful</summary>
   <p class="subline">Previous runs as of ${timeText(feeds.deployments.checked*1000)}. Open a run for deployment details.</p>
   <div class="runList">${jobs.map(j=>`<div><b>${timeText(j.at*1000)}</b><span>${triggers[j.source]}</span>
   <span class="${j.result==='success'?'ok':'level2'}">${j.result==='success'?'Success':'Incomplete'}</span>
   <a href="https://github.com/vigneshkumarkasani/ZeroWatch/actions/runs/${Number(j.id)}" target="_blank" rel="noreferrer">View run ${icon('arrow')}</a></div>`).join('')}</div></details>`:'';
 const label=mins===null?'Unknown':mins>45?'Overdue':feeds.zero.error||feeds.kev.error?'Cached':'Current';
 return `<p class="subline">${feeds.backup?'Backup':pagesMode?'GitHub Pages':'Snapshot'} · 30-minute refresh target · Checks recorded with each snapshot. A dispatch may come from cron-job.org or a manual run.</p>
   <div class="panel stats">${countCard('Core feeds',label,mins===null?'':mins+' min since check')}
   ${countCard('Refreshes · 24h',hours.length,'All triggers') }${countCard('Gaps over 45 min',delayed,'Between checks · 30 days')}
   ${countCard('Feed errors',bad,'Latest refresh')}</div>
   <section class="panel inset"><div class="panelHeading"><h2>Refresh history</h2>
     ${external('https://github.com/vigneshkumarkasani/ZeroWatch/actions/workflows/refresh.yml','Workflow runs')}</div>
   <p class="subline">Core checks · Project Zero ${timeText(feeds.zero.checked)} · CISA ${timeText(feeds.kev.checked)}. Runs that fail before publishing may only appear on GitHub.</p>
   ${dispatch?`<p class="subline ${dispatchAge>45?'level2':''}">Previous successful dispatch started ${dispatchAge} min ago${dispatchAge>45?' · Check the external schedule.':'.'}</p>`:''}
   ${jobHistory}
   <div class="runList">${runs.map((r,i)=>{
      const n=r.ms.filter(x=>x<0).length, delta=gap(r,i);
      return `<div><b>${timeText(r.at*1000)}</b><span>${triggers[r.source]||'Refresh'}</span><span class="${delta>45?'level2':''}">${delta==null?'First check':delta+' min gap'}</span><span class="${n?'level2':'ok'}">${n?n+' failed':'No failed checks'}</span></div>`;
   }).reverse().join('')||emptyNote('Refresh history starts with the next data check.')}</div></section>
   ${reliability()}<a class="button" href="#sources">All sources and coverage ${icon('right')}</a>`;
}
function renderWorkspace(reset=false) {
 shortcuts();
 if (reset) {
   pulseKind=changeKind='';listLimit=35;
   if (state.view==='vendors') {
     $('#analysisYear').value='';$('#analysisVendor').value='';
   }
 }
 const hub=$('#hub');
 const panels={pulse:()=>eventList(true),changes:()=>eventList(false),calendar,status:statusPage,reports:monthlyView};
 hub.hidden=!Object.hasOwn(panels,state.view);
 hub.innerHTML=hub.hidden?'':panels[state.view]();
 if (state.view==='unpatched') {
   const rows=records.filter(noFix);
   $('#unknownInfo').innerHTML=`<p class="subline">Zero-days without a recorded patch date or fixed version. A missing record does not establish that no patch exists. Check the vendor guidance before acting.</p>
    <div class="panel stats">${countCard('Needs verification',rows.length)}${countCard('In KEV',rows.filter(r=>r.kev).length)}
    ${countCard('Urgent',rows.filter(r=>r.priority===2).length)}${countCard('Known ransomware use',rows.filter(r=>r.kev?.ransomware).length)}</div>`;
 }
}
function selectProfile(name) {
 $('#drawer').close();
 if (state.view!=='vendors') history.pushState(null,'','#vendors');
 showView();
 $('#analysisVendor').value=name;
 showAnalytics();
}
document.addEventListener('click',e=>{
 const btn=e.target.closest('button');
 if (!btn) return;
 const d=btn.dataset;
 if (d.profile) return selectProfile(d.profile);
 if (d.vendorNotices) {
   $('#publisher').value='';$('#noticeQuery').value=d.vendorNotices;location.hash='advisories';return;
 }
 if (d.days) {
   const r=lookup.get($('#detailTitle').textContent);
   if (r) {$('#trend').innerHTML=trend(r,Number(d.days));$('#trend [aria-pressed="true"]').focus({preventScroll:true});}
   return;
 }
 if (d.record) return openDetail(d.record);
 if (btn.id==='byFailures') {
   const active=btn.getAttribute('aria-pressed')!=='true';
   btn.setAttribute('aria-pressed',active);
   btn.textContent=active?'Show ranking':'Failures first';
   const rows=$$('.reliableRows [data-failures]');
   if (active) rows.sort((a,b)=>Number(b.dataset.failures)-Number(a.dataset.failures));
   rows.forEach((row,i)=>row.style.order=active?i+1:'');
   $('.reliableRows').scrollTop=0;
   return;
 }
 if ('kind' in d) {
   if (state.view==='pulse') pulseKind=d.kind; else changeKind=d.kind;
   listLimit=35;
 } else if ('moreEvents' in d) listLimit+=50;
 else if (d.shift) {
   const ref=new Date(calendarMonth+'-01T00:00:00Z');
   ref.setUTCMonth(ref.getUTCMonth()+Number(d.shift));
   calendarMonth=dayKey(d.shift==='0'?Date.now():ref).slice(0,7);
   calendarDay='';
 } else if (d.day) calendarDay=calendarDay===d.day?'':d.day;
 else return;
 renderWorkspace();
});
$('#hub').onchange=e=>{
 if (e.target.id==='calendarType') {calendarType=e.target.value;renderWorkspace();}
 if (e.target.id==='reportMonth') {reportMonth=e.target.value;renderWorkspace();}
};
$('#backupWatch').onclick=()=>downloadFile('ZeroWatch-watchlist.json','application/json',
 JSON.stringify({schema:'zerowatch-watchlist-v1',ids:[...watch].sort(compareIds)},null,2));
$('#restoreWatch').onclick=()=>$('#watchFile').click();
$('#watchFile').onchange=async e=>{
 const file=e.target.files[0];e.target.value='';
 if (!file) return;
 try {
   if (file.size>2_000_000) throw Error();
   const saved=JSON.parse(await file.text());
   if (saved.schema!=='zerowatch-watchlist-v1'||!Array.isArray(saved.ids)||
      !saved.ids.every(id=>typeof id==='string'&&/^CVE-\d{4}-\d{4,}$/.test(id))) throw Error();
   if (state.view!=='watchlist') return;
   $('#editWatch').click();
   const field=$('#ids');
   field.value=[...new Set([...watch,...saved.ids])].join('\n');field.oninput();
   $('#preview').textContent+=' · Merged with existing IDs. Save to confirm.';
 } catch {notify('Invalid watchlist backup. Your list is unchanged.');}
};
setInterval(()=>{
 shortcuts();
 if (['pulse','status'].includes(state.view)) renderWorkspace();
},60000);
