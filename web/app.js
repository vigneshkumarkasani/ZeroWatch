'use strict';
const $ = selector => document.querySelector(selector);
const $$ = selector => [...document.querySelectorAll(selector)];
const escapeText = value => String(value ?? '').replace(/[&<>"']/g, c => (
 { '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;' }[c]
));
const fmt = n => n.toLocaleString('en-US');
const english = (date, options) => new Intl.DateTimeFormat('en-US', options).format(date);
const dateText = iso => iso ? english(new Date(iso + 'T00:00:00Z'),
 { month:'short', day:'numeric', year:'numeric', timeZone:'UTC' }) : 'Unknown';
const timeText = iso => iso ? english(new Date(iso),
 {month:'short',day:'numeric',hour:'numeric',minute:'2-digit'}) : 'Never';
const symbols = {
 bars:'M4 4v16h17M9 16v-5M14 16V5M19 16V8',
 bell:'M18 9a6 6 0 0 0-12 0c0 5-2 5-2 8h16c0-3-2-3-2-8M10 20a2 2 0 0 0 4 0',
 bulletin:'M5 3h16v15a3 3 0 0 1-3 3H5a3 3 0 0 1-3-3V8h3zM5 6v12M9 8h8M9 12h5M9 16h8',
 activity:'M2 12h5l3-9 4 18 3-9h5',
 bookmark:'M6 3h12a1 1 0 0 1 1 1v17l-7-4-7 4V4a1 1 0 0 1 1-1Z',
 database:'M3 6v12c0 4 18 4 18 0V6M3 6c0-4 18-4 18 0S3 10 3 6ZM3 12c0 4 18 4 18 0',
 refresh:'M20 4v6h-6M4 20v-6h6M20 10a8 8 0 0 0-15-2m-1 6a8 8 0 0 0 15 2',
 export:'M12 15V3 M6 9L12 3L18 9 M3 14V19Q3 21 5 21H19Q21 21 21 19V14',
 sun:'M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0M12 1v2m0 18v2M1 12h2m18 0h2M4 4l1.6 1.6M18.4 18.4 20 20M4 20l1.6-1.6M18.4 5.6 20 4',
 moon:'M21 13A9 9 0 0 1 11 3a9 9 0 1 0 10 10Z',
 filter:'M3 7h3m4 0h11M3 17h10m4 0h4M10 7a2 2 0 1 1-4 0 2 2 0 1 1 4 0m7 10a2 2 0 1 1-4 0 2 2 0 1 1 4 0',
 search:'M17.5 10.5a7 7 0 1 1-14 0 7 7 0 1 1 14 0ZM16 16l5 5',
 arrow:'M5 19 19 5M6 5h13v13', right:'m9 5 7 7-7 7', left:'m15 5-7 7 7 7',
 down:'M12 4V20 M5 13L12 20L19 13', up:'M12 20V4 M5 11L12 4L19 11',
 close:'m6 6 12 12M6 18 18 6', copy:'M9 9h12v12H9zM5 15H3V3h12v2',
 check:'m5 12 4 4 10-10'
};
function icon(key) {
 return `<svg class="icon i-${key}" aria-hidden="true" viewBox="0 0 24 24"><path d="${symbols[key]}"/></svg>`;
}
$$('[data-icon]').forEach(node => node.outerHTML = icon(node.dataset.icon));
const marks = {
 Microsoft:`<path fill="#f25022" d="M1 1h10.3v10.3H1z"/><path fill="#7fba00" d="M12.7 1H23v10.3H12.7z"/><path fill="#00a4ef" d="M1 12.7h10.3V23H1z"/><path fill="#ffb900" d="M12.7 12.7H23V23H12.7z"/>`,
 Google:`<g stroke-width="4.6" fill="none"><path stroke="#ea4335" d="M4 8a9 9 0 0 1 14.3-2.5"/><path stroke="#fbbc04" d="M4 16a9 9 0 0 1 0-8"/><path stroke="#34a853" d="M4 16a9 9 0 0 0 14 2.8"/><path stroke="#4285f4" d="M17.5 19.2A8.7 8.7 0 0 0 20.8 12H12"/></g>`,
 Apple:`<path fill="currentColor" d="M16.9.6c.2 2.6-1.9 5.5-4.7 5.3-.3-2.5 2-5 4.7-5.3ZM20.8 8.6c-3.6 2.1-3.4 7.2.6 8.7-.9 2.4-3 6.1-5.2 6.1-1.5 0-2.1-1-4-1-1.7 0-2.5 1-4 1-2.8 0-6.1-6.3-6.1-10.4 0-4.3 2.8-6.9 6-6.9 1.8 0 3 1.1 4.2 1.1 1.1 0 2.5-1.2 4.3-1.2 1.9 0 3.4.8 4.2 2.6Z"/>`,
 Adobe:`<path fill="#ff3b36" d="M1 2h8L1 22zm22 0h-8l8 20zM12 9l5 13h-4l-1.3-3.7H8z"/>`,
 Samsung:`<rect width="24" height="24" rx="6" fill="#385ee6"/><path stroke="white" stroke-width="3.2" fill="none" d="M16 9c0-5.9-10-4.6-7.4.4 1 2.1 7.4 2.4 7.4 6 0 4.7-8.3 4.5-8.3-.4"/>`,
 Cisco:`<path stroke="#21b6e6" stroke-linecap="round" stroke-width="2" d="M2 11v2m3-5v8m3-12v16m3-12v8m3-5v2m3-5v8m3-12v16m3-12v8"/>`
};
function vendorName(name) {
 const mark = Object.hasOwn(marks, name) ? `<svg viewBox="0 0 24 24" aria-hidden="true">${marks[name]}</svg>` :
   `<span class="monogram" aria-hidden="true">${escapeText(name[0])}</span>`;
 return `<span class="vendorName">${mark}<span class="clip">${escapeText(name)}</span></span>`;
}
function readLocal(key, fallback) {
 try { return JSON.parse(localStorage.getItem('zw.' + key)) ?? fallback; }
 catch { return fallback; }
}
let toastTimer;
function notify(message) {
 clearTimeout(toastTimer);
 $('#toast').textContent = message;
 $('#toast').hidden = false;
 toastTimer = setTimeout(() => $('#toast').hidden = true, 3500);
}
function saveLocal(key, data) {
 try { localStorage.setItem('zw.' + key, JSON.stringify(data)); }
 catch { notify('Browser storage unavailable. Changes will last for this tab only.'); }
}
function setTheme(light) {
 document.documentElement.classList.toggle('light', light);
 $('#theme').title = light ? 'Switch to dark mode' : 'Switch to light mode';
 $('#theme').innerHTML = icon(light ? 'moon' : 'sun');
}
setTheme(readLocal('light',false));
$('#theme').onclick = () => {
 const light = !document.documentElement.classList.contains('light');
 setTheme(light);
 saveLocal('light',light);
};

const statuses = {open:'Unreviewed',reviewing:'In review',fixed:'Remediated',na:'Not affected'};
const tabs = {zero:'Zero-days',kev:'CISA KEV',all:'All CVEs'};
const views = {analytics:'Analytics',tracker:'Zero-day tracker',advisories:'Vendor advisories',watchlist:'Watchlist',sources:'Data sources',
 pulse:'Threat pulse',changes:'What’s changed',unpatched:'Unpatched review',calendar:'Patch calendar',
 status:'Service status',reports:'Monthly reports',vendors:'Vendor profiles'};
const reviews = readLocal('reviews', {});
const watch = new Set(readLocal('watch', []));
const localMode = location.protocol === 'http:' && location.hostname === '127.0.0.1';
const pagesMode = location.protocol === 'https:' && location.hostname.endsWith('.github.io');
const onlineMode = localMode || pagesMode;
const sheet = 'https://docs.google.com/spreadsheets/d/1lkNJ0uQwbeC1ZTRrxdtuPLCIl7mlUreoKfSIgajnSyY/edit#gid=1190662839';
const catalog = 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog';
const pageSize = 15;
const compareIds = new Intl.Collator('en', {numeric:true}).compare;
const cveCount = n => `${fmt(n)} CVE${n===1?'':'s'}`;
const state = {view:'tracker',tab:'zero',months:12,page:1,by:'date',desc:true};
const reviewOf = id => Object.hasOwn(statuses,reviews[id]) ? reviews[id] : 'open';
let feeds = JSON.parse($('#dataset').textContent);
let records, scoped, selected, matches, chartBuckets;
function joinFeeds() {
 indexNotices();
 const p = feeds.zero.rows, k = feeds.kev.rows;
 const ids = new Set([...Object.keys(p),...Object.keys(k)]);
 records = [...ids].map(id => {
   const zero = p[id], kev = k[id];
   const search = [id, zero?.product, zero?.vendor, zero?.type, kev?.product, kev?.vendor,
     kev?.title, ...(kev?.cwe || [])].join(' ').toLowerCase();
   return {id,zero,kev,search,cvss:feeds.nvd?.rows?.[id]?.score,epss:feeds.epss?.rows?.[id]?.[0]};
 });
 indexUpdates();
 checkAlerts();
}
function project(record) {
 const {zero,kev} = record;
 // Never substitute a KEV listing date for a patch date.
 const active = state.tab === 'kev' ? kev : zero || kev;
 const date = state.tab === 'zero' ? zero.patched :
   state.tab === 'kev' ? kev.added : [zero?.patched,kev?.added].filter(Boolean).sort()[0] || '';
 const kind = zero?.type && zero.type !== '???' ? zero.type.replace('Memory corruption','Memory Corruption') : 'Unspecified';
 return {...record, vendor:active.vendor || 'Unknown', product:active.product || 'Unknown', date, kind};
}
function dateLabel() {
 return {zero:'Patched',kev:'KEV added',all:'First date'}[state.tab];
}
const belongs = (r,tab) => tab === 'all' || !!r[tab];
function renderScope() {
 const saved = records.filter(r => watch.has(r.id));
 $('#savedCount').textContent = fmt(watch.size);
 $('#savedCount').hidden = !watch.size;
 const pending = watch.size-saved.length;
 $('#watchTools').hidden = state.view!=='watchlist';
 $('#watchHint').textContent = pending ?
   `${fmt(pending)} saved ID${pending===1?' is':'s are'} waiting for a match in either feed.` :
   'Paste CVE IDs from your own review list to check both feeds.';
 const pendingPatches = state.view==='unpatched';
 scoped = state.view === 'watchlist' ? saved : pendingPatches ? records.filter(noFix) : records;
 $('#tabs').hidden = pendingPatches;
 $('#unknownInfo').hidden = !pendingPatches;
 $('#tabs').innerHTML = Object.entries(tabs).map(([key,label]) =>
   `<button data-tab="${key}" aria-pressed="${state.tab===key}">${label}<span class="count">${fmt(scoped.filter(r=>belongs(r,key)).length)}</span></button>`).join('');
 selected = scoped.filter(r => belongs(r,state.tab)).map(project);
 $('#overview').hidden = pendingPatches || !selected.length;
 const counts = new Map();
 selected.forEach(({vendor}) => counts.set(vendor,(counts.get(vendor)||0)+1));
 const top = [...counts].sort((a,b)=>b[1]-a[1] || a[0].localeCompare(b[0])).slice(0,5);
 $('#vendors').innerHTML = top.map(([vendor,n]) =>
   `<button class="rank" data-vendor="${escapeText(vendor)}" title="Filter by ${escapeText(vendor)}">${vendorName(vendor)}
   <span class="track"><span class="bar" style="width:${100*n/top[0][1]}%"></span></span><strong>${fmt(n)}</strong></button>`).join('');
 prepareChart();
 refreshFilters([...counts.keys()].sort((a,b)=>a.localeCompare(b)));
 renderTable();
}
function options(node, values, initial) {
 const previous = node.value;
 node.replaceChildren(new Option(initial,''));
 values.forEach(([key,label]) => node.add(new Option(label,key)));
 if (values.some(([key])=>key===previous)) node.value = previous;
}
function refreshFilters(vendors) {
 const years = [...new Set(selected.map(r => r.date.slice(0,4) || 'Unknown'))].sort().reverse();
 options($('#vendor'),vendors.map(v=>[v,v]),'All vendors');
 options($('#review'),Object.entries(statuses),'All statuses');
 options($('#year'),years.map(y=>[y,y]),'All years');
 $('#yearLabel span').textContent = {zero:'Patch year',kev:'KEV year',all:'First date year'}[state.tab];
 options($('#evidence'),[['both','In both sources'],['single','In one source'],['ransomware','Known ransomware use']],'All evidence');
 options($('#priority'),priorityNames.map((n,i)=>[String(i),n]).reverse(),'All priorities');
}
function filterRecords() {
 const words = $('#query').value.toLowerCase().trim().split(/\s+/);
 const [vendor,review,year,evidence,priority] = $$('#filterPanel select').map(s=>s.value);
 const count = [vendor,review,year,evidence,priority].filter(Boolean).length;
 $('#filterCount').hidden = !count;
 $('#filterCount').textContent = count;
 $('#filters').classList.toggle('active',!!count);
 matches = selected.filter(r => {
   if (vendor && vendor!==r.vendor || review && review!==reviewOf(r.id)) return false;
   if (year && year !== (r.date.slice(0,4) || 'Unknown')) return false;
   if (evidence==='both' && !(r.zero && r.kev) || evidence==='single' && r.zero && r.kev) return false;
   if (evidence==='ransomware' && !r.kev?.ransomware) return false;
   if (priority && priority!==String(r.priority)) return false;
   return words.every(w=>r.search.includes(w));
 });
 const field = row => state.by==='review' ? statuses[reviewOf(row.id)] : row[state.by];
 matches.sort((a,b)=>{
   const x = field(a), y = field(b);
   if (state.by==='id') return (state.desc?-1:1)*compareIds(x,y);
   if (['epss','cvss','priority'].includes(state.by)) {
     if (x==null || y==null) return Number(x==null)-Number(y==null);
     return (state.desc?-1:1)*(x-y) || b.date.localeCompare(a.date) || compareIds(a.id,b.id);
   }
   if (!x || !y) return Number(!x)-Number(!y);
   return (state.desc?-1:1)*x.localeCompare(y) || a.id.localeCompare(b.id);
 });
}

function prepareChart() {
 $$('.period button').forEach(b=>b.setAttribute('aria-pressed',Number(b.dataset.period)===state.months));
 $('#chartTitle').textContent = {zero:'Zero-day activity',kev:'KEV activity',all:'CVE activity'}[state.tab];
 const ref = state.tab==='all' ? [feeds.zero.checked,feeds.kev.checked].filter(Boolean).sort().at(-1) : feeds[state.tab].checked;
 if (!ref) return;
 const end = new Date(ref);
 const year=end.getUTCFullYear(), month=end.getUTCMonth();
 const earliest = Math.min(year,...selected.filter(r=>r.date).map(r=>Number(r.date.slice(0,4))));
 const n = state.months || year-earliest+1;
 const counts = new Map();
 for (const {date} of selected) {
   const key = date.slice(0,state.months?7:4);
   counts.set(key,(counts.get(key)||0)+1);
 }
 chartBuckets = Array.from({length:n}, (_,i)=>{
   const d = state.months ? new Date(Date.UTC(year,month-n+1+i,1)) : new Date(Date.UTC(earliest+i,0,1));
   const key = d.toISOString().slice(0,state.months?7:4);
   const label = english(d,{month:'short',timeZone:'UTC'});
   return {label:state.months ? label : key, full:state.months ? `${label} ${key.slice(0,4)}` : key, value:counts.get(key)||0};
 });
 const total = chartBuckets.reduce((n,b)=>n+b.value,0);
 const label = {zero:'patches recorded',kev:'KEV additions',all:'CVEs by earliest source date'}[state.tab];
 const when = state.months ? `in the last ${state.months} months` : 'across all years';
 const undated = state.months ? 0 : selected.filter(r=>!r.date).length;
 $('#summary').innerHTML = `<b>${fmt(total)}</b> ${label} ${when}` +
   (undated ? ` · ${fmt(undated)} without a ${state.tab==='zero'?'patch ':''}date` : '');
 drawChart();
}
function drawChart() {
 const chart = $('#chart'), data = chartBuckets;
 const w = chart.clientWidth, h = chart.clientHeight;
 if (!data?.length || !w || $('#overview').hidden) return;
 const n=data.length, max = Math.max(...data.map(d=>d.value));
 const step = Math.max(1,Math.ceil(max/4)), ceiling = 4*step;
 const start = ceiling>=100 ? 36 : 27, end = w-15, floor = h-25;
 const x = i => n===1 ? (start+end)/2 : start + (end-start)*i/(n-1);
 const y = value => floor - value*(floor-9)/ceiling;
 const skip = Math.max(1,Math.ceil((n-1)*38/(end-start)));
 let path = `M${x(0)} ${y(data[0].value)}`;
 for (let i=1;i<n;i++) {
   const mid=(x(i-1)+x(i))/2;
   path+=` C${mid} ${y(data[i-1].value)},${mid} ${y(data[i].value)},${x(i)} ${y(data[i].value)}`;
 }
 chart.setAttribute('aria-label',data.map(d=>`${d.full}: ${d.value}`).join(', '));
 chart.innerHTML = `
   <defs><linearGradient id="area" x1="0" x2="0" y1="0" y2="1">
   <stop offset="0%" stop-color="#ff7837" stop-opacity=".34"/>
   <stop offset="100%" stop-color="#ff7837" stop-opacity=".015"/></linearGradient></defs>
   ${[0,1,2,3,4].map(i=>`<line x1="${start}" x2="${end}" y1="${y(i*step)}" y2="${y(i*step)}" stroke="var(--grid)" stroke-dasharray="${i?'3 4':'none'}"/>
     <text x="0" y="${y(i*step)+4}">${i*step}</text>`).join('')}
   <path d="${path} L${x(n-1)} ${floor} L${x(0)} ${floor} Z" fill="url(#area)"/>
   <path d="${path}" fill="none" stroke="#ff793d" stroke-width="2.5"/>
   ${data.map((b,i)=>`
     <circle cx="${x(i)}" cy="${y(b.value)}" r="3.5" fill="#ff8149" stroke="var(--card)" stroke-width="1.4"/>
     ${(n-1-i)%skip===0 ? `<text text-anchor="middle" x="${x(i)}" y="${h-2}">${b.label}</text>`:''}`).join('')}
   <g id="cursor" opacity="0">
     <line stroke="#ff793d" opacity=".65" stroke-dasharray="3 4" y1="4" y2="${floor}"/>
     <circle r="5" fill="#ff793d" stroke="var(--card)" stroke-width="2"/>
   </g>`;
 const tip = $('#tooltip');
 tip.hidden = true;
 chart.onpointermove = event => {
   const offset = event.clientX-chart.getBoundingClientRect().left;
   const i = Math.max(0,Math.min(n-1,Math.round((offset-start)*(n-1)/(end-start))));
   const b = data[i];
   $('#cursor').setAttribute('transform',`translate(${x(i)} 0)`);
   $('#cursor').setAttribute('opacity','1');
   $('#cursor circle').setAttribute('cy',y(b.value));
   tip.innerHTML = `${b.full}<b>${fmt(b.value)}</b>`;
   tip.hidden = false;
   tip.style.top = Math.max(-18,y(b.value)-47)+'px';
   tip.style.left = Math.min(w-tip.offsetWidth,Math.max(0,x(i)-tip.offsetWidth/2))+'px';
 };
 chart.onpointerleave = () => {tip.hidden=true; $('#cursor').setAttribute('opacity','0');};
}
new ResizeObserver(drawChart).observe($('#plot'));

function bookmark(id) {
 const label = (watch.has(id)?'Remove from watchlist':'Add to watchlist') + ' · ' + id;
 return `<button class="square" data-save="${id}" aria-label="${label}" title="${label}" aria-pressed="${watch.has(id)}">${icon('bookmark')}</button>`;
}
function badge(key,name) {
 return `<span class="tag ${key}"><span class="dot"></span>${escapeText(name)}</span>`;
}
function evidenceTag(r) {
 return r.zero ? badge('zero','Zero-day') : badge('kev','KEV only');
}
function renderTable() {
 filterRecords();
 const isZero = state.tab === 'zero';
 const headings = [['id','CVE ID'],['vendor','Vendor'],['product','Product'],
   isZero?['kind','Vulnerability type']:['','Evidence'],['date',dateLabel()],['review','Review status'],['cvss','CVSS'],['epss','EPSS']];
 $('#columns').innerHTML = '<tr><th aria-label="Watchlist"></th>' + headings.map(([by,label])=>{
   const active = state.by===by;
   return `<th scope="col" ${active?`aria-sort="${state.desc?'descending':'ascending'}"`:''}>${by?
     `<button data-sort="${by}">${label}${active?icon(state.desc?'down':'up'):''}</button>`:label}</th>`;
 }).join('')+'<th aria-label="Details"></th></tr>';
 const exportButton = $('#export');
 const format = $('#format').value;
 exportButton.setAttribute('aria-label','Export '+format);
 $('#sortPriority').setAttribute('aria-pressed',state.by==='priority');
 exportButton.disabled = !matches.length;
 exportButton.title = matches.length ? `Export ${cveCount(matches.length)} as ${format} across all pages` : 'No matching CVEs to export';
 const pages = Math.max(1,Math.ceil(matches.length/pageSize));
 state.page = Math.min(pages,Math.max(state.page,1));
 const start = (state.page-1)*pageSize, end = Math.min(start+pageSize,matches.length);
 $('#rows').innerHTML = matches.slice(start,end).map(r=>{
   const rev = reviewOf(r.id);
   return `<tr data-id="${r.id}">
     <td>${bookmark(r.id)}</td>
     <td><button class="cve" aria-haspopup="dialog">${r.id}</button><small class="prio level${r.priority}" title="${escapeText(r.reason)}">${priorityNames[r.priority]}</small></td>
     <td title="${escapeText(r.vendor)}">${vendorName(r.vendor)}</td>
     <td title="${escapeText(r.product)}">${escapeText(r.product)}</td>
     <td>${isZero?escapeText(r.kind):evidenceTag(r)}</td>
     <td class="date">${dateText(r.date)}</td>
     <td>${badge(rev,statuses[rev])}</td><td class="metric">${cvssLabel(r.cvss)}</td>
     <td class="metric" title="FIRST EPSS · ${escapeText(feeds.epss?.date)}">${percent(r.epss)}</td><td>${icon('right')}</td>
   </tr>`;
 }).join('');
 $('#empty').hidden = matches.length>0;
 if (!matches.length) {
    $('#empty').innerHTML = state.view==='watchlist' && !watch.size ?
     `${icon('bookmark')}<h2>Your watchlist is empty</h2><p>Bookmark a CVE in the tracker to follow it here.</p><a href="#tracker" class="textButton">Browse tracker ${icon('right')}</a>` :
      state.view==='watchlist' && !scoped.length ?
      `${icon('bookmark')}<h2>No saved IDs in these feeds yet</h2><p>Your IDs will be checked after each update.</p>` :
      `${icon('search')}<h2>No matching CVEs</h2><p>Try another catalog or change the filters.</p><button class="textButton reset">Reset filters</button>`;
 }
 $('.pagination').hidden = !matches.length;
 $('#pageinfo').textContent = matches.length ? `${fmt(start+1)}–${fmt(end)} of ${cveCount(matches.length)}` : '0 CVEs';
 const first = Math.max(1,Math.min(state.page-2,pages-4));
 $('#pages').innerHTML = `<button aria-label="Previous page" data-page="${state.page-1}" ${state.page===1?'disabled':''}>${icon('left')}</button>`+
   Array.from({length:Math.min(pages,5)},(_,i)=>`<button data-page="${first+i}" ${state.page===first+i?'aria-current="page"':''}>${first+i}</button>`).join('')+
   `<button aria-label="Next page" data-page="${state.page+1}" ${state.page===pages?'disabled':''}>${icon('right')}</button>`;
}
function toggleBookmark(id) {
 if (watch.has(id)) watch.delete(id);
 else watch.add(id);
 saveLocal('watch',[...watch]);
 checkAlerts(true);
 renderScope();
 const inDrawer = $('#drawer [data-save]');
 if (inDrawer) inDrawer.outerHTML = bookmark(id);
 if (!$('#drawer').open) $(`#rows [data-save="${id}"]`)?.focus({preventScroll:true});
}
function external(link,text) {
 return `<a class="button" href="${escapeText(link)}" target="_blank" rel="noopener noreferrer">${escapeText(text)}${icon('arrow')}</a>`;
}
function line(label,value) {
 return `<div class="line"><span>${label}</span><span>${escapeText(value)}</span></div>`;
}
function openDetail(id) {
 const record = records.find(r=>r.id===id);
 if (!record) return;
 const {zero:z,kev:k} = record;
 const drawer = $('#drawer');
 drawer.innerHTML = `
   <div class="detailBar">
     <h2 class="code" id="detailTitle">${id}</h2>
     <button class="square" id="copy" title="Copy CVE ID" aria-label="Copy CVE ID">${icon('copy')}</button>
     ${bookmark(id)}<button class="square" id="close" autofocus aria-label="Close details">${icon('close')}</button>
   </div>
   <div class="detailTags">${z?badge('zero','Zero-day'):''}${k?badge('kev','CISA KEV'):''}
     ${z?badge(z.patched?'fixed':'open',z.patched?'Patch released':'Patch date unknown'):''}
   </div>
   ${vendorName((z||k).vendor)}
   <h2>${escapeText(k?.title || [z.vendor,z.product,z.type].filter(Boolean).join(' · '))}</h2>
   <label class="detailLabel">Review status on this browser
     <select id="setReview">${Object.entries(statuses).map(([key,value])=>`<option value="${key}" ${key===reviewOf(id)?'selected':''}>${value}</option>`).join('')}</select>
   </label>
   ${z?.patched?`<p class="smallNote">Patch released ${dateText(z.patched)}. Verify the fix on your systems before marking this CVE remediated.</p>`:''}
   ${reviewPanel(record)}
   ${intelPanel(record)}
   <section class="detailGroup">
     <h3>Remediation</h3>
     ${z?.fixed?line('Fixed releases',z.fixed)+'<p class="smallNote">These were fixes at release. Check the latest supported branch before upgrading.</p>':''}
     ${z?.action?'<p class="detailText">'+escapeText(z.action)+'</p>':''}
     ${z?.patchSource&&z.patchSource!==z.advisory?external(z.patchSource,'Patch guidance'):''}
     <p class="detailText">${escapeText(k?.action || 'Check the vendor advisory for the affected versions and available updates.')}</p>
     ${k?line('CISA due date',dateText(k.due)):''}
     <div class="refs">
       ${z?.advisory?external(z.advisory,'Vendor advisory'):''}
       ${k?external(catalog+'?search_api_fulltext='+id,'CISA notes'):''}
     </div>
   </section>
   <section class="detailGroup">
     <h3>Zero-day evidence</h3>
     ${z?`${line('Affected product',z.vendor+' · '+z.product)}
     ${line('Patch date',dateText(z.patched))}${line('Type',z.type==='???'?'Unspecified':z.type||'Unspecified')}
     <div class="refs">${z.row?external(sheet+'&range=A'+z.row,'Project Zero'):''}
     ${z.proof?external(z.proof,z.authority):''}</div>`:
     '<p class="detailText">No matching Project Zero record in this snapshot. The timing of exploitation relative to a fix is unknown here.</p>'}
   </section>
   <section class="detailGroup">
     <h3>CISA KEV</h3>
     ${k?`${line('Affected product',k.vendor+' · '+k.product)}${line('Added to KEV',dateText(k.added))}
     ${line('Ransomware use',k.ransomware?'Known':'Unknown')}${k.cwe.length?line('Weakness',k.cwe.join(', ')):''}`:
     '<p class="detailText">No matching KEV record in this snapshot.</p>'}
     <div class="refs">${external('https://www.cve.org/CVERecord?id='+id,'CVE record')}</div>
   </section>`;
 $('#close').onclick = () => drawer.close();
 $('#copy').onclick = async () => {
   try { await navigator.clipboard.writeText(id); $('#copy').innerHTML=icon('check'); }
   catch { window.getSelection().selectAllChildren($('#detailTitle')); }
 };
 $('#setReview').onchange = event => {
   reviews[id] = event.target.value;
   saveLocal('reviews',reviews);
   renderTable();
 };
 drawer.showModal();
 drawer.scrollTop=0;
}

$('#editWatch').onclick = () => {
 const drawer = $('#drawer');
 drawer.innerHTML = `
   <div class="detailBar"><h2 id="detailTitle">Edit watchlist</h2><button class="square" id="close" aria-label="Close editor">${icon('close')}</button></div>
   <p class="detailText">Paste CVE IDs below the ones you want to keep. Only unique IDs are saved, including those with no match yet. Everything stays in this browser.</p>
   <div class="detailGroup">
     <label class="detailLabel">Watchlist IDs
       <textarea id="ids" rows="12" autofocus spellcheck="false" placeholder="CVE-YYYY-NNNN"></textarea>
     </label>
     <p id="preview" class="detailText" role="status"></p>
     <button class="button primary" id="applyWatch">Save list</button>
   </div>`;
 const field = $('#ids'), save = $('#applyWatch');
 field.value = watch.size ? [...watch].join('\n')+'\n' : '';
 let ids;
 field.oninput = () => {
   ids = new Set(field.value.toUpperCase().match(/\bCVE-\d{4}-\d{4,}\b/g) || []);
   const found = records.filter(r=>ids.has(r.id)).length;
   const removed = [...watch].filter(id=>!ids.has(id)).length;
   const invalid = !!field.value.trim() && !ids.size;
   save.disabled = invalid || (!ids.size && !watch.size);
   $('#preview').textContent = invalid?'No valid CVE IDs found.':
     `${fmt(ids.size)} unique IDs · ${fmt(found)} in these feeds · ${fmt(ids.size-found)} pending`;
   save.textContent = removed ? `Save and remove ${fmt(removed)} ${removed===1?'ID':'IDs'}`:'Save list';
 };
 field.oninput();
 save.onclick = () => {
   watch.clear();
   ids.forEach(id=>watch.add(id));
   saveLocal('watch',[...watch]);
   checkAlerts(true);
   drawer.close();
   showView();
 };
 $('#close').onclick = () => drawer.close();
 drawer.showModal();
 field.setSelectionRange(field.value.length,field.value.length);
 field.scrollTop=field.scrollHeight;
};
function csvCell(value) {
 let text = String(value??'');
 if (/^\s*[=+@-]/.test(text)) text = "'"+text;
 return '"'+text.replaceAll('"','""')+'"';
}
function exportCsv() {
 if (!matches.length) return;
 const rows = [['CVE','Vendor','Product','Project Zero listed','Vulnerability type','Patch date',
   'CISA KEV listed','KEV added','CISA due date','Ransomware use','CISA required action','Vendor advisory',
   'Review status','Watchlist','CVE record','Project Zero checked UTC','CISA checked UTC',
   'NVD publication','CVSS','CVSS version','CVSS source','EPSS probability','EPSS percentile','EPSS date','Vendor notices','Timeline','Zero-day','Evidence link','Fixed versions','Patch guidance','Priority','Priority reason']];
 for (const {id,vendor,product,zero,kev,kind,priority,reason} of matches) {
   const nvd = feeds.nvd?.rows?.[id], scores=feeds.epss?.rows?.[id];
   const evidence = zero?.proof || (zero?.row ? sheet+'&range=A'+zero.row : '');
   rows.push([id,vendor,product,zero?.row?'Yes':'No',zero?kind:'',zero?.patched,kev?'Yes':'No',kev?.added,kev?.due,
     kev?.ransomware?'Known':'Unknown',kev?.action,zero?.advisory,statuses[reviewOf(id)],watch.has(id)?'Yes':'No',
     'https://www.cve.org/CVERecord?id='+id,feeds.zero.checked,feeds.kev.checked,
     nvd?.published,nvd?.score,nvd?.version,nvd?.authority,scores?.[0],scores?.[1],scores?feeds.epss.date:'',
     (noticeIndex.get(id)||[]).map(a=>a.link).join(' '),
     historyFor({id,zero,kev}).map(x=>(x.approx||x.date)+' '+x.name).join(' | '),zero?'Yes':'No',evidence,zero?.fixed,zero?.patchSource,priorityNames[priority],reason]);
 }
 const text = rows.map(row=>row.map(csvCell).join(',')).join('\r\n');
 downloadFile(reportName('csv'),'text/csv;charset=utf-8','\ufeff'+text);
 notify(`CSV prepared for ${cveCount(matches.length)}.`);
}
function isOld(feed) {
 const checked = Date.parse(feed?.checked);
 const limit = [feeds.zero,feeds.kev].includes(feed) ? 45*60000 : feed===feeds.nvd ? 8*86400000 : 86400000;
 return !Number.isFinite(checked) || Date.now()-checked>limit;
}
function sourcePanel(key) {
 const feed = feeds[key], zero = key==='zero';
 const count = Object.keys(feed.rows).length;
 const latest = Object.values(feed.rows).map(r=>r.patched).filter(Boolean).sort().at(-1);
 const status = feed.error ? (count?'Update failed · cached':'Unavailable') : isOld(feed)?'Over 45 min old':'Loaded';
 return `<article class="panel source">
   <div class="sourceTitle"><h2>${zero?'Zero-day evidence':'CISA KEV'}</h2>${badge(feed.error||isOld(feed)?'zero':'fixed',status)}</div>
   <p>${zero?'Project Zero entries, reviewed incident reports and explicit Chrome release statements qualify. Each record links to its evidence.':
   'The Known Exploited Vulnerabilities catalog records exploitation and gives remediation guidance. A listing alone does not establish when exploitation began.'}</p>
   <div style="width:100%">
     ${line('CVEs',fmt(count))}${zero?line('In Project Zero',fmt(feed.projectCount??count)):''}
     ${line('Last successful check',timeText(feed.checked))}
     ${line(zero?'Latest recorded patch':'Catalog release',dateText(zero?latest:feed.release))}
     ${!zero?line('Feed',feed.url?.includes('github')?'CISA GitHub mirror':'CISA'):''}
   </div>
   ${external(zero?sheet:catalog,zero?'Open tracking sheet':'Open KEV catalog')}</article>`;
}
function renderSources() {
 const overlap = records.filter(r=>r.zero&&r.kev).length;
 const undated = records.filter(r=>r.zero&&!r.zero.patched).length;
 $('#sources').innerHTML = `
   <div class="sourceGrid">${sourcePanel('zero')}${sourcePanel('kev')}</div>
   ${dataAccess()}
   ${intelSources()}
   <article class="panel source">
     <h2>Coverage &amp; methodology</h2>
     <p>The two lists share <b>${fmt(overlap)}</b> CVEs. Matching by CVE ID gives <b>${fmt(records.length)}</b> distinct records. Public reports can lag or miss incidents. An empty result cannot rule out exposure.</p>
     <p>The zero-day label describes historical exploitation before a public patch. Check the advisory for current product and fix information. A CISA due date is the catalog’s deadline. Your own remediation schedule may differ.</p>
     <p>The zero-day chart uses patch dates. The KEV chart uses catalog addition dates. All CVEs uses the earlier of those dates when both exist. None measures the first attack. ${undated?`${undated} zero-day record${undated===1?' has':'s have'} no patch date and ${undated===1?'is':'are'} excluded from the patch chart.`:''}</p>
     <p>Charts summarize the chosen catalog through its check month in UTC. Vendor totals cover all years. Search and filters narrow the table and exports only. Your browser stores your watchlist, alerts and review status locally.</p>
     <h2>Updates</h2>
     <p>${pagesMode?'The main and backup snapshots target 30-minute checks. This tab checks again when the data reaches 30 minutes old and retries every three minutes while an update is late. Core feeds are marked overdue after 45 minutes. Use the refresh icon to check now.':
     localMode?'This local app checks sources every 30 minutes while open. Unauthenticated GitHub feeds are checked hourly. Use the refresh icon for an immediate check. Failed checks retain the last valid records.':
     'This is a portable snapshot. Run Open ZeroWatch.cmd in the project folder for automatic checks every 30 minutes while open. You can also run python tracker.py --sync to update this HTML file, then reload it.'}</p>
     ${pagesMode?external('https://github.com/vigneshkumarkasani/ZeroWatch','ZeroWatch on GitHub'):''}
   </article>`;
}
function renderStatus() {
 const all = feedHealth();
 const failed = all.some(f=>f.error);
 const stale = all.some(isOld);
 const checked = [feeds.zero,feeds.kev].map(f=>f.checked).filter(Boolean).sort()[0];
 const status = $('#status');
 const offline = pagesMode && !navigator.onLine;
 status.classList.toggle('old',offline||failed||stale);
 status.textContent = offline?'Offline':failed?'Check sources':`${onlineMode?(feeds.backup?'Backup':'Synced'):'Snapshot'} ${timeText(checked)}`;
 status.setAttribute('aria-label', status.textContent + '. View service status.');
 status.title = 'Source details and update times';
 $('#warning').hidden = !offline && !stale && !failed;
 const failedNames=Object.entries({ ...feeds.vendors, 'Project Zero':feeds.zero, 'CISA KEV':feeds.kev, NVD:feeds.nvd, EPSS:feeds.epss }).filter(([,f])=>f?.error).map(([k])=>k);
 const label=failedNames.length>3 ? failedNames.length+' sources' : failedNames.join(', ');
 $('#warning').innerHTML = (offline?'Offline. Showing the last saved snapshot.':failed?'Refresh failed for '+escapeText(label)+'. Showing the last available data.':'Some feeds are overdue for a check.')+' <a href="#sources">View sources</a>';
 $('#sync').hidden = !onlineMode;
 if (pagesMode) {
   $('#sync').title = 'Check for a newer snapshot';
   $('#sync').setAttribute('aria-label',$('#sync').title);
 }
}
function showView(change=true) {
 const view = location.hash.slice(1);
 const linkedId = /^CVE-\d{4}-\d{4,}$/i.test(view) ? view.toUpperCase() : '';
 state.view = Object.hasOwn(views,view) ? view : 'tracker';
 if (change) {
   state.tab = state.view==='watchlist'?'all':feeds.zero.checked?'zero':'kev';
   clearFilters();
   if (linkedId) {
     state.tab=feeds.zero.rows[linkedId]?'zero':'all';
     $('#query').value=linkedId;
   }
   setFilters(false);
   state.by=state.view==='unpatched'?'priority':'date';state.desc=true;
   window.scrollTo(0,0);
 }
 if ($('#drawer').open && (change || (!$('#ids') && !$('#rules')))) $('#drawer').close();
 $$('nav a').forEach(a => {
   if (a.dataset.view===state.view) a.setAttribute('aria-current','page');
   else a.removeAttribute('aria-current');
 });
 $('h1').textContent = views[state.view];
 document.title = views[state.view]+' · ZeroWatch';
 $('#dashboard').hidden = $('#exportTools').hidden = !['tracker','watchlist','unpatched'].includes(state.view);
 renderWorkspace(change);
 $('#analytics').hidden = !['analytics','vendors'].includes(state.view);
 if (!$('#analytics').hidden) showAnalytics(change);
 $('#advisories').hidden = state.view!=='advisories';
 if (state.view==='advisories') showNotices(change);
 $('#sources').hidden = state.view!=='sources';
 renderStatus();
 renderScope();
 if (state.view==='sources') {
   renderSources();
   $('#sources').insertAdjacentHTML('afterbegin','<a class="button" href="#status">Source reliability and refresh history '+icon('right')+'</a>');
 }
 if (change && linkedId) openDetail(linkedId);
}
const mirror = 'https://raw.githubusercontent.com/vigneshkumarkasani/ZeroWatch/zerowatch-live/';
function snapshotTime(snapshot) {
 const dates = ['zero','kev'].map(key=>Date.parse(snapshot.checked?.[key] ?? snapshot[key]?.checked));
 return dates.every(t=>Number.isFinite(t) && t<=Date.now()+300000) ? Math.min(...dates) : 0;
}
async function publishedSnapshot() {
 const get = path=>fetch(path,{cache:'no-cache',credentials:'omit',signal:AbortSignal.timeout(18000)});
 const options=await Promise.allSettled(['./',mirror].map(async base=>{
   const res=await get(base+'status.json');
   if (!res.ok) throw Error();
   const m=await res.json();
   const date=snapshotTime(m);
   if (m.schema!==2 || !date) throw Error();
   return {base,date};
 }));
 const sites=options.filter(r=>r.status==='fulfilled').map(r=>r.value).sort((a,b)=>b.date-a.date);
 // A CDN may serve the new status file before the corresponding data reaches it.
 const advertised = sites[0]?.date || 0;
 let best, bestDate=0;
 for (const base of new Set([...sites.map(s=>s.base),'./',mirror])) {
   try {
     const res=await get(base+'feeds.json');
     if (!res.ok) continue;
     const next=await res.json();
     const date=snapshotTime(next);
     if (next.schema!==2 || date<=bestDate || !Object.keys(next.zero?.rows||{}).length ||
        !Object.keys(next.kev?.rows||{}).length || !next.vendors ||
        !Object.values(next.vendors).every(v=>Array.isArray(v.items))) continue;
     best=next;
     bestDate=date;
     if (base===mirror) best.backup=true;
     if (advertised && date>=advertised) break;
   } catch { /* Try the other independently published snapshot. */ }
 }
 return best ? {ok:true,json:async()=>best} : {ok:false};
}
let syncing = false, pagesTimer;
const intervalMs = 30*60*1000;
function snapshotDelay(checked, now) {
 const remaining = checked + intervalMs - now;
 return remaining>0 ? Math.min(remaining,intervalMs) : 3*60000;
}
function scheduleSnapshotCheck() {
 clearTimeout(pagesTimer);
 pagesTimer = setTimeout(()=>sync(),snapshotDelay(snapshotTime(feeds), Date.now()));
}
async function sync(manual=false) {
 if (syncing || !onlineMode) return;
 syncing = $('#sync').disabled = true;
 try {
   const res = pagesMode
     ? await publishedSnapshot()
     : await fetch('/sync',{method:'POST',headers:{'X-ZeroWatch':'sync'}});
   if (!res.ok) throw new Error(res.status===409?'A refresh is already running.':'Could not refresh. Showing the last loaded records.');
   const updated = await res.json();
   if (pagesMode) {
     if (!updated?.zero?.rows || !updated?.kev?.rows || !updated?.vendors) throw new Error('Incomplete snapshot. Keeping the previous data.');
     const older = snapshotTime(updated)<snapshotTime(feeds);
     if (older || JSON.stringify(updated)===JSON.stringify(feeds)) {
       renderStatus();
       if (manual) notify(!navigator.onLine?'Offline. Showing saved data.':
         older?'The published data is older. Keeping the newer records in this tab.':'You have the latest available snapshot.');
       return;
     }
   }
   const id = $('#drawer[open] #detailTitle.code')?.textContent || (/^#CVE-\d{4}-\d{4,}$/i.test(location.hash)?location.hash.slice(1).toUpperCase():null);
   const before = new Set(records.map(r=>r.id));
   feeds = updated;
   joinFeeds();
   const added = records.filter(r=>!before.has(r.id)).length;
   showView(false);
   if (id) openDetail(id);
   if (manual && feedHealth().some(f=>f.error)) notify('Refresh completed with source warnings.');
   else if (manual)
     notify(added?`${fmt(added)} new CVEs added`:pagesMode?'Updated to the latest snapshot.':'Feeds checked. No new tracked CVEs.');
 } catch (err) {
   $('#warning').hidden=false;
   $('#warning').textContent = pagesMode ? 'Could not load the published update. Showing the last loaded records.' :
     err instanceof TypeError ? 'Could not reach the local server. Showing the last loaded records.' : err.message;
 } finally {
   syncing = $('#sync').disabled = false;
   if (pagesMode) scheduleSnapshotCheck();
 }
}
function setFilters(show) {
 $('#filterPanel').hidden = !show;
 $('#filters').setAttribute('aria-expanded',show);
}
function clearFilters() {
 state.page=1;
 $('#query').value='';
 $$('#filterPanel select').forEach(s=>s.value='');
}
$('#export').onclick = exportReport;
$('#format').onchange = renderTable;
$('#sortPriority').onclick=()=>{
 state.by=state.by==='priority'?'date':'priority';
 state.desc=true;state.page=1;renderTable();
};
$('#sync').onclick = () => sync(true);
$('#query').oninput = $('#filterPanel').onchange = () => {state.page=1;renderTable();};
$('#filters').onclick = () => setFilters($('#filterPanel').hidden);
$('#drawer').onclose = () => {
 if (!$('#drawer').open) {
   $('#drawer').replaceChildren();
   if (/^#CVE-\d{4}-\d{4,}$/i.test(location.hash)) history.replaceState(null,'','#tracker');
 }
};
$('#drawer').onclick = e => {
 if (e.target===$('#drawer') && e.clientX<$('#drawer').getBoundingClientRect().left) $('#drawer').close();
};
document.addEventListener('click',e=>{
 const btn = e.target.closest('button');
 const data = btn?.dataset || {};
 if (data.save) { toggleBookmark(data.save); return; }
 const tr = e.target.closest('tr[data-id]');
 if (tr) {openDetail(tr.dataset.id);return;}
 if (btn?.classList.contains('reset')) {clearFilters();renderTable();}
 if (data.tab) {
   if (state.tab===data.tab) return;
   state.tab=data.tab;
   state.by='date';state.desc=true;state.page=1;
   $$('#filterPanel select').forEach(s=>s.value='');
   renderScope();
 }
 if (data.period) {state.months=Number(data.period);prepareChart();}
 if (data.vendor) {
   $('#vendor').value=data.vendor;state.page=1;setFilters(true);renderTable();
   $('#records').scrollIntoView({block:'nearest'});
 }
 if (data.sort) {
   state.desc = state.by===data.sort ? !state.desc : ['date','cvss','epss'].includes(data.sort);
   state.by = data.sort;state.page=1;renderTable();
   $(`[data-sort="${state.by}"]`).focus({preventScroll:true});
 }
 if (data.page) {
   state.page=Number(data.page);renderTable();
   $('#records').scrollIntoView({block:'start'});
 }
});
document.addEventListener('keydown',e=>{
 if ($('#drawer').open || ($('#dashboard').hidden && state.view!=='advisories') || e.altKey || e.ctrlKey || e.metaKey) return;
 if (e.key==='/' && !e.target.matches('input, select')) {
   e.preventDefault();$(state.view==='advisories'?'#noticeQuery':'#query').focus();
 }
});
window.addEventListener('hashchange',()=>showView());
window.addEventListener('storage',event=>{
 if (!event.key?.startsWith('zw.')) return;
 if (event.key==='zw.visit') return;
  if (event.key==='zw.alerts') {
    alerts=readLocal('alerts',alerts);
    updateBell();
    return;
  }
 if (event.key==='zw.light') {setTheme(readLocal('light',false));return;}
 if (event.key==='zw.watch') {
   watch.clear();
   readLocal('watch',[]).forEach(id=>watch.add(id));
 }
 if (event.key==='zw.reviews') Object.assign(reviews,readLocal('reviews',{}));
 renderScope();
});
/*INTEL*/
joinFeeds();
showView();
if (pagesMode) {
 if (Date.now()-snapshotTime(feeds)>=intervalMs || feedHealth().some(f=>f.error)) sync();
 else scheduleSnapshotCheck();
 document.addEventListener('visibilitychange',()=>{
   if (!document.hidden && Date.now()-snapshotTime(feeds)>=intervalMs) sync();
 });
 setInterval(renderStatus,60000);
} else if (localMode) {
 const due = Math.min(...[feeds.zero,feeds.kev].map(f=>Date.parse(f.checked||0)||0))+intervalMs-Date.now();
 setTimeout(()=>{sync();setInterval(()=>sync(),intervalMs);},Math.max(0,Math.min(intervalMs,due)));
}
