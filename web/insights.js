let caseLimit=10;
const daysApart = (a,b)=> a && b && b>=a ? (Date.parse(b)-Date.parse(a))/86400000 : null;
const keyActivity = id=>(feeds.events?.[id]||[]).find(e=>/exploitation/i.test(e.name));
function showAnalytics(reset=true) {
 const all=records.filter(r=>r.zero);
 const vendor=$('#analysisVendor'),year=$('#analysisYear');
 options(vendor,[...new Set(all.map(r=>r.zero.vendor))].sort().map(v=>[v,v]),'All vendors');
 const pool=all.filter(r=>!vendor.value||r.zero.vendor===vendor.value);
 showProfile(vendor.value,pool);
 const years=[...new Set(pool.map(r=>r.zero.patched.slice(0,4)).filter(Boolean))].sort();
 options(year,years.slice().reverse().map(y=>[y,y]),'All years');
 const data=pool.filter(r=>!year.value||r.zero.patched.startsWith(year.value));
 const delays=data.map(({zero:z})=>daysApart(z.discovered,z.patched)).filter(Number.isFinite).sort((a,b)=>a-b);
 const half=Math.floor(delays.length/2);
 const median=delays.length?(delays[half]+delays[Math.floor((delays.length-1)/2)])/2:null;
 const metric=(label,value)=>`<div><span>${label}</span><strong>${value}</strong></div>`;
 $('#measures').innerHTML=metric('Zero-days',fmt(data.length))+
   metric('Dated fixes',fmt(data.filter(r=>r.zero.patched).length))+
   metric('Ransomware use',fmt(data.filter(r=>r.kev?.ransomware).length))+
   metric('Median delay',median===null?'—':fmt(median)+' d');
 const counts=years.map(y=>pool.filter(r=>r.zero.patched.startsWith(y)).length);
 const high=Math.max(1,...counts);
 $('#annual').innerHTML=years.map((y,i)=>`<button data-annual="${y}" aria-pressed="${year.value===y}"
   title="${y} · ${counts[i]} fixes"><strong>${counts[i]}</strong>
   <span style="height:${Math.max(2,counts[i]/high*132)}px"></span><small>${y.slice(-2)}</small></button>`).join('')||
   '<p>No patch dates available for this selection.</p>';
 $('#delayNote').textContent=delays.length?
   `${delays.length} of ${data.length} records have exact dates in chronological order.`:
   'No records here have both exact dates in chronological order.';
 $('#delays').innerHTML=[['Same day',0,0],['1–7 days',1,7],['8–30 days',8,30],['31–90 days',31,90],['Over 90 days',91,Infinity]].map(([name,min,max])=>{
   const n=delays.filter(t=>min<=t&&t<=max).length;
   return `<div><span>${name}</span><span class="track"><span class="bar" style="width:${100*n/(delays.length||1)}%"></span></span><strong>${n}</strong></div>`;
 }).join('');
 if (reset) caseLimit=10;
 data.sort((a,b)=>Number(!!keyActivity(b.id))-Number(!!keyActivity(a.id))||b.zero.patched.localeCompare(a.zero.patched)||a.id.localeCompare(b.id));
 const cell=(name,val)=>`<span><small>${escapeText(name)}</small>${escapeText(val||'—')}</span>`;
 $('#caseList').innerHTML=data.slice(0,caseLimit).map(({id,zero:z})=>{
   const e=keyActivity(id), d=daysApart(z.discovered,z.patched);
   return `<button data-case="${id}"><span><b>${id}</b><small>${escapeText(z.vendor)} · ${escapeText(z.product)}</small></span>
     ${cell(e?.name||'Exploitation observed',e?.approx||(e?.date?dateText(e.date):''))}
     ${cell('Discovery',z.discovered?dateText(z.discovered):'')}
     ${cell('Patch',z.patched?dateText(z.patched):'')}
     ${cell('Delay',d===null?'':d+' d')}${icon('right')}</button>`;
 }).join('');
 $('#moreCases').hidden=data.length<=caseLimit;
}
$('#annual').onclick=e=>{
 const item=e.target.closest('[data-annual]');
 if (!item) return;
 const year=$('#analysisYear');
 year.value=year.value===item.dataset.annual?'':item.dataset.annual;
 showAnalytics();
 $('#annual [data-annual="'+item.dataset.annual+'"]')?.focus({preventScroll:true});
};
$('#analysisVendor').onchange=()=>{$('#analysisYear').value='';showAnalytics();};
$('#analysisYear').onchange=()=>showAnalytics();
$('#resetAnalysis').onclick=()=>{$('#analysisVendor').value='';$('#analysisYear').value='';showAnalytics();};
$('#moreCases').onclick=()=>{caseLimit+=20;showAnalytics(false);};
$('#caseList').onclick=e=>{const row=e.target.closest('[data-case]');if(row)openDetail(row.dataset.case);};
function dataAccess() {
 const home='https://vigneshkumarkasani.github.io/ZeroWatch/';
 const base=feeds.backup?mirror:home;
 return `<article class="panel source"><h2>Public data</h2>
   <p>${feeds.backup?'Backup snapshot':'Primary snapshot'} · ${timeText(feeds.generated)}. The API includes evidence, dates and risk scores. RSS lists up to 60 recent zero-day records.</p>
   <div class="refs">${external(base+'api/v1/cves.json','JSON API')}${external(base+'rss.xml','RSS feed')}${external(home+'api/v1/monthly.json','Monthly reports')}
   ${external(base+'status.json','Feed status')}${external('https://github.com/vigneshkumarkasani/ZeroWatch#public-data','API guide')}</div></article>`;
}
if (pagesMode) {
 if ('serviceWorker' in navigator) navigator.serviceWorker.register('./sw.js').catch(()=>{});
 window.addEventListener('offline',renderStatus);
 window.addEventListener('online',()=>{renderStatus();sync();});
 const install=$('#install');
 window.addEventListener('beforeinstallprompt',event=>{
    event.preventDefault();
    install.hidden=false;
    install.onclick=async()=>{install.hidden=true;await event.prompt();};
 });
 window.addEventListener('appinstalled',()=>{install.hidden=true;});
}
