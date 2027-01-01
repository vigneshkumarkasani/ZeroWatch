// All downloads are generated here. Filtered results never need an upload.
function downloadFile(name,type,content) {
 const a=document.createElement('a');
 a.href=URL.createObjectURL(new Blob([content],{type}));a.download=name;a.hidden=true;
 document.body.append(a);
 try {a.click();} finally {a.remove();setTimeout(()=>URL.revokeObjectURL(a.href),30000);}
}
const reportName=ext=>`ZeroWatch-${state.view}-${state.tab}-${dayKey(Date.now())}.${ext}`;
function reportRow(r,personal=true) {
 const {id,zero,kev,priority,reason,cvss,epss}=r;
 const {vendor,product}=r.vendor?r:zero||kev;
 return {id,vendor,product,priority:priorityNames[priority],reason,cvss:cvss??null,epss:epss??null,
   zeroDay:!!zero,patched:zero?.patched||null,fixed:zero?.fixed||null,discovered:zero?.discovered||null,
   kevAdded:kev?.added||null,due:kev?.due||null,ransomware:kev?.ransomware?'Known':'Unknown',
   action:zero?.action||kev?.action||null,advisory:zero?.patchSource||zero?.advisory||null,
   ...(personal?{review:statuses[reviewOf(id)],watchlist:watch.has(id)}:{}),
   url:'https://vigneshkumarkasani.github.io/ZeroWatch/#'+id};
}
function exportReport() {
 if (!matches.length) return;
 const format=$('#format').value;
 if (format==='CSV') return exportCsv();
 const rows=matches.map(r=>reportRow(r));
 const title=views[state.view]+' / '+tabs[state.tab];
 if (format==='JSON') {
   const report={title,generated:feeds.generated,epssDate:feeds.epss?.date,records:rows.map((r,i)=>({...r,
       timeline:historyFor(matches[i]),notices:(noticeIndex.get(r.id)||[]).map(a=>a.link)}))};
   downloadFile(reportName('json'),'application/json',JSON.stringify(report,null,2));
 } else {
   const count=fn=>fmt(rows.filter(fn).length);
   const summary=`${cveCount(rows.length)}   /   ${count(r=>r.zeroDay)} zero-days   /   ${count(r=>r.kevAdded)} in KEV   /   ${count(r=>r.priority==='Urgent')} urgent`;
   downloadFile(reportName('pdf'),'application/pdf',pdfReport(title,summary,rows));
 }
 notify(`${format} prepared for ${cveCount(rows.length)}.`);
}

const eventTypes={patches:'Patch',discoveries:'Discovery',kev:'KEV entry',deadlines:'CISA due'};
function monthData() {
 const periods=Object.keys(feeds.monthly||{}).sort().reverse();
 if (!periods.length) return null;
 if (!periods.includes(reportMonth)) reportMonth=periods[0];
 const month=feeds.monthly[reportMonth], items=new Map();
 for (const [key,label] of Object.entries(eventTypes)) {
   for (const id of month[key]) {
     const r=lookup.get(id);
     if (!r) continue;
     if (!items.has(id)) items.set(id,{...reportRow(r,false),events:[]});
     const row=items.get(id);
     const date={patches:row.patched,discoveries:row.discovered,kev:row.kevAdded,deadlines:row.due}[key];
     row.events.push({label,date});
   }
 }
 const rows=[...items.values()].sort((a,b)=>a.events[0].date.localeCompare(b.events[0].date)||compareIds(a.id,b.id));
 const summary=`${month.patches.length} patches   /   ${month.discoveries.length} discoveries   /   ${month.kev.length} KEV entries   /   ${month.deadlines.length} CISA due dates`;
 return {periods,month,rows,summary};
}
function monthlyView() {
 const data=monthData();
 if (!data) return emptyNote('Monthly reports will appear after the next refresh.');
 const {periods,month,rows}=data;
 const counts=new Map();
 rows.forEach(r=>counts.set(r.vendor,(counts.get(r.vendor)||0)+1));
 const top=[...counts].sort((a,b)=>b[1]-a[1]).slice(0,5);
 return `<div class="panelHeading calTools"><select id="reportMonth" aria-label="Report month">${periods.map((m,i)=>
  `<option value="${m}" ${reportMonth===m?'selected':''}>${monthlyName(m)}${i===0?' · in progress':''}</option>`).join('')}</select>
  <div class="refs"><button class="button" data-report="json">JSON</button><button class="button primary" data-report="pdf">${icon('export')}Export PDF</button></div></div>
  <p class="subline">Generated ${timeText(feeds.generated)} · UTC calendar months. Reports use recorded event dates and update with source corrections. Deadlines include upcoming dates in the selected month.</p>
  <div class="panel stats">${countCard('Zero-day patches',month.patches.length)}${countCard('Discoveries',month.discoveries.length)}
  ${countCard('KEV additions',month.kev.length)}${countCard('CISA deadlines',month.deadlines.length)}</div>
  <div class="panel inset"><h2>${cveCount(rows.length)} across ${counts.size} vendors</h2>
   <p class="subline">Each CVE counts once per vendor, even if several events occurred in the same month.</p>
   <div class="chips">${top.map(([vendor,n])=>`<span>${escapeText(vendor)} · ${n}</span>`).join('')}</div></div>
   <div class="panel itemList">${rows.map(r=>caseItem(r.id,r.events.map(e=>e.label+' · '+e.date).join(' / '))).join('')||emptyNote('No events recorded in this period.')}</div>`;
}
$('#hub').addEventListener('click',e=>{
 const format=e.target.closest('[data-report]')?.dataset.report;
 if (!format) return;
 const {rows,summary}=monthData();
 const name='ZeroWatch-'+reportMonth+'.'+format;
 const title='Monthly intelligence / '+monthlyName(reportMonth);
 if (format==='json') downloadFile(name,'application/json',JSON.stringify({title,generated:feeds.generated,summary,records:rows},null,2));
 else downloadFile(name,'application/pdf',pdfReport(title,summary,rows,true));
});

// A small text-only PDF with embedded page references and the standard PDF fonts.
// Emit only ASCII operators and octal escapes, so offsets are byte offsets.
function pdfReport(title,summary,rows,monthly=false) {
 const objects=['','<< /Type /Catalog /Pages 2 0 R >>','',
  '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
  '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>'];
 const kids=[], perPage=15, pages=Math.max(1,Math.ceil(rows.length/perPage));
 const ink='0.10 0.12 0.16', gray='0.29 0.33 0.39', orange='0.92 0.31 0.08';
 const measure=document.createElement('canvas').getContext('2d');
 function literal(value,width,size,bold) {
   measure.font=(bold?'bold ':'')+size+'px Arial';
   let s=String(value).replace(/[–—]/g,'-').replace(/[‘’]/g,"'").replace(/[“”]/g,'"').replace(/[^\x20-\x7e\xa0-\xff]/gu,'?');
   if (measure.measureText(s).width>width) {
     while (s && measure.measureText(s+'...').width>width) s=s.slice(0,-1);
     s+='...';
   }
   return s.replace(/[()\\\x80-\xff]/g,c=>'\\'+c.charCodeAt(0).toString(8).padStart(3,'0'));
 }
 for (let i=0;i<pages;i++) {
   const ops=[];
   const rect=(x,y,w,h,color)=>ops.push(`${color} rg ${x} ${842-y-h} ${w} ${h} re f`);
   const put=(x,y,text,size=10,bold=false,width=520,color=ink)=>ops.push(
     `BT /F${bold?2:1} ${size} Tf ${color} rg ${x} ${842-y} Td (${literal(text,width,size,bold)}) Tj ET`);
   rect(0,0,595,6,orange);
   put(32,37,'ZEROWATCH',12,true,140,orange);
   put(351,37,'SNAPSHOT   '+(feeds.generated||'').slice(0,16).replace('T',' ')+' UTC',9,false,220,gray);
   put(32,69,title,20,true);put(32,91,summary,11);
   rect(30,109,535,26,ink);
   const headings=monthly?['CVE / VENDOR','PRODUCT','MONTHLY EVENTS']:['CVE / PRIORITY','VENDOR / PRODUCT','PATCH / CISA DUE','REVIEW / SCORES'];
   headings.forEach((s,j)=>put([38,166,323,443][j],126,s,8,true,180,'1 1 1'));
   rows.slice(i*perPage,(i+1)*perPage).forEach((r,j)=>{
     const y=135+42*j;
     if (j%2===0) rect(30,y,535,42,'0.96 0.97 0.98');
     put(38,y+16,r.id,9.5,true,122);
     if (monthly) {
       put(38,y+30,r.vendor,9,false,122,gray);put(166,y+16,r.product,9,false,148);
       const events=r.events.map(e=>e.label+' '+e.date.slice(5));
       put(323,y+16,events.slice(0,2).join('  /  '),9,true,235);
       put(323,y+30,events.slice(2).join('  /  '),9,false,235,gray);
     } else {
       put(38,y+30,r.priority,9,true,122,r.priority==='Urgent'?orange:gray);
       put(166,y+16,r.vendor,10,true,148);put(166,y+30,r.product,9,false,148,gray);
       put(323,y+16,r.patched||'No date recorded',9,false,113);put(323,y+30,r.due||'-',9,false,113,gray);
       put(443,y+16,r.review,9,true,111);
       put(443,y+30,'CVSS '+(r.cvss??'-')+' / EPSS '+percent(r.epss),8,false,115,gray);
     }
   });
   put(32,792,monthly?'Dates use UTC. Historical reports reflect the latest recorded evidence.':
    'Priority is a review aid. Confirm applicability and patch status with the vendor.',9,false,520,gray);
   put(32,814,'vigneshkumarkasani.github.io/ZeroWatch/',9,true,394);
   put(503,814,`${i+1} / ${pages}`,9,true,65);
   const stream=ops.join('\n')+'\n', ref=objects.length;
   objects.push(`<< /Length ${stream.length} >>\nstream\n${stream}endstream`);
   kids.push(`${ref+1} 0 R`);
   objects.push(`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents ${ref} 0 R >>`);
 }
 objects[2]=`<< /Type /Pages /Count ${pages} /Kids [${kids.join(' ')}] >>`;
 let pdf='%PDF-1.4\n',xref='0000000000 65535 f \n';
 for (let i=1;i<objects.length;i++) {
   xref+=String(pdf.length).padStart(10,'0')+' 00000 n \n';
   pdf+=`${i} 0 obj\n${objects[i]}\nendobj\n`;
 }
 return pdf+`xref\n0 ${objects.length}\n${xref}trailer\n<< /Size ${objects.length} /Root 1 0 R >>\nstartxref\n${pdf.length}\n%%EOF\n`;
}
