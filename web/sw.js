'use strict';
// Public assets only. Network first so a cached snapshot never blocks fresh data.
const version='zw-public-2';
const base=self.registration.scope;
const mirror='https://raw.githubusercontent.com/vigneshkumarkasani/threat-intel-monitor/zerowatch-live/';
const shell=['','manifest.webmanifest','icon-192.png','icon-512.png'].map(p=>base+p);
const allowed=new Set([...shell,...[base,mirror].flatMap(b=>['status.json','feeds.json'].map(p=>b+p))]);
self.addEventListener('install',event=>event.waitUntil((async()=>{
 const cache=await caches.open(version);
 await cache.addAll(shell.map(url=>new Request(url,{cache:'reload',credentials:'omit'})));
 await self.skipWaiting();
})()));
self.addEventListener('activate',event=>event.waitUntil((async()=>{
 for (const name of await caches.keys()) if (name.startsWith('zw-public-') && name!==version) await caches.delete(name);
 await self.clients.claim();
})()));
self.addEventListener('fetch',event=>{
 const req=event.request;
 const clean=req.url.split('#')[0];
 const url=clean===base+'index.html'?base:clean;
 if (req.method!=='GET'||!allowed.has(url)) return;
 event.respondWith((async()=>{
   const cache=await caches.open(version);
   let res;
   try { res=await fetch(req); }
   catch {
     const saved=await cache.match(url);
     if (saved) return saved;
     throw new Error('No saved public data');
   }
   if (res.ok && !res.redirected && (url!==base || res.headers.get('content-type')?.includes('text/html'))) {
     try { await cache.put(url,res.clone()); } catch { /* Quota or private mode. */ }
   }
   return res;
 })());
});
