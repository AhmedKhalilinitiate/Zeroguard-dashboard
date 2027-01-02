/* ZeroGuard Academy offline app shell. No threat-intel feeds or private inventory are cached. */
const CACHE="zeroguard-academy-shell-v15";
const SHELL=[
 "./","./index.html","./styles.css","./academy.css",
 "./deception.css","./deception.js","./deception-lab.js","./deception-ui.js","./sim/ethernet.js","./sim/engine.js",
 "./app.js","./academy-data.js","./lab-data.js","./advanced-curriculum.js","./lab-engine.js","./academy.js","./academy-tracks.js","./source-ledger.js",
 "./matcher.js","./v10-core.js","./v10-ui.js","./xlsx.js","./ot-risk.js","./assets.js"
];
self.addEventListener("install",event=>{
 event.waitUntil(caches.open(CACHE).then(async cache=>{
  const results=await Promise.allSettled(SHELL.map(path=>cache.add(new Request(path,{cache:"reload"}))));
  // Learning files must be present before claiming offline availability. 
  const critical=["./index.html","./academy-data.js","./lab-data.js","./advanced-curriculum.js","./lab-engine.js","./academy.js","./academy-tracks.js","./source-ledger.js","./academy.css"];
  for(let i=0;i<SHELL.length;i++)if(critical.includes(SHELL[i])&&results[i].status!=="fulfilled")
   throw new Error("Offline academy resource could not be cached: "+SHELL[i]);
  return self.skipWaiting();
 }));
});
self.addEventListener("activate",event=>{
 event.waitUntil((async()=>{
  for(const name of await caches.keys())if(name.startsWith("zeroguard-academy-shell-")&&name!==CACHE)await caches.delete(name);
  await self.clients.claim();
 })());
});
self.addEventListener("fetch",event=>{
 const request=event.request;
 if(request.method!=="GET")return;
 const url=new URL(request.url);
 if(url.origin!==self.location.origin)return;
 // Always fetch live intelligence from its source; never serve stale CVE/IOC data as current.
 if(url.pathname.includes("/data/")||/\/(?:api|actions)\//.test(url.pathname))return;
 const relative=url.pathname.slice(self.registration.scope.length>0?new URL(self.registration.scope).pathname.length:0);
 const isDocument=request.mode==="navigate",isStatic=/\.(?:html|css|js|webmanifest|png)$/.test(relative);
 if(!isDocument&&!isStatic)return;
 event.respondWith((async()=>{
  try{
   const response=await fetch(request);
   if(response.ok&&response.type!=="opaque"){
    const cache=await caches.open(CACHE);
    await cache.put(request,response.clone());
   }
   return response;
  }catch(err){
   const cache=await caches.open(CACHE);
   const cached=await cache.match(request,{ignoreSearch:true});
   if(cached)return cached;
   if(isDocument){const home=await cache.match("./index.html");if(home)return home;}
   throw err;
  }
 })());
});
