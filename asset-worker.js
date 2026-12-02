"use strict";
importScripts("matcher.js");
self.onmessage=e=>{try{const {assets,cves,options}=e.data;self.postMessage({result:self.ZeroGuardMatcher.scan(assets,cves,options)});}catch(err){self.postMessage({error:String(err.message||err)});}};
