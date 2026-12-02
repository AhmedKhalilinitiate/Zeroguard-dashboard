(function(){
"use strict";
const $=id=>document.getElementById(id);
const e=(tag,text,cls)=>{const n=document.createElement(tag);if(text!==undefined)n.textContent=String(text);if(cls)n.className=cls;return n;};
let previous=null,lastDate="",events=[];
const key="zeroguard-v10-public-baseline";
try{const raw=JSON.parse(localStorage.getItem(key)||"null");if(raw&&Array.isArray(raw.rows)){previous=raw.rows;lastDate=raw.date;}}catch{}
function feed(d){if(!d||!d.generatedAt||!Array.isArray(d.vulnerabilities))return;
 const rows=(d.allVulnerabilities||d.vulnerabilities).map(ZeroGuardV10.signature);
 const changes=$("v10-changes");
 if(changes){changes.replaceChildren(e("h3","Intelligence changes since previous observation"));
 if(!previous){changes.append(e("p","Baseline created. Changes are measured between observed snapshots, not full disclosure history.","muted"));}
 else if(lastDate!==d.generatedAt){events=ZeroGuardV10.compare(previous,rows);changes.append(e("p",events.length+" change signals since "+lastDate+". A newly collected CVE is not necessarily newly disclosed.","muted"));for(const item of events.slice(0,100)){const row=e("div",undefined,"compact-row"),btn=e("button",item.id,"textbutton");btn.addEventListener("click",()=>document.dispatchEvent(new CustomEvent("zeroguard:open-cve",{detail:{id:item.id}})));row.append(btn,e("span",item.type));changes.append(row);}}
 else{changes.append(e("p",events.length?events.length+" signals from the last observed change.":"No newer snapshot observed in this browser.","muted"));for(const item of events.slice(0,100)){const row=e("div",undefined,"compact-row");row.append(e("strong",item.id),e("span",item.type));changes.append(row);}}
 }
 if(lastDate!==d.generatedAt){previous=rows;lastDate=d.generatedAt;try{localStorage.setItem(key,JSON.stringify({date:lastDate,rows}));}catch{changes?.append(e("p","Baseline storage unavailable; comparison works only until reload.","muted"));}}
 const root=$("v10-assurance"),n=d.sources?.nvd;if(root){root.replaceChildren(e("h3","NVD collection assurance"));root.append(e("p",n?.identityLedgerVerified&&n?.ok?"Unique-ID ledger complete for this modified-date window.":n?.partial?"Partial modified-date window — coverage not certified.":"Identity completeness not established.","muted"));if(n?.totalResults!=null){const total=n.totalResults,done=n.uniqueProcessed??n.processed??0;root.append(e("p",done+" / "+total+" records processed"));const progress=e("progress");progress.max=Math.max(1,total);progress.value=Math.min(done,total);progress.setAttribute("aria-label","NVD window collection progress");root.append(progress);}root.append(e("p","Historical coverage and equal-count upstream mutation remain unverified.","muted"));}
}
document.addEventListener("zeroguard:feed",ev=>feed(ev.detail));
document.addEventListener("zeroguard:portfolio",ev=>{const root=$("v10-portfolio");if(!root)return;const d=ev.detail;const p=ZeroGuardV10.portfolio(d.assets,d.reviews,new Date().toISOString().slice(0,10));root.replaceChildren(e("h3","Substation portfolio"),e("p",p.sites.length+" site groups · "+p.reviews+" saved reviews · "+p.overdue+" overdue reviews","muted"));for(const s of p.sites){const row=e("div",undefined,"compact-row");row.append(e("strong",s.site),e("span",s.lines+" lines · "+s.quantity+" reported devices · "+s.missingVersion+" missing firmware"));root.append(row);}root.append(e("p","Inventory and reviews are session-local unless you explicitly save a local assessment file.","muted"));});
})();