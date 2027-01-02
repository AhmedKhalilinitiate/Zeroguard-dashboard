/* ZeroGuard Pro 6 — static, evidence-aware intelligence client. No CORS proxies. */
(() => {
"use strict";
const DATA_URL = "data/intelligence.json";
const GZIP_URL = "data/intelligence.json.gz";
const STATUS_URL = "data/status.json";
const POLL_INTERVAL = 15 * 60 * 1000;
const WATCHLIST_KEY = "zg_watchlist_v6";
const KEV_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog";
function kevRecommendation(text){
 const t=String(text||"").trim();
 if(!t)return "Open the CISA catalog for the current action.";
 if(/end[- ]of[- ]life.*disconnect|disconnect.*end[- ]of[- ]life/i.test(t))return "Plan safe disconnection if the end-of-life product is still in use.";
 if(/forensics|triage/i.test(t))return "Apply vendor mitigations and review CISA’s forensics and triage requirements.";
 if(/discontinue.*if.*unavailable/i.test(t))return "Apply the vendor’s update or mitigation. If none is available, plan to discontinue use.";
 if(/^apply updates? per vendor/i.test(t))return "Apply the vendor update after confirming the affected version.";
 if(/^apply mitigations? (per|in accordance with) vendor/i.test(t))return "Apply the vendor mitigation after confirming it applies.";
 return "Review the CISA action and verify which steps apply to your asset.";
}
function sourceLink(label,url){
 const safe=href(url);if(!safe)return null;
 const link=element("a","textbutton",label+" ↗");link.href=safe;link.target="_blank";link.rel="noopener noreferrer";return link;
}
function kevActionPanel(v){
 const card=element("section","kev-action-card");
 const scope=element("p","muted",v.dueDate?"CISA catalog due date: "+date(v.dueDate)+". Check whether the directive applies to your organization.":"No CISA catalog due date in this snapshot.");
 append(card,element("div","eyebrow","CISA KEV · AGENCY GUIDANCE"),element("h3","", "Recommended next step"),
   element("p","kev-recommendation",kevRecommendation(v.kevAction)),scope);
 if(v.category==="ot")card.append(element("p","muted","OT/ICS: confirm the asset and version, then coordinate testing, downtime and rollback with Operations before making a change."));
 else card.append(element("p","muted","Confirm the asset and version before deploying a fix. Record the action and verification result."));
 const details=element("details","kev-original");
 details.append(element("summary","", "Read the full CISA required action"));
 details.append(element("p","wrap",v.kevAction||"The current snapshot has no required-action text for this entry. Open the official catalog."));
 const sources=element("div","kev-source-links");sources.append(sourceLink("Open official CISA KEV catalog",KEV_URL));
 for(const [i,url] of (Array.isArray(v.kevAgencyLinks)?v.kevAgencyLinks:[]).slice(0,4).entries()){
  const link=sourceLink("CISA guidance from catalog notes "+(i+1),url);if(link)sources.append(link);
 }
 details.append(sources);card.append(details);return card;
}
const $ = id => document.getElementById(id);
const state = {data:null,overview:null,fullRequested:false,pending:null,view:"overview",filters:{},pages:{},busy:false,selected:null};
let watchlist = new Set();
try { watchlist = new Set(JSON.parse(localStorage.getItem(WATCHLIST_KEY)||"[]")); } catch { watchlist = new Set(); }
const safe = val => String(val ?? "");
const date = val => val ? String(val).slice(0,10) : "—";
const number = val => typeof val === "number" && Number.isFinite(val) ? val : null;
const score = val => number(val) === null ? "N/A" : number(val).toFixed(1);
const probability = val => number(val) === null ? "N/A" : (val*100).toFixed(2)+"%";
const href = value => {try{const u=new URL(value);return u.protocol==="https:" ? u.href : null;}catch{return null;}};
const element = (tag,cls,txt) => {const el=document.createElement(tag);if(cls)el.className=cls;if(txt!==undefined)el.textContent=safe(txt);return el;};
function append(node,...children){for(const c of children)if(c)node.append(c);return node;}
function empty(text){return element("div","empty",text);}
function clear(el){el.replaceChildren();}
function status(fresh,message){
  $("sync-pill").textContent=message;
  $("sync-pill").className="pill "+(fresh?"good":"bad");
  $("status-dot").className="dot "+(fresh?"good":"bad");
  $("status-name").textContent=message;
}
function newestDate(){return state.data?.generatedAt || state.overview?.generatedAt || "";}
function freshness(){
 const t=Date.parse(newestDate());
 return Number.isFinite(t)?Date.now()-t:Infinity;
}
function verify(d){
 if(!d||d.schema!==1||!Array.isArray(d.vulnerabilities)||!Array.isArray(d.articles)||!Array.isArray(d.advisories)||!Array.isArray(d.indicators)||!d.sources)throw Error("Invalid dataset schema");
 if(!Date.parse(d.generatedAt))throw Error("Missing valid snapshot timestamp");
 for(const v of d.vulnerabilities){if(!/^CVE-\d{4}-\d{4,}$/.test(v.id))throw Error("Invalid CVE identity");}
 return {...d,vulnerabilities:d.vulnerabilities.filter(v=>!v.nvdRejected&&(v.source||[]).length)};
}
function reportSnapshot(data){
 const hours=freshness()/3600000;
  status(hours<12,"Snapshot "+(hours<12?"current":"outdated"));
  $("last-updated").textContent="Last ingested: "+date(data.generatedAt)+" UTC";
  $("overview-time").textContent=data.generatedAt.replace("T"," ").replace(/:\d{2}Z$/," UTC");
  const unavailable=Object.entries(data.sources).filter(([key,val])=>key!=="rss"&&!val.ok).map(([key])=>key);
  $("notice").textContent=hours>=12?"Warning: snapshot is "+Math.floor(hours)+" hours old. Source health may show why.":unavailable.length?"Partial refresh: unavailable feeds: "+unavailable.join(", ")+". Existing enrichment may be older than the snapshot.":"";
}
function validManifest(m){
 if(!m||!Number.isFinite(Date.parse(m.generatedAt)))throw Error("Invalid snapshot manifest");
 if(m.storage){
  const s=m.storage, sha=x=>typeof x==="string"&&/^[0-9a-f]{64}$/.test(x);
  if(s.format!=="gzip-v1"||!Number.isSafeInteger(s.rawBytes)||s.rawBytes<=0||s.rawBytes>700*1024*1024||
     !Number.isSafeInteger(s.compressedBytes)||s.compressedBytes<=0||s.compressedBytes>=90*1024*1024||
     !sha(s.rawSha256)||!sha(s.compressedSha256)||!Number.isSafeInteger(m.records)||m.records<0||!m.sources)
   throw Error("Invalid compressed snapshot manifest");
 }
 return m;
}
async function verifiedBytes(bytes,size,expected,label){
 if(bytes.byteLength!==size)throw Error(label+" size mismatch");
 if(!globalThis.crypto?.subtle)throw Error("Snapshot verification requires secure browser cryptography");
 const digest=await crypto.subtle.digest("SHA-256",bytes);
 const hex=Array.from(new Uint8Array(digest),b=>b.toString(16).padStart(2,"0")).join("");
 if(hex!==expected)throw Error(label+" SHA-256 mismatch");
 return bytes;
}
async function decompressBounded(bytes,size){
 const reader=new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip")).getReader();
 const result=new Uint8Array(size);let offset=0;
 try{
  for(;;){
   const {done,value}=await reader.read();
   if(done)break;
   if(offset+value.byteLength>size)throw Error("Snapshot expands beyond verified size");
   result.set(value,offset);offset+=value.byteLength;
  }
 }finally{await reader.cancel().catch(()=>{});}
 if(offset!==size)throw Error("Decompressed snapshot size mismatch");
 return result;
}
function verifyGeneration(doc,manifest){
 if(doc.generatedAt!==manifest.generatedAt)throw Error("Snapshot generation mismatch");
 if(Number.isSafeInteger(manifest.records)&&doc.vulnerabilities?.length!==manifest.records)throw Error("Snapshot count mismatch");
 if(manifest.sources&&JSON.stringify(doc.sources)!==JSON.stringify(manifest.sources))throw Error("Snapshot source metadata mismatch");
 return verify(doc);
}
async function getSnapshot(manifest,signal){
 const options={cache:"no-cache",signal};
 const s=manifest.storage;
 if(!s){
  const res=await fetch(DATA_URL,options);
  if(!res.ok)throw Error("HTTP "+res.status);
  return verifyGeneration(await res.json(),manifest);
 }
 let raw;
 let fallback=false;
 if(typeof DecompressionStream!=="undefined"){
  const gz=await fetch(GZIP_URL,options);
  if(gz.status===404||gz.status===410)fallback=true; // Custom Pages artifact can omit compressed file.
  else{
   if(!gz.ok)throw Error("Compressed snapshot HTTP "+gz.status);
   const bytes=new Uint8Array(await gz.arrayBuffer());
   // A hosting layer may transparently decode Content-Encoding: gzip.
   if(bytes.byteLength===s.rawBytes&&bytes[0]===123)raw=await verifiedBytes(bytes,s.rawBytes,s.rawSha256,"Decoded snapshot");
   else{
    await verifiedBytes(bytes,s.compressedBytes,s.compressedSha256,"Compressed snapshot");
    raw=await decompressBounded(bytes,s.rawBytes);
   }
  }
 }else fallback=true; // Older browsers can still consume verified raw where available.
 if(fallback){
  const res=await fetch(DATA_URL,options);
  if(!res.ok)throw Error("Verified raw snapshot unavailable (HTTP "+res.status+")");
  raw=new Uint8Array(await res.arrayBuffer());
 }
 await verifiedBytes(raw,s.rawBytes,s.rawSha256,"Raw snapshot");
 return verifyGeneration(JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(raw)),manifest);
}
const fullViews=new Set(["assets","deception","vulnerabilities","exploited","ot","advisories","iocs","emerging","bookmarks","health","search"]);
function compactOverview(m){
 const o=m.overview;
 if(!o)return null; // Old publishing mode remains fully functional.
 if(o.format!=="overview-v1"||o.generatedAt!==m.generatedAt||o.rawSha256!==m.storage?.rawSha256||
  ![o.active,o.kev,o.epssHigh,...(o.severity||[])].every(x=>Number.isSafeInteger(x)&&x>=0&&x<=m.records)||
  o.active>m.records||o.kev>o.active||o.epssHigh>o.active||!Array.isArray(o.severity)||o.severity.length!==5||
  o.severity.reduce((a,b)=>a+b,0)!==o.active||!Array.isArray(o.priority)||o.priority.length!==Math.min(o.active,7)||
  o.priority.some(v=>!v||typeof v!=="object"||!/^CVE-\d{4}-\d{4,}$/.test(v.id))||new Set(o.priority.map(v=>v.id)).size!==o.priority.length||
  !Array.isArray(o.recent)||o.recent.length>5||o.recent.some(a=>!a||typeof a!=="object"))throw Error("Invalid overview generation");
 return {...o,sources:m.sources};
}
async function requireFull(){
 state.fullRequested=true;
 if(state.data)return true;
 if(state.pending)await state.pending;
 if(!state.data)await fetchData();
 return !!state.data;
}
function fetchData(manual=false){
 if(manual)state.fullRequested=true;
 if(state.pending)return state.pending;
 const pending=loadData(manual);
 state.pending=pending;
 return pending.finally(()=>{if(state.pending===pending)state.pending=null;});
}
async function loadData(manual=false){
 if(state.busy)return;
 state.busy=true;$("refresh-button").disabled=true;
 if(manual)$("notice").textContent="";
 try{
  const controller=new AbortController();
  const timer=setTimeout(()=>controller.abort(),60000);
  let data,manifest;
  try{
   const response=await fetch(STATUS_URL,{cache:"no-cache",signal:controller.signal});
   if(!response.ok)throw Error("Snapshot manifest HTTP "+response.status);
   manifest=validManifest(await response.json());
   if(!state.data&&!state.fullRequested&&!fullViews.has(state.view)&&manifest.overview){
    state.overview=compactOverview(manifest);render();reportSnapshot(state.overview);
    document.dispatchEvent(new CustomEvent("zeroguard:overview",{detail:{generatedAt:state.overview.generatedAt,sources:state.overview.sources}}));
    status(freshness()<12*3600000,"Overview "+(freshness()<12*3600000?"current":"outdated")+" · details on demand");return;
   }
   if(!manual&&state.data&&manifest.generatedAt===state.data.generatedAt&&
      (manifest.storage?.rawSha256||null)===(state.snapshotDigest||null)){
    reportSnapshot(state.data);
    return;
   }
   data=await getSnapshot(manifest,controller.signal);
  }finally{clearTimeout(timer);}
  state.data=data;state.overview=null;state.snapshotDigest=manifest.storage?.rawSha256||null;render();
  document.dispatchEvent(new CustomEvent("zeroguard:feed",{detail:{generatedAt:data.generatedAt,sources:data.sources,vulnerabilities:data.vulnerabilities.filter(v=>!v.nvdRejected&&(v.source||[]).length),allVulnerabilities:data.vulnerabilities}}));
  reportSnapshot(data);
 } catch(e){
  if(state.data){status(false,"Previously loaded · offline");$("notice").textContent="Could not retrieve a new snapshot: "+e.message+". Showing previously loaded data.";}
  else {status(false,state.overview?"Overview only · full evidence unavailable":"Data unavailable");$("notice").textContent="Intelligence snapshot unavailable: "+e.message+". Check Source health or repository Actions.";render();}
 } finally{state.busy=false;$("refresh-button").disabled=false;}
}
function priority(v){
 // Collection-level sorting convenience only; never an official or asset risk score.
 const epss=number(v.epss),cvss=number(v.cvss);
 return (v.inKEV===true?50:0)+(epss!==null&&epss>=0&&epss<=1?epss:0)*20+(cvss!==null&&cvss>=0&&cvss<=10?cvss:0)*2;
}
function compareNewest(a,b){
 return safe(b.published||b.displayDate||b.date).localeCompare(safe(a.published||a.displayDate||a.date))||b.id.localeCompare(a.id);
}
function comparePriority(a,b){return priority(b)-priority(a)||compareNewest(a,b);}
function priorityList(records){
 return records.filter(v=>!v.nvdRejected&&(v.source||[]).length).sort(comparePriority);
}
function category(v){return v.category||"it";}
function manufacturerNames(v){
 const useful=x=>typeof x==="string" && x.trim() && !/^(?:multiple vendors|various|unknown|unspecified|n\/a|na|null|none|not identified(?: in connected sources)?|manufacturer not established(?: by source)?|\*|-)$/i.test(x.trim());
 const named=Array.isArray(v.identityEvidence?.vendors)?v.identityEvidence.vendors:[];
 return [...new Set([...named,v.vendor].filter(useful).map(x=>x.trim()))];
}
function sourceTag(v){
 return v.inKEV?badge("Confirmed KEV","red"):badge("NVD","orange");
}
function badge(text,cls){return element("span","tag "+(cls||""),text);}
function bookmarkButton(id){
 const b=element("button","textbutton",watchlist.has(id)?"★ Saved":"☆ Save");
 b.type="button";b.setAttribute("aria-label","Toggle bookmark "+id);
 b.addEventListener("click",event=>{event.stopPropagation();if(watchlist.has(id))watchlist.delete(id);else watchlist.add(id);localStorage.setItem(WATCHLIST_KEY,JSON.stringify([...watchlist]));render();});
 return b;
}
function setMenu(open){
 $("sidebar").classList.toggle("open",open);
 $("mobile-menu").setAttribute("aria-expanded",String(open));
}
function goto(view,{route=true,focus=true}={}){
 if(!$(view)?.classList.contains("page"))return;
 state.view=view;
 document.querySelectorAll(".page").forEach(el=>el.classList.toggle("active",el.id===view));
 document.querySelectorAll(".nav").forEach(el=>{
 const active=el.dataset.view===view;el.classList.toggle("active",active);
 if(active)el.setAttribute("aria-current","page");else el.removeAttribute("aria-current");
 });
 const names={deception:"Deception lab",architecture:"Architecture Builder",overview:"Executive overview",vulnerabilities:"Vulnerability explorer",assets:"Asset exposure assessment",exploited:"Known exploited",ot:"OT / ICS intelligence",advisories:"News & advisories",search:"Research search",emerging:"Emerging reports",iocs:"IOC intelligence",bookmarks:"Your watchlist",academy:"Cybersecurity Academy","ot-academy":"OT / ICS Security Academy","xiot-academy":"xIoT & Internet of Things Academy","ai-academy":"AI Cybersecurity & Defensive AI Academy",knowledge:"Defender Handbook",labs:"IT & OT Cybersecurity Labs",toolbox:"Network Research Toolbox",health:"Source health",about:"About ZeroGuard"};
 $("view-title").textContent=names[view]||"ZeroGuard";
 setMenu(false);
 if(view!=="overview")renderView(view);
 if(fullViews.has(view)&&!state.data){
  $("notice").textContent="Loading complete verified intelligence. Search, matching and export are unavailable until verification finishes.";
  void requireFull();
 }
 if(route){
   const url=new URL(location.href),before=url.href;
   if(view==="overview")url.searchParams.delete("view");else url.searchParams.set("view",view);
   if(url.href!==before)history.pushState(null,"",url);
 }
 if(focus)$("view-title").focus({preventScroll:true});
}
function stat(label,count,subtitle,color){
 const div=element("div","stat");append(div,element("label","",label),element("strong",color||"",count.toLocaleString("en-US")),element("small","",subtitle));return div;
}
function renderOverview(){
 const d=state.data||state.overview;
 const o=state.data?null:state.overview;
 const records=state.data?.vulnerabilities||[];
 const exploited=records.filter(v=>v.inKEV);
 const high=records.filter(v=>number(v.cvss)!==null&&v.cvss>=9);
 const trending=records.filter(v=>number(v.epss)!==null&&v.epss>=.5);
 const ot=records.filter(v=>category(v)==="ot");
 const stats=$("stats");clear(stats);
 if(!d){stats.append(empty("Loading verified overview…"));return;}
 append(stats,stat("Tracked CVEs",o?.active??records.length,"NVD + CISA KEV"),stat("Confirmed exploited",o?.kev??exploited.length,"CISA KEV","risk"),stat("Critical CVSS",o?.severity[0]??high.length,"CVSS 9.0–10.0","warning"),stat("High EPSS",o?.epssHigh??trending.length,"≥ 50% model probability","good"));
 const highest=$("priority-list");clear(highest);
 if(!(o?.active??records.length))highest.append(empty("No intelligence snapshot loaded."));
 for(const v of (o?.priority||priorityList(records).slice(0,7))){
  const row=element("div","compact-row");const a=element("div");const link=element("button","textbutton",v.id);link.addEventListener("click",()=>openDetail(v.id));
  append(a,link,element("small","",[manufacturerNames(v).join(", "),v.product].filter(Boolean).join(" · ")||"Open CVE evidence"));
  append(row,a,append(element("div"),badge("CVSS "+score(v.cvss),number(v.cvss)>=9?"red":""),element("small","",v.inKEV?"CISA KEV · EPSS "+probability(v.epss):"KEV not established · EPSS "+probability(v.epss))));
  highest.append(row);
 }
 const preview=$("source-preview");clear(preview);
 const sources=Object.entries(d?.sources||{}).filter(([k])=>k!=="rss").slice(0,7);
 if(!sources.length)preview.append(empty("No source status yet."));
 for(const [name,val] of sources){const row=element("div","health-row");append(row,element("span","",name.replace("rss_","")),badge(val.partial?"Partial":val.ok?"Responded":"Failed",val.ok?"green":val.partial?"":"red"));preview.append(row);}
 const news=$("advisory-preview");clear(news);
 const recent=o?.recent||(d?.advisories?.length?d.advisories:d?.articles||[]).slice(0,5);
 if(!recent.length)news.append(empty("No current articles available."));
 for(const a of recent){const row=element("div","compact-row");const link=href(a.url);const title=element(link?"a":"span","",a.title);if(link){title.href=link;title.target="_blank";title.rel="noopener noreferrer";}append(row,append(element("div"),title,element("small","",a.source+" · "+date(a.date))));news.append(row);}
 const counts=[["Critical",records.filter(v=>number(v.cvss)!==null&&v.cvss>=9).length,"critical"],["High",records.filter(v=>number(v.cvss)!==null&&v.cvss>=7&&v.cvss<9).length,"high"],["Medium",records.filter(v=>number(v.cvss)!==null&&v.cvss>=4&&v.cvss<7).length,"medium"],["Low",records.filter(v=>number(v.cvss)!==null&&v.cvss<4).length,"low"],["Unscored",records.filter(v=>number(v.cvss)===null).length,""]];
 const chart=$("severity-chart");clear(chart);
 for(const [i,[name,n,col]] of counts.entries()){const count=o?.severity[i]??n;const row=element("div","chartrow");const track=element("div","track");const fill=element("div","fill "+col);fill.style.width=((o?.active??records.length)?Math.max(count/(o?.active??records.length)*100,0):0)+"%";append(track,fill);append(row,element("span","",name),track,element("strong","",String(count)));chart.append(row);}
}
function toolbar(scope){
 const bar=element("div","toolbar");
 const search=element("input");search.type="search";search.placeholder="Search CVE, vendor, product, description…";search.setAttribute("aria-label","Search vulnerabilities");search.value=state.filters[scope]?.query||"";
 const select=element("select");select.setAttribute("aria-label","Filter severity");for(const [v,t] of [["all","All severities"],["critical","Critical"],["high","High"],["medium","Medium"],["low","Low"],["unscored","Unscored"]]){const opt=element("option","",t);opt.value=v;select.append(opt);}select.value=state.filters[scope]?.severity||"all";
 const manufacturer=element("select");manufacturer.setAttribute("aria-label","Filter manufacturer evidence");
 for(const [value,label] of [["all","All manufacturer evidence"],["review","Needs manufacturer evidence"]]){
  const option=element("option","",label);option.value=value;manufacturer.append(option);
 }
 manufacturer.value=state.filters[scope]?.manufacturer||"all";
 const order=element("select");order.setAttribute("aria-label","Sort vulnerabilities");for(const [v,t] of [["date","Newest first"],["priority","Priority"],["cvss","CVSS"],["epss","EPSS"]]){const opt=element("option","",t);opt.value=v;order.append(opt);}order.value=state.filters[scope]?.sort||"date";
 function change(){state.filters[scope]={query:search.value,severity:select.value,sort:order.value,manufacturer:manufacturer.value};state.pages[scope]=1;renderView(scope);const fresh=document.querySelector("#"+scope+"-table input");if(fresh){fresh.focus();fresh.setSelectionRange(search.selectionStart||fresh.value.length,search.selectionEnd||fresh.value.length);}}
 // Search is debounced to avoid focus churn and slow re-render on each keystroke.
 let timer;search.addEventListener("input",()=>{clearTimeout(timer);timer=setTimeout(change,180);});
 select.addEventListener("change",change);order.addEventListener("change",change);
 manufacturer.addEventListener("change",change);append(bar,search,select,manufacturer,order);return bar;
}
function severity(v){if(number(v.cvss)===null)return "unscored";if(v.cvss>=9)return "critical";if(v.cvss>=7)return "high";if(v.cvss>=4)return "medium";return "low";}
function renderTable(scope,rows,target){
 const el=$(target);clear(el);
 const settings=state.filters[scope]||{};const query=(settings.query||"").trim().toLowerCase();
 let filtered=rows.filter(v=>(!query||[v.id,...manufacturerNames(v),v.product,v.description,...(v.affectedSystems||[]).flatMap(a=>[a.name,a.version,a.source]),...(v.cwe||[])].some(t=>safe(t).toLowerCase().includes(query)))&&(!settings.severity||settings.severity==="all"||severity(v)===settings.severity));
 const sort=settings.sort||"date";
 const evidenceReviewCount=filtered.filter(v=>!manufacturerNames(v).length).length;
 if(settings.manufacturer==="review")filtered=filtered.filter(v=>!manufacturerNames(v).length);
 filtered.sort((a,b)=>sort==="cvss"?(number(b.cvss)??-1)-(number(a.cvss)??-1):sort==="epss"?(number(b.epss)??-1)-(number(a.epss)??-1):sort==="date"?compareNewest(a,b):comparePriority(a,b));
 el.append(toolbar(scope),element("p","muted",evidenceReviewCount+" records need manufacturer evidence in this result set."));
 const wrap=element("div","tablebox");
 const scroll=element("div","table-scroll");const table=element("table","datatable");const thead=element("thead");const tr=element("tr");
 for(const field of ["CVE / actions","Product","Affected systems","CVSS","EPSS 30d","Exploitation","Date","Source"])tr.append(element("th","",field));thead.append(tr);table.append(thead);
 const tbody=element("tbody");const per=25;const page=Math.max(1,Math.min(state.pages[scope]||1,Math.ceil(filtered.length/per)||1));state.pages[scope]=page;
 for(const v of filtered.slice((page-1)*per,page*per)){
 const row=element("tr");
 const first=element("td");const id=element("button","cve-link",v.id);id.addEventListener("click",()=>openDetail(v.id));append(first,id,element("div","",null));first.lastChild.append(bookmarkButton(v.id));
 const vendor=element("td"), names=manufacturerNames(v);
  if(names.length)vendor.append(element("span","vendor",names.join(", ")));
  else {const review=element("button","textbutton","Review source evidence");review.addEventListener("click",()=>openDetail(v.id));vendor.append(review);}
  if(v.product)vendor.append(element("span","product",v.product));
 const sys=element("td");const systems=v.affectedSystems||[];
 append(sys,element("span","vendor",v.affectedSystemLabel||"Not identified in connected sources"),element("span","product",systems.length?(systems[0].version||"")+" · "+systems[0].source:"Source evidence unavailable"));
 if(systems.length>1)sys.append(element("small","muted","+"+(systems.length-1)+" more; open CVE"));
 append(row,first,vendor,sys,element("td","",score(v.cvss)),element("td","",probability(v.epss)));
 const exploited=element("td");exploited.append(v.inKEV?badge("Confirmed", "red"):badge("Not established", ""));
 if(scope==="exploited"&&v.inKEV){
   const action=element("button","textbutton kev-review","View recommended action");action.setAttribute("aria-label","View recommended action for "+v.id);
   action.addEventListener("click",()=>openDetail(v.id));exploited.append(action);
 }row.append(exploited);
 append(row,element("td","",date(v.published||v.displayDate||v.date)),element("td","",Array.isArray(v.source)?v.source.join(", "):"—"));tbody.append(row);
 }
 if(!filtered.length){const row=element("tr");const cell=element("td","empty","No matching vulnerabilities in the loaded snapshot.");cell.colSpan=8;row.append(cell);tbody.append(row);}
 table.append(tbody);scroll.append(table);wrap.append(scroll);
 const foot=element("div","footbar");const buttons=element("div","pagebuttons");const prev=element("button","", "← Previous"),next=element("button","","Next →");prev.disabled=page===1;next.disabled=page*per>=filtered.length;prev.addEventListener("click",()=>{state.pages[scope]=page-1;renderView(scope);});next.addEventListener("click",()=>{state.pages[scope]=page+1;renderView(scope);});append(buttons,prev,next);append(foot,element("span","",filtered.length+" results · Page "+page+" of "+(Math.ceil(filtered.length/per)||1)),buttons);wrap.append(foot);el.append(wrap);
}
function openDetail(id){
 if(!state.data){void requireFull().then(ok=>{if(ok)openDetail(id);});return;}
 const v=state.data?.vulnerabilities.find(row=>row.id===id);if(!v)return;
 const dialog=$("detail"),body=$("detail-body");clear(body);
 body.append(element("div","eyebrow","VULNERABILITY INTELLIGENCE"),element("h2","",v.id),element("p","muted",[manufacturerNames(v).join(", "),v.product].filter(Boolean).join(" · ")||"Source evidence"));
 if(v.inKEV)body.append(kevActionPanel(v));
 const grid=element("div","detail-grid");
 for(const [name,value] of [["CVSS",score(v.cvss)],["EPSS 30-day",probability(v.epss)],["Known exploitation",v.inKEV?"CISA KEV confirmed":"Not confirmed by connected KEV"],["Category",v.category||"Unknown"],["Published",date(v.published||v.displayDate||v.date)],["Agency due date",date(v.dueDate)],["Ransomware use",v.ransomwareUse||"Not assessed"],["Patch deployed?","Not assessed — requires asset evidence"]]){
 const cell=element("div");append(cell,element("small","",name),element("strong","",value));grid.append(cell);
 }body.append(grid);
 for(const [title,content] of [["Description",v.description],["Verified vendor remediation",v.remediation?.details||"No product-specific fix verified in the connected advisories. Check the vendor bulletin before treating CISA guidance as a patch instruction."],["CWE",Array.isArray(v.cwe)?v.cwe.join(", "):""]]){
 if(content){body.append(element("h3","spaced",title),element("p","wrap",content));}}
 if(v.remediation?.details){
  body.append(element("p","muted","Source: "+(v.remediation.source||"CISA CSAF")+" · "+(v.remediation.category||"not classified")+" · Published/updated: "+date(v.remediation.updated)));
  for(const [label,url] of [["Vendor advisory / patch instructions",v.remediation.vendorUrl],["Official CISA CSAF evidence",v.remediation.advisoryUrl]]){
   if(href(url)){const link=element("a","button secondary",label+" ↗");link.href=href(url);link.target="_blank";link.rel="noopener noreferrer";link.style.marginRight="8px";body.append(link);}
  }
 }
 if(v.identityEvidence){const info=v.identityEvidence;body.append(element("h3","spaced","Product identity provenance"),element("p","muted",info.status+" · "+(info.source||"No structured source evidence")));if(info.vendors?.length)body.append(element("p","wrap","Manufacturers: "+info.vendors.join(", ")));if(info.products?.length)body.append(element("p","wrap","Products: "+info.products.join(", ")));}
 if(!manufacturerNames(v).length)body.append(element("p","muted","This record needs manufacturer evidence. Check the original advisory links below before assigning this CVE to a device."));
 body.append(element("h3","spaced","Affected systems and versions"));
 const affected=v.affectedSystems||[];
 if(!affected.length)body.append(element("p","muted","Not identified in connected sources. Check the primary vendor advisory; this does not indicate safety."));
 for(const system of affected){const block=element("div","compact-row");const info=element("div");append(info,element("strong","",system.name),element("small","",(system.version||"Version unknown")+" · "+system.source));block.append(info);if(href(system.url)){const a=element("a","textbutton","Evidence ↗");a.href=href(system.url);a.target="_blank";a.rel="noopener noreferrer";block.append(a);}body.append(block);}
 const links=element("div","spaced");for(const [title,url] of [["Official CVE record","https://www.cve.org/CVERecord?id="+id],["Official NVD record","https://nvd.nist.gov/vuln/detail/"+id],["CISA KEV catalog",KEV_URL],["FIRST EPSS","https://www.first.org/epss/"]]){
 const link=element("a","button secondary",title+" ↗");link.href=url;link.target="_blank";link.rel="noopener noreferrer";link.style.marginRight="8px";links.append(link);
 }body.append(links);dialog.showModal();
}
function renderArticles(target,articles){
 const root=$(target);clear(root);if(!articles.length){root.append(empty("No articles available from the latest successful collector run."));return;}
 for(const item of articles){const card=element("article","article");append(card,element("span","",item.source||"Publisher"),element("h3","",item.title),element("small","",date(item.date)));
 if(item.status)card.append(element("p","muted",item.status));
 if(item.reportedZeroDay)card.append(element("p","muted","Reported zero-day mention · not independently verified."));
 const url=href(item.url);if(url){const a=element("a","", "Read original source ↗");a.href=url;a.target="_blank";a.rel="noopener noreferrer";card.append(element("div"),a);}root.append(card);}
}
function renderReports(){
 renderArticles("emerging-list",state.data?.reports||[]);
}
function renderIOCs(){
 const root=$("ioc-list");clear(root);const data=state.data?.indicators||[];
 root.append(element("p","muted",data.length+" source-attributed reported indicators. Reputation feeds are not proof of compromise; verify locally before taking action. Indicators are intentionally not clickable."));
 const items=element("div","panel");if(!data.length)items.append(empty("No published IOC reputation indicators in this snapshot. Check Source health for retrieval errors."));
 for(const ioc of data.slice(0,100)){const row=element("div","compact-row");const left=element("div","wrap");append(left,element("strong","",ioc.value),element("small","",ioc.threat+" · "+date(ioc.date)+" · "+ioc.source));const controls=element("div");const copy=element("button","textbutton","Copy");copy.addEventListener("click",()=>navigator.clipboard?.writeText(ioc.value));const link=href(ioc.evidence);append(controls,copy);if(link){const a=element("a","textbutton"," Evidence ↗");a.href=link;a.target="_blank";a.rel="noopener noreferrer";controls.append(a);}append(row,left,controls);items.append(row);}root.append(items);
}
function renderHealth(){
 const root=$("health-list");clear(root);const d=state.data;if(!d){root.append(empty("No snapshot loaded. Check the GitHub Actions workflow and publish a validated snapshot."));return;}
 const header=element("div","panel");append(header,element("h3","","Dataset freshness"),element("p","muted","Ingested at "+d.generatedAt+" · "+(freshness()/3600000).toFixed(1)+" hours ago"),element("p","muted","A source failure doesn't erase past enrichment; check individual source outcomes and timestamps before taking decisions."));root.append(header);
 for(const [name,details] of Object.entries(d.sources)){const panel=element("div","panel spaced");append(panel,element("h3","",name),element("p",details.ok?"good":"risk",details.partial?"Collection incomplete":details.ok?"Collection successful":"Collection failed"),element("p","muted",details.error||""));if(details.count!==undefined)panel.append(element("p","muted",(details.collectorVersion===2?"Fetched entries this run (overlap possible): ":"Items: ")+details.count));if(details.totalResults!=null)panel.append(element("p","muted","Window progress: "+details.processed+" / "+details.totalResults));if(details.scope)panel.append(element("p","muted",details.scope));if(details.url&&href(details.url)){const a=element("a","", "Official source ↗");a.href=href(details.url);a.target="_blank";a.rel="noopener noreferrer";panel.append(a);}root.append(panel);}
}
function renderView(view){
 if(!state.data&&fullViews.has(view)){
  const targets={vulnerabilities:"vulnerability-table",exploited:"exploited-table",ot:"ot-table",advisories:"article-list",iocs:"ioc-list",emerging:"emerging-list",bookmarks:"watchlist-table",health:"health-list",search:"global-results"};
  if(targets[view]){const root=$(targets[view]);clear(root);root.append(empty("Complete verified intelligence is not loaded yet. Wait for verification or retry Refresh."));}
  return;
 }
 const all=state.data?.vulnerabilities||[];
 if(view==="vulnerabilities")renderTable(view,all,"vulnerability-table");
 else if(view==="exploited")renderTable(view,all.filter(v=>v.inKEV),"exploited-table");
 else if(view==="ot"){renderTable(view,all.filter(v=>category(v)==="ot"),"ot-table");const root=$("ics-list");clear(root);for(const a of (state.data?.advisories||[]).slice(0,15)){const row=element("div","compact-row");const link=element("a","",a.title);link.href=href(a.url)||"#";link.target="_blank";link.rel="noopener noreferrer";append(row,append(element("div"),link,element("small","",date(a.date))));root.append(row);}if(!root.childNodes.length)root.append(empty("CISA CSAF advisory data not available."));}
 else if(view==="advisories")renderArticles("article-list",state.data?.articles||[]);
 else if(view==="iocs")renderIOCs();
 else if(view==="emerging")renderReports();
 else if(view==="bookmarks")renderTable(view,all.filter(v=>watchlist.has(v.id)),"watchlist-table");
 else if(view==="health")renderHealth();
 else if(view==="search")renderGlobalSearch();
}
function render(){renderOverview();renderView(state.view);}
function exportCSV(){
 if(!state.data){void requireFull().then(ok=>{if(ok)exportCSV();});return;}
 const records=state.data?.vulnerabilities||[];if(!records.length)return;
 const columns=["id","vendor","product","affectedSystemLabel","affectedSystemCount","category","cvss","epss","inKEV","published","date","dueDate","actionStatus","action","kevAction","description"];
 function quoted(val){let s=String(val??"");if(/^[=+\-@\t\r]/.test(s))s="'"+s;return '"'+s.replaceAll('"','""')+'"';}
 const csv=[columns.join(","),...records.map(v=>columns.map(k=>quoted(k==="vendor"?manufacturerNames(v).join("; "):v[k])).join(","))].join("\r\n");
 const blob=new Blob([csv],{type:"text/csv;charset=utf-8"}),url=URL.createObjectURL(blob);
 const a=document.createElement("a");a.href=url;a.download="zeroguard-intelligence-"+date(new Date().toISOString())+".csv";document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
}

function globalMatches(term,limit=100){
 const tokens=term.toLowerCase().trim().split(/\s+/).filter(Boolean);
 if(!tokens.length)return [];
 const items=[];
 function push(kind,label,subtitle,url,view,ref,fields){
  const str=fields.map(s=>safe(s)).join(" ").toLowerCase();
  if(!tokens.every(t=>str.includes(t)))return;
  let weight=0;for(const t of tokens){if(label.toLowerCase().includes(t))weight+=15;else if(fields.slice(0,4).join(" ").toLowerCase().includes(t))weight+=8;else weight+=2;}
  items.push({kind,label,subtitle,url,view,ref,weight});
 }
 const d=state.data||{};
 for(const v of d.vulnerabilities||[]){
  const systems=v.affectedSystems||[];
  push("CVE",v.id,(v.affectedSystemLabel||"Affected system unknown")+" · CVSS "+score(v.cvss),null,"vulnerabilities",v.id,
   [v.id,...manufacturerNames(v),v.product,v.affectedSystemLabel,v.description,v.action,v.kevAction,
    ...systems.flatMap(a=>[a.name,a.version,a.source]),...(v.cwe||[])]);
 }
 for(const [kind,entries,view] of [["Advisory",d.advisories,"ot"],["News",d.articles,"advisories"],["Emerging",d.reports,"emerging"]]){
  for(const item of entries||[])push(kind,item.title,item.source+" · "+date(item.date),item.url,view,null,
   [item.title,item.source,item.advisoryId,item.ecosystem,item.status,...(item.cves||[])]);
 }
 for(const ioc of d.indicators||[])push("IOC",ioc.value,ioc.source+" · "+ioc.threat,ioc.evidence,"iocs",ioc.value,[ioc.value,ioc.type,ioc.threat,ioc.source,ioc.tags]);
 const rank={CVE:5,Advisory:4,Emerging:3,News:2,IOC:1};
 return items.sort((a,b)=>b.weight-a.weight||(rank[b.kind]||0)-(rank[a.kind]||0)).slice(0,limit);
}
function renderGlobalSearch(){
 const root=$("global-results");clear(root);
 if(!state.data){root.append(empty("Complete verified intelligence is not loaded yet. Wait for verification or retry Refresh."));return;}
 const input=$("global-query");const term=input.value.trim();
 if(!term){root.append(empty("Enter a keyword or product name to search all dashboard intelligence."));return;}
 const results=globalMatches(term);
 const counts={};for(const r of results)counts[r.kind]=(counts[r.kind]||0)+1;
 root.append(element("p","muted",results.length+" matching entries (top 100) · "+Object.entries(counts).map(([k,v])=>k+": "+v).join(" · ")));
 if(!results.length){root.append(empty("No indexed matches. A missing match does not prove a system is secure."));return;}
 for(const result of results){
  const row=element("div","compact-row"),left=element("div","wrap");
  append(left,badge(result.kind,result.kind==="CVE"?"orange":""),element("strong","", " "+result.label),element("small","",result.subtitle));
  const btn=element("button","textbutton",result.kind==="CVE"?"Open CVE →":"Open entry →");
  btn.addEventListener("click",()=>{
   if(result.kind==="CVE"){goto("vulnerabilities");openDetail(result.ref);return;}
   goto(result.view);
   if(result.kind==="IOC"){const q=$("ioc-list");q.querySelectorAll(".compact-row").forEach(el=>{if(el.textContent.includes(result.ref)){el.scrollIntoView?.({block:"center"});el.style.outline="1px solid var(--blue)";}});}
   else if(href(result.url)){window.open(href(result.url),"_blank","noopener,noreferrer");}
  });
  append(row,left,btn);root.append(row);
 }
}
function doGlobalSearch(){goto("search");renderGlobalSearch();}
$("global-search-open").addEventListener("click",()=>{goto("search");$("global-query").focus();});
$("global-search-button").addEventListener("click",doGlobalSearch);
$("global-query").addEventListener("keydown",event=>{if(event.key==="Enter")doGlobalSearch();});
document.addEventListener("keydown",event=>{if((event.ctrlKey||event.metaKey)&&event.key.toLowerCase()==="k"){event.preventDefault();goto("search");$("global-query").focus();}});

document.addEventListener("zeroguard:load-full",()=>{void requireFull();});
document.addEventListener("zeroguard:open-cve",e=>{goto("vulnerabilities");openDetail(e.detail.id);});
document.querySelectorAll(".nav").forEach(b=>b.addEventListener("click",()=>goto(b.dataset.view)));
document.querySelectorAll("[data-go]").forEach(b=>b.addEventListener("click",()=>{
 if(b.dataset.go==="vulnerabilities"&&b.dataset.sort==="priority"){
  state.filters.vulnerabilities={sort:"priority"};state.pages.vulnerabilities=1;
 }
 goto(b.dataset.go);
}));
$("mobile-menu").addEventListener("click",()=>{
 const open=!$("sidebar").classList.contains("open");setMenu(open);
 if(open)$("sidebar").querySelector(".nav.active,.nav")?.focus();
});
document.addEventListener("keydown",event=>{
 if(event.key==="Escape"&&$("sidebar").classList.contains("open")){setMenu(false);$("mobile-menu").focus();}
});
$("refresh-button").addEventListener("click",()=>fetchData(true));
$("export-button").addEventListener("click",exportCSV);
function fromURL(){
 const requested=new URLSearchParams(location.search).get("view")||"overview";
 goto($(requested)?.classList.contains("page")?requested:"overview",{route:false,focus:false});
}
window.addEventListener("popstate",fromURL);
fromURL();
if(!state.pending)fetchData();
setInterval(fetchData,POLL_INTERVAL);
})();
