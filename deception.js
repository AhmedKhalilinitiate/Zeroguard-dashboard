/* Local JSONL projection. Never put source strings into diagnostics, markup or storage. */
(function(root){
"use strict";
const limits={bytes:2097152,lines:5000,line:65536,depth:16,indicators:32};
const labels={FINGERPRINTING:"Reconnaissance",LOGIN:"Login attempt",EXPLOITATION:"Recognized attempt",UNKNOWN:"Unclassified",DISCARD:"Noise",ERROR:"Sensor error"};
const advice={
 FINGERPRINTING:"Check whether an authorized inventory job explains the probe. Review the decoy boundary.",
 LOGIN:"Review authentication telemetry and access restrictions. Verify any successful session separately.",
 EXPLOITATION:"Confirm product and version applicability. Check independent endpoint and network evidence before escalating.",
 UNKNOWN:"Review sensor coverage in your approved private environment.",
 DISCARD:"Review filtering before changing alert thresholds.",
 ERROR:"Check sensor health and parser coverage. Treat this as a visibility gap."
};
const object=x=>x!==null&&typeof x==="object"&&!Array.isArray(x);
const check=(ok,reason)=>{if(!ok)throw Error(reason);};
const cve=/^CVE-(?:1999|20\d{2})-(?!0+$)(?:\d{4}|[1-9]\d{4,18})$/;
function record(line){
 const value=JSON.parse(line);
 check(object(value),"schema");
 // JSON.parse accepts duplicate properties. Check even escaped names before trusting any.
 const stack=[];
 for(const token of line.matchAll(/"(?:[^"\\]|\\.)*"\s*:?|[{}\[\]]/g)){
  const s=token[0];
  if(s==="{"||s==="["){stack.push(new Set());check(stack.length<=limits.depth,"depth");}
  else if(s==="}"||s==="]")stack.pop();
  else if(s.endsWith(":")){
   const key=JSON.parse(s.slice(0,-1)),keys=stack.at(-1);
   check(!keys.has(key),"duplicate field");keys.add(key);
  }
 }
 return value;
}
function timestamp(ts){
 check(typeof ts==="string"&&/^(?:19|20)\d\d-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:\.\d{1,3})?Z?$/.test(ts),"timestamp");
 check(ts[10]===" "||ts.endsWith("Z"),"timestamp");
 const iso=ts.replace(" ","T").replace(/Z$/,"")+"Z",date=new Date(iso);
 check(Number.isFinite(+date)&&date.toISOString().slice(0,19)===iso.slice(0,19),"timestamp");
 return date.toISOString();
}
function references(r){
 const ids=new Set();
 for(const field of ["cve","exploit_ref"]){
  const raw=r[field];
  if(raw==null||raw==="")continue;
  const values=Array.isArray(raw)?raw:[raw];
  check(values.length<=8,"references");
  for(const s of values){
   check(typeof s==="string"&&s.length<=1024,"reference");
   if(field==="exploit_ref"&&!/^CVE[-_]/i.test(s.trim()))continue;
   for(const part of s.split(",")){
    const key=part.trim().toUpperCase();
    check(cve.test(key),"CVE");ids.add(key);
   }
  }
 }
 if(!ids.size&&typeof r.rule==="string"&&/^CVE_\d{4}_\d{4,19}$/.test(r.rule)){
  const key=r.rule.replaceAll("_","-");check(cve.test(key),"CVE");ids.add(key);
 }
 check(ids.size<=8,"references");
 return [...ids].sort();
}
function parse(bytes){
 check(bytes instanceof Uint8Array&&bytes.length<=limits.bytes,"Select a UTF-8 JSONL file up to 2 MiB.");
 let text;
 try{text=new TextDecoder("utf-8",{fatal:true}).decode(bytes);}catch{throw Error("Invalid UTF-8. Nothing imported.");}
 const events=[],seen=new Set(),tokens=new Map(),bad=[];
 let duplicates=0,rejected=0,n=0,start=0;
 while(start<text.length){
  check(++n<=limits.lines,"More than 5,000 lines. Nothing imported.");
  const stop=text.indexOf("\n",start),raw=text.slice(start,stop<0?text.length:stop);
  start=stop<0?text.length:stop+1;
  check(raw.length<=limits.line&&new TextEncoder().encode(raw).length<=limits.line,"Line exceeds 64 KiB. Nothing imported.");
  const line=raw.trim();if(!line)continue;
  try{
   const r=record(line),time=timestamp(r.ts),kind=r.veredict;
   check(typeof kind==="string"&&Object.hasOwn(labels,kind),"verdict");
   check(r.dst_port==null||Number.isInteger(r.dst_port)&&r.dst_port>=1&&r.dst_port<=65535,"port");
   const ids=references(r),indicators=[];
   if(r.iocs!==undefined){
    check(object(r.iocs),"indicators");
    for(const name of ["hosts","urls","tools"]){
     const list=r.iocs[name]===undefined?[]:r.iocs[name];
     check(Array.isArray(list)&&list.length<=limits.indicators,"indicators");
     for(const item of list){
      check(typeof item==="string"&&item.length>0&&item.length<=2048,"indicator");
      indicators.push([name,item]);
     }
    }
   }
   check(indicators.length<=limits.indicators,"indicators");
   if(seen.has(line)){duplicates++;continue;}
   seen.add(line);
   const aliases=indicators.map(([name,item])=>{
    const key=name+"|"+item;
    if(!tokens.has(key))tokens.set(key,name.slice(0,-1)+" #"+(tokens.size+1));
    return tokens.get(key);
   });
   events.push({time,kind,ids,port:r.dst_port??null,aliases:[...new Set(aliases)]});
  }catch{rejected++;if(bad.length<5)bad.push(n);}
 }
 events.sort((a,b)=>b.time.localeCompare(a.time));
 return {events,duplicates,rejected,bad};
}
function intelligence(feed){
 const map=new Map();
 for(const v of feed?.vulnerabilities||[]){
  if(v.nvdRejected||!cve.test(v.id))continue;
  const kev=feed.sources?.kev?.ok===true&&typeof v.inKEV==="boolean"&&(!v.inKEV||Array.isArray(v.source)&&v.source.includes("CISA KEV"))?v.inKEV:null;
  const epss=feed.sources?.epss?.ok===true&&Number.isFinite(v.epss)&&v.epss>=0&&v.epss<=1?v.epss:null;
  map.set(v.id,{kev,epss,vendor:(v.vendor||"Unspecified").toString().slice(0,100),product:(v.product||"").toString().slice(0,100)});
 }
 return map;
}
function aggregate(findings){
 if(!Array.isArray(findings))return null;
 const counts=new Map();
 for(const f of findings){
  const row=counts.get(f.cve)||{matches:0,leads:0};
  if(f.status==="version-match")row.matches++;else row.leads++;
  counts.set(f.cve,row);
 }
 return counts;
}
function correlate(id,map,assets){
 const info=map.get(id),hits=assets?.get(id);
 return {id,found:!!info,kev:info?.kev??null,epss:info?.epss??null,vendor:info?.vendor,product:info?.product,
  matches:info&&assets?hits?.matches??0:null,leads:info&&assets?hits?.leads??0:null};
}
const api={limits,labels,advice,parse,intelligence,aggregate,correlate};
if(typeof module==="object"&&module.exports)module.exports=api;else root.ZGObservations=api;
})(globalThis);
