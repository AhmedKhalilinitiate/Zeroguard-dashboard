(()=> {
"use strict";
const $=id=>document.getElementById(id),api=window.ZGObservations;
function el(tag,text,cls){
 const e=document.createElement(tag);e.textContent=text;if(cls)e.className=cls;return e;
}
let generation=0,events=[],page=0,map=new Map(),assets=null,date="",assessed="";
const kind=$("obs-kind"),status=$("obs-status");
for(const [key,name] of Object.entries(api.labels))kind.add(new Option(name,key));
function describe(id){
 const c=api.correlate(id,map,assessed===date?assets:null);
 const info=c.found?[c.vendor,c.product].filter(Boolean).join(" · "):"No active snapshot match";
 const kev=c.kev===null?"unknown":c.kev?"listed":"not listed in snapshot";
 const epss=c.epss===null?"unknown":Number((c.epss*100).toPrecision(4))+"%";
 const hits=!c.found?"Asset applicability unknown":c.matches===null?"Assets not assessed":c.matches+" version matches · "+c.leads+" review leads";
 const row=el("div","","obs-ref");
 row.append(el("strong",id+" · "+info),el("div","CISA KEV "+kev+" · EPSS "+epss+" · "+hits));
 return row;
}
function render(){
 $("obs-feed").textContent=date?"Public intelligence snapshot · "+date:"No public snapshot loaded. Intelligence is unknown.";
 const metrics=$("obs-metrics");metrics.replaceChildren();
 for(const type of ["FINGERPRINTING","LOGIN","EXPLOITATION"]){
  const cell=el("div",api.labels[type]);
  cell.prepend(el("strong",events.filter(e=>e.kind===type).length));metrics.append(cell);
 }
 const rows=events.filter(e=>!kind.value||kind.value===e.kind),start=page*10,list=$("obs-list");
 list.replaceChildren();
 if(!rows.length)list.append(el("p",events.length?"No events match this filter.":"No accepted events.","muted"));
 for(const e of rows.slice(start,start+10)){
  const row=el("article","","obs-event");
  row.append(el("time",e.time.replace("T"," ").replace("Z"," UTC")),el("h4",api.labels[e.kind]+(e.port?" · Port "+e.port:"")));
  if(e.aliases.length)row.append(el("div","Local indicators · "+e.aliases.join(", "),"muted"));
  for(const id of e.ids)row.append(describe(id));
  row.append(el("p",api.advice[e.kind]));list.append(row);
 }
 $("obs-count").textContent=rows.length?(start+1)+"–"+Math.min(start+10,rows.length)+" of "+rows.length:"0 events";
 $("obs-prev").disabled=!page;$("obs-next").disabled=start+10>=rows.length;
}
window.ZGDeceptionUI={assessment(findings,stamp){assets=api.aggregate(findings);assessed=stamp;render();}};
document.addEventListener("zeroguard:feed",({detail})=>{
 map=api.intelligence(detail);date=detail.generatedAt;render();
});
function clear(){
 generation++;events=[];page=0;kind.value="";$("obs-file").value="";
 status.textContent="No log loaded. Choose a file or try the example.";render();
}
function load(bytes,label){
 try{
  const r=api.parse(bytes);events=r.events;
  status.textContent=label+" · "+events.length+" accepted · "+r.duplicates+" duplicates · "+r.rejected+" rejected"+
   (r.bad.length?" · First rejected lines "+r.bad.join(", "):"");
 }catch(e){status.textContent=e.message;}
 render();
}
$("obs-clear").onclick=clear;
window.addEventListener("pagehide",clear);
$("obs-file").onchange=async e=>{
 const file=e.target.files[0];if(!file)return;
 clear();const ticket=generation;
 if(file.size>api.limits.bytes){status.textContent="File exceeds 2 MiB. Nothing imported.";return;}
 status.textContent="Reading locally…";
 try{
  const bytes=new Uint8Array(await file.arrayBuffer());
  if(ticket===generation)load(bytes,"Unverified local observations");
 }catch{if(ticket===generation)status.textContent="Unable to read this file.";}
};
$("obs-example").onclick=()=>{
 clear();
 const lines=["FINGERPRINTING","LOGIN","EXPLOITATION"].map((veredict,i)=>JSON.stringify({
  veredict,ts:"2025-04-03 10:0"+i+":00",dst_port:443,cve:i===2?"CVE-2021-44228":null,iocs:{hosts:["example.invalid"]}
 }));
 load(new TextEncoder().encode(lines.join("\n")),"Synthetic example");
};
kind.onchange=()=>{page=0;render();};
$("obs-prev").onclick=()=>{page--;render();};
$("obs-next").onclick=()=>{page++;render();};
function invalidate(){
 $("dec-score").textContent="Run again to verify this configuration.";$("dec-checks").replaceChildren();
}
for(const select of document.querySelectorAll("#decoy-lab select"))select.onchange=invalidate;
function run(){
 invalidate();
 const r=window.ZGDecoyLab.run({site:$("dec-site").value,isolation:$("dec-boundary").value,
  online:$("dec-online").value==="on",logging:$("dec-logging").value});
 $("dec-score").textContent=r.label+" · "+r.checks.filter(c=>c.pass).length+"/6 checks · "+r.receipts.length+"/3 collector records · "+(r.pass?"Verified in lab":"Repair required");
 for(const c of r.checks){
  const d=el("details","","obs-check"),s=el("summary","");
  s.append(el("strong",c.pass?"PASS · ":"FAIL · ",c.pass?"obs-pass":"obs-fail"),api.labels[c.name]||c.name," — "+c.detail);
  d.append(s);
  for(const t of c.traces){
   d.append(el("b",t.from+" → "+t.to+" · "+t.service+" · gate "+t.decision+" · "+t.reason),
    el("pre",t.steps.join("\n")||"No forwarded frames"));
  }
  $("dec-checks").append(d);
 }
}
$("dec-run").onclick=run;
render();run();
})();
