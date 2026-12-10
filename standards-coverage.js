(function(root){
"use strict";
const hints={
 csf:{"PR.IR-01":["network","Restricted inter-zone flows"],"ID.AM-03":["","Documented lab network flow export"],"PR.PS-01":["","Illustrative policy version and rollback"],"PR.PS-04":["","Synthetic log generation and forwarding"],"DE.CM-01":["","Passive IDS visibility and network monitoring"],"DE.CM-09":["","Synthetic endpoint agent evidence"]},
 ecc:{"2-5-3-1":["network","Network segmentation and default deny"],"2-5-3-5":["network","Approved versus denied services"],"2-5-3-6":["","Inline IPS marker test"],"2-3-3-1":["","Synthetic endpoint protection outcomes"],"2-12-3-3":["","SIEM event receipt; not vendor or retention proof"],"2-12-3-4":["","Log and monitoring design; continuous operation not tested"]},
 otcc:{"2-4-1-1":["network","Corporate/OT separation in this topology"],"2-4-1-6":["network","Limited flows between modeled zones"],"2-4-1-9":["network","Direct corporate-to-control denial only; jump-host hardening not tested"],"2-4-1-13":["","Dedicated DMZ in the model"],"2-4-1-16":["","Topology and flow export; lifecycle review remains open"],"2-11-1-7":["","Synthetic detection; not proof of real OT analysis"]},
 sp53:{"SC-7":["network","Virtual boundary protection only"],"AC-4":["network","Modeled information-flow enforcement"],"CM-3":["","Demonstration of activation and rollback; approvals outside lab"],"SI-4":["","IDS/IPS and endpoint monitoring scenarios"],"AU-12":["","Synthetic event generation"],"AU-6":["","SIEM routing demonstration; review process unverified"]}
};
function applicableHint(key,id,track){return key==="otcc"&&track!=="ot"?undefined:hints[key]?.[id];}
function clean(value,n){return typeof value==="string"?value.trim().slice(0,n):"";}
function parse(input){
 if(typeof input!=="string"||input.length>250000)throw Error("Import limit: 250,000 characters.");
 const obj=JSON.parse(input);
 if(!obj||!clean(obj.title,90)||!clean(obj.version,70)||!Array.isArray(obj.rows)||obj.rows.length<1||obj.rows.length>2000)
  throw Error("Include title, version, and 1–2,000 rows.");
 const seen=new Set(),rows=obj.rows.map(r=>{
  if(!r||typeof r.id!=="string"||! /^[A-Za-z0-9][A-Za-z0-9_.:()/ -]{0,59}$/.test(r.id)||seen.has(r.id.toUpperCase()))throw Error("Every row needs a unique, valid identifier.");
  seen.add(r.id.toUpperCase());return {id:r.id,group:clean(r.group,60),label:clean(r.label,160)};
 });
 return {key:"custom",title:clean(obj.title,90)+" · "+clean(obj.version,70),unit:"imported IDs",note:"User-supplied baseline. Source, edition and completeness not independently verified.",rows};
}
function resolve(framework,id,track,record,pass){
 if(record?.kind==="outside"&&record.ref&&record.note)return "Excluded";
 if(record?.kind==="evidence"&&record.ref&&record.note)return "Evidence recorded";
 const hint=applicableHint(framework,id,track);
 if(pass&&hint?.[0]==="network")return "Lab evidence";
 return hint||record?.kind==="map"&&record.note?"Mapped only":"Open gap";
}
if(typeof module==="object"&&module.exports){module.exports={parse,resolve,applicableHint};return;}
const $=id=>document.getElementById(id);
const make=(tag,text)=>{const el=document.createElement(tag);if(text!==undefined)el.textContent=text;return el;};
const persisted="zg-coverage-register-v1",reportPrefix="zg-lab-network-check-v1:";
function read(k){try{return JSON.parse(localStorage.getItem(k)||"null");}catch{return null;}}
const state=read(persisted)||{custom:null,records:{}};
let from=0;
$("track").value=new URLSearchParams(location.search).get("track")==="it"?"it":"ot";
const requested=new URLSearchParams(location.search).get("framework");
let selected=entries().some(e=>e.key===requested)?requested:$("track").value==="it"?"csf":"otcc";
const note=text=>{$("notice").textContent=text;};
function save(){try{localStorage.setItem(persisted,JSON.stringify(state));return true;}catch{note("Browser storage unavailable; export this review now to preserve it.");return false;}}
function entries(){return [...root.ZeroGuardStandardsCatalog,...(state.custom?[state.custom]:[])];}
function track(){return $("track").value;}
function frame(){return entries().find(e=>e.key===selected)||entries()[0];}
function prefix(){return track()+":"+frame().key+":";}
function records(){return state.records||={};}
function updateOptions(){
 $("framework").replaceChildren(...entries().map(x=>Object.assign(make("option",x.title),{value:x.key})));
 $("framework").value=selected;
}
function assess(){
 const f=frame(),tr=track(),report=read(reportPrefix+tr);
 const complete=report?.track===tr&&report?.total===(tr==="ot"?6:8)&&report?.passed===report.total;
 return {f,report:complete?report:null,rows:f.rows.map(row=>{
  const record=Object.hasOwn(records(),prefix()+row.id)?records()[prefix()+row.id]:null;
  const status=resolve(f.key,row.id,tr,record,complete);
  const hint=applicableHint(f.key,row.id,tr);
  return {...row,status,basis:[hint?.[1],record?.note,record?.ref].filter(Boolean).join(" · "),record};
 })};
}
function render(){
 const {f,report,rows}=assess();
 const source=$("source-note");source.replaceChildren(document.createTextNode(f.note+(f.key==="otcc"&&track()==="it"?" This is an OT framework; the IT workspace has no automatic OTCC mappings.":"")+" "));
 if(f.source){const a=make("a","Publisher source");a.href=f.source;source.append(a);}
 $("evidence-note").textContent=report?"Latest passing simulated network suite: "+report.passed+"/"+report.total+" checks ("+report.at+"). Only explicitly mapped network requirements receive lab evidence.":"No passing network suite saved for this track. Run the architecture lab acceptance checks to record narrow simulation evidence.";
 const statuses=["Evidence recorded","Lab evidence","Mapped only","Open gap","Excluded"];
 const counts=Object.fromEntries(statuses.map(s=>[s,0]));for(const r of rows)counts[r.status]++;
 const items=[["Inventory ("+f.unit+")",rows.length],["In review scope",rows.length-counts.Excluded], ...statuses.map(s=>[s,counts[s]])];
 $("metrics").replaceChildren(...items.map(([t,n])=>{const li=make("li",t);li.append(make("strong",String(n)));return li;}));
 const query=$("filter").value.trim().toLowerCase(),status=$("status-filter").value;
 const matches=rows.filter(r=>(!status||r.status===status)&&[r.id,r.label,r.group,r.basis].join(" ").toLowerCase().includes(query));
 from=Math.min(from,Math.max(0,Math.floor((matches.length-1)/40)*40));
 $("range").textContent=matches.length?"Showing "+(from+1)+"–"+Math.min(from+40,matches.length)+" of "+matches.length:"No matching entries";
 $("prev").disabled=from===0;$("next").disabled=from+40>=matches.length;
 $("rows").replaceChildren(...matches.slice(from,from+40).map(r=>{
   const tr=make("tr"),th=make("th",r.id);th.scope="row";
   const b=make("button","Review");b.type="button";b.setAttribute("aria-label","Review "+r.id);b.addEventListener("click",()=>edit(r));
   const td=make("td");td.append(b);tr.append(th,...[[r.label,r.group].filter(Boolean).join(" · "),r.status,r.basis||"—"].map(x=>make("td",x)),td);return tr;
 }));
}
function edit(row){
 const form=$("edit"),key=prefix()+row.id;
 const heading=make("h3","Review "+row.id),kind=make("select"),ref=make("input"),why=make("textarea");
 for(const [v,l] of [["","Clear local review"],["map","Design mapping"],["evidence","Evidence recorded"],["outside","Exclude with approval"]])kind.append(Object.assign(make("option",l),{value:v}));
 kind.value=row.record?.kind||"map";ref.value=row.record?.ref||"";why.value=row.record?.note||"";
 ref.maxLength=180;why.maxLength=500;why.rows=3;
 const label=(name,input)=>{const l=make("label",name);l.append(input);return l;};
 const submit=make("button","Save review"),cancel=make("button","Cancel");cancel.type="button";cancel.onclick=()=>form.replaceChildren();
 form.replaceChildren(heading,label("Disposition",kind),label("Evidence ID or approving reference",ref),label("Design rationale, evidence scope or exclusion reason",why),submit,cancel);
 form.onsubmit=e=>{
  e.preventDefault();
  const n=why.value.trim(),r=ref.value.trim();
  if(kind.value&&(!n||(["outside","evidence"].includes(kind.value)&&!r))){note("Add a rationale and, for evidence or exclusion, a reference.");return;}
  if(kind.value)records()[key]={kind:kind.value,note:n,ref:r};else delete records()[key];
  const saved=save();form.replaceChildren();render();if(saved)note("Review saved in this browser.");
 };
 kind.focus();
}
$("framework").onchange=()=>{selected=$("framework").value;from=0;$("edit").replaceChildren();render();};
$("track").onchange=()=>{from=0;$("edit").replaceChildren();render();};
for(const id of ["status-filter","filter"])$(id).oninput=()=>{from=0;render();};
$("prev").onclick=()=>{from=Math.max(0,from-40);render();};$("next").onclick=()=>{from+=40;render();};
function clearCustom(){for(const k of Object.keys(records()))if(k.includes(":custom:"))delete records()[k];}
$("import").onsubmit=e=>{
 e.preventDefault();try{
  const x=parse($("custom").value);
  if(state.custom&&!window.confirm("Replace the custom baseline and clear its existing reviews? Export first to retain them."))return;
  clearCustom();state.custom=x;const saved=save();selected="custom";from=0;$("edit").replaceChildren();updateOptions();render();if(saved)note("Custom baseline imported locally.");
 }catch(err){note("Import not saved: "+err.message);}
};
$("remove").onclick=()=>{
 if(!state.custom||!window.confirm("Remove the imported baseline and its local reviews?"))return;
 clearCustom();state.custom=null;const saved=save();selected="csf";from=0;$("edit").replaceChildren();updateOptions();render();
 if(saved)note("Custom baseline removed.");
};
$("export").onclick=()=>{
 const {f,report,rows}=assess();
 const summary={};for(const r of rows)summary[r.status]=(summary[r.status]||0)+1;
 const blob=new Blob([JSON.stringify({report:"ZeroGuard architecture coverage",track:track(),framework:f.title,source:f.source,scopeNote:f.note,total:rows.length,reviewScope:rows.length-(summary.Excluded||0),summary,simulationOnly:true,networkLab:report,rows},null,2)],{type:"application/json"});
 const a=make("a"),url=URL.createObjectURL(blob);a.href=url;a.download="zeroguard-"+track()+"-"+f.key+"-coverage.json";document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
};
window.addEventListener("storage",e=>{if(e.key===reportPrefix+track())render();});
updateOptions();render();
})(globalThis);
