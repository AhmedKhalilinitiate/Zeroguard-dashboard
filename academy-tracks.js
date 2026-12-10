/* Dedicated OT / xIoT / AI learning tracks + local-only Phase 1 OT source review. */
(function(){
"use strict";
const learning=window.ZeroGuardLearning,labs=window.ZeroGuardLabs,ledger=window.ZeroGuardSourceLedger;
if(!learning||!labs||!ledger){console.error("Academy track resources unavailable");return;}
const $=id=>document.getElementById(id);
const el=(tag,cls,text)=>{const x=document.createElement(tag);if(cls)x.className=cls;if(text!==undefined)x.textContent=String(text);return x;};
const add=(parent,...children)=>{for(const c of children)if(c)parent.append(c);return parent;};
const STORAGE="zg-source-review-v1";
const TRACKS=[
 {page:"ot-academy",label:"OT / ICS Defense",lab:"ot",headline:"OT Security Academy",intro:"Learn passive asset investigation, industrial network trust boundaries, safe assessments and operational incident response. Real substation safety takes priority over intrusive discovery."},
 {page:"xiot-academy",label:"xIoT Security Academy",lab:"xiot",headline:"xIoT & Connected Systems Academy",intro:"Understand embedded-device identity, MQTT security, secure firmware updates, wireless commissioning, buildings and connected-device lifecycle."},
 {page:"ai-academy",label:"AI Defense Academy",lab:"ai",headline:"AI Cybersecurity & Defensive AI Academy",intro:"Defend model applications, agent tools and retrieval systems against instruction hijacking, data poisoning, sensitive-information exposure and unsupported security claims."}
];
const phase=[
 ["1","Creator source audit","External video/site source-by-source verification, original titles, publish dates, lesson breakdown, safety review and reproduction permissions. Not completed without browsing and evidence."],
 ["2","Original OT companion course","Create and validate original lessons/labs with safety-first operational decisions. Never represent unreviewed third-party teaching as sourced."],
 ["3","xIoT course and sandbox","Teach identity, broker topics, firmware, commissioning and building automation with fictional lab systems."],
 ["4","AI defensive course and sandbox","Teach AI trust boundaries, prompt injection, retrieval provenance, tool authorization and model supply-chain assurance."],
 ["5","Educator validation","Test quizzes, scenario completion, accessibility, knowledge attribution and lossless progress export."]
];
let sources=[],activeEdit="";
try{
 const raw=JSON.parse(localStorage.getItem(STORAGE)||"null");
 if(raw)sources=ledger.parseBundle(raw);
}catch{/* invalid or unavailable browser storage */}
function persist(){
 try{localStorage.setItem(STORAGE,JSON.stringify(ledger.exportBundle(sources)));}catch{/* private mode */}
}
function button(label,handler,variant="secondary"){
 const b=el("button","button "+variant,label);b.type="button";b.addEventListener("click",handler);return b;
}
function renderTrack(track){
 const root=$(track.page+"-curriculum");if(!root)return;
 root.replaceChildren();
 const stats=el("div","academy-track-overview");
 const selected=learning.modules.filter(x=>x.track===track.label);
 const practice=labs.labs.filter(x=>x.track===track.lab);
 add(stats,el("p","muted",selected.length+" original guided lessons · "+practice.length+" resettable synthetic labs · offline learning materials. No real network traffic."));
 root.append(stats);
 const courses=el("div","learning-grid");
 for(const mod of selected){
  const c=el("article","learning-card"),head=el("div","learning-card-top");
  add(head,el("span","tag",mod.level),el("span","muted",mod.minutes+" min"));
  add(c,head,el("h3","",mod.title),el("p","muted",mod.outcomes.join(" · ")));
  c.append(button("Start lesson →",()=>window.ZeroGuardAcademy?.openLesson(mod.id),"primary"));courses.append(c);
 }
 root.append(el("h3","academy-section-title","Guided courses"),courses);
 const scenarios=el("div","learning-grid");
 for(const lab of practice){
  const c=el("article","learning-card");
  add(c,el("span","tag",lab.level),el("h3","",lab.title),el("p","muted",lab.summary));
  c.append(button("Open synthetic lab →",()=>window.ZeroGuardAcademy?.openLab(lab.id),"secondary"));scenarios.append(c);
 }
 root.append(el("h3","academy-section-title","Practice scenarios"),scenarios);
}
function drawPhases(){
 const root=$("ot-review-phases");if(!root)return;root.replaceChildren();
 for(const [num,title,desc] of phase){
  const card=el("div","ot-phase-step");
  add(card,el("strong","",num+" · "+title),el("p","muted",desc));
  root.append(card);
 }
}
function formValue(key){return $("source-"+key)?.value??"";}
function setForm(item){
 for(const key of ["title","url","kind","category","creatorClaim","published","duration","notes","reviewEvidence","rightsEvidence","rights","stage","reviewedBy"]){
  const field=$("source-"+key);if(field&&item[key]!==undefined)field.value=item[key];
 }
 activeEdit=item.id||"";
 $("source-save").textContent=activeEdit?"Update source metadata":"Add source to review queue";
}
function resetForm(){
 const empty={id:"",title:"",url:"",kind:"Video",category:ledger.CATEGORIES[0],creatorClaim:"Mike Holcomb (attribution unverified)",
 published:"",duration:"",notes:"",reviewEvidence:"",rightsEvidence:"",rights:ledger.RIGHTS[0],stage:ledger.STAGES[0],reviewedBy:""};
 setForm(empty);
}
function getForm(){
 const out={id:activeEdit};
 for(const key of ["title","url","kind","category","creatorClaim","published","duration","notes","reviewEvidence","rightsEvidence","rights","stage","reviewedBy"])out[key]=formValue(key);
 return out;
}
function saveSource(){
 const status=$("source-notice");
 try{
  const x=ledger.sanitize({...getForm(),updatedAt:new Date().toISOString()});
  if(!activeEdit&&sources.some(s=>s.url===x.url))throw Error("Source URL is already listed. Edit the existing record.");
  const i=sources.findIndex(s=>s.id===activeEdit);
  if(i>=0)sources[i]=x;else sources.push(x);
  persist();renderSources();resetForm();
  status.textContent="Saved locally as curator-entered metadata. This is not an automated verification or a redistribution license.";
 }catch(e){status.textContent=e.message;}
}
function fillSelect(id,values){
 const select=$(id);if(!select)return;
 select.replaceChildren();
 for(const value of values){const option=el("option","",value);option.value=value;select.append(option);}
}
function reviewLink(raw){return raw.length>100?raw.slice(0,97)+"…":raw;}
function renderSources(){
 const root=$("ot-source-records");if(!root)return;root.replaceChildren();
 const c=ledger.counts(sources);
 $("ot-source-count").textContent=c.total+" curator-entered sources · "+c.verified+" marked reviewed by curator · "+c.licensingReviewed+" with claimed rights evidence";
 if(!sources.length){
  root.append(el("p","muted","No Mike Holcomb videos or website sources have been verified or imported. Add verified metadata only after opening and reviewing the original item. The built-in original lessons remain available independently."));
  return;
 }
 for(const item of [...sources].sort((a,b)=>a.title.localeCompare(b.title))){
  const row=el("div","ot-source-record");
  const info=el("div",""),controls=el("div","ot-source-controls");
  add(info,el("strong","",item.title),el("p","muted",item.kind+" · "+item.category+" · "+item.stage),
   el("p","muted",reviewLink(item.url)),el("p","muted","Rights: "+item.rights+" · Claimed creator: "+item.creatorClaim));
  if(item.notes)info.append(el("p","muted","Curator notes: "+item.notes.slice(0,250)));
  controls.append(button("Review / edit",()=>{setForm(item);$("ot-source-editor")?.scrollIntoView?.({block:"start",behavior:"smooth"});}));
  controls.append(button("Delete",()=>{sources=sources.filter(s=>s.id!==item.id);persist();renderSources();if(activeEdit===item.id)resetForm();}));
  row.append(info,controls);root.append(row);
 }
}
function exportSources(){
 const file=new Blob([JSON.stringify(ledger.exportBundle(sources),null,2)],{type:"application/json"});
 const url=URL.createObjectURL(file),a=document.createElement("a");a.href=url;a.download="zeroguard-ot-source-review.json";
 document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
}
async function importSources(event){
 const f=event.target.files?.[0];if(!f)return;
 try{
  if(f.size>1048576)throw Error("Source ledger must be less than 1 MB.");
  const data=ledger.parseBundle(JSON.parse(await f.text()));
  const byUrl=new Map([...sources,...data].map(x=>[x.url,x]));
  sources=[...byUrl.values()];persist();renderSources();
  $("source-notice").textContent="Imported "+data.length+" curator source entries. Their verification and rights fields remain self-reported.";
 }catch(e){$("source-notice").textContent="Import rejected: "+e.message;}
 event.target.value="";
}
function init(){
 for(const track of TRACKS)renderTrack(track);
 drawPhases();
 fillSelect("source-kind",ledger.KINDS);
 fillSelect("source-category",ledger.CATEGORIES);
 fillSelect("source-rights",ledger.RIGHTS);
 fillSelect("source-stage",ledger.STAGES);
 $("source-save")?.addEventListener("click",saveSource);
 $("source-reset")?.addEventListener("click",resetForm);
 $("source-export")?.addEventListener("click",exportSources);
 $("source-import")?.addEventListener("click",()=>$("source-import-file")?.click());
 $("source-import-file")?.addEventListener("change",importSources);
 resetForm();renderSources();
}
if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",init,{once:true});else init();
window.ZeroGuardAcademyTracks={renderTracks:()=>TRACKS.forEach(renderTrack),getSources:()=>sources.map(x=>({...x}))};
})();
