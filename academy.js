/* ZeroGuard Academy UI — DOM-safe, offline lessons and synthetic labs. */
(function(){
"use strict";
const data=window.ZeroGuardLearning,engine=window.ZeroGuardLabEngine;
if(!data||!engine){console.error("Embedded learning resources unavailable");return;}
const $=id=>document.getElementById(id), node=(tag,cls,content)=>{
 const e=document.createElement(tag);if(cls)e.className=cls;if(content!==undefined)e.textContent=String(content);return e;
};
const put=(parent,...items)=>{for(const item of items)if(item)parent.append(item);return parent;};
const clear=el=>el.replaceChildren();
const storage="zg-academy-progress-v1";
let progress={lessons:{},labs:{}},knowledgeFilter="",knowledgeCategory="All",moduleId="",labId="",labState=null,labFilter="All";
try{const p=JSON.parse(localStorage.getItem(storage)||"{}");if(p&&typeof p==="object")progress={lessons:p.lessons||{},labs:p.labs||{}};}catch{/* disabled or invalid storage */}
const persist=()=>{try{localStorage.setItem(storage,JSON.stringify(progress));}catch{/* private browser mode or full quota */}};
function nav(view){const button=document.querySelector('.nav[data-view="'+view+'"]');if(button)button.click();}
function actionButton(title,fn,kind="secondary"){const b=node("button","button "+kind,title);b.type="button";b.addEventListener("click",fn);return b;}
function paragraph(text,cls=""){return node("p",cls,text);}
function field(tag,label,value,callback){
 const control=node(tag);control.setAttribute("aria-label",label);
 if(value!==undefined)control.value=value;
 if(callback)control.addEventListener(tag==="input"?"input":"change",e=>callback(e.target.value));
 return control;
}
function hero(root,kicker,title,description){
 const h=node("div","academy-hero");
 put(h,node("div","eyebrow",kicker),node("h2","",title),paragraph(description,"muted"));root.append(h);
}
function scorecard(label,value,description){return put(node("div","stat"),node("label","",label),node("strong","",value),node("small","",description));}
function completedModules(){return Object.values(progress.lessons).filter(x=>x.passed).length;}
function completedLabs(){return Object.values(progress.labs).filter(x=>x.completed).length;}
function progressOverview(){
 const container=$("academy-summary");if(!container)return;clear(container);
 put(container,scorecard("Guided lessons",data.modules.length,"Embedded curriculum"),
  scorecard("Lessons passed",completedModules(),"Quiz score ≥ 70%"),
  scorecard("Simulated labs",engine.labs.length,"Offline IT + OT"),
  scorecard("Labs completed",completedLabs(),"Local progress"));
}
function renderAcademy(){
 const root=$("academy-root");if(!root)return;clear(root);progressOverview();
 const tracks=[...new Set(data.modules.map(x=>x.track))];
 const controls=node("div","academy-tabs");
 for(const track of tracks){const btn=node("button","academy-tab",track);btn.addEventListener("click",()=>{
  const el=root.querySelector('[data-module-track="'+track+'"]');el?.scrollIntoView?.({behavior:"smooth",block:"start"});
 });controls.append(btn);}root.append(controls);
 for(const track of tracks){
  const section=node("section","academy-track");section.dataset.moduleTrack=track;
  put(section,node("h3","academy-section-title",track),paragraph(track==="OT / ICS Defense"?"Safety-first, passive assessment and operations-approved investigation.":"Original learning material aligned with widely taught industry concepts.","muted"));
  const grid=node("div","learning-grid");
  for(const mod of data.modules.filter(x=>x.track===track)){
   const card=node("article","learning-card");
   const top=node("div","learning-card-top");
   put(top,node("span","tag",mod.level),node("span","muted",mod.minutes+" min"));card.append(top);
   put(card,node("h3","",mod.title),paragraph(mod.outcomes.join(" · "),"muted"));
   const footer=node("div","learning-card-footer");
   put(footer,node("span",progress.lessons[mod.id]?.passed?"✓ Completed":"Not completed"),
    actionButton("Study lesson →",()=>openLesson(mod.id)));
   card.append(footer);grid.append(card);
  }section.append(grid);root.append(section);
 }
}
function openArticle(id){
 const entry=data.entries.find(x=>x.id===id);if(!entry)return;
 nav("knowledge");const reader=$("knowledge-reader");clear(reader);
 reader.append(node("div","eyebrow",entry.category),node("h2","",entry.title),paragraph(entry.summary));
 put(reader,node("h3","", "Field application"),paragraph(entry.practice),node("h3","", "Limitations and safety"),paragraph(entry.caution),
 node("h3","", "Key points"));
 const list=node("ul");for(const p of entry.points)list.append(node("li","",p));reader.append(list);
 put(reader,actionButton("← Back to library",()=>{clear(reader);renderKnowledge();}));
 reader.scrollIntoView?.({behavior:"smooth",block:"start"});
}
function renderKnowledge(){
 const list=$("knowledge-results"),reader=$("knowledge-reader");
 if(!list||!reader)return;
 const categories=["All",...new Set(data.entries.map(x=>x.category))];
 const select=$("knowledge-category");if(select&&!select.options.length)for(const cat of categories){const o=node("option","",cat);o.value=cat;select.append(o);}
 if(select)select.value=knowledgeCategory;
 const matched=data.entries.filter(x=>(knowledgeCategory==="All"||x.category===knowledgeCategory)&&
  (!knowledgeFilter||[x.title,x.category,x.summary,x.practice,x.caution,x.points.join(" ")].join(" ").toLowerCase().includes(knowledgeFilter)));
 clear(list);
 $("knowledge-count").textContent=matched.length+" embedded topics · original text · available without network";
 for(const entry of matched){
  const row=node("button","knowledge-result");
  row.type="button";
  put(row,node("span","knowledge-result-title",entry.title),node("span","muted",entry.category),paragraph(entry.summary,"muted"));
  row.addEventListener("click",()=>openArticle(entry.id));list.append(row);
 }
 if(!matched.length)list.append(node("div","empty","No matching article. Try a broader security term."));
 if(!reader.childNodes.length)put(reader,node("h3","","Explore the field handbook"),paragraph("Select a topic on the left to study a concise concept, field application, limitations and review points. All content is embedded in ZeroGuard.","muted"));
}
function openLesson(id){
 const mod=data.modules.find(x=>x.id===id);if(!mod)return;moduleId=id;nav("academy");
 const container=$("academy-reader");clear(container);
 put(container,node("div","eyebrow",mod.track+" · "+mod.level+" · "+mod.minutes+" min"),node("h2","",mod.title));
 const objectives=node("ul");for(const o of mod.outcomes)objectives.append(node("li","",o));
 put(container,node("h3","","What you will learn"),objectives);
 for(const block of mod.body)container.append(paragraph(block));
 put(container,node("h3","","Read inside ZeroGuard"));
 const related=node("div","academy-related");
 for(const ref of mod.refs){const entry=data.entries.find(x=>x.id===ref);if(entry)related.append(actionButton(entry.title,()=>openArticle(ref)));}container.append(related);
 const quiz=node("div","academy-quiz");quiz.append(node("h3","","Knowledge check"),paragraph("Select one answer per question, then grade. Explanations appear after grading.","muted"));
 mod.quiz.forEach((q,i)=>{
  const section=node("fieldset","quiz-question");put(section,node("legend","",String(i+1)+". "+q.q));
  q.answers.forEach((answer,j)=>{
   const label=node("label","quiz-choice"),input=node("input");input.type="radio";input.name="lesson-"+mod.id+"-"+i;input.value=String(j);
   put(label,input,node("span","",answer));section.append(label);
  });quiz.append(section);
 });
 const feedback=node("div","quiz-feedback");feedback.setAttribute("role","status");feedback.setAttribute("aria-live","polite");
 const grade=actionButton("Grade knowledge check",()=>{
  let correct=0;const explanation=[];
  mod.quiz.forEach((q,i)=>{
   const selected=quiz.querySelector('input[name="lesson-'+mod.id+'-'+i+'"]:checked');
   if(selected&&Number(selected.value)===q.correct)correct++;
   explanation.push((selected&&Number(selected.value)===q.correct?"✓ ":"✗ ")+q.why);
  });
  const pct=Math.round(correct/mod.quiz.length*100),passed=pct>=70;
  progress.lessons[mod.id]={score:pct,passed,updatedAt:new Date().toISOString()};persist();
  clear(feedback);put(feedback,node("strong",passed?"Passed — "+pct+"%":"Review required — "+pct+"%"));
  for(const line of explanation)feedback.append(paragraph(line,"muted"));
  progressOverview();renderAcademy();
 });
 put(quiz,grade,feedback);container.append(quiz);
 const lab=engine.labs.find(x=>x.id===mod.lab);if(lab)container.append(actionButton("Start linked lab: "+lab.title+" →",()=>openLab(lab.id),"primary"));
 container.scrollIntoView?.({behavior:"smooth",block:"start"});
}
function renderLabLibrary(){
 const list=$("lab-library");if(!list)return;clear(list);
 const choices=["All",...new Set(engine.labs.map(x=>x.track))];
 const select=$("lab-track");if(select&&!select.options.length)for(const option of choices){const o=node("option","",option==="All"?"All lab tracks":engine.labels[option]);o.value=option;select.append(o);}
 if(select)select.value=labFilter;
 const available=engine.labs.filter(x=>labFilter==="All"||x.track===labFilter);
 for(const lab of available){
  const selected=lab.id===labId;
  const card=node("button","lab-library-card"+(selected?" chosen":""));
  put(card,node("div","eyebrow",engine.labels[lab.track]),node("strong","",lab.title),
  node("small","muted",lab.level+" · "+lab.minutes+" min"),paragraph(lab.summary,"muted"),
  node("span","tag",progress.labs[lab.id]?.completed?"✓ Completed":"Open scenario"));
  card.addEventListener("click",()=>openLab(lab.id));list.append(card);
 }
}
function transcript(line,kind){
 const el=$("lab-terminal-output");if(!el)return;
 const row=node("div","terminal-line "+(kind||""),line);el.append(row);
 while(el.childNodes.length>80)el.firstChild.remove();
 el.scrollTop=el.scrollHeight;
}
function updateGoals(){
 if(!labState)return;
 const list=$("lab-goals"),status=$("lab-status");clear(list);
 const goals=engine.goalProgress(labState),done=goals.filter(g=>g.done).length;
 for(const g of goals){const item=node("div","lab-goal "+(g.done?"done":""));item.append(node("span","",g.done?"✓":"○"),node("span","",g.label));list.append(item);}
 status.textContent=(labState.completed?"✓ Mission complete · "+labState.score+"/100":done+"/"+goals.length+" objectives complete")+" · No real network activity";
 $("lab-command").disabled=labState.completed;
 $("lab-run").disabled=labState.completed;
}
function openLab(id){
 const lab=engine.labs.find(x=>x.id===id);if(!lab)return;
 labId=id;labState=engine.create(id);nav("labs");renderLabLibrary();
 $("lab-welcome").hidden=true;$("lab-workspace").hidden=false;
 $("lab-title").textContent=lab.title;$("lab-track-name").textContent=engine.labels[lab.track]+" · "+lab.level+" · "+lab.minutes+" min";
 $("lab-description").textContent=lab.summary;
 const nodes=$("lab-topology");clear(nodes);
 for(const [name,ip,zone] of lab.topology){const item=node("div","lab-node");
  put(item,node("strong","",name),node("span","",ip),node("small","",zone));nodes.append(item);}
 clear($("lab-terminal-output"));transcript("ZeroGuard isolated simulation — "+lab.title,"system");
 transcript(lab.objective,"system");
 transcript("Type help for scenario commands, topology for the fictional network, or hint for guidance.","system");
 updateGoals();
 $("lab-command").value="";$("lab-command").focus();
}
function runLabCommand(raw){
 if(!labState)return;
 const outcome=engine.run(labState,raw);labState=outcome.state;
 transcript("> "+String(raw||"").trim(),"command");transcript(outcome.output,outcome.accepted?"response":"warning");
 if(outcome.completedNow){progress.labs[labId]={completed:true,score:labState.score,updatedAt:new Date().toISOString()};
  persist();progressOverview();renderLabLibrary();}
 updateGoals();
}
function labReset(){if(labId)openLab(labId);}
function exportTranscript(){
 if(!labState)return;
 const lab=engine.labs.find(x=>x.id===labId);
 const lines=["ZEROGUARD SYNTHETIC TRAINING TRANSCRIPT","Scenario: "+lab.title,"All content fictional. No active network interaction.",
  "Result: "+(labState.completed?"Completed "+labState.score+"/100":"Incomplete"),""];
 for(const event of labState.history)lines.push("> "+event.command+"\n"+event.output+"\n");
 download("zeroguard-"+lab.id+"-training-log.txt",lines.join("\n"),"text/plain");
}
function download(filename,content,type="application/json"){
 const url=URL.createObjectURL(new Blob([content],{type:type+";charset=utf-8"}));
 const a=node("a");a.download=filename;a.href=url;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
}
function renderTools(){
 const ports=[["22","TCP","SSH","Administration"],["25","TCP","SMTP","Email"],["53","TCP/UDP","DNS","Name resolution"],["67–68","UDP","DHCP","Address assignment"],["80","TCP","HTTP","Web"],["123","UDP","NTP","Time synchronization"],["161–162","UDP","SNMP","Management / traps"],["389","TCP/UDP","LDAP","Directory"],["443","TCP","HTTPS","Encrypted web"],["445","TCP","SMB","File sharing"],["502","TCP","Modbus/TCP","Industrial register protocol"],["102","TCP","ISO-on-TCP","Industrial transport used by some systems"],["3389","TCP","RDP","Remote desktop"],["2404","TCP","IEC 60870-5-104","Telecontrol"],["20000","TCP","DNP3","Industrial telemetry"]];
 const filter=($("tool-port-search")?.value||"").toLowerCase();
 const list=$("tool-ports");clear(list);
 for(const row of ports.filter(r=>r.join(" ").toLowerCase().includes(filter))){
  const tr=node("tr");for(const c of row)tr.append(node("td","",c));list.append(tr);
 }
}
function ipNum(raw){
 const parts=String(raw).split(".");
 if(parts.length!==4||parts.some(s=>!(/^(?:0|[1-9]\d{0,2})$/.test(s))||Number(s)>255))return null;
 return parts.reduce((x,s)=>((x<<8)>>>0)+Number(s),0)>>>0;
}
function addr(n){return [24,16,8,0].map(bits=>(n>>>bits)&255).join(".");}
function cidr(input){
 const m=/^(\d{1,3}(?:\.\d{1,3}){3})\/(\d|[12]\d|3[012])$/.exec(String(input).trim());
 if(!m)throw Error("Enter IPv4 CIDR, such as 192.168.10.25/27");
 const ip=ipNum(m[1]);if(ip===null)throw Error("Invalid IPv4 octets");
 const prefix=Number(m[2]);const mask=prefix===0?0:(0xffffffff<<(32-prefix))>>>0;
 const network=(ip&mask)>>>0,broadcast=(network|(~mask))>>>0,available=2**(32-prefix);
 let first=network,last=broadcast,usable=available;
 if(prefix<=30){first=(network+1)>>>0;last=(broadcast-1)>>>0;usable=Math.max(0,available-2);}
 return {network:addr(network),broadcast:addr(broadcast),mask:addr(mask),prefix,total:available,usable,first:addr(first),last:addr(last)};
}
function toolSubnet(){
 const result=$("tool-cidr-result");clear(result);
 try{const c=cidr($("tool-cidr-input").value);
  const rows=[["Network",c.network],["Mask",c.mask],["Broadcast",c.broadcast],["First usable / endpoint",c.first],["Last usable / endpoint",c.last],["Total addresses",c.total],["Usable (traditional IPv4)",c.usable],["Prefix",c.prefix]];
  const dl=node("dl","tool-definition");for(const [key,value] of rows){put(dl,node("dt","",key),node("dd","",value));}result.append(dl);
  if(c.prefix>=31)result.append(paragraph("/31 and /32 follow special point-to-point/host semantics; no conventional broadcast host reservation.","muted"));
 }catch(e){result.append(paragraph(e.message,"warning"));}
}
function exportProgress(){
 download("zeroguard-academy-progress.json",JSON.stringify({schema:1,exportedAt:new Date().toISOString(),progress},null,2));
}
function init(){
 $("knowledge-query").addEventListener("input",e=>{knowledgeFilter=e.target.value.toLowerCase().trim();renderKnowledge();});
 $("knowledge-category").addEventListener("change",e=>{knowledgeCategory=e.target.value;renderKnowledge();});
 $("academy-export").addEventListener("click",exportProgress);
 $("academy-reset").addEventListener("click",()=>{if(confirm("Clear only local academy and lab completion history?")){progress={lessons:{},labs:{}};persist();progressOverview();renderAcademy();renderLabLibrary();}});
 $("lab-track").addEventListener("change",e=>{labFilter=e.target.value;renderLabLibrary();});
 $("lab-run").addEventListener("click",()=>{const c=$("lab-command");runLabCommand(c.value);c.value="";c.focus();});
 $("lab-command").addEventListener("keydown",e=>{if(e.key==="Enter"){e.preventDefault();$("lab-run").click();}});
 $("lab-hint").addEventListener("click",()=>runLabCommand("hint"));
 $("lab-reset").addEventListener("click",labReset);
 $("lab-export").addEventListener("click",exportTranscript);
 $("tool-cidr-calculate").addEventListener("click",toolSubnet);
 $("tool-cidr-input").addEventListener("keydown",e=>{if(e.key==="Enter")toolSubnet();});
 $("tool-port-search").addEventListener("input",renderTools);
 progressOverview();renderAcademy();renderKnowledge();renderLabLibrary();renderTools();toolSubnet();
 for(const lab of engine.labs){if(!lab.topology.length)console.warn("Scenario missing synthetic topology",lab.id);}
}
if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",init,{once:true});else init();
// Same-origin app shell enables cached study modules after the first successful visit.
// Live threat intelligence remains network-only and is never cached as current.
if("serviceWorker" in navigator&&(location.protocol==="https:"||location.hostname==="localhost")){
 navigator.serviceWorker.register("./sw.js").catch(()=>{/* Offline mode is optional. */});
}
window.ZeroGuardAcademy={cidr,openLab,runLabCommand,openLesson,openArticle,getProgress:()=>typeof structuredClone==="function"?structuredClone(progress):JSON.parse(JSON.stringify(progress))};
})();
