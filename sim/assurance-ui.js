/* The UI renders evidence returned by the model. Scores are never imported. */
(function(root){
"use strict";
root.ZGAssuranceUI=function({m,$,get,el,btn,project,changed,open,show,download}){
 const model=m.assurance;
 let report=null,dirty=false;
 const groups=[
  ["Passive monitoring",{method:"Copy method",capture:"Monitored cable",direction:"SPAN direction"}],
  ["Agent and manager",{running:"Agent running",enrolled:"Enrolled",age:"Last heartbeat age (min)",updatesAvailable:"Distribution available"}],
  ["Collector and correlation",{collecting:"Collector listening",filter:"Discard records from",skew:"IDS clock offset (s)",wrongFlow:"Mismatched IDS flow ID"}]
 ];
 function editing(value){
  dirty=value;
  for(const id of ["audit-run","update-agent","update-ips"])$(id).disabled=value;
  $("audit-export").disabled=value||!report;
  $("audit-error").textContent=value?"Pending changes. Evidence reflects the last applied settings.":"";
 }
 function fields(){
  const t=project(),a=t.assurance,box=$("audit-fields");
  box.replaceChildren();
  for(const [legend,names] of groups){
   const group=el("fieldset");group.append(el("legend",legend));
   for(const [k,title] of Object.entries(names)){
    const bool=typeof a[k]==="boolean",numeric=typeof a[k]==="number";
    const label=el("label",title),input=el(numeric?"input":"select");input.id="audit-"+k;
    if(numeric){input.type="number";input.min=k==="age"?0:-600;input.max=k==="age"?1440:600;}
    else{
     const options=k==="capture"?[["","Unassigned"],...t.links.filter(l=>l.kind==="data").map(l=>[l.id,l.id+" · "+l.a+" ↔ "+l.b])]:
      bool?[[true,"Yes"],[false,"No"]]:model.options[k].map(v=>[v,v]);
     for(const [v,text] of options){const opt=el("option",text);opt.value=String(v);input.append(opt);}
    }
    input.value=String(a[k]);label.append(input);group.append(label);
   }
   box.append(group);
  }
  const source=t.links.filter(l=>l.kind==="mirror"&&l.b==="ids").map(l=>l.a+(l.up?"":" (down)"));
  $("audit-fields").firstChild.append(el("p","IDS attachment · "+(source.join(", ")||"missing")+
   ". SPAN uses receive (rx) or transmit (tx) at that switch port. TAP copies both directions."));
  function sync(){$("audit-direction").disabled=get("audit-method")==="TAP";}
  $("audit-method").onchange=sync;sync();
  $("audit-revisions").textContent="Agent · "+a.agentUpdate+"   /   IPS · "+a.ipsUpdate;
  editing(false);
 }
 function setup(){
  $("audit-setup").open=true;$("audit-setup").querySelector("summary").focus();
 }
 $("audit-edit").onclick=setup;
 $("audit-undo").onclick=fields;
 $("audit-form").oninput=()=>editing(true);
 $("audit-form").onsubmit=e=>{
  e.preventDefault();
  try{
   const a=project().assurance,edits={};
   for(const [,names] of groups)for(const k of Object.keys(names)){
    const v=get("audit-"+k);
    if(typeof a[k]==="number"&&v==="")throw Error("Enter a value for "+names[k]+".");
    edits[k]=typeof a[k]==="boolean"?v==="true":typeof a[k]==="number"?Number(v):v;
   }
   model.configure(project(),edits);
   changed("Settings applied. Review the new audit evidence.");run();$("audit-run").focus();
  }catch(err){$("audit-error").textContent=err.message;}
 };
 for(const id of ["agent","ips"])$("update-"+id).onclick=()=>{
  const ok=model.update(project(),id);
  changed("Update attempted. Audit repeated.");run();setup();
  $("audit-error").textContent=ok?"Update confirmed by manager.":"Update failed. Check power, enrollment, reporting and distribution.";
 };
 function deselect(){
  for(const b of $("audit-checks").children)b.setAttribute("aria-pressed","false");
  for(const b of $("audit-records").querySelectorAll("button"))b.removeAttribute("aria-current");
  $("audit-note").hidden=$("back-to-audit").hidden=true;
 }
 function select(id,title,detail,trace,receipt=false){
  const entry=report.traces[trace];
  show(entry,title);deselect();
  if(receipt)$("record-"+id).setAttribute("aria-current","true");
  else $("audit-test-"+id).setAttribute("aria-pressed","true");
  $("audit-note").hidden=false;
  $("audit-detail").textContent=title+" · "+detail;
  $("audit-trace").hidden=$("back-to-audit").hidden=!entry?.trace.packets.length;
 }
 function ledger(){
  const table=el("table"),head=table.createTHead().insertRow(),body=table.createTBody();
  for(const label of ["Event","Time","Manager","Collector"]){
   const th=el("th",label);th.scope="col";head.append(th);
  }
  for(const r of report.records){
   const title=r.source+" · "+r.type+(r.type==="deny"?" · "+r.flow:""),row=body.insertRow();
   const button=btn(title,()=>select(r.id,title,r.reason,r.trace,true));
   button.disabled=!r.trace;button.id="record-"+r.id;
   row.insertCell().append(button);
   row.insertCell().textContent=r.generated?r.time+" s":"—";
   row.insertCell().textContent=r.received?"Received":r.generated?"Missing":"No source";
   const cell=row.insertCell();cell.textContent=r.reason;cell.className=r.stored&&r.scoped?"mint":"amber";
  }
  $("audit-records").replaceChildren(table);
  $("audit-received").textContent=report.records.filter(r=>r.stored).length+"/6 stored";
  $("audit-incident").textContent=report.incident.why;
  const agent=report.health.agent,ips=report.health.ips;
  $("audit-health").textContent="Agent · "+(agent.active?"running":"inactive or misattached")+" · "+
   (agent.reported?"heartbeat "+agent.age+" min ago":"no current heartbeat")+" · "+agent.revision+
   "   /   IPS · "+(ips.reported?"reporting":"no report")+" · "+ips.revision;
  $("audit-incident").className=report.incident.ok?"mint":"amber";
 }
 function objectives(){
  $("objectives").replaceChildren(...report.evidence.map(o=>{
   const box=el("article"),source=el("a",o.ref+" ↗"),tag=el("strong",o.result==="gap"?"Gap":"Modeled");
   source.href=o.url;source.target="_blank";source.rel="noopener noreferrer";
   tag.className=o.result==="gap"?"amber":"mint";
   box.append(source,el("h3",o.goal),tag);
   for(const id of o.checks){
    const c=report.checks.find(x=>x.id===id);
    const b=btn((c.pass?"Pass · ":"Fail · ")+c.title,()=>{$("audit-test-"+id).click();$("audit-test-"+id).focus();});
    box.append(b);
   }
   box.append(el("p","Still needed · "+o.remaining));return box;
  }));
 }
 function run(){
  if(dirty)return;
  report=model.run(project());
  $("audit-map").hidden=$("audit-ledger").hidden=false;
  $("audit-score").textContent=report.checks.filter(c=>c.pass).length+"/"+report.checks.length+(report.pass?" passed":" · gaps");
  $("audit-score").className=report.pass?"mint":"amber";
  $("audit-checks").replaceChildren(...report.checks.map(c=>{
   const b=btn("",()=>select(c.id,c.title,c.detail,c.trace));
   b.id="audit-test-"+c.id;b.className=c.pass?"pass":"fail";
   b.append(el("span",c.pass?"PASS":"FAIL"),el("strong",c.title));return b;
  }));
  ledger();objectives();$("audit-export").disabled=false;
  const first=report.checks.find(c=>!c.pass)||report.checks[3];
  $("audit-test-"+first.id).click();
 }
 $("audit-run").onclick=run;
 $("audit-export").onclick=()=>{
  if(report&&!dirty)download("zeroguard-assurance.json",{model:"ZeroGuard v6 · synthetic architecture evidence",
   limits:"Exercise observations only. Operational validation, applicability and licensed requirements remain open.",
   generatedAt:new Date().toISOString(),topology:m.copy(project()),report});
 };
 for(const site of ["IT","OT"])$("assure-"+site.toLowerCase()).onclick=()=>{
  if(!root.confirm("Replace this draft with an assurance exercise? Export first to keep it."))return;
  open(model.preset(site,true));run();$("audit").scrollIntoView?.({block:"nearest"});
 };
 function reset(){
  report=null;deselect();editing(false);
  $("audit-setup").open=false;
  $("audit-checks").replaceChildren();$("audit-records").replaceChildren();$("objectives").replaceChildren();
  $("audit-map").hidden=$("audit-ledger").hidden=true;
  const t=project();$("audit").hidden=t.version!==6;
  if(t.version!==6)return;
  $("audit-title").textContent=t.assurance.site+" architecture";
  $("audit-score").textContent="Ready";$("audit-score").className="";
  $("audit-task").textContent=t.assurance.site==="IT"?
   "Restore passive visibility on the staff path. Keep the portal reachable and prove the IPS stops the test marker.":
   "Restore endpoint health and the missing collector evidence. Preserve historian access and keep operator decisions manual.";
  fields();
 }
 return {reset,deselect};
};
})(globalThis);
