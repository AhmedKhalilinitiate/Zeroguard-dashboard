(function(root){
"use strict";
root.ZGDesignUI=function({m,$,get,pick,el,btn,project,changed,download,show}){
 const api=m.design,box=$("design-rows"),message=$("design-message");
 const title=x=>x.from+" ("+x.sourceZone+") → "+x.to+" ("+x.targetZone+") · "+x.service;
 function render(result){
  const t=project(),items=t.requirements||[],rows=result?.evidence.rows;
  $("design-save").disabled=!rows;
  $("design-run").disabled=!items.length;
  const monitored=rows?.filter(r=>r.visible!==null)||[];
  $("design-score").textContent=rows?rows.filter(r=>r.pass).length+"/"+rows.length+" passed · "+
   rows.filter(r=>r.enforced).length+"/"+rows.length+" gateway checks · "+
   (monitored.length?monitored.filter(r=>r.visible).length+"/"+monitored.length+" visibility checks":"visibility untested"):
   items.length+" saved · not evaluated";
  box.replaceChildren(...items.map((x,i)=>{
   const row=rows?.[i],card=el("article");card.className="result"+(row&&!row.pass?" bad":"");
   card.append(el("strong",(row?row.pass?"PASS · ":"FAIL · ":"")+title(x)),
    el("p",x.action+" at "+x.gate+(x.exact?" · exact endpoints and service":"")+(x.sensor?" · mirror "+x.mirror+" → "+x.sensor+(x.capturePort?" · required port "+x.capturePort:""):" · no monitor required")));
   if(row){
    for(const error of row.errors)card.append(el("p",error));
    card.append(el("p",row.reason+" · "+(row.path.join(" → ")||"No forward path")));
    if(row.broad.length)card.append(el("p","Review wildcard permits at "+row.broad.join(", ")+". Add negative probes for unapproved traffic."));
    for(const p of row.policy)card.append(el("div",p.device+" #"+p.event+" · "+(p.rule?p.rule.from+" ("+(p.rule.source||"any device")+") → "+p.rule.to+" ("+(p.rule.destination||"any device")+")"+" · "+p.rule.service+" · "+p.rule.action:"default deny")));
    for(const d of row.decisions)card.append(el("div",d.direction+" · "+d.device+" "+d.action+" #"+d.event+" · "+d.detail));
    for(const c of row.copies)card.append(el("div",c.direction+" · "+c.sensor+" via "+c.mirror+" · frame #"+c.frame+" on "+c.link+(c.side?" · "+c.side+" · copy #"+c.event:"")));
    card.append(btn("Inspect exchange",()=>show(result.entries[i],title(x))));
   }
   card.append(btn("Remove requirement",()=>{items.splice(i,1);changed("Architecture requirement removed.");}));
   return card;
  }));
 }
 function configureMirrors(t){
  const group=$("capture-list");group.replaceChildren();
  const role=id=>m.roles[t.devices.find(d=>d.id===id)?.role];
  for(const l of t.links.filter(l=>l.kind==="mirror"&&role(l.b)==="sensor"&&!["sensor","hostcontrol"].includes(role(l.a)))){
   const card=el("div");card.className="result";
   const summary=el("strong",l.id+" · "+l.a+" → "+l.b+" · "+(!l.up?"disconnected":!l.capture?"whole device":l.capture.port?l.capture.port+" / "+l.capture.direction:"port removed"));
   const controls=el("div");controls.className="toolbar";
   function select(name,choices,value){
    const label=el("label",name),field=el("select");
    for(const [v,text] of choices)field.add(new Option(text,v));
    field.value=value;label.append(field);controls.append(label);return field;
   }
   const cables=t.links.filter(w=>w.kind==="data"&&[w.a,w.b].includes(l.a));
   const port=select("Source port",[["","Choose cable"],...cables.map(w=>[w.id,w.id+" · "+(w.a===l.a?w.b:w.a)])],l.capture?.port||"");
   const mode=select("At "+l.a,[["both","Both directions"],["rx","Receive only"],["tx","Transmit only"]],l.capture?.direction||"both");
   const apply=btn("Apply capture",()=>{
    if(!port.value){summary.textContent="Choose a data cable on "+l.a+" first.";return;}
    m.setCapture(t,l.id,{port:port.value,direction:mode.value});changed("Capture applied. Rerun coverage.");
   });
   controls.append(apply);
   if(l.capture)controls.append(btn("Use whole device",()=>{delete l.capture;changed("Port capture cleared. Pinned checks still require their original port.");}));
   card.append(summary,controls);group.append(card);
  }
  $("capture-settings").hidden=!group.children.length;
 }
 function reset(){
  const t=project(),enabled=api.supported(t);
  $("scope-back").hidden=$("design").hidden=$("design-jump").hidden=!enabled;message.textContent="";
  if(!enabled){box.replaceChildren();return;}
  configureMirrors(t);
  const list=fn=>t.devices.filter(d=>fn(m.roles[d.role])).map(d=>[d.id,d.id+" · "+d.label]);
  pick("design-gate",list(r=>r==="policy"));
  pick("design-mirror",[["","None"],...list(r=>!["sensor","hostcontrol"].includes(r))]);
  pick("design-sensor",[["","None"],...list(r=>r==="sensor")]);
  render();
 }
 $("design-add").onclick=()=>{
  try{
   api.add(project(),{from:get("from"),to:get("to"),sourceInterface:get("source-interface"),targetInterface:get("target-interface"),
    service:get("service"),action:get("design-action"),gate:get("design-gate"),exact:$("design-exact").checked,mirror:get("design-mirror"),sensor:get("design-sensor")});
   changed("Architecture requirement saved.");message.textContent="Saved. Run coverage to evaluate.";
  }catch(e){message.textContent=e.message;}
 };
 $("design-run").onclick=()=>{
  try{render(api.run(project()));message.textContent="Cold probes · current topology at steady state.";}
  catch(e){message.textContent=e.message;}
 };
 $("design-save").onclick=()=>{
  try{download("zeroguard-design.json",api.bundle(project()));}catch(e){message.textContent=e.message;}
 };
 function replay(checked){
  render(checked.result);
  message.textContent=checked.matches?"Imported evidence matches a fresh run.":"Evidence differs. Showing recomputed results only.";
  $("design").scrollIntoView?.({block:"start"});
 }
 return {reset,replay};
};
})(globalThis);
