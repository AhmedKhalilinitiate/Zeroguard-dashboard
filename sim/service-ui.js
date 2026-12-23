/* Local service state is ephemeral. Only validated configuration enters the draft. */
(function(root){
"use strict";
root.ZGServiceUI=function({m,$,get,el,btn,project,open,changed,show,download}){
 const lab=m.lab;
 let key,report,dirty=false;
 const groups={
  dhcp:["DHCP scope",{dhcpMode:"Server",pool:"First address",size:"Pool size",occupied:"Addresses in use",lease:"Lease (s)",gateway:"Default router",resolver:"DNS resolver"}],
  dns:["DNS authority",{name:"Requested host",record:"Record name",answer:"IPv4 answer",ttl:"TTL (s)",dnsMode:"Server"}],
  ntp:["NTP and client time",{ntpIP:"Time source IPv4",timeMode:"Server",stratum:"Stratum (16 = unsynced)",skew:"Initial client offset (s)",sourceSkew:"Server offset (s)"}],
  https:["Web and TLS",{san:"Certificate DNS name",issuer:"Issuing CA",trust:"Trusted CA",startDay:"Valid from (day)",endDay:"Valid until (day)",http:"HTTP status",https:"HTTPS status"}],
  syslog:["Syslog collector",{logIP:"Collector IPv4",logMode:"Receiver",threshold:"Highest severity number stored"}],
  sample:["Fictional telemetry",{sample:"Read-only sample"}],
  bindings:["Device assignments",{approved:"Access session approved"}]
 };
 const roleNames={client:"Client",dhcp:"Lease server",dns:"DNS",time:"Time source",web:"Website / historian",log:"Collector",gate:"Expected firewall",plant:"Process source"};
 function field(container,key,label,current,options){
  const input=el(options?"select":"input"),wrap=el("label",label);
  input.id="svc-"+key;
  if(options)for(const [value,text] of options){
   const option=el("option",text);option.value=String(value);input.append(option);
  }
  else if(lab.ranges[key]){
   input.type="number";[input.min,input.max]=lab.ranges[key];
  }else{input.type="text";input.maxLength=253;input.spellcheck=false;}
  input.value=String(current);input.required=true;
  wrap.append(input);container.append(wrap);
 }
 function fields(){
  const t=project(),c=t.commission,box=$("service-fields");
  box.replaceChildren();
  for(const [id,[title,entries]] of Object.entries(groups)){
   if(id==="sample"&&c.site!=="OT")continue;
   const group=el("details"),body=el("div");
   group.id="settings-"+id;
   group.append(el("summary",title),body);box.append(group);
   if(id==="bindings")for(const [role,id] of Object.entries(c.bindings)){
    const choices=t.devices.filter(d=>lab.roles[role].includes(d.role)).map(d=>[d.id,d.label+" · "+d.id]);
    field(body,"bind-"+role,roleNames[role],id,[["","Unassigned"],...choices]);
   }
   for(const [key,label] of Object.entries(entries)){
    const choices=key==="approved"?[[false,"No"],[true,"Yes"]]:lab.modes[key]?.map(x=>[x,String(x)]);
    field(body,key,label,c[key],choices);
   }
   if(id==="https")group.append(el("p","Day 0 is 1 January 2030 at 00:00 UTC. Both limits include the stated instant."));
  }
  editing(false);
 }
 function editing(value){
  dirty=value;
  $("service-error").textContent=value?"Pending edits. Results reflect the last applied configuration.":"";
  for(const id of ["commission-run","minute","ten-minutes","restart"])$(id).disabled=value;
  $("service-export").disabled=value||!report;
 }
 function configure(id){
  $("service-settings").open=true;
  const group=$("settings-"+id);
  if(group)group.open=true;
  (group||$("service-settings")).querySelector("summary").focus();
 }
 $("service-edit").onclick=()=>configure();
 $("service-revert").onclick=fields;
 $("service-form").oninput=()=>editing(true);
 $("service-form").onsubmit=e=>{
  e.preventDefault();
  const c=project().commission,edits={bindings:{}};
  try{
   for(const role of Object.keys(c.bindings))edits.bindings[role]=get("svc-bind-"+role);
   for(const [k,v] of Object.entries(c)){
    const input=$("svc-"+k);
    if(!input)continue;
    if(!input.value.trim())throw Error("Complete the field for "+k+".");
    edits[k]=typeof v==="number"?Number(input.value):typeof v==="boolean"?input.value==="true":input.value.trim();
   }
   lab.configure(project(),edits);
   changed("Settings applied. Fresh service run completed.");
   run();
   $("commission-run").focus();
  }catch(err){$("service-error").textContent=err.message;}
 };
 function state(s){
  const lease=s.lease,cache=s.cache;
  $("service-state").replaceChildren(
   el("span","t + "+s.time+" s"),
   el("span",lease?lease.ip+" · "+(lease.until-s.time)+" s left":"No lease"),
   el("span",cache?"DNS · "+(cache.until-s.time)+" s left":"DNS empty"));
  const records=$("service-records");
  records.replaceChildren(el("p","Lab UTC · "+s.utc),el("p","Client · "+s.clientClock+" ("+s.offset+" s)"));
  if(lease)records.append(el("p","Gateway "+lease.gateway+" · DNS "+lease.resolver));
  if(cache)records.append(el("p",cache.name+" → "+cache.ip));
  records.append(el("strong","Collector · "+s.logs.length+" records (last 20)"));
  for(const log of s.logs.slice().reverse())records.append(el("pre",log.received+" · "+log.collector+"\n"+log.record));
 }
 function deselect(){
  for(const button of $("service-steps").children)button.setAttribute("aria-pressed","false");
  $("service-detail").hidden=true;
  $("back-to-services").hidden=true;
 }
 function select(step){
  show(step,false);
  deselect();
  $("check-"+step.id).setAttribute("aria-pressed","true");
  $("step-summary").textContent=step.detail;
  const details=$("service-facts"),rows=[],cert=step.certificate;
  if(cert)rows.push("Host · "+cert.host,"DNS SAN · "+cert.san,"Issuer · "+cert.issuer,
   "Trusted CA · "+cert.trust,"Valid from · "+cert.notBefore,"Valid until · "+cert.notAfter,"Checked at · "+cert.checkedAt);
  if(step.timestamps)rows.push("Milliseconds relative to lab epoch",...step.timestamps.map((v,i)=>
   "T"+(i+1)+" · "+["Client send","Server receive","Server send","Client receive"][i]+" · "+v));
  if(step.record)rows.push(step.record);
  details.open=false;details.hidden=!rows.length;
  details.querySelector("div").replaceChildren(...rows.map(row=>el("div",row)));
  $("service-detail").hidden=false;
  $("service-packets").hidden=!step.trace?.packets?.length;
  $("back-to-services").hidden=$("service-packets").hidden;
  const id=step.code==="binding"?"bindings":step.id==="http"?"https":step.id;
  const policy=step.code!=="binding"&&(step.id.startsWith("guard")||["exposed","policy","boundary"].includes(step.code));
  $("step-edit").textContent=policy?"Inspect policy":"Edit settings";
  $("step-edit").onclick=()=>policy?$("policy-device").focus():configure(id);
 }
 function clear(s){
  report=null;deselect();
  $("service-export").disabled=true;
  $("service-steps").replaceChildren();
  $("service-score").textContent="Ready";
  $("service-score").className="";
  if(s)state(s);
 }
 function run(){
  if(dirty)return;
  report=lab.run(project(),key);
  const steps=report.steps;
  $("service-score").textContent=steps.filter(x=>x.status==="pass").length+"/"+steps.length+(report.pass?" passed":" · investigate");
  $("service-score").className=report.pass?"mint":"amber";
  $("service-steps").replaceChildren(...steps.map(step=>{
   const button=btn("",()=>select(step));button.id="check-"+step.id;
   button.className=step.status;
   button.append(el("span",step.status),el("strong",step.title),el("span",step.code));
   return button;
  }));
  $("service-export").disabled=false;
  state(report.state);
  show(null,true);
  select(steps.find(x=>x.status==="fail")||steps.find(x=>x.id==="https"));
 }
 $("commission-run").onclick=run;
 for(const [id,seconds] of [["minute",60],["ten-minutes",600],["restart",0]]){
  $(id).onclick=()=>{
   if(!seconds)key=lab.session();
   clear(lab.advance(project(),key,seconds));
   show(null,true);
  };
 }
 $("service-export").onclick=()=>{
  if(report&&!dirty)download("zeroguard-commissioning.json",{model:"ZeroGuard v5 · synthetic service exchanges",
   generatedAt:new Date().toISOString(),topology:m.copy(project()),report});
 };
 for(const site of ["IT","OT"])$("commission-"+site.toLowerCase()).onclick=()=>{
  if(!root.confirm("Replace this draft with a commissioning exercise? Export first to keep it."))return;
  open(lab.preset(site,true));
  run();
  $("commissioning").scrollIntoView?.({block:"nearest"});
 };
 function reset(){
  const t=project(),active=t.version===5;
  $("commissioning").hidden=!active;
  clear();key=lab.session();
  $("service-settings").open=$("service-history").open=false;
  if(!active)return;
  $("site-title").textContent=t.commission.site+" commissioning";
  $("service-task").textContent=t.commission.site==="OT"?
   "Restore trusted historian access. Keep HTTP blocked and verify a fresh, read-only process sample.":
   "Restore the staff portal. Verify the redirect, trusted HTTPS and collector receipt. Keep SSH blocked.";
  fields();state(lab.advance(t,key,0));
 }
 return {reset,deselect,effective:()=>lab.effective(project(),key)};
};
})(globalThis);
