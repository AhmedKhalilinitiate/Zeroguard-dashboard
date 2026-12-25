(()=>{"use strict";const m=window.ZGSim,$=id=>document.getElementById(id),get=id=>$(id).value;
let t=m.preset(), last=null, results=null, serial=1,drag=null;
const el=(tag,text)=>{const e=document.createElement(tag);e.textContent=text??"";return e;};
const btn=(label,fn)=>{const b=el("button",label);b.type="button";b.onclick=fn;return b;};
const sv=(tag,attrs,text)=>{const e=document.createElementNS("http://www.w3.org/2000/svg",tag);Object.entries(attrs).forEach(([k,v])=>e.setAttribute(k,v));if(text!==undefined)e.textContent=text;return e;};
function note(s){$("notice").textContent=s;}
function pick(id,options){const s=$(id),v=s.value;s.replaceChildren(...options.map(([id,name])=>{const o=el("option",name);o.value=id;return o;}));if(options.some(x=>x[0]===v))s.value=v;}
const choices=a=>a.map(x=>[x,x]),deviceChoices=a=>a.map(x=>[x.id,x.label+" · "+x.zone]);
const endpoint=d=>["endpoint","console"].includes(m.roles[d.role]);
const panels=window.ZGPanels?.({m,$,get,el,btn,pick,project:()=>t,changed,draw});
const effective=()=>commission?.effective()??t;
const commission=window.ZGServiceUI?.({m,$,get,el,btn,project:()=>t,changed,download,
 open:project=>{
  t=project;changed("Select a check to see its trace. Edit the service settings to resolve the fault.");
  loadCase(t.cases[0]);
 },
 show:(step,invalidate)=>{
  resilience?.exit();
  if(invalidate){const expected=panels.expectation();results=null;panels.reset();panels.setExpectation(expected.expectEvent);}
  const trace=step?.trace;
  last=trace?{...trace,commission:true,query:trace,stage:step.title}:null;
  panels.display(last,step?.tables);renderResults();
 }});
const audit=window.ZGAssuranceUI?.({m,$,get,el,btn,project:()=>t,changed,download,
 open:project=>{
  t=project;changed("Follow the first failed check. Use the event trace and collector records to isolate the fault.");
  loadCase(t.cases[0]);
 },
 show:(entry,title)=>{
  resilience?.exit();
  last=entry?{...entry.trace,assurance:true,query:entry.trace,stage:title}:null;
  panels.display(last,entry?.tables);renderResults();
 }});
const edge=window.ZGEdgeUI?.({m,$,get,el,btn,project:()=>t,changed,download,
 open:project=>{
  t=project;changed("Select a failed check and inspect its edge decisions. Changes stay in your local draft.");
  loadCase(t.cases[0]);
 },
 show:(entry,title)=>{
  resilience?.exit();
  last=entry?{...entry.trace,edge:true,query:entry.trace,stage:title,cuts:entry.cuts}:null;
  panels.display(last,entry?.tables);renderResults();
 }});
const resilience=window.ZGResilienceUI?.({m,$,get,el,btn,pick,project:()=>t,effective,changed,draw,download,
 show:(trace,name,tables)=>{
  commission?.deselect();audit?.deselect();edge?.deselect();last=trace?{...trace,query:trace,stage:name}:null;
  panels.display(last,tables);renderResults();
 }});
function saveDraft(){try{localStorage.setItem("zg-workspace-v1",JSON.stringify(t));}catch{}}
function changed(msg){last=results=null;render();saveDraft();note(msg);}
function nextId(){while(t.links.some(l=>l.id==="link"+serial))serial++;return "link"+serial++;}
function zoom(delta){
 const map=$("map"),width=map.getBoundingClientRect().width;
 map.style.minWidth=delta?Math.min(2400,Math.max(0,width+delta))+"px":"0";
}
$("fit").onclick=()=>zoom(0);
$("zoom-in").onclick=()=>zoom(200);
$("zoom-out").onclick=()=>zoom(-200);
function draw(){const selected=panels?.selected();const map=$("map"),by=new Map(t.devices.map(d=>[d.id,d]));map.replaceChildren();
 for(const l of t.links){const a=by.get(l.a),b=by.get(l.b),status=last?.cuts?.includes(l.id)?"down":resilience?.line(l);
 const curve=t.version===6&&l.kind==="telemetry"&&t.links.some(k=>k.kind==="data"&&[k.a,k.b].includes(l.a)&&[k.a,k.b].includes(l.b));
 map.append(sv(curve?"path":"line",{...(curve?{d:"M"+a.x+" "+a.y+" Q"+((a.x+b.x)/2+120)+" "+((a.y+b.y)/2)+" "+b.x+" "+b.y,fill:"none"}:{}),x1:a.x,y1:a.y,x2:b.x,y2:b.y,"data-link":l.id,stroke:selected?.link===l.id?"#6bfad3":!l.up||!a.online||!b.online||status==="down"?"#fa777e":status==="blocked"?"#c6a4ff":last?.traversedLinks.includes(l.id)?"#ffcd77":last?.returnLinks?.includes(l.id)?"#79e2f5":"#66899c","stroke-width":selected?.link===l.id?7:l.kind==="data"?3:2,"stroke-dasharray":l.kind==="mirror"?"8 5":l.kind==="telemetry"?"2 5":"none"}));}
 if(t.version>=3&&t.links.length<=24){
  for(const l of t.links.filter(l=>l.kind==="data")){
   const a=by.get(l.a),b=by.get(l.b),{ports:p}=l;
   const v=p.a.vlan??p.b.vlan;
   const caption=l.id+(p.a.mode==="trunk"?" · trunk":v&&l.id.length<8?" · "+v:"");
   if(Math.hypot(a.x-b.x,a.y-b.y)<185)continue;
   const cx=(a.x+b.x)/2,cy=(a.y+b.y)/2;
   map.append(sv("text",{x:cx,y:cy-7,fill:m.eth.mismatch(l)?"#ffac8e":"#a6cadb","font-size":13,"text-anchor":"middle",stroke:"#091927","stroke-width":5,"paint-order":"stroke"},caption));
  }
 }
 for(const d of t.devices){const g=sv("g",{transform:"translate("+d.x+" "+d.y+")","data-device":d.id,style:"cursor:grab"});
 const active=selected?.device===d.id||selected?.peer===d.id;const highlighted=active||last?.path.includes(d.id)||last?.returnPath?.includes(d.id);g.append(sv("rect",{x:-62,y:-26,width:124,height:52,rx:8,fill:!d.online?"#572b35":d.role==="switch"?"#123f48":m.roles[d.role]==="policy"?"#483438":"#223e50",stroke:active?"#6bfad3":highlighted?"#ffd17b":"#739bab","stroke-width":highlighted?3:1}),sv("text",{x:0,y:-4,fill:"#edf6ff","text-anchor":"middle","font-size":d.label.length>14?11:14,"font-weight":600},d.label.slice(0,18)),sv("text",{x:0,y:12,fill:"#9fc8d5","text-anchor":"middle","font-size":d.role.length+d.zone.length>15?10:12},d.role+" · "+d.zone));g.onpointerdown=e=>{drag=d.id;map.setPointerCapture?.(e.pointerId);};map.append(g);}
}
$("map").onpointermove=e=>{if(!drag)return;const map=$("map"),r=map.getBoundingClientRect(),d=t.devices.find(x=>x.id===drag);if(!d||!r.width||!r.height)return;d.x=Math.round(Math.max(65,Math.min(895,(e.clientX-r.left)/r.width*960)));d.y=Math.round(Math.max(30,Math.min(570,(e.clientY-r.top)/r.height*600)));draw();};
$("map").onpointerup=$("map").onpointercancel=()=>{if(drag){drag=null;saveDraft();}};
window.ZGChangeUI?.({$,get,el,btn,pick,project:()=>t,download,open:project=>{
 t=project;changed("IT firewall rehearsal. Compare enterprise access with plant-local traffic. Reopen under Architecture coverage.");
}});
const design=window.ZGDesignUI?.({m,$,get,pick,el,btn,project:()=>t,changed,download,
 show:(entry,title)=>{
  resilience?.exit();last={...entry.trace,design:true,stage:title};
  panels.display(last,entry.tables);renderResults();draw();$("inspector").scrollIntoView?.({block:"start"});
 }});
function render(){design?.reset();edge?.reset();audit?.reset();commission?.reset();resilience?.reset();
 for(const id of ["src-rule","dst-rule"])$(id).hidden=t.version<3;
 if(t.version>=3)for(const id of ["rule-src","rule-dst"])pick(id,[["","Any endpoint"],...t.devices.filter(endpoint).map(d=>[d.id,d.id+" · "+d.label+" · "+d.zone])]);
 panels?.reset();draw();$("summary").textContent=t.devices.length+" devices · "+t.links.length+" links";
 for(const id of ["link-from","link-to"])pick(id,deviceChoices(t.devices));
 for(const id of ["from","to"])pick(id,deviceChoices(t.devices.filter(endpoint)));
 pick("policy-device",deviceChoices(t.devices.filter(d=>m.roles[d.role]==="policy")));
 $("devices").replaceChildren(...t.devices.map(d=>{const box=el("div");box.className="card";const zone=document.createElement("select"),vlan=document.createElement("input");zone.setAttribute("aria-label",d.label+" zone");for(const z of m.zones){const o=el("option",z);o.value=z;zone.append(o);}zone.value=d.zone;vlan.type="number";vlan.min=1;vlan.max=4094;vlan.value=d.vlan;vlan.setAttribute("aria-label",d.label+" VLAN");vlan.hidden=t.version>=2;box.append(el("p",d.label+" · "+d.role+" · "+d.zone+(t.version===1?" / VLAN "+d.vlan:"")),btn(d.online?"Power off":"Restore power",()=>{d.online=!d.online;changed("Device state updated.");}),btn("Mode: "+d.mode,()=>{d.mode=d.mode==="observe"?"prevent":"observe";changed("Mode changed; only relevant modeled roles enforce it.");}),btn("Remove",()=>{const count=t.devices.flatMap(n=>n.rules).filter(r=>r.source===d.id||r.destination===d.id).length;
 if(count&&!window.confirm("Removing "+d.id+" also removes "+count+" endpoint rules. Review remaining permits. Continue?"))return;
 m.removeDevice(t,d.id);changed("Device and dependent links/tests removed. Endpoint rules removed · "+count);}),zone,vlan,btn(t.version>=2?"Apply zone":"Apply zone/VLAN",()=>{if(t.version===1){const n=Number(vlan.value);if(!Number.isInteger(n)||n<1||n>4094){note("Enter VLAN 1–4094.");return;}d.vlan=n;}d.zone=zone.value;changed(t.version>=2?"Device zone changed.":"Device zone and VLAN changed.");}));return box;}));
 $("links").replaceChildren(...t.links.map(l=>{const box=el("div",l.id+" · "+l.a+" → "+l.b+" · "+l.kind+" / "+l.medium+(t.version>=3?"":" / "+l.vlan)+" ");box.className="link-row";box.append(btn(l.up?"Disconnect":"Reconnect",()=>{l.up=!l.up;changed("Link state changed.");}),btn("Remove",()=>{m.removeLink(t,l.id);changed("Link and dependent interface, route or test references removed.");}));if(l.kind==="data"&&t.version<3){const v=document.createElement("input");v.type="number";v.min=1;v.max=4094;v.value=l.vlan;v.setAttribute("aria-label","VLAN for cable "+l.id);box.append(v,btn("Apply cable VLAN",()=>{try{m.setLinkVlan(t,l.id,v.value);changed("Cable VLAN changed; IPv4 configuration retained.");}catch(e){note(e.message);}}));}return box;}));
 renderRules();renderIP();renderResults();
}
function renderRules(){const d=t.devices.find(x=>x.id===get("policy-device"));const review=m.policyReview(t,d?.id);$("rules").replaceChildren(...(d?.rules||[]).map((r,i)=>{const box=el("div",(i+1)+". "+r.from+(r.source?" ("+r.source+")":"")+" → "+r.to+(r.destination?" ("+r.destination+")":"")+" · "+r.service+" · "+r.action+" ");for(const issue of review[i]){const note=el("strong",issue+" ");note.className="amber";box.append(note);}box.append(btn("Move up",()=>{if(i){[d.rules[i],d.rules[i-1]]=[d.rules[i-1],d.rules[i]];changed("Policy order changed.");}}),btn("Delete",()=>{d.rules.splice(i,1);changed("Rule deleted.");}));return box;}));}
function report(r){const box=el("div");box.className="result"+(r.reason==="delivered"?"":" bad");box.append(el("h3",(r.stage?r.stage+" · ":"")+r.query.from+" → "+r.query.to+" · "+r.query.service),el("strong",r.reason.toUpperCase()+" · "+r.why),el("p",r.steps.join(" → ")));for(const e of r.events)box.append(el("p",(e.direction?e.direction+" · ":"")+e.device+" · "+e.action+" · "+e.detail));for(const e of r.telemetry)box.append(el("p",e.collector+" received "+e.device+" · "+e.action));if(r.routeDecisions?.length){box.append(el("h3","Forwarding decisions"));for(const d of r.routeDecisions)box.append(el("p",d.direction+" · "+d.device+" · "+d.type+" "+d.prefix+" via "+d.nextHop+" · "+d.egress+(d.metric?" · cost "+d.metric:"")));}if(r.returnSteps?.length)box.append(el("h3","Reply · "+r.returnReason),el("p",r.returnSteps.join(" → ")));return box;}
function loadCase(c){
 $("from").value=c.from;$("to").value=c.to;$("service").value=c.service;$("want").value=c.want;
 $("marker").checked=c.marker;$("authorized").checked=c.authorized;
 syncFlow();
 if(t.version>=2){
  $("source-interface").value=c.sourceInterface;$("target-interface").value=c.targetInterface;
  $("reply").checked=c.reply;
 }
 $("ttl").value=c.ttl??64;
 if(t.version>=3)panels.setExpectation(c.expectEvent);
}
function renderResults(){$("trace").replaceChildren(...(last?[report(last)]:[]));$("cases").replaceChildren(...t.cases.map((c,i)=>{const row=el("div",c.from+(c.sourceInterface?" ("+c.sourceInterface+")":"")+" → "+c.to+(c.targetInterface?" ("+c.targetInterface+")":"")+" · "+c.service+(t.version>=2?(c.reply?" · reply":" · one-way"):"")+" · expected "+c.want+(results?" · "+(results[i].pass?"PASS":"FAIL: "+results[i].reason):""));row.className="case";
 if(t.version>=3)row.append(el("span"," · TTL "+c.ttl+(c.marker?" · marker":"")+(c.authorized?" · approved":"")));
 if(c.expectEvent){
  const e=c.expectEvent;
  row.append(el("div","Require "+e.action+" at "+e.device+(e.link?" / "+e.link:"")+(results?.[i].eventMatched===false?" · MISSING":"")));
 }
 if(results&&!results[i].pass)row.append(el("p",results[i].why));
 row.append(btn("Load",()=>{loadCase(c);$("trace-flow").focus();}),btn("Remove test",()=>{t.cases.splice(i,1);changed("Test removed.");}));return row;}));if(results)$("cases").prepend(el("h3",results.length?results.filter(x=>x.pass).length+"/"+results.length+" passed":"No saved tests · not evaluated"));$("evidence").disabled=!results?.length;}
function form(id,fn){$(id).onsubmit=e=>{e.preventDefault();try{fn();}catch(e){note(e.message);}}}
pick("role",Object.entries(m.roles).map(([r,type])=>[r,r+" · "+type]));pick("zone",choices(m.zones));pick("service",choices(m.services));for(const id of ["rule-from","rule-to"])pick(id,choices(["any",...m.zones]));pick("rule-service",choices(["any",...m.services]));
$("policy-device").onchange=renderRules;
form("device-form",()=>{const n=t.devices.length;m.addDevice(t,{id:get("device-id"),label:get("device-label"),zone:get("zone"),vlan:t.version>=2?10:Number(get("device-vlan")),role:get("role"),x:90+n%6*150,y:85+Math.floor(n/6)%7*75});changed("Device added.");});
form("link-form",()=>{m.addLink(t,{id:nextId(),a:get("link-from"),b:get("link-to"),kind:get("kind"),medium:get("medium"),vlan:Number(get("link-vlan"))});changed("Link connected.");});
form("policy-form",()=>{const d=t.devices.find(x=>x.id===get("policy-device"));if(!d||d.rules.length>=50)throw Error("Choose a gateway with room for a rule.");d.rules.push(m.validateRule({from:get("rule-from"),to:get("rule-to"),service:get("rule-service"),action:get("rule-action"),...(t.version>=3&&get("rule-src")?{source:get("rule-src")}:{}),...(t.version>=3&&get("rule-dst")?{destination:get("rule-dst")}:{})},t.version));changed("Rule added.");});

const router=d=>["l3","policy"].includes(m.roles[d.role]);
const addressable=d=>endpoint(d)||router(d);
const getDevice=id=>t.devices.find(d=>d.id===id);
const portChoices=d=>t.links.filter(l=>l.kind==="data"&&(l.a===d?.id||l.b===d?.id)).map(l=>[l.id,l.id+(l.ports?" · untagged":" · VLAN "+l.vlan)+" → "+(l.a===d.id?l.b:l.a)]);
function syncInterface(){
 if(t.version<2)return;
 const d=getDevice(get("ip-device")),i=d?.interfaces.find(i=>i.link===get("ip-link"));
 $("ip-address").value=i?.ip||"";$("ip-prefix").value=i?.prefix??24;
 $("ip-gateway").value=i?.gateway||"";$("ip-gateway").disabled=!d||router(d);
}
function syncPorts(){
 if(t.version<2)return;
 const d=getDevice(get("ip-device"));pick("ip-link",portChoices(d));syncInterface();
}
function syncRoute(){
 if(t.version<2)return;
 const d=getDevice(get("route-device"));pick("route-link",(d?.interfaces||[]).map(i=>[i.link,i.link+" · "+i.ip+"/"+i.prefix]));
}
function syncFlow(){
 if(t.version<2)return;
 for(const [select,device] of [["source-interface","from"],["target-interface","to"]]){
  const d=getDevice(get(device));pick(select,[["","Auto (only if exactly one)"],...(d?.interfaces||[]).map(i=>[i.link,i.link+" · "+i.ip+"/"+i.prefix])]);
 }
}
function renderIP(){
 const ipv4=t.version>=2;
 $("upgrade").hidden=t.version!==2;
 $("jump-ip").hidden=!ipv4;
 $("vlan-caption").textContent=t.version>=3?"Initial bridge access VLAN":"VLAN";
 $("suite-help").textContent=t.version>=3?"Cold start for each test. Use Load to replay a case in the interactive session.":"Save expected outcomes to test the design after edits.";
 if(t.version===7)$("suite-help").textContent="Each saved test starts cold. Use Site edge commissioning to test shared PAT capacity, full protected exchanges, outages and recovery.";
 if(t.version===6)$("suite-help").textContent="These network tests cover paths and named decisions. Run audit separately to check visibility, updates, reporting and correlation.";
 if(t.version===5)$("suite-help").textContent="Network checks use the current DHCP lease. Run commissioning first. Trace a flow checks transport only.";
 $("model-mode").textContent=t.version===7?"Edge v7 · Enterprise, DMZ and plant · Offline boundary simulation":t.version===6?"Assurance v6 · "+t.assurance.site+" · Packet and control evidence":t.version===5?"Services v5 · "+t.commission.site+" · "+t.commission.name+" · Local simulation":t.version===4?"Resilience v4 · Per-VLAN spanning tree and single-domain link-state routing.":t.version>=3?"Ethernet v3 · Access and trunk ports, MAC learning, ARP and routed IPv4.":ipv4?"Routed IPv4 project · per-cable-end interfaces, connected/static routes and separate reply checks.":"Abstract project · graph-only forward tracing; use a Routed example or New IPv4 topology to validate addressing and return paths.";
 $("ip-config").hidden=$("ip-flow").hidden=!ipv4;$("legacy-vlan").hidden=ipv4;$("device-vlan").disabled=ipv4;
 pick("want",choices(ipv4?["delivered","policy","control","offline","design","address","neighbor","route","return","loop",...(t.version>=3?["ttl","refused"]:[]),...(t.version===7?["translation","tunnel"]:[])]:["delivered","policy","control","path","offline","design"]));
 if(!ipv4)return;
 pick("ip-device",deviceChoices(t.devices.filter(addressable)));syncPorts();
 pick("route-device",deviceChoices(t.devices.filter(router)));syncRoute();syncFlow();
 const interfaces=[],routes=[];
 for(const d of t.devices){
  for(const i of d.interfaces){const row=el("div",d.label+" · "+i.link+" · "+i.ip+"/"+i.prefix+(i.gateway?" · gateway "+i.gateway:"")+" ");
   row.className="link-row";row.append(btn("Remove interface",()=>{m.removeInterface(t,d.id,i.link);changed("Interface and dependent routes/tests removed.");}));interfaces.push(row);}
  if(!router(d))continue;
  for(const r of d.routes){const row=el("div",d.label+" · "+r.network+"/"+r.prefix+" via "+r.nextHop+" · "+r.link+" ");
   row.className="link-row";row.append(btn("Remove route",()=>{d.routes=d.routes.filter(x=>x!==r);changed("Static route removed.");}));routes.push(row);}
 }
 $("ip-interfaces").replaceChildren(...(interfaces.length?interfaces:[el("p","No IPv4 interfaces configured.")]));
 $("route-list").replaceChildren(...(routes.length?routes:[el("p","No explicit static routes configured.")]));
}
$("ip-device").onchange=syncPorts;$("ip-link").onchange=syncInterface;$("route-device").onchange=syncRoute;
$("from").onchange=$("to").onchange=syncFlow;
form("interface-form",()=>{m.setInterface(t,get("ip-device"),get("ip-link"),{ip:get("ip-address"),prefix:get("ip-prefix"),gateway:$("ip-gateway").disabled?"":get("ip-gateway")});changed("IPv4 interface applied.");});
form("route-form",()=>{m.addRoute(t,get("route-device"),{network:get("route-network"),prefix:get("route-prefix"),nextHop:get("route-next-hop"),link:get("route-link")});changed("Static route added.");});

const flow=()=>({from:get("from"),to:get("to"),service:get("service"),marker:$("marker").checked,authorized:$("authorized").checked,want:get("want"),...(t.version>=3?{ttl:Number(get("ttl")),...panels.expectation()}:{}),...(t.version>=2?{sourceInterface:get("source-interface"),targetInterface:get("target-interface"),reply:$("reply").checked}:{})});
form("flow-form",()=>{resilience?.exit();commission?.deselect();audit?.deselect();edge?.deselect();const c=flow();last={...m.run(effective(),c,panels?.session()),query:c};if(t.version>=3)panels.display(last);draw();renderResults();});
$("add-case").onclick=()=>{try{m.addCase(t,flow());changed("Acceptance test saved.");}catch(e){note(e.message);}};
$("run-cases").onclick=()=>{resilience?.exit();results=m.acceptance(effective());renderResults();note(results.length?"Acceptance suite completed.":"Add at least one expected flow before evaluating.");};
function download(name,payload){const u=URL.createObjectURL(new Blob([JSON.stringify(payload,null,2)],{type:"application/json"})),a=el("a");a.href=u;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(u),1000);}
$("save").onclick=()=>download("zeroguard-topology.json",t);
$("evidence").onclick=()=>{if(results?.length)download("zeroguard-acceptance.json",{model:t.version===7?"ZG v7 network checks · independent cold starts":t.version===6?"ZG v6 network checks · separate from control assurance":t.version===5?"ZG v5 network checks · current DHCP lease":t.version===4?"ZG synthetic resilience v4 · steady state":t.version>=3?"ZG synthetic Ethernet v3 · independent cold starts":t.version>=2?"ZG synthetic IPv4 request/reply v2":"ZG synthetic forward flow v1",generatedAt:new Date().toISOString(),topology:m.copy(t),...(t.version===5?{runtimeInterfaces:effective().devices.find(d=>d.id===t.commission.bindings.client)?.interfaces}:{}),results});};
$("load").onchange=async e=>{try{const f=e.target.files[0];if(!f||f.size>5*1024*1024)throw Error("Select a JSON project at most 5 MiB.");const raw=JSON.parse(await f.text()),checked=raw?.format===m.design?.format&&m.design?m.design.replay(raw):null;const project=checked?.project??m.parse(raw);if(!window.confirm("Replace the workspace with this validated project? Export first to retain it."))return;t=project;changed("Project validated and imported.");if(t.cases.length)loadCase(t.cases[0]);if(checked)design.replay(checked);}catch(err){note(err.message);}finally{e.target.value="";}};
for(const id of ["resilience","resilience-blank","resilience-upgrade"])$(id).onclick=()=>{
 if(!window.confirm("Replace the current draft? Export first to keep it. Resilience projects use a new forwarding model."))return;
 try{
  t=id==="resilience-upgrade"?m.toResilience(t):id==="resilience"?m.resiliencePreset():m.blank("resilience");
  changed(id==="resilience"?"Run the primary cable drill, then compare it with northA. The first changes the switch tree and the second changes the routed path.":"Configure switch priorities, cable costs and routing under Control plane.");
  if(t.cases.length)loadCase(t.cases[0]);
 }catch(e){note(e.message);}
};
$("upgrade").onclick=()=>{
 if(t.version!==2||!window.confirm("Replace the routed draft with an Ethernet copy? Export the original first to retain it. Ethernet forwarding and tests can differ."))return;
 try{t=m.toEthernet(t);changed("Upgraded to Ethernet. Review access ports and rerun saved cases.");}catch(e){note(e.message);}
};
for(const id of ["ethernet","repair","ethernet-blank"])$(id).onclick=()=>{
 if(!window.confirm("Replace the current workspace? Export first to retain it."))return;
 t=id==="ethernet-blank"?m.blank("ethernet"):m.ethernetPreset(id==="repair");
 changed(id==="repair"?"Recover the OT path without interrupting IT or joining VLANs. Run the saved tests, then inspect the failing trace.":id==="ethernet"?"Trace the HMI to the PLC twice. Compare ARP, then advance 300 s to see unknown unicast flooding.":"Add two hosts and a switch, connect them, then assign IPv4 interfaces.");
 if(t.cases.length)loadCase(t.cases[0]);
};
for(const id of ["it","ot","blank","routed-it","routed-ot","routed-blank"])$(id).onclick=()=>{if(!window.confirm("Replace the current workspace? Export first to retain it."))return;t=id==="routed-blank"?m.blank("ipv4"):id.startsWith("routed-")?m.routedPreset(id.slice(7).toUpperCase()):id==="blank"?m.blank():m.preset(id.toUpperCase());$("reply").checked=true;changed("Workspace loaded.");if(t.cases.length)loadCase(t.cases[0]);};
$("catalog").textContent=Object.entries(m.roles).map(([r,k])=>r+" ("+k+")").join(" · ");
if($("mirror-start"))$("mirror-start").onclick=()=>{
 if(!window.confirm("Replace the draft with an OT monitoring exercise? Export first to keep it."))return;
 t=m.design.mirrorExercise();changed("Inspect the missed historian reply. Restore monitoring without changing firewall rules.");
 loadCase(t.cases[0]);$("capture-settings").open=true;$("design-run").click();$("design").scrollIntoView?.({block:"start"});
};
if($("scope-start"))$("scope-start").onclick=()=>{
 if(!window.confirm("Replace the draft with the OT endpoint exercise? Export first to keep it."))return;
 t=m.design.exercise();changed("Limit historian HTTPS to the operator HMI. Keep the line PLC out and preserve monitoring.");
 loadCase(t.cases[0]);$("design-run").click();$("design").scrollIntoView?.({block:"start"});
};
try{const raw=localStorage.getItem("zg-workspace-v1");if(raw)t=m.parse(JSON.parse(raw));}catch{}
render();if($("to").options.length>1)$("to").selectedIndex=1;syncFlow();if(t.version>=3&&t.cases.length)loadCase(t.cases[0]);
})();
