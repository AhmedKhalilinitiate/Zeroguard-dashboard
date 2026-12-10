(function(){
"use strict";
const $=id=>document.getElementById(id);
const params=new URLSearchParams(location.search),it=params.get("track")==="it", architect=params.get("mode")==="architect";
const lab=window.ZeroGuardNetworkLab.build(it?"it":"ot");
$("verify").textContent="Run "+lab.acceptance(lab.initial()).length+" acceptance checks";
$("coverage-link").href="standards-coverage.html?track="+lab.profile;
$("profile-"+lab.profile).setAttribute("aria-current","page");
$("studio-title").textContent=(it?"IT ":"OT ")+(architect?"Architecture Builder":"Network Studio");
if(architect)for(const t of ["ot","it"])$("profile-"+t).href="network-lab.html?track="+t+"&mode=architect";
$("studio-intro").textContent=it?
 "Validate a fictional enterprise POC across user, DMZ and server zones. Prove approved proxy and log-collector paths work without opening a direct user-to-management path.":
 "Commission a fictional substation across IT, DMZ and control zones. Prove operator and historian traffic works without opening a direct IT-to-control path.";
let config=lab.initial(),lastPath=[],report=null,controlReport=null;
const controls=window.ZeroGuardControlLab,baseline=controls.initial();
let policy={...baseline};
const ops=window.ZeroGuardOperations;let maintenance=ops.initial(),placed=[];
const draftKey="zg-network-draft-v1:"+lab.profile;
function saveDraft(){
 try{sessionStorage.setItem(draftKey,JSON.stringify({config,maintenance,placed,policy}));}catch{/* session storage optional */}
}
function restoreDraft(){
 try{
   const d=JSON.parse(sessionStorage.getItem(draftKey)||"null");
   if(!d||!Array.isArray(d.config?.links)||!Array.isArray(d.config?.rules)||!d.config.vlans||!d.config.gateways||
      !Array.isArray(d.placed)||!d.maintenance?.primary||!d.maintenance?.peer||!d.policy)return;
   config=d.config;maintenance=d.maintenance;placed=d.placed;policy=d.policy;
   $("fw-model").value=policy.firewall;$("fw-manager").value=policy.manager;$("ips-policy").value=policy.pending;
   $("ids-mirror").value=policy.ids;$("endpoint-agent").value=policy.endpoint;
   $("siem-forward").checked=policy.siem;$("nms-watch").checked=policy.nms;$("cmc-forward").checked=policy.cmc;
   $("ops-approve").checked=maintenance.approved;
   active();$("challenge").textContent="Restored this tab’s "+lab.profile.toUpperCase()+" draft. Run new checks to inspect its current state.";
 }catch{/* ignore malformed local state */}
}
const create=(tag,text)=>{const n=document.createElement(tag);if(text!==undefined)n.textContent=text;return n;};
const label=id=>lab.devices[id].name;
const portLabel=id=>label(lab.ports[id].device)+" / "+lab.ports[id].name;
$("wiring-brief").textContent="Use one gateway per segment: "+Object.entries(lab.nets).map(([z,v])=>lab.zoneNames[z]+" = VLAN "+v).join(", ")+". The firewall uplink to the "+lab.zoneNames.OT+" switch uses fiber.";
$("flow-brief").textContent=it?
 "Allow user → reverse proxy HTTPS, proxy → application HTTPS and application → log collector HTTPS. Keep management-to-application SSH local to the server VLAN. Deny direct user-to-server access and any other modeled DMZ-to-server sessions.":
 "Allow IT workstation → jump host HTTPS and operator HMI → historian relay HTTPS. Keep HMI-to-PLC OPC UA local to OT. Deny direct IT-to-PLC and new DMZ-to-OT sessions.";
const zoneIP={IT:"192.0.2.1",DMZ:"198.51.100.1",OT:"203.0.113.1"};
const hostIP={desk:"192.0.2.10",jump:"198.51.100.10",relay:"198.51.100.20",hmi:"203.0.113.10",plc:"203.0.113.20"};
const put=(id,options)=>$(id).replaceChildren(...options.map(([value,text])=>Object.assign(create("option",text),{value})));
const choices=xs=>xs.map(x=>[x,x]);
const hosts=lab.hostIds.map(x=>[x,label(x)]);
const get=id=>$(id).value;
const action=(text,fn)=>{const b=create("button",text);b.type="button";b.addEventListener("click",fn);return b;};
const note=text=>{$("notice").textContent=text;};
const svg=(name,attrs,text)=>{
 const n=document.createElementNS("http://www.w3.org/2000/svg",name);
 for(const [k,v] of Object.entries(attrs))n.setAttribute(k,v);
 if(text)n.textContent=text;
 return n;
};
function result(from,to,service){return ops.apply(lab.check(config,from,to,service),maintenance);}
function draw(){
 const map=$("network-map"),ds=lab.devices;
 map.setAttribute("viewBox", "0 0 1000 "+(placed.length? Math.max(450,411+Math.ceil(placed.length/4)*40):400));
 map.setAttribute("aria-label",Object.values(lab.zoneNames).join(", ")+" topology. Configured links are listed below.");
 map.replaceChildren();
 for(const [text,x] of [[lab.zoneNames.IT.toUpperCase()+" / DMZ ENDPOINTS",12],["ACCESS SWITCHES",255],["ZONE EDGE",445],[lab.zoneNames.OT.toUpperCase()+" NETWORK",665]])
   map.append(svg("text",{x,y:27,fill:"#afcbe6","font-size":14},text));
 for(const l of config.links){
   const a=ds[lab.ports[l.a].device],b=ds[lab.ports[l.b].device];
   const active=lastPath.some((p,i)=>i&&((p===l.a&&lastPath[i-1]===l.b)||(p===l.b&&lastPath[i-1]===l.a)));
   map.append(svg("line",{x1:a.x,y1:a.y,x2:b.x,y2:b.y,stroke:active?"#ffda88":"#64a8d1","stroke-width":active?6:3,"stroke-dasharray":l.media==="Fiber"?"8 6":"none"}));
 }
 for(const [id,d] of Object.entries(ds)){
   map.append(svg("rect",{x:d.x-85,y:d.y-28,width:170,height:56,rx:9,fill:d.type==="firewall"?(maintenance.primary.available?"#293733":"#542e38"):"#1c3049",stroke:"#678bab"}));
   map.append(svg("text",{x:d.x,y:d.y-2,fill:"#f0f7ff","text-anchor":"middle","font-size":15},d.name));
   map.append(svg("text",{x:d.x,y:d.y+16,fill:"#b6d1e7","text-anchor":"middle","font-size":12},hostIP[id]||(id==="fw"?(maintenance.primary.available?"primary up":maintenance.peer.available?"peer forwarding":"gateway down"):d.type)));
 }
 for(const [i,r] of placed.entries()){
   const x=10+(i%4)*248,y=382+Math.floor(i/4)*40;
   map.append(svg("rect",{x,y,width:234,height:32,rx:5,fill:"#202e44",stroke:"#6489a3"}));
   const short=(r.vendor||r.role).slice(0,25);
   map.append(svg("path",{d:icons[r.key],transform:"translate("+(x+7)+","+(y+6)+") scale(.8)",fill:"none",stroke:"#a6deff","stroke-width":1.7}));
   map.append(svg("text",{x:x+32,y:y+21,fill:"#e3f0ff","font-size":13},lab.zoneNames[r.zone]+" · "+short));
 }
}
function render(){
 draw();
 $("cables").replaceChildren(...config.links.map((l,i)=>{
   const item=create("li",portLabel(l.a)+" ↔ "+portLabel(l.b)+" · "+l.media+" ");
   item.append(action("Disconnect",()=>{config.links.splice(i,1);changed("Cable disconnected.");}));return item;
 }));
 $("vlan-list").textContent=Object.entries(config.vlans).map(([p,v])=>p+" = "+v).join(" · ");
 $("gateway-list").textContent=lab.hostIds.map(h=>label(h)+": "+(zoneIP[config.gateways[h]]||"not set")).join(" · ");
 $("rules").replaceChildren(...config.rules.map((r,i)=>{
   const item=create("li",r.action.toUpperCase()+" · "+(r.from==="any"?"Any":label(r.from))+" → "+(r.to==="any"?"Any":label(r.to))+" · "+r.service+" ");
   if(i)item.append(action("Move rule "+(i+1)+" up",()=>{[config.rules[i-1],config.rules[i]]=[config.rules[i],config.rules[i-1]];changed("Firewall rule moved up.");}));
   item.append(action("Remove rule "+(i+1),()=>{config.rules.splice(i,1);changed("Firewall rule removed.");}));return item;
 }));
 if(!config.rules.length)$("rules").append(create("li","No explicit rules. Routed sessions default to deny."));
 $("vlan").value=config.vlans[get("vlan-port")];
 $("gateway").value=config.gateways[get("host")];
}
function changed(text){
 maintenance.validated=false;
 const key="zg-lab-network-check-v1:"+lab.profile;
 try{localStorage.removeItem(key);}catch{/* optional local evidence */}
 lastPath=[];report=null;$("export").disabled=true;
 $("trace").replaceChildren();$("acceptance").replaceChildren();clearControl();render();saveDraft();note(text);
}
const portOptions=Object.keys(lab.ports).map(p=>[p,portLabel(p)+" ("+lab.ports[p].media+")"]);
put("port-a",portOptions);put("port-b",portOptions);$("port-b").selectedIndex=1;
put("vlan-port",portOptions.filter(([p])=>lab.ports[p].vlan));
put("vlan",Object.entries(lab.nets).map(([z,v])=>[v,lab.zoneNames[z]+" / "+v]));
put("host",hosts);put("gateway",[["none","Not set"],...Object.entries(zoneIP).map(([z,ip])=>[z,lab.zoneNames[z]+" / "+ip])]);
for(const id of ["rule-from","rule-to"])put(id,[["any","Any endpoint"],...hosts]);
put("rule-service",[["any","Any service"],...choices(lab.services)]);
put("trace-from",hosts);put("trace-to",hosts);$("trace-to").value="jump";
put("trace-service",choices(lab.services));$("trace-service").value="HTTPS";
$("plan").replaceChildren(...lab.cablePlan.map(([a,b])=>create("li",portLabel(a)+" ↔ "+portLabel(b)+" · "+lab.ports[a].media)));
for(const preset of ["blank","reference","fault"])$(preset).addEventListener("click",()=>{
 config=lab.initial(preset);resetControls();maintenance=ops.initial();placed=[];$("ops-approve").checked=false;renderOps();renderPlaced();
 $("challenge").textContent={blank:"Uncabled rack. Use the cabling and acceptance brief to commission it.",reference:"Working example. Trace a flow, then try removing a cable or changing a rule.",fault:it?"Fault challenge: the proxy is reachable, but application-to-collector HTTPS fails. Trace the path, including source routing.":"Fault challenge: IT can reach the jump host, but HMI-to-relay HTTPS fails. Use the trace to find the misconfiguration."}[preset];
 changed("Scenario loaded. Previous test results cleared.");
});
function submit(id,fn){$(id).addEventListener("submit",e=>{e.preventDefault();fn();});}
$("coverage-framework").value=it?"csf":"otcc";
submit("coverage-form",()=>{location.href="standards-coverage.html?track="+lab.profile+"&framework="+get("coverage-framework");});
submit("cable-form",()=>{const err=lab.connect(config,get("port-a"),get("port-b"),get("medium"));if(err)note(err);else changed("Cable connected.");});
$("vlan-port").addEventListener("change",()=>$("vlan").value=config.vlans[get("vlan-port")]);
$("host").addEventListener("change",()=>$("gateway").value=config.gateways[get("host")]);
submit("vlan-form",()=>{config.vlans[get("vlan-port")]=Number(get("vlan"));changed("Access VLAN updated.");});
submit("gateway-form",()=>{config.gateways[get("host")]=get("gateway");changed("Host gateway updated.");});
submit("rule-form",()=>{
 if(config.rules.length>=40){note("This lab supports up to 40 explicit rules.");return;}
 config.rules.push({from:get("rule-from"),to:get("rule-to"),service:get("rule-service"),action:get("rule-action")});changed("Firewall rule added.");
});
submit("trace-form",()=>{
 const r=result(get("trace-from"),get("trace-to"),get("trace-service"));lastPath=r.path;draw();
 const h=create("p",r.reason==="delivered"?"Delivered":"Stopped: "+r.reason);h.className="summary-line "+(r.reason==="delivered"?"pass":"fail");
 const list=create("ol");list.append(...r.trace.map(t=>create("li",t)));
 if(r.path.length)list.append(create("li","Ports reached: "+r.path.map(portLabel).join(" → ")));
 $("trace").replaceChildren(h,list);
});
$("verify").addEventListener("click",()=>{
 report=lab.acceptance(config).map(c=>{const r=result(c.from,c.to,c.service);return {...c,...r,pass:c.want===r.reason};});
 const passed=report.filter(x=>x.pass).length;
 maintenance.validated=passed===report.length&&[maintenance.primary,maintenance.peer].every(n=>!n.present||(n.available&&n.phase==="idle"));renderOps();saveDraft();
 try{localStorage.setItem("zg-lab-network-check-v1:"+lab.profile,JSON.stringify({track:lab.profile,total:report.length,passed,at:new Date().toISOString()}));}catch{/* optional local evidence */}
 const h=create("p",passed+"/"+report.length+" acceptance checks passed.");h.className="summary-line "+(passed===report.length?"pass":"fail");
 const list=create("ol");
 for(const x of report)list.append(create("li",(x.pass?"PASS":"FAIL")+" · "+x.label+" ("+x.service+"). Expected "+x.want+"; observed "+x.reason+". "+x.trace.at(-1)));
 $("acceptance").replaceChildren(h,list);$("export").disabled=false;
});
$("export").addEventListener("click",()=>{
 if(!report)return;
 download({model:"ZeroGuard Security Architecture Studio v1",track:lab.profile,synthetic:true,configuration:config,placedRoles:placed,firewalls:{primary:maintenance.primary,peer:maintenance.peer},checks:report},"zeroguard-"+lab.profile+"-acceptance.json");
});
function download(data,filename){
 const blob=new Blob([JSON.stringify(data,null,2)],{type:"application/json"});
 const url=URL.createObjectURL(blob),a=create("a");a.href=url;a.download=filename;
 document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
}
function clearControl(){
 controlReport=null;$("control-export").disabled=true;$("control-result").replaceChildren();
}
function active(){
 $("active-policy").textContent="Active IPS profile: "+(policy.active==="prevent"?"Block test marker.":"Alert only.");
}
function resetControls(){
 policy={...baseline};$("fw-model").value="generic";$("fw-manager").value="none";$("ips-policy").value="observe";
 $("ids-mirror").value="none";$("endpoint-agent").value="monitor";$("control-signal").value="normal";
 $("siem-forward").checked=true;$("nms-watch").checked=true;$("cmc-forward").checked=false;active();
}
put("ids-mirror",[["none","Not connected"],...Object.entries(lab.zoneNames)]);
for(const id of ["trace-from","trace-to","trace-service","fw-manager","ips-policy","ids-mirror","endpoint-agent","control-signal","siem-forward","nms-watch","cmc-forward"])
 $(id).addEventListener("change",clearControl);
$("fw-model").addEventListener("change",()=>{policy.firewall=get("fw-model");policy.active="observe";active();clearControl();saveDraft();});
$("push").addEventListener("click",()=>{
 policy.manager=get("fw-manager");policy.pending=get("ips-policy");
 const r=controls.push(policy);if(r.ok){active();clearControl();}saveDraft();note(r.message);
});
$("rollback").addEventListener("click",()=>{policy.active="observe";active();clearControl();saveDraft();note("Rolled back to alert-only IPS.");});
$("control-run").addEventListener("click",()=>{
 const from=get("trace-from"),to=get("trace-to"),signal=get("control-signal");
 Object.assign(policy,{manager:get("fw-manager"),pending:get("ips-policy"),ids:get("ids-mirror"),endpoint:get("endpoint-agent"),siem:$("siem-forward").checked,nms:$("nms-watch").checked,cmc:$("cmc-forward").checked});
 saveDraft();const base=result(from,to,get("trace-service"));
 controlReport=controls.evaluate(base,policy,{track:lab.profile,from,to,signal,zone:lab.devices[from].net});
 lastPath=base.path;draw();
 const out=create("p","Control result: "+controlReport.decision+".");out.className="summary-line";
 const list=create("ol");
 for(const t of base.trace)list.append(create("li","Network-only trace: "+t));
 for(const t of controlReport.events)list.append(create("li",t.source+" · "+t.decision+" · "+t.detail));
 for(const t of controlReport.stages)list.append(create("li",t));
 $("control-result").replaceChildren(out,list);$("control-export").disabled=false;
});
$("control-export").addEventListener("click",()=>{
 if(controlReport)download({model:"ZeroGuard synthetic security control evidence v1",synthetic:true,topology:config,result:controlReport},"zeroguard-"+lab.profile+"-control-evidence.json");
});
const icons={
 shield:"M12 2 21 6v6c0 5-4 8-9 10-5-2-9-5-9-10V6z",sensor:"M2 12s4-6 10-6 10 6 10 6-4 6-10 6S2 12 2 12zm10-2a2 2 0 1 0 .01 4.01",
 inline:"M12 2v20M4 7h16M4 17h16",endpoint:"M3 5h18v12H3zM8 21h8m-4-4v4",
 logs:"M5 3h14v18H5zM8 8h8m-8 4h8m-8 4h6",monitor:"M3 4h18v15H3zm2 8h4l2-4 3 7 2-3h3",
 manager:"M4 4h7v6H4zm10 10h7v6h-7zm0-10h6m-3 0v7h-13",
 service:"M4 4h16v6H4zm0 10h16v6H4zm3-7h1m-1 10h1",access:"M5 10h14v11H5zm3 0V6a4 4 0 1 1 8 0v4",
 identity:"M12 4a4 4 0 1 0 .01 8.01M4 21v-2c0-2 3-4 8-4s8 2 8 4v2",
 backup:"M4 7c0-5 16-5 16 0v10c0 5-16 5-16 0zm0 0c0 5 16 5 16 0",safety:"M12 3 22 21H2zm0 6v5m0 3v1"
};
function icon(key){
 const n=svg("svg",{viewBox:"0 0 24 24","aria-hidden":"true"});
 n.append(svg("path",{d:icons[key],fill:"none",stroke:"currentColor","stroke-width":1.7,"stroke-linejoin":"round"}));return n;
}
put("device-role",ops.catalog.map(([key,name])=>[key,name]));
put("device-zone",Object.entries(lab.zoneNames));
$("device-palette").replaceChildren(...ops.catalog.map(([key,name,examples])=>{
 const card=create("article"),h=create("strong");h.append(icon(key),document.createTextNode(name));card.className="device-card";
 card.append(h,create("p",examples),action("Select role",()=>{$("device-role").value=key;$("device-vendor").focus();}));return card;
}));
function renderPlaced(){
 $("placed").replaceChildren(...placed.map((d,i)=>{const li=create("li");li.append(icon(d.key),document.createTextNode(d.role+" · "+(d.vendor||"Vendor neutral")+" · "+lab.zoneNames[d.zone]),action("Remove",()=>{placed.splice(i,1);renderPlaced();draw();saveDraft();}));return li;}));
}
submit("device-form",()=>{
 if(placed.length>=24){note("The diagram accepts up to 24 device annotations.");return;}
 const key=get("device-role"),role=ops.catalog.find(x=>x[0]===key)[1];
 placed.push({key,role,vendor:get("device-vendor").trim(),zone:get("device-zone")});renderPlaced();draw();saveDraft();note("Role placed as a design annotation.");
});
put("ops-target",choices(ops.versions));$("ops-target").value=ops.versions[1];
function renderOps(){
 const view=key=>{const d=maintenance[key];return !d.present?key+": not commissioned":key+": "+d.version+" / "+(d.available?"online":"offline")+" / "+d.phase+(d.backup?" / snapshot "+d.backup:"");};
 $("ops-state").textContent=[view("primary"),view("peer"),maintenance.validated?"Healthy acceptance suite recorded":"Pass healthy acceptance before the next firmware hop"].join(" · ");
 const hops=ops.path(maintenance[get("ops-device")].version,get("ops-target"));
 $("ops-path").textContent=hops.length?"Training upgrade path: "+hops.join(" → "):"No forward hops for the selected target.";
 $("ops-log").replaceChildren(...maintenance.events.slice(-6).map(e=>create("li",e.device+" · "+e.action+" · "+e.outcome)));
}
for(const id of ["ops-device","ops-target"])$(id).addEventListener("change",renderOps);
for(const [id,cmd] of Object.entries({"peer-add":"deploy","ops-down":"down","ops-up":"up","ops-backup":"backup","ops-install":"install","ops-health":"health","ops-fail":"fail","ops-rollback":"rollback"}))$(id).addEventListener("click",()=>{
 maintenance.approved=$("ops-approve").checked;
 const unit=cmd==="deploy"?"peer":get("ops-device"),before=JSON.stringify([maintenance.primary,maintenance.peer].map(({backup,...state})=>state));
 const message=ops.update(maintenance,unit,cmd,get("ops-target"));
 const after=JSON.stringify([maintenance.primary,maintenance.peer].map(({backup,...state})=>state));
 if(before!==after)changed(message);else note(message);
 renderOps();saveDraft();
});
$("ops-report").addEventListener("click",()=>download({model:"ZeroGuard fictional maintenance evidence",track:lab.profile,configuration:config,maintenance,checks:report},"zeroguard-"+lab.profile+"-maintenance.json"));
restoreDraft();render();renderOps();renderPlaced();
})();
