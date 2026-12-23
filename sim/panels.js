// Ethernet project controls. All imported values are rendered as text.
(function(root) {
"use strict";
root.ZGPanels = function({m,$,get,el,btn,pick,project,changed,draw}) {
 const eth=m.eth;
 let session=eth.session(),snapshot=null,selected=null,filtered=[],ports=[],trace=null;
 function table(id,labels,rows) {
  if(!rows.length){$(id).replaceChildren(el("p","No entries."));return;}
  const grid=el("table"),head=grid.createTHead().insertRow(),body=grid.createTBody();
  for(const label of labels){const cell=el("th",label);cell.scope="col";head.append(cell);}
  for(const row of rows){
   const tr=body.insertRow();
   for(const text of row)tr.insertCell().textContent=text??"—";
  }
  $(id).replaceChildren(grid);
 }
 function showTables(){
  const {time,mac,arp}=snapshot||eth.tables(session);
  $("clock").textContent=(snapshot?"Snapshot ":"Lab time ")+time+" s";
  $("table-mode").textContent=snapshot?(trace.design?"Architecture snapshot · ":trace.edge?"Edge snapshot · ":trace.assurance?"Audit snapshot · ":trace.commission?"Service snapshot · ":"Drill snapshot · ")+trace.stage+" · "+time+" s":"Learned state";
  $("table-controls").hidden=$("memory-guide").hidden=$("age-result").hidden=!!snapshot;
  $("totals").textContent=mac.length+" MAC · "+arp.length+" ARP";
  table("mac-table",["Bridge","VLAN","MAC","Port","Left"],mac.map(r=>[r.device,r.vlan,r.mac,r.link,r.remaining+" s"]));
  table("arp-table",["Device","Port","IPv4","MAC","Left"],arp.map(r=>[r.device,r.link,r.ip,r.mac,r.remaining+" s"]));
 }
 for(const kind of ["mac","arp"]){
  $("age-"+kind).onclick=()=>{
   const delta=kind==="mac"?eth.MAC_AGE:eth.ARP_AGE;
   const expired=eth.advance(session,delta);
   $("age-result").textContent="Advanced "+delta+" s · "+expired.filter(e=>e.kind==="mac").length+" MAC and "+expired.filter(e=>e.kind==="arp").length+" ARP entries expired.";
   showTables();
  };
  $("clear-"+kind).onclick=()=>{
   eth.flush(session,kind);showTables();
   $("age-result").textContent=kind.toUpperCase()+" cleared. Trace again to compare forwarding.";
  };
 }
 function syncMode(){
  const trunk=get("port-mode")==="trunk",entry=ports.find(p=>p.value===get("port"));
  const enabled=Boolean(entry);
  $("apply-port").disabled=$("port-mode").disabled=!enabled;
  for(const field of ["allowed","native","access","secure"]){
   const hide=!enabled||(["allowed","native"].includes(field)!==trunk)||(field==="secure"&&entry.d.role!=="switch");
   $(field+"-field").hidden=$(field).disabled=hide;
  }
 }
 function syncPort(){
  const entry=ports.find(p=>p.value===get("port"));
  $("port-status").textContent=entry?"":"Add a bridge and connect a data cable to configure a port.";
  if(entry){
   const {p,d,peer}=entry;
   $("port-mode").options[1].disabled=d.role!=="switch"||peer.role!=="switch";
   $("port-mode").value=p.mode;
   $("access").value=p.vlan??p.native??p.allowed[0];
   $("allowed").value=p.allowed?.join(",")??String(p.vlan);
   $("native").value=p.native??"";
   $("secure").value=p.secureMac??"";
  }
  syncMode();
 }
 $("port").onchange=syncPort;
 $("port-mode").onchange=syncMode;
 function showPorts(){
  const t=project(),by=new Map(t.devices.map(d=>[d.id,d])),rows=[];
  ports=[];
  for(const l of t.links.filter(l=>l.kind==="data")){
   for(const id of [l.a,l.b]){
    const d=by.get(id),peer=by.get(l.a===id?l.b:l.a),p=eth.end(l,id);
    if(p.mode!=="untagged")ports.push({d,peer,p,link:l.id,value:id+"/"+l.id});
    rows.push([l.id,id,peer.id,eth.describe(p),p.mode==="untagged"?eth.mac(id,l.id):p.secureMac,
     !l.up?"Cable down":!d.online||!peer.online?"Offline":eth.mismatch(l)||"Up"]);
   }
  }
  pick("port",ports.map(p=>[p.value,p.d.id+" / "+p.link+" → "+p.peer.id]));
  syncPort();
  table("port-list",["Cable","Device","Peer","Mode","Interface / allowed MAC","Status"],rows);
 }
 $("port-form").onsubmit=e=>{
  e.preventDefault();
  try {
   const {d,link}=ports.find(p=>p.value===get("port"));
   const mode=get("port-mode");
   let config;
   if(mode==="access"){
    config={mode,vlan:Number(get("access"))};
    if(get("secure").trim())config.secureMac=get("secure").trim();
   }else{
    const values=get("allowed").split(",").map(v=>v.trim());
    if(!values.every(v=>/^[1-9]\d{0,3}$/.test(v)))throw Error("Enter comma-separated VLANs, such as 10,20.");
    config={mode,allowed:values.map(Number),native:get("native")===""?null:Number(get("native"))};
   }
   m.setPort(project(),d.id,link,config);
   changed("Port updated. Trace again or run the saved tests.");
   $("port-status").textContent=d.id+" / "+link+" updated · "+eth.describe(config);
  }catch(err){$("port-status").textContent=err.message;}
 };
 function matches(e){
  switch(get("filter")){
   case "boundary":return ["snat","dnat","encapsulate","decapsulate","failover","discard","allow","deny","translation","tunnel","return"].includes(e.action);
   case "application":return ["application","dhcp"].includes(e.action)||e.action==="route"&&e.message;
   case "frame":return e.action==="frame";
   case "arp":return e.action.startsWith("arp-")||e.protocol?.startsWith("ARP");
   case "decision":return ["stp-block","mac-learn","route","prune","flood","filter","unicast"].includes(e.action);
   case "security":return ["allow","deny","alert","copied","drop","blocked","policy","control","ttl","conflict","loop","design","observed","contained","review"].includes(e.action);
   default:return true;
  }
 }
 function select(index){
  selected=filtered[index]||null;
  $("previous").disabled=index<=0;
  $("next").disabled=index>=filtered.length-1;
  const box=$("packet"),e=selected;
  const rows=$("timeline").children;
  $("timeline").querySelector("[aria-current]")?.removeAttribute("aria-current");
  if(!e)box.textContent=filtered.length?"Full path · Select an event to inspect its fields.":"No matching events.";
  else{
   rows[index].setAttribute("aria-current","step");
   const list=$("timeline"),row=rows[index];
   if(row.offsetTop<list.scrollTop||row.offsetTop+row.offsetHeight>list.scrollTop+list.clientHeight)
    list.scrollTop=row.offsetTop;
   box.replaceChildren(el("strong","#"+e.n+" · "+e.device+" · "+e.action+" · "+e.detail));
   const fields=[
    e.direction,e.protocol,e.circuit,e.message,e.xid&&'xid '+e.xid,e.offeredIP&&'offer '+e.offeredIP+'/'+e.prefix,e.requestedIP&&'request '+e.requestedIP,e.gateway&&'router '+e.gateway,e.resolver&&'DNS '+e.resolver,e.seconds&&'lease '+e.seconds+' s',e.link&&"port "+e.link,e.vlan&&"VLAN "+e.vlan,
    e.src&&e.dst&&e.src+" → "+e.dst,
    e.senderIP&&e.senderIP+" → "+e.targetIP,
    e.sourceIP&&e.sourceIP+" → "+e.destinationIP,e.ttl&&"TTL "+e.ttl,
    e.transport,e.service,e.sourcePort&&(e.flags||"UDP")+" · "+e.sourcePort+" → "+e.destinationPort,
    e.transport==="ICMP"&&"type "+e.type+" code "+e.code+" id "+e.identifier,
    e.sequence!=null&&"seq "+e.sequence,e.ack!=null&&"ack "+e.ack
   ].filter(Boolean);
   if(fields.length)box.append(el("div",fields.join(" · ")));
  }
  draw();
 }
 function showEvents(){
  const events=trace?.packets||[];
  filtered=events.filter(matches);
  $("event-tools").hidden=!events.length;
  $("trace-hint").hidden=!!events.length;
  $("event-count").textContent=trace?filtered.length+" of "+events.length+" · t="+trace.clock+" s"+(trace.omitted?" · "+trace.omitted+" more omitted":""):"";
  $("timeline").replaceChildren(...filtered.map((e,i)=>{
   const b=btn("",()=>select(i));
   b.append(el("span","#"+e.n),el("strong",e.action),el("span",e.device+" · "+[e.protocol,e.circuit,e.transport==="Tunnel"&&"Tunnel",e.flags,e.message,e.detail].filter(Boolean).join(" · ")));
   return b;
  }));
  select(-1);
 }
 $("previous").onclick=()=>select(filtered.indexOf(selected)-1);
 $("next").onclick=()=>select(filtered.indexOf(selected)+1);
 $("overview").onclick=()=>select(-1);
 $("filter").onchange=showEvents;
 function syncListeners(){
  const d=project().devices.find(d=>d.id===get("listener-device"));
  $("listener-status").textContent=d?"":"Add an endpoint to manage its listeners.";
  $("service-list").replaceChildren(...(d?Object.entries(m.tcpPorts).map(([service,port])=>{
   const label=el("label",service+" / "+port),input=el("input");
   input.type="checkbox";input.value=service;input.checked=!d.closedServices.includes(service);
   label.className="check";label.prepend(input);return label;
  }):[]));
 }
 $("listener-device").onchange=syncListeners;
 $("listener-form").onsubmit=e=>{
  e.preventDefault();
  const id=get("listener-device");
  const list=Array.from($("service-list").querySelectorAll("input:not(:checked)"),x=>x.value);
  m.setClosedServices(project(),id,list);
  changed("Listener state changed. Run the saved tests to assess the impact.");
  $("listener-status").textContent=id+" · closed services · "+(list.join(", ")||"none");
 };
 function syncExpectation(){
  const id=get("expect-device");
  const links=project().links.filter(l=>l.kind==="data"&&(l.a===id||l.b===id));
  pick("expect-link",[["","Any cable"],...links.map(l=>[l.id,l.id])]);
  $("expect-link").disabled=$("expect-device").disabled=!get("expect-action");
 }
 $("expect-device").onchange=$("expect-action").onchange=syncExpectation;
 function setExpectation(rule){
  $("expect-action").value=rule?.action??"";
  if(rule)$("expect-device").value=rule.device;
  syncExpectation();
  $("expect-link").value=rule?.link??"";
  $("require").open=!!rule;
 }
 function expectation(){
  if(!get("expect-action"))return {};
  const link=get("expect-link");
  return {expectEvent:{action:get("expect-action"),device:get("expect-device"),...(link?{link}:{})}};
 }
 function reset(){
  session=eth.session();snapshot=selected=trace=null;filtered=[];
  const active=project().version>=3;
  for(const id of ["inspector","memory","ports","jump-ports","ttl-field","listeners","require"])$(id).hidden=!active;
  $("ttl").disabled=!active;
  $("age-result").textContent=$("clock").textContent="";
  if(active){
   const devices=project().devices;
   pick("listener-device",devices.filter(d=>d.closedServices).map(d=>[d.id,d.label]));
   syncListeners();
   pick("expect-action",[["","Outcome only"],...m.actions.filter(v=>v==="copied"?project().version===6:!["snat","dnat","encapsulate","decapsulate","failover","discard"].includes(v)||project().version===7).map(v=>[v,v])]);
   pick("expect-device",devices.map(d=>[d.id,d.id+" · "+d.label]));
   setExpectation();
   showPorts();showTables();showEvents();
  }
 }
 function display(result,tables=null){
  snapshot=tables;trace=result;
  $("filter").value="all";
  showEvents();showTables();
 }
 return {reset,display,setExpectation,expectation,selected:()=>selected,session:()=>session};
};
})(globalThis);
