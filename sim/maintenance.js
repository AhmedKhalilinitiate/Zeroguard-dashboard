/* Isolated change rehearsal. No firmware files, device APIs or network I/O. */
(function(root){
"use strict";
const node=typeof module==="object"&&module.exports;
const m=node?require("./engine"):root.ZGSim;
const revisions=["Lab-1","Lab-2","Lab-3"];
const requireValue=(ok,msg)=>{if(!ok)throw Error(msg);};
const unit=(t,id)=>t.devices.find(d=>d.id===id);
function exercise(){
 const t=m.blank("resilience");
 for(const [id,role,zone,x,y,label] of [
  ["analyst","workstation","IT",95,140,"Planning desk"],["border","ngfw","IT",315,140,"IT firewall"],
  ["plant","firewall","Management",545,140,"Plant firewall"],["history","historian","DMZ",820,140,"Historian"],
  ["cell","plc","OT",545,340,"Line controller"],["watch","ndr","Management",315,340,"IT monitor"]
 ])m.addDevice(t,{id,role,zone,x,y,label});
 function wire(id,a,b,n){
  const base="10.91."+n+".";
  m.addLink(t,{id,a,b,vlan:n});
  m.setInterface(t,a,id,{ip:base+"1",prefix:24,gateway:""});
  m.setInterface(t,b,id,{ip:base+"2",prefix:24,gateway:b==="plant"?"":base+"1"});
 }
 wire("office","border","analyst",10);wire("transit","border","plant",20);
 wire("dmz","plant","history",30);wire("control","plant","cell",40);
 m.addLink(t,{id:"span",kind:"mirror",a:"border",b:"watch"});
 for(const [id,n,next] of [["border",30,2],["border",40,2],["plant",10,1]])
  m.addRoute(t,id,{network:"10.91."+n+".0",prefix:24,nextHop:"10.91.20."+next,link:"transit"});
 for(const id of ["border","plant"])unit(t,id).rules.push({from:"IT",to:"DMZ",service:"HTTPS",action:"allow"});
 unit(t,"plant").rules.push({from:"OT",to:"DMZ",service:"OPC UA",action:"allow"});
 const web={from:"analyst",to:"history",gate:"border",service:"HTTPS",action:"allow",mirror:"border",sensor:"watch"};
 for(const req of [web,{...web,service:"SSH",action:"deny"},
  {from:"cell",to:"history",gate:"plant",service:"OPC UA",action:"allow"},
  {from:"cell",to:"history",gate:"plant",service:"SSH",action:"deny"}])m.design.add(t,req);
 return t;
}
function start(raw,target){
 const checkpoint=m.parse(raw);
 requireValue(m.design.supported(checkpoint),"Use an Ethernet or resilience project.");
 const fw=unit(checkpoint,target);
 requireValue(fw?.online&&["firewall","ngfw"].includes(fw.role),"Choose a powered firewall or NGFW.");
 const required=(checkpoint.requirements||[]).filter(x=>x.gate===target);
 requireValue(required.some(x=>x.action==="allow"&&x.sensor)&&required.some(x=>x.action==="deny"),
  "Require a monitored allow and a forward denial at this firewall in Architecture coverage.");
 const initial=m.design.run(checkpoint).evidence;
 const links=checkpoint.links.filter(l=>l.up&&l.kind==="data"&&[l.a,l.b].includes(target)&&fw.interfaces.some(i=>i.link===l.id)).map(l=>l.id);
 const history=[],snapshots=new Map();
 let work=m.copy(checkpoint),phase=initial.pass?"ready":"blocked",index=0,pending=null;
 function record(operation,evidence=null,link=null){
  if(evidence)snapshots.set(history.length,m.copy(work));
  history.push({step:history.length,operation,phase,revision:revisions[index],candidate:pending,
   online:unit(work,target).online,link,evidence});
 }
 record("checkpoint",initial);
 function available(){

  switch(phase){
   case "ready":return history.length===1?["power","interface","approve"]:["approve"];
   case "outage":return ["restore"];
   case "approved":return ["stage"];
   case "staged":return ["restart"];
   case "rebooting":return ["health","fail","drift","rollback"];
   case "candidate":return ["verify","rollback"];
   case "verified":return index===1?["approve","rollback"]:["rollback"];
   case "failed":return ["rollback"];
   case "restoring":case "rollingBack":return ["verify"];
   default:return [];
  }
 }
 function view(){
  return m.copy({target,phase,revision:revisions[index],next:revisions[index+1]||null,pending,links,
   actions:available(),history,updateAccepted:phase==="verified",rollbackVerified:phase==="recovered"});
 }
 function step(action,value){
  requireValue(available().includes(action),"Operation unavailable in "+phase+".");
  let evidence=null,link=null;
  const device=unit(work,target);
  if(action==="interface"||action==="power"){
   if(action==="interface"){
    requireValue(links.includes(value),"Choose an active data interface on this firewall.");
    link=value;work.links.find(l=>l.id===value).up=false;
   }else device.online=false;
   phase="outage";
  }else if(action==="restore"||action==="rollback"){
   work=m.copy(checkpoint);index=0;pending=null;phase=action==="restore"?"restoring":"rollingBack";
  }else if(action==="approve"){
   requireValue(value===true,"Acknowledge the simulated change window.");
   phase="approved";
  }else if(action==="stage"){
   requireValue(value===revisions[index+1]&&value,"Select the next fictional revision only.");
   pending=value;phase="staged";
  }else if(action==="restart"){
   device.online=false;phase="rebooting";
  }else if(action==="fail"){
   phase="failed";
  }else if(action==="health"||action==="drift"){
   device.online=true;
   if(action==="drift")device.rules=[];
   phase="candidate";
  }else if(action==="verify"){
   evidence=m.design.run(work).evidence;
   const intact=JSON.stringify(work)===JSON.stringify(checkpoint);
   if(!intact||!evidence.pass||JSON.stringify(evidence)!==JSON.stringify(initial))phase="failed";
   else if(phase==="candidate"){index++;pending=null;phase="verified";}
   else phase=phase==="rollingBack"?"recovered":"ready";
  }
  if(["power","interface","restart","fail","drift","health","restore","rollback"].includes(action))
   evidence=m.design.run(work).evidence;
  record(action,evidence,link);
  return view();
 }
 function report(){return {format:"zeroguard-rehearsal-1",checkpoint:m.copy(checkpoint),...view()};}
 function inspect(step,row){
  requireValue(snapshots.has(step)&&Number.isInteger(row)&&row>=0&&row<initial.rows.length,"Select a recorded exchange.");
  return m.design.run(snapshots.get(step)).entries[row];
 }
 return {step,view,report,inspect};
}
const api={exercise,start};
if(node)module.exports=api;else root.ZGMaintenance=api;
})(globalThis);
