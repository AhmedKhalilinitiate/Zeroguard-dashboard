(function(root){
"use strict";
const versions=["Training 1.0","Training 1.1","Training 2.0","Training 2.1"];
const node=(present=true)=>({present,available:present,version:versions[0],backup:null,phase:"idle"});
const catalog=[
  ["shield","NGFW / zone firewall","Fortinet · Palo Alto Networks · Check Point · Cisco"],
  ["sensor","Passive IDS / NDR","Nozomi Networks · Claroty · Dragos · Zeek"],
  ["inline","Inline prevention","Fortinet · Palo Alto Networks · Cisco · Suricata"],
  ["endpoint","Endpoint protection","TXOne Networks · Microsoft · CrowdStrike · SentinelOne"],
  ["logs","Security event collector / SIEM","Microsoft Sentinel · Splunk · Elastic · SolarWinds SEM"],
  ["monitor","Network availability monitor","SolarWinds NPM · PRTG · Zabbix"],
  ["manager","Management plane","FortiManager · Panorama · Nozomi CMC (sensors only)"],
  ["service","DMZ service / relay","Vendor-neutral proxy, jump host or historian relay"],
  ["access","Network access control","Cisco ISE · Aruba ClearPass · FortiNAC"],
  ["identity","Identity provider / privileged access","Microsoft Entra · Okta · CyberArk"],
  ["backup","Recovery / backup store","Veeam · Commvault · Rubrik"],
  ["safety","Safety boundary","Vendor-neutral SIS separation; no control logic simulated"]
];
function initial(){return {primary:node(),peer:node(false),approved:false,validated:false,events:[]};}
function path(version,target){
 const a=versions.indexOf(version),b=versions.indexOf(target);
 return a>=0&&b>a?versions.slice(a+1,b+1):[];
}
function update(state,which,action,target){
 if(!["primary","peer"].includes(which))return "Select a valid firewall.";
 const n=state[which],other=state[which==="primary"?"peer":"primary"];
 const finish=text=>{state.events.push({device:which,action,outcome:text});if(state.events.length>150)state.events.shift();return text;};
 if(action==="deploy"){
  if(which!=="peer"||n.present)return finish("Peer already present or not a valid deployment target.");
  if(state.primary.phase!=="idle"||state.primary.version!==versions[0])return finish("This lab only commissions a fresh peer on the shared baseline version.");
  Object.assign(n,node());state.validated=false;return finish("Prewired training peer commissioned; rerun baseline flow tests.");
 }
 if(!n.present)return finish("No device installed in that slot.");
 if(action==="backup"){
  if(!n.available||n.phase!=="idle")return finish("Backup requires an available device with no pending health check.");
  n.backup=n.version;return finish("Training recovery snapshot verified at "+n.backup+".");
 }
 if(action==="down"&&n.phase==="idle"){n.available=false;state.validated=false;return finish("Device offline; verify routed traffic and local OT or server VLAN.");}
 if(action==="up"&&n.phase==="idle"){n.available=true;state.validated=false;return finish("Device online; rerun the flow suite.");}
 if(action==="install"){
  if(!state.approved||!n.backup||!n.available||n.phase!=="idle")return finish("Upgrade blocked: needs approval, verified snapshot, and a healthy device.");
  if(!state.validated)return finish("Upgrade blocked: rerun and pass the full flow suite first.");
  const hops=path(n.version,target);
  if(hops.length!==1)return finish(hops.length?"Upgrade blocked: use next supported hop "+hops[0]+".":"Upgrade blocked: target is not a valid forward hop.");
  if(other.present&&(!other.available||other.phase!=="idle"))return finish("Upgrade blocked: installed peer is not healthy.");
  n.version=target;n.available=false;n.phase="restart";state.validated=false;
  return finish("Hop installed; device rebooting. Test traffic before recovery.");
 }
 if(action==="fail"&&n.phase==="restart"){n.phase="failed";state.validated=false;return finish("Injected a synthetic health-check failure. Device stays offline pending rollback.");}
 if(action==="health"&&n.phase==="restart"){n.phase="idle";n.available=true;state.validated=false;return finish("Synthetic health check passed. Rerun traffic and control tests before accepting this hop.");}
 if(action==="rollback"){
  if(!state.approved||!n.backup)return finish("Rollback requires approval and a verified snapshot.");
  n.version=n.backup;n.phase="idle";n.available=true;state.validated=false;return finish("Restored training snapshot; validate flow and peer versions.");
 }
 return finish("Action not valid in the current device state.");
}
function apply(base,state){
 if(!base.path.some(p=>p.startsWith("fw.")))return base;
 const forward=state.primary.available?"primary":state.peer.present&&state.peer.available?"peer":null;
 if(!forward){
  const end=base.path.findIndex(p=>p.startsWith("fw."));
  return {reason:"firewall-down",path:base.path.slice(0,end+1),trace:[base.trace[0],"Firewall ingress reached; both available gateway slots are down. Routed flow fails closed."]};
 }
 return {...base,trace:[base.trace[0],"Routed through "+(forward==="primary"?"primary firewall":"training HA peer")+".",...base.trace.slice(1)]};
}
const api={versions,catalog,initial,path,update,apply};
if(typeof module==="object"&&module.exports)module.exports=api;else root.ZeroGuardOperations=api;
})(globalThis);
