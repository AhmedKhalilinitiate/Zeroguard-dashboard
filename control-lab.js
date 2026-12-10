(function(root){
"use strict";
const profiles={fortinet:{label:"FortiGate policy model",manager:"fortimanager"},paloalto:{label:"Palo Alto firewall policy model",manager:"panorama"},generic:{label:"Generic zone firewall",manager:"none"}};
function initial(){return {firewall:"generic",active:"observe",pending:"observe",manager:"none",ids:"none",endpoint:"monitor",siem:true,nms:true,cmc:false};}
function push(c){
  if(c.manager==="cmc")return {ok:false,message:"CMC manages Guardian sensors in this model, not firewall policy."};
  const vendor=profiles[c.firewall];
  if(!vendor||c.manager==="none"||vendor.manager!==c.manager)return {ok:false,message:"Selected manager does not match this firewall. Active profile unchanged."};
  c.active=c.pending;
  return {ok:true,message:"Approved profile activated in this fictional firewall. Verify traffic and event delivery next."};
}
function evaluate(base,c,{track,from,to,signal,zone}){
  const events=[],stages=[];
  function emit(source,decision,detail){events.push({source,decision,detail});}
  const routed=base.path.some(p=>p.startsWith("fw."));
  // An observation requires a path through the selected switch, not just a configured sensor.
  const sourceObserved=base.path.some(p=>p.startsWith(zone.toLowerCase()+"."));
  const mirrored=c.ids===zone&&sourceObserved;
  let decision=base.reason;
  if(signal==="test"&&mirrored)emit("Passive IDS","alert","Synthetic marker on mirrored source segment; passive monitoring does not block.");
  else if(c.ids!=="none")stages.push("IDS: no alert (marker or selected mirror path absent).");
  if(routed)emit("Zone firewall",base.reason==="policy"?"deny":"path reached",base.trace.at(-1));
  if(decision==="delivered"&&routed&&signal==="test"){
    if(c.active==="prevent"){decision="ips";emit("Inline IPS","block","Synthetic test marker stopped after firewall policy.");}
    else emit("Inline IPS","alert","Marker observed; active profile is alert-only.");
  }
  if(decision==="delivered"&&signal==="test"){
    if(c.endpoint==="contain"&&track==="ot"){emit("Endpoint","review","OT containment not applied without operator approval in this exercise.");}
    else if(c.endpoint==="contain"){decision="endpoint";emit("Endpoint","contained","Destination contained the fictional test event.");}
    else if(c.endpoint==="monitor")emit("Endpoint","alert","Endpoint agent detected the synthetic marker in monitor-only mode.");
  }
  if(c.nms)stages.push("NMS status: "+(base.reason==="delivered"?"modeled network path healthy; not proof of service health.":"network check did not succeed; this is not an intrusion verdict."));
  if(c.cmc)stages.push(events.some(e=>e.source==="Passive IDS")?"Sensor console: passive alert visible in the modeled central view.":"Sensor console: no passive alert to display.");
  if(c.siem){stages.push(events.length?"SIEM received "+events.length+" generated event(s) in this model.":"SIEM enabled; no events generated for this run.");}
  else stages.push("SIEM forwarding disabled; generated events stay local.");
  return {track,from,to,signal,zone,decision,events,siemReceived:c.siem?events.length:0,stages,configuration:{...c},network:base};
}
const api={profiles,initial,push,evaluate};
if(typeof module==="object"&&module.exports)module.exports=api;
else root.ZeroGuardControlLab=api;
})(globalThis);
