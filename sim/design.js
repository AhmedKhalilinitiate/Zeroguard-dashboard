/* Editable Ethernet and resilience projects. A saved requirement survives topology edits. */
(function(root){
"use strict";
function install(m){
 const format="zeroguard-design-1",supported=t=>t.version===3||t.version===4;
 const device=(t,id)=>t.devices.find(d=>d.id===id);
 const role=(t,id)=>m.roles[device(t,id)?.role];
 const id=x=>typeof x==="string"&&/^[A-Za-z][A-Za-z0-9_-]{0,39}$/.test(x);
 const requireValue=(ok,msg)=>{if(!ok)throw Error(msg);};
 const keys=["from","to","sourceInterface","targetInterface","service","action","gate","sourceZone","targetZone","mirror","sensor"];
 const services=["ICMP",...Object.keys(m.tcpPorts)];
 function validate(t,items){
  requireValue(supported(t)&&Array.isArray(items)&&items.length<=32,"Use up to 32 architecture requirements on Ethernet or resilience projects.");
  const seen=new Set(),actions=new Map();
  return items.map(x=>{
   requireValue(x&&Object.keys(x).length===keys.length+Number(Object.hasOwn(x,"exact"))+Number(Object.hasOwn(x,"capturePort"))&&keys.every(k=>Object.hasOwn(x,k)),"Incomplete or unknown architecture fields.");
   requireValue(!Object.hasOwn(x,"exact")||typeof x.exact==="boolean","Exact policy must be boolean.");
   const {from,to,sourceInterface:a,targetInterface:b,service,action,gate,sourceZone,targetZone,mirror,sensor}=x;
   requireValue([from,to,gate].every(id)&&new Set([from,to,gate]).size===3&&[a,b].every(v=>v===""||id(v)),"Choose distinct endpoints and a policy gateway.");
   requireValue(services.includes(service)&&["allow","deny"].includes(action)&&[sourceZone,targetZone].every(z=>m.zones.includes(z)),"Invalid service, zone or expected decision.");
   requireValue(mirror===""&&sensor===""||id(mirror)&&id(sensor)&&![from,to,gate,mirror].includes(sensor),"Choose both a mirror source and a passive sensor, or neither.");
   requireValue(!Object.hasOwn(x,"capturePort")||sensor&&id(x.capturePort),"A pinned capture needs a sensor and valid cable ID.");
   const flow=JSON.stringify([from,to,a,b,service]);
   requireValue(!actions.has(flow)||actions.get(flow)===action,"Conflicting decisions for one exchange.");
   actions.set(flow,action);
   const key=JSON.stringify([flow,gate,mirror,sensor]);
   requireValue(!seen.has(key),"Remove the existing requirement for this exchange before replacing it.");seen.add(key);
   return {...Object.fromEntries(keys.map(k=>[k,x[k]])),...(Object.hasOwn(x,"exact")?{exact:x.exact}:{}),...(x.capturePort?{capturePort:x.capturePort}:{})};
  });
 }
 function add(t,{from,to,sourceInterface="",targetInterface="",service,action,gate,mirror="",sensor="",exact=false}){
  const a=device(t,from),b=device(t,to);
  for(const [d,link] of [[a,sourceInterface],[b,targetInterface]]){
   requireValue(d&&["endpoint","console"].includes(m.roles[d.role]),"Choose two endpoints.");
   requireValue(!link||d.interfaces.some(i=>i.link===link),"Choose a configured endpoint interface.");
  }
  requireValue(role(t,gate)==="policy","Select a policy gateway.");
  requireValue(!sensor||role(t,sensor)==="sensor"&&device(t,mirror)&&!["sensor","hostcontrol"].includes(role(t,mirror)),"Select a forwarding device or endpoint and a passive sensor.");
  const x={from,to,sourceInterface,targetInterface,service,action,gate,mirror,sensor,sourceZone:a.zone,targetZone:b.zone};
  const capture=t.links.find(l=>l.kind==="mirror"&&l.a===mirror&&l.b===sensor)?.capture;
  if(capture){
   requireValue(capture.port,"Repair the disconnected capture before adding this requirement.");
   x.capturePort=capture.port;
  }
  if(exact!==false)x.exact=exact;
  t.requirements=validate(t,[...(t.requirements||[]),x]);
 }
 function evaluate(t,x){
  const {gate,mirror,sensor,action}=x,positive=action==="allow";
  const query={from:x.from,to:x.to,service:x.service,sourceInterface:x.sourceInterface,targetInterface:x.targetInterface,reply:true};
  const session=m.eth.session(),trace=m.run(t,query,session),errors=[];
  const packets=trace.packets||[];
  const legs=[["forward",trace.path,trace.traversedLinks]];
  if(positive){
   legs.push(["reply",trace.returnPath,trace.returnLinks]);
   if(x.service!=="ICMP")legs.push(["ack",trace.ackPath,trace.ackLinks]);
  }
  const missing=[x.from,x.to,gate,mirror,sensor].filter(k=>k&&!device(t,k));
  if(missing.length)errors.push("Missing device · "+missing.join(", "));
  if(device(t,x.from)?.zone!==x.sourceZone||device(t,x.to)?.zone!==x.targetZone)errors.push("Endpoint zones changed. Check the intended boundary.");
  if(trace.omitted)errors.push("Incomplete packet trace.");
  const delivery=trace.reason==="delivered"&&trace.returnReason==="delivered"&&(x.service==="ICMP"||trace.ackReason==="delivered");
  const outcome=positive?delivery:trace.reason==="policy";
  if(!outcome)errors.push(trace.reason+" · "+trace.why);
  const decisions=[],copies=[];
  const mirrorLink=sensor&&t.links.find(l=>l.kind==="mirror"&&l.a===mirror&&l.b===sensor&&l.up);
  const portOK=!x.capturePort||mirrorLink?.capture?.port===x.capturePort;
  if(!portOK)errors.push("Expected capture on "+mirror+" / "+x.capturePort+". Restore the named port.");
  const wired=portOK&&mirrorLink&&role(t,sensor)==="sensor"&&device(t,sensor)?.online;
  if(sensor&&portOK&&!wired)errors.push("Check active mirror "+mirror+" → "+sensor+" and sensor power.");
  for(const [direction,path=[],links=[]] of legs){
   // Only count an IPv4 frame on the selected path, never ARP or a flooded side copy.
   function frameAt(node){
    const i=path.indexOf(node);
    if(i<0||!links.length)return;
    const j=i===0?0:i-1;
    return packets.find(p=>p.action==="frame"&&p.protocol==="IPv4"&&p.direction===direction&&
     p.link===links[j]&&p.device===path[j]&&p.peer===path[j+1]&&p.service===x.service);
   }
   const ingress=frameAt(gate);
   const verdict=packets.find(p=>p.device===gate&&p.action===action&&p.direction===direction&&p.n>ingress?.n);
   if(role(t,gate)==="policy"&&verdict){
    decisions.push({direction,frame:ingress.n,event:verdict.n,device:gate,action,detail:verdict.detail});
   }else if(direction==="forward"||delivery){
    const other=packets.find(p=>p.direction===direction&&p.action==="deny"&&role(t,p.device)==="policy");
    errors.push(direction+" · expected "+action+" at "+gate+(other?", denied at "+other.device:ingress?", decision absent":", no matching ingress frame"));
   }
   if(wired&&mirrorLink.capture){
    const {port,direction:mode}=mirrorLink.capture;
    const j=links.indexOf(port);
    const frame=j<0?null:packets.find(p=>p.action==="frame"&&p.protocol==="IPv4"&&p.direction===direction&&
     p.link===port&&p.device===path[j]&&p.peer===path[j+1]&&p.service===x.service);
    const copy=frame&&packets.find(p=>p.action==="copied"&&p.sourceFrame===frame.n&&p.device===sensor&&
     p.mirror===mirrorLink.id&&p.source===mirror&&p.direction===direction);
    if(copy)copies.push({direction,frame:frame.n,link:port,mirror:mirrorLink.id,source:mirror,sensor,side:copy.side,event:copy.n});
    else if(direction==="forward"||delivery)errors.push(direction+" · "+sensor+" missed "+mirror+" "+mode+" on "+(port||"removed port")+
     (frame?". Check capture direction.":". Check selected path and cable."));
   }else if(wired){
    const frame=frameAt(mirror);
    if(frame)copies.push({direction,frame:frame.n,link:frame.link,mirror:mirrorLink.id,source:mirror,sensor});
    else if(direction==="forward"||delivery)errors.push(direction+" · no selected-path frame at "+mirror+" for "+sensor+".");
   }
  }
  const visible=sensor?!trace.omitted&&copies.length===legs.length:null;
  const policy=packets.filter(p=>p.direction==="forward"&&role(t,p.device)==="policy"&&["allow","deny"].includes(p.action))
   .map(p=>({event:p.n,device:p.device,action:p.action,rule:p.matchedRule||null}));
  const matched=policy.find(p=>p.device===gate&&p.action===action)?.rule;
  const scoped=!x.exact||!!matched&&matched.source===x.from&&matched.destination===x.to&&
   matched.from===x.sourceZone&&matched.to===x.targetZone&&matched.service===x.service;
  if(!scoped)errors.push("Require the first matching "+action+" at "+gate+" to name both devices, both zones and the service.");
  const enforced=scoped&&!trace.omitted&&decisions.length===legs.length;
  const broad=policy.filter(p=>p.action==="allow"&&p.rule&&[p.rule.from,p.rule.to,p.rule.service].includes("any")).map(p=>p.device);
  const frames=packets.filter(p=>p.action==="frame"&&p.protocol==="IPv4");
  const exchange=legs.map(([direction])=>{
   const p=frames.find(f=>f.direction===direction);
   if(!p)return {direction,sent:false};
   return {direction,sent:true,source:p.sourceIP,destination:p.destinationIP,transport:p.transport,
    sourcePort:p.sourcePort??null,destinationPort:p.destinationPort??null,flags:p.flags??null};
  });
  const row={requirement:x,...(mirrorLink?.capture?{capture:{...mirrorLink.capture}}:{}),policy,broad,exchange,pass:outcome&&enforced&&visible!==false&&!errors.length,outcome,enforced,visible,
   reason:trace.reason,errors,decisions,copies,path:trace.path,reply:trace.returnPath,ack:trace.ackPath||[]};
  return {row,trace:{...trace,query},tables:m.eth.tables(session)};
 }
 function run(raw){
  const t=m.parse(raw);
  requireValue(supported(t)&&t.requirements?.length,"Add at least one architecture requirement.");
  const entries=t.requirements.map(x=>evaluate(t,x)),rows=entries.map(e=>e.row);
  return {entries,evidence:{pass:rows.every(r=>r.pass),rows}};
 }
 function bundle(t){
  const project=m.parse(t);
  return {format,project,evidence:run(project).evidence};
 }
 function replay(raw){
  requireValue(raw?.format===format&&raw.project&&raw.evidence&&Array.isArray(raw.evidence.rows),"Invalid architecture bundle.");
  const project=m.parse(raw.project),result=run(project);
  return {project,result,matches:JSON.stringify(raw.evidence)===JSON.stringify(result.evidence)};
 }
 function exercise(){
  const t=m.resiliencePreset(),edge=device(t,"edge");
  edge.rules.push({...edge.rules[0],source:"hmi",destination:"history"});
  const flow={from:"hmi",to:"history",gate:"edge",service:"HTTPS",action:"allow",mirror:"west",sensor:"sensor"};
  add(t,{...flow,exact:true});
  add(t,{...flow,from:"plc",mirror:"",sensor:"",action:"deny"});
  return t;
 }
 function mirrorExercise(){
  const t=m.resiliencePreset();
  m.setCapture(t,"span",{port:"operator",direction:"rx"});
  for(const [service,action] of [["HTTPS","allow"],["SSH","deny"]])
   add(t,{from:"hmi",to:"history",gate:"edge",service,action,mirror:"west",sensor:"sensor"});
  return t;
 }
 return {format,supported,services,validate,add,run,bundle,replay,exercise,mirrorExercise};
}
if(typeof module==="object"&&module.exports)module.exports=install;
else root.ZGDesign=install;
})(globalThis);
