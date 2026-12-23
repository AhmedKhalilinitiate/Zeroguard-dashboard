/* Synthetic architecture assurance. No sockets, device APIs or production data. */
(function(root){
"use strict";
function install(m){
 const fail=message=>{throw Error(message);};
 const node=(t,id)=>t.devices.find(d=>d.id===id);
 const data=(t,id)=>t.links.find(l=>l.kind==="data"&&l.id===id);
 const link=(t,kind,a,b)=>t.links.find(l=>l.kind===kind&&l.a===a&&l.b===b&&l.up);
 const states=["current","pending","failed"];
 const options={
  method:["SPAN","TAP"],direction:["both","rx","tx"],agentUpdate:states,ipsUpdate:states,
  filter:["none","ids","ips","agent","edge","heartbeat"]
 };
 const flags=["enrolled","running","updatesAvailable","collecting","wrongFlow"];
 function validate(t,c){
  if(!c||!["IT","OT"].includes(c.site))fail("Choose an IT or OT assurance project.");
  if(c.capture!==""&&!data(t,c.capture))fail("Choose an existing capture cable.");
  const out={site:c.site,capture:c.capture};
  for(const [k,values] of Object.entries(options)){
   if(!values.includes(c[k]))fail("Invalid setting for "+k+".");
   out[k]=c[k];
  }
  for(const key of flags){
   if(typeof c[key]!=="boolean")fail("Expected a boolean for "+key+".");
   out[key]=c[key];
  }
  for(const [key,min,max] of [["age",0,1440],["skew",-600,600]]){
   if(!Number.isInteger(c[key])||c[key]<min||c[key]>max)fail(key+" must be an integer from "+min+" to "+max+".");
   out[key]=c[key];
  }
  if(Object.keys(c).some(k=>!Object.hasOwn(out,k)))fail("Unexpected assurance field.");
  return out;
 }
 function configure(t,edits){
  if(t.version!==6||Object.hasOwn(edits,"site"))fail("Start an assurance lab to choose a site.");
  t.assurance=validate(t,{...t.assurance,...edits});
 }
 function preset(site="IT",fault=false){
  const t=m.blank("resilience"),ot=site==="OT";t.version=6;
  const dev=(id,role,zone,x,y,label,mode="observe")=>m.addDevice(t,{id,role,zone,x,y,label,mode});
  dev("client",ot?"hmi":"workstation",site,84,157,ot?"Operator HMI":"Staff PC");
  dev("peer","workstation",site,246,55,"Other client");
  dev("access","switch",site,260,157,"Access");
  const edge=dev("edge","ngfw","Management",438,157,"Zone firewall");
  dev("ips","ips","DMZ",607,157,"Inline IPS","prevent");
  dev("dist","switch","DMZ",786,157,"DMZ switch");
  dev("web",ot?"historian":"server","DMZ",871,55,ot?"Historian":"Portal");
  dev("ids","ids","Management",255,345,"Passive IDS");
  dev("agent","edr",site,84,345,"Host agent");
  dev("manager","manager","Management",437,504,"Event manager");
  dev("siem","siem","DMZ",786,503,"Log collector");
  const wire=(id,a,b,vlan=10,kind="data")=>m.addLink(t,{id,a,b,vlan,kind});
  const ip=(id,link,addr,gateway="")=>m.setInterface(t,id,link,{ip:addr,prefix:24,gateway});
  wire("desk","client","access");wire("other","peer","access");wire("inside","access","edge");
  wire("outside","edge","ips",20);wire("inspected","ips","dist",20);
  wire("app","dist","web",20);wire("logs","dist","siem",20);wire("mgmt","manager","edge",30);
  wire("monitor","access","ids",10,"mirror");wire("host","client","agent",10,"mirror");
  for(const id of ["ids","ips","agent","edge"])wire(id+"Feed",id,"manager",10,"telemetry");
  ip("client","desk","10.60.10.10","10.60.10.1");ip("peer","other","10.60.10.20","10.60.10.1");
  ip("edge","inside","10.60.10.1");ip("edge","outside","10.60.20.1");ip("edge","mgmt","10.60.30.1");
  ip("web","app","10.60.20.80","10.60.20.1");ip("siem","logs","10.60.20.14","10.60.20.1");
  ip("manager","mgmt","10.60.30.10","10.60.30.1");
  for(const [from,source,destination,service] of [[site,"client","web","HTTPS"],["Management","manager","siem","Syslog"]])
   edge.rules.push(m.validateRule({from,to:"DMZ",source,destination,service,action:"allow"},6));
  t.assurance=validate(t,{site,capture:"inside",method:ot?"TAP":"SPAN",direction:"both",
   agentUpdate:"current",ipsUpdate:"current",enrolled:true,running:true,age:1,updatesAvailable:true,
   collecting:true,filter:"none",wrongFlow:false,skew:0});
  if(fault)configure(t,ot?{agentUpdate:"failed",filter:"ips"}:{capture:"other"});
  for(const [from,service,marker,want,device,action] of [
   ["client","HTTPS",false,"delivered","edge","allow"],["peer","HTTPS",false,"policy","edge","deny"],
   ["client","SSH",false,"policy","edge","deny"],["client","HTTPS",true,"control","ips","blocked"]
  ])m.addCase(t,{from,to:"web",service,marker,want,expectEvent:{device,action}});
  return t;
 }
 // A SPAN source is a switch port. A TAP copies both directions on the
 // selected cable. Neither observer can influence the forwarding decision.
 function listen(t,c,lan,events){
  const a=t.assurance,cable=data(t,a.capture),ids=node(t,"ids");
  if(!cable||ids?.role!=="ids"||!ids.online)return;
  const sources=[cable.a,cable.b].filter(id=>link(t,"mirror",id,"ids")&&
   (a.method==="TAP"||node(t,id).role==="switch"));
  let alerted=false;
  lan.listen(frame=>{
   if(frame.link!==cable.id)return;
   const source=sources.find(id=>a.method==="TAP"||a.direction==="both"||id===(a.direction==="rx"?frame.peer:frame.device));
   if(!source)return;
   const alert=!alerted&&c.marker&&frame.direction==="forward";
   if(alert)alerted=true;
   const action=alert?"alert":"copied",direction=frame.direction;
   const detail=a.method+" "+source+" / "+frame.link+" · frame #"+frame.n+" · "+(alert?"safety marker":"passive copy");
   const attrs={direction,link:frame.link,source,frame:frame.n};
   events.push({device:"ids",action,detail,...attrs});
   lan.log(action,"ids",detail,attrs);
  });
 }
 function attached(t){
  const agent=node(t,"agent"),client=node(t,"client");
  return agent?.online&&agent.role==="edr"&&client?.online&&client.role===(t.assurance.site==="OT"?"hmi":"workstation")&&
   t.links.filter(l=>l.kind==="mirror"&&l.b==="agent"&&l.up).length===1&&
   !!link(t,"mirror","client","agent")&&t.assurance.running;
 }
 function endpoint(t,origin,event){
  if(origin.id!=="client"||!attached(t))return null;
  const ot=t.assurance.site==="OT"||origin.zone==="OT";
  const action=ot?"review":node(t,"agent").mode==="prevent"?"contained":"alert";
  event("agent",action,ot?"OT operator review required. No isolation.":"Local agent recognized the training marker.");
  return action==="contained"?"Host agent contained the flow before transmission.":null;
 }
 function reporting(t,id){
  const mgr=node(t,"manager");
  return mgr?.role==="manager"&&mgr.online&&node(t,id)?.online&&!!link(t,"telemetry",id,"manager")&&
   (id!=="agent"||attached(t)&&t.assurance.enrolled&&t.assurance.age<=5);
 }
 function update(t,id){
  if(t.version!==6||!["ips","agent"].includes(id))fail("Select an assurance update target.");
  const ok=!!(t.assurance.updatesAvailable&&reporting(t,id)&&node(t,id).role===(id==="agent"?"edr":"ips"));
  configure(t,{[id+"Update"]:ok?"current":"failed"});
  return ok;
 }
 function correlate(receipts){
  const records=receipts.filter(e=>e.stored&&e.flow==="marker"&&e.key);
  const required=[["ids","alert"],["ips","blocked"],["agent","endpoint"]];
  const matching=required.map(([source,type])=>records.find(r=>r.source===source&&r.type===type));
  if(matching.some(r=>!r))return {ok:false,why:"Need matching IDS, IPS and endpoint receipts from the marker flow."};
  if(new Set(matching.map(r=>r.key)).size!==1)return {ok:false,why:"Source records refer to different flow identities."};
  const times=matching.map(e=>e.time),spread=Math.max(...times)-Math.min(...times);
  if(spread>30)return {ok:false,why:"Sensor times differ by "+spread+" s. The correlation window is 30 s."};
  return {ok:true,why:"One incident · three distinct sources matched within "+spread+" s.",records:matching.map(r=>r.id)};
 }
 function run(t){
  if(t.version!==6)fail("Open an assurance exercise.");
  const a=validate(t,t.assurance),site=a.site,ot=site==="OT",checks=[],traces={},records=[];
  const control=m.controlPlane(t);
  const role=(id,expected,zone)=>node(t,id)?.role===expected&&node(t,id)?.zone===zone;
  function test(id,title,ok,good,bad,trace){
   checks.push({id,title,pass:!!ok,detail:ok?good:bad,trace});
  }
  function flow(id,from,to,service,marker=false,app=null){
   const key=m.eth.session(),q={from,to,service,marker,reply:service!=="Syslog"};
   const result=m.run(t,q,key,control,app);
   const trace={...q,...result};
   traces[id]={trace,tables:m.eth.tables(key)};
   return trace;
  }
  const event=(r,id,action)=>r.events.find(e=>e.device===id&&e.action===action&&e.direction==="forward");
  const frame=(r,to,direction="forward")=>r.packets.find(p=>p.action==="frame"&&p.protocol==="IPv4"&&p.direction===direction&&p.peer===to);
  function policy(r,from){
   const rule=event(r,"edge","allow")?.matchedRule;
   return rule&&rule.source===r.from&&rule.destination===r.to&&rule.service===r.service&&rule.from===from&&rule.to==="DMZ";
  }
  const client=role("client",ot?"hmi":"workstation",site),web=role("web",ot?"historian":"server","DMZ");
  const edge=role("edge","ngfw","Management"),ips=role("ips","ips","DMZ");
  const service=flow("normal","client","web","HTTPS",false,{messages:[{text:"Synthetic status request"},{reply:true,text:"Synthetic status response"}]});
  const normal=client&&web&&edge&&ips&&service.reason==="delivered"&&policy(service,site)&&
   service.path.includes("ips")&&service.returnPath.includes("ips")&&service.ackReason==="delivered"&&
   service.messages?.length===2&&!service.omitted;
  test("normal","Authorized transaction",normal,"Both data legs crossed the inline IPS under a scoped allow at edge.",
   service.reason==="delivered"?"Verify endpoint IDs, zones, exact allow rule and two-way IPS placement.":service.why,"normal");
  const peer=flow("peer","peer","web","HTTPS"),ssh=flow("ssh","client","web","SSH");
  function denied(id,r,valid,title){
   const ok=valid&&web&&edge&&r.reason==="policy"&&event(r,"edge","deny")&&frame(r,"edge")&&!r.omitted;
   test(id,title,ok,"Denied by edge on the forward path.","Need an edge denial for "+r.from+" → web. "+r.why,id);
  }
  denied("peer",peer,role("peer","workstation",site),"Reject other client");
  denied("ssh",ssh,client,"Reject SSH");
  const marker=flow("marker","client","web","HTTPS",true);
  const block=event(marker,"ips","blocked"),ingress=frame(marker,"ips");
  const actualStop=ips&&ingress&&block&&block.link===ingress.link&&
   marker.packets.some(p=>p.action==="drop"&&p.device==="ips"&&p.link===block.egress);
  const stopped=client&&web&&edge&&marker.reason==="control"&&event(marker,"edge","allow")&&
   actualStop&&!frame(marker,"web")&&!marker.omitted;
  test("prevent","Inline prevention",stopped,"The safety marker crossed the firewall and stopped at ips before the server.",
   "Require the named IPS to stop this marker after the firewall permit. "+marker.why,"marker");
  const alert=event(marker,"ids","alert");
  const observed=(r,d)=>r.events.some(e=>e.device==="ids"&&e.action==="copied"&&e.direction===d);
  const both=observed(service,"forward")&&observed(service,"reply");
  const visible=role("ids","ids","Management")&&service.reason==="delivered"&&both&&alert&&!marker.omitted&&!service.omitted;
  test("passive","Passive visibility",visible,a.method+" copied the request and reply. IDS saw the marker on "+a.capture+" at frame #"+alert?.frame+".",
   !both?"Confirm the IDS attachment, power, monitored cable and both directions.":"The marker did not reach the selected observation point.",both?"marker":"normal");
  const local=event(marker,"agent",ot?"review":"alert");
  const active=attached(t)&&role("agent","edr",site)&&client;
  const heartbeat=active&&reporting(t,"agent")&&role("manager","manager","Management");
  const health={agent:{active:!!active,enrolled:a.enrolled,age:a.age,revision:a.agentUpdate,reported:!!heartbeat},
   ips:{revision:a.ipsUpdate,reported:!!(ips&&reporting(t,"ips"))}};
  const healthy=heartbeat&&local&&a.agentUpdate==="current";
  test("agent","Endpoint and manager",healthy,"Agent linked to client. Manager heartbeat "+a.age+" min old. "+(ot?"OT review only.":"Local alert recorded."),
   !active?"The running agent needs exactly one active attachment to client. Check power, role and zone.":
   !a.enrolled?"The manager has no enrollment for this agent.":a.age>5?"The last heartbeat is "+a.age+" min old. The limit is 5 min.":
   !heartbeat?"Heartbeat generated locally. Verify the manager and the agent reporting link.":
    !local?"Check local marker handling on the intended host.":"Agent update "+a.agentUpdate+". Restore distribution and retry.","marker");
  const updated=ips&&reporting(t,"ips")&&a.ipsUpdate==="current";
  test("updates","IPS update health",updated,"Current content revision reported to manager.",
   "Check IPS power, reporting link, manager and update result. Last installed rules may still block.","marker");

  // A dedicated logical reporting attachment is the first hop. Every
  // accepted record gets a distinct routed UDP/514 attempt on the second.
  // Derive each source's identity from its own observed frame in this run.
  const evidenceFrames={ips:ingress,ids:marker.packets.find(p=>p.n===alert?.frame),
   agent:marker.packets.find(p=>p.device==="client"&&p.action==="frame"&&p.protocol==="IPv4"&&p.direction==="forward")};
  const collector=role("siem","siem","DMZ")&&role("manager","manager","Management");
  function emit(id,source,type,which,proof,time){
   const record={id,source,type,flow:which,time,stored:false,generated:!!proof,received:false};
   records.push(record);
   if(!proof){record.reason="No qualifying source event";return;}
   if(which==="marker"){
    const p=evidenceFrames[source];
    if(p){
     record.frame=p.n;
     record.key=source==="ids"&&a.wrongFlow?"different-flow":
      [p.sourceIP,p.sourcePort,p.destinationIP,p.destinationPort,p.transport].join("/");
    }
   }
   if(!reporting(t,source)){record.reason="Manager feed unavailable";return;}
   record.received=true;
   const wire="<134>1 "+new Date(Date.UTC(2030,0,1)+time*1000).toISOString()+" manager ZG - "+id+" - "+
    source+" "+type+" "+(record.key||which)+(type==="heartbeat"?" revision="+a.agentUpdate+" age="+a.age+"m":"");
   const sent=flow(id,"manager","siem","Syslog",false,{udp:514,request:wire});
   record.trace=id;
   const arrival=frame(sent,"siem");
   if(!collector||arrival?.destinationPort!==514||arrival.message!==wire||sent.omitted){
    record.reason=sent.reason==="delivered"?"Missing collector identity or arrival evidence":sent.why;return;
   }
   // An overly permissive rule can deliver a real modeled record. Grade
   // policy scope separately so that successful storage remains visible.
   record.scoped=!!(edge&&sent.reason==="delivered"&&policy(sent,"Management"));
   if(!a.collecting){record.reason="Datagram arrived. Collector stopped";return;}
   if(a.filter===source||a.filter===type){record.reason="Filtered at collector";return;}
   record.stored=true;record.reason=record.scoped?"Stored by siem":"Stored · unverified or broad policy";
  }
  emit("status","agent","heartbeat","health",active&&a.age<=5,-60*a.age);
  emit("otherDenied","edge","deny","peer",event(peer,"edge","deny"),2);
  emit("sshDenied","edge","deny","ssh",event(ssh,"edge","deny"),4);
  emit("hostAlert","agent","endpoint","marker",local&&client&&role("agent","edr",site),9);
  emit("copiedAlert","ids","alert","marker",alert&&role("ids","ids","Management"),10+a.skew);
  emit("ipsStop","ips","blocked","marker",actualStop,11);
  const stored=records.filter(r=>r.stored).length,missing=records.find(r=>!r.stored)||records.find(r=>!r.scoped);
  test("logs","Central collection",!missing,stored+"/6 records stored, including the heartbeat and both firewall denials.",
   stored+"/6 stored. "+(missing?.id||"")+" · "+(missing?.reason||""),missing?.trace||records.find(r=>r.trace)?.trace);
  const incident=correlate(records);
  test("incident","Alert correlation",incident.ok,incident.why,incident.why,records.find(r=>r.id==="copiedAlert")?.trace);
  const evidence=objectives.filter(o=>!o.ot||ot).map(o=>{
   const missing=o.checks.filter(id=>!checks.find(c=>c.id===id)?.pass);
   return {...m.copy(o),missing,result:missing.length?"gap":"modeled"};
  });
  return {site,pass:checks.every(c=>c.pass),checks,traces,records,health,incident,evidence};
 }
 // Public objectives only. No score or result represents conformance.
 const sources={
  "csf": "https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf",
  "nist": "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-82r3.pdf",
  "ecc": "https://cdn.nca.gov.sa/api/files/public/upload/86e09090-44e4-481f-bc28-355673607654_ECC--2024-EN.pdf",
  "otcc": "https://cdn.nca.gov.sa/ar/otcc_en.pdf",
  "iec": "https://webstore.iec.ch/en/publication/30727",
  "span": "https://www.cisco.com/c/en/us/td/docs/switches/lan/c9000/mgmt/management-configuration-guide/span.html"
};
 function map(ref,source,goal,checks,remaining,ot=false){
  return {ref,url:sources[source],goal,checks,remaining,ot};
 }
 const objectives=[
  map("NIST CSF 2.0 DE.CM-01","csf","Monitor network activity",["normal","passive"],"Validate production sensor coverage, loss rates and baselines."),
  map("NIST CSF 2.0 DE.CM-09","csf","Monitor endpoint activity",["agent","logs"],"Verify fleet deployment, compatibility and live host telemetry."),
  map("NIST CSF 2.0 DE.AE-03","csf","Correlate multiple sources",["logs","incident"],"Review real detections, false positives and analyst decisions."),
  map("Saudi NCA ECC 2:2024 · 2.5.3.6","ecc","Intrusion prevention",["normal","prevent","updates"],"Verify applicable scope, actual protection policies, change records and tests."),
  map("Saudi NCA ECC 2:2024 · 2.12.3.3","ecc","SIEM collection design",["logs"],"Document applicable logging sources, approved collection techniques and responsibilities."),
  map("NIST SP 800-82 Rev. 3 · PDF p. 92","nist","OT boundary sensors and safe host monitoring",["normal","passive","agent"],"Obtain safety review, compatibility tests and operational approval.",true),
  map("Saudi NCA OTCC 1:2022 · 2-4-1-6","otcc","Limit inter-zone traffic",["normal","peer","ssh"],"Validate every conduit against operational, maintenance and safety needs.",true),
  map("Saudi NCA OTCC 1:2022 · 2-11-1-7","otcc","Detect and analyze events",["passive","logs","incident"],"Supply actual OT detection, triage and investigation records.",true),
  map("IEC 62443-3-2:2020 · public scope","iec","Illustrate zones and conduits",["normal","peer","ssh"],"Licensed text, system definition, per-zone risk assessments and target levels require separate review.",true)
 ];
 return {preset,validate,configure,options,update,listen,endpoint,run,correlate};
}
if(typeof module==="object"&&module.exports)module.exports=install;
else root.ZGAssurance=install;
})(globalThis);
