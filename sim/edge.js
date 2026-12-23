/* v7 boundary exercises. All packets, bindings and tunnel states live in memory. */
(function(root){
"use strict";
function install({m,ipNumber,unicast,net}){
 const fail=message=>{throw Error(message);};
 const device=(t,id)=>t.devices.find(d=>d.id===id);
 const cable=(t,id)=>t.links.find(l=>l.id===id&&l.kind==="data");
 const iface=(d,id)=>d?.interfaces.find(i=>i.link===id);
 const find=(t,id,l)=>iface(device(t,id),l);
 const PUB="198.51.100.9",OUT="198.51.100.1",PORTAL="10.70.20.20";
 const circuits={
  primary:{hq:"primary",plant:"primaryIn",bridge:"carrierA",local:"192.0.2.1",remote:"192.0.2.2"},
  standby:{hq:"reserve",plant:"reserveIn",bridge:"carrierB",local:"192.0.2.5",remote:"192.0.2.6"}
 };
 const networkLinks=Object.values(circuits).flatMap(x=>[x.hq,x.plant]);
 const publicLinks=["uplink","partnerNet"];
 const networks=["10.80.20.0","10.80.30.0"];
 const defaults={pat:true,first:40000,size:4,publish:true,alias:PUB,target:PORTAL,
  primary:"up",standby:"up",failover:true,exempt:true,selector:"10.80.20.0",reverseState:true};
 const modes=["up","down","mismatch"];
 function validate(input){
  if(!input||Object.keys(input).some(k=>!Object.hasOwn(defaults,k)))fail("Invalid edge settings.");
  const out={};
  for(const [k,v] of Object.entries(defaults)){
   if(typeof input[k]!==typeof v)fail("Invalid or missing "+k+".");
   out[k]=input[k];
  }
  for(const k of ["alias","target","selector"])unicast(out[k]);
  if(!/^198\.51\.100\./.test(out.alias)||!isHost(out.alias,24)||ipNumber(out.alias)<=ipNumber("198.51.100.3"))
   fail("Use a published address from 198.51.100.4 through 198.51.100.254.");
  if(!isHost(out.target,24)||!out.target.startsWith("10.70.20."))fail("Use a host in the enterprise DMZ.");
  if(ipNumber(out.selector)!==net(ipNumber(out.selector),24))fail("Use the network address of a /24 selector.");
  if(!modes.includes(out.primary)||!modes.includes(out.standby))fail("Invalid tunnel state.");
  if(!Number.isInteger(out.first)||!Number.isInteger(out.size)||out.size<1||out.size>128||out.first<1024||out.first+out.size>65536)
   fail("Use 1–128 PAT ports in the range 1024–65535.");
  return out;
 }
 function isHost(ip,prefix){
  const n=unicast(ip),base=net(n,prefix);
  return n>base&&n<base+2**(32-prefix)-1;
 }
 function configure(t,edits){
  if(t.version!==7)fail("Open the edge lab.");
  t.edge=validate({...t.edge,...edits});
 }
 function preset(fault=false){
  const t=m.blank("resilience");t.version=7;
  t.edge=validate({...defaults,...(fault?{size:1,standby:"mismatch"}:{})});
  const dev=(id,role,zone,x,y,label)=>m.addDevice(t,{id,role,zone,x,y,label});
  dev("client","workstation","IT",84,183,"Analyst");
  dev("peer","workstation","IT",84,388,"Other client");
  dev("access","switch","IT",246,286,"Access");
  const hq=dev("hq","ngfw","Management",414,286,"Enterprise");
  dev("portal","server","DMZ",245,502,"Public portal");
  dev("isp","router","Cloud",414,70,"ISP router");
  dev("partner","server","Cloud",665,70,"Partner");
  dev("carrierA","switch","Cloud",567,213,"Primary WAN");
  dev("carrierB","switch","Cloud",567,389,"Standby WAN");
  const plant=dev("plant","ngfw","Management",719,286,"Plant edge");
  dev("history","historian","DMZ",871,186,"Historian");
  dev("plc","plc","OT",871,410,"OT cell");
  const wire=(id,a,b,vlan)=>m.addLink(t,{id,a,b,vlan});
  wire("desk","client","access",10);wire("other","peer","access",10);wire("inside","access","hq",10);
  wire("dmz","hq","portal",20);wire("uplink","hq","isp",40);wire("partnerNet","isp","partner",50);
  wire("historyNet","plant","history",60);wire("cell","plant","plc",70);
  const ip=(id,link,ip,prefix=24,gateway="")=>m.setInterface(t,id,link,{ip,prefix,gateway});
  for(const [id,link,ipEnd] of [["client","desk",10],["peer","other",11]])ip(id,link,"10.70.10."+ipEnd,24,"10.70.10.1");
  ip("hq","inside","10.70.10.1");ip("hq","dmz","10.70.20.1");ip("portal","dmz",PORTAL,24,"10.70.20.1");
  ip("hq","uplink",OUT,30);ip("isp","uplink","198.51.100.2",30);
  ip("isp","partnerNet","203.0.113.1");ip("partner","partnerNet","203.0.113.80",24,"203.0.113.1");
  ip("plant","historyNet","10.80.20.1");ip("history","historyNet","10.80.20.20",24,"10.80.20.1");
  ip("plant","cell","10.80.30.1");ip("plc","cell","10.80.30.5",24,"10.80.30.1");
  for(const x of Object.values(circuits)){
   const vlan=x===circuits.primary?101:102;
   wire(x.hq,"hq",x.bridge,vlan);wire(x.plant,x.bridge,"plant",vlan);
   ip("hq",x.hq,x.local,30);ip("plant",x.plant,x.remote,30);
  }
  const route=(id,network,prefix,link,nextHop)=>m.addRoute(t,id,{network,prefix,link,nextHop});
  route("hq","0.0.0.0",0,"uplink","198.51.100.2");route("isp",PUB,32,"uplink",OUT);
  for(const subnet of networks)route("hq",subnet,24,"primary","192.0.2.2");
  route("plant","10.70.10.0",24,"primaryIn","192.0.2.1");
  function allow(fw,source,destination){
   fw.rules.push(m.validateRule({source,destination,service:"HTTPS",action:"allow",
    from:device(t,source).zone,to:device(t,destination).zone},7));
  }
  for(const id of ["client","peer"])allow(hq,id,"partner");
  allow(hq,"partner","portal");allow(hq,"client","history");allow(plant,"client","history");
  for(const [from,to,service,want,device,action] of [
   ["client","history","HTTPS","delivered","plant","decapsulate"],
   ["peer","history","HTTPS","policy","hq","deny"],["client","plc","HTTPS","policy","hq","deny"],
   ["history","plc","HTTPS","policy","plant","deny"],["partner","portal","HTTPS","delivered","hq","dnat"],
   ["partner","portal","SSH","policy","hq","deny"],["client","partner","HTTPS","delivered","hq","snat"]
  ])m.addCase(t,{from,to,service,want,expectEvent:{device,action}});
  return t;
 }
 const tables=new WeakMap();
 const tuple=p=>p.sourceIP+":"+p.sourcePort+" → "+p.destinationIP+":"+p.destinationPort;
 const fault=(reason,why)=>({reason,why});
 function available(t,circuit){
  const x=circuits[circuit];
  return [x.hq,x.plant].every(id=>{
   const l=cable(t,id);
   return l?.up&&[l.a,l.b].includes(x.bridge)&&[l.a,l.b].includes(id===x.hq?"hq":"plant")&&
    [l.a,l.b].every(k=>device(t,k)?.online);
  });
 }
 // PAT lifetime follows this lab's virtual clock. Mappings are per inside
 // IPv4/TCP port, with reverse delivery restricted to the same peer tuple.
 function bindings(t,key,now){
  const sig=JSON.stringify([t.devices.map(({label,x,y,...d})=>d),t.links,t.edge]);
  if(!key)return [];
  let state=tables.get(key);
  if(state?.sig!==sig){state={sig,rows:[]};tables.set(key,state);}
  state.rows=state.rows.filter(r=>r.until>now);
  return state.rows;
 }
 function table(t,key){
  const time=m.eth.tables(key).time;
  return bindings(t,key,time).map(r=>({...r,remaining:r.until-time}));
 }
 function attach(t,c,lan,key){
  const config=t.edge,now=lan.result().clock,rows=bindings(t,key,now);
  const pat=["client","peer"].includes(c.from)&&c.to==="partner";
  const incoming=c.from==="partner"&&["client","peer"].includes(c.to);
  const publish=c.from==="partner"&&c.to==="portal";
  const secure=["history","plc"].includes(c.to)&&["client","peer"].includes(c.from);
  const protectedFlow=secure||(["history","plc"].includes(c.from)&&["client","peer"].includes(c.to));
  let binding=null;
  const isPublic=ip=>ip?.startsWith("198.51.100.")||ip?.startsWith("203.0.113.");
  // Independent last-hop guard also covers misroutes and flooded copies.
  lan.guard((sender,l,p,direction)=>{
   const wan=networkLinks.includes(l.id)||[l.a,l.b].some(id=>["carrierA","carrierB"].includes(id));
   const publicPath=publicLinks.includes(l.id)||[l.a,l.b].includes("isp");
   if(wan&&p.transport!=="Tunnel"||publicPath&&(protectedFlow||!isPublic(p.sourceIP)||!isPublic(p.destinationIP))){
    const why="Boundary guard discarded an unprotected or private packet before "+l.id+".";
    lan.log("discard",sender,why,{link:l.id,direction});
    return fault("tunnel",why);
   }
  });
  function leg(original,direction,reply){
   let packet={...original},inner=null,channel=null,translated=false,protectedLeg=false;
   if(publish&&!reply)packet.destinationIP=PUB;
   if(incoming&&!reply){packet.destinationIP=OUT;packet.destinationPort=config.first;}
   if(pat&&reply&&binding){packet.destinationIP=binding.publicIP;packet.destinationPort=binding.publicPort;}
   const deny=(event,d,reason,why)=>{
    event(d.id,"discard",why);return fault(reason,why);
   };
   function translate(d,event,action,changes){
    const before=tuple(packet);
    packet={...packet,...changes};translated=true;
    event(d.id,action,before+"  ⇒  "+tuple(packet),{before,after:tuple(packet)});
   }
   function enter(d,inbound,event){
    if(inner){
     const expected=channel.hq===inbound.id?"hq":"plant";
     if(d.id!==expected||inbound.id!==channel[d.id]||iface(d,inbound.id)?.ip!==packet.destinationIP)
      return deny(event,d,"tunnel","Wrong tunnel peer or inbound circuit.");
     event(d.id,"decapsulate","Accepted outer "+packet.sourceIP+" → "+packet.destinationIP+" and restored "+tuple(inner),{link:inbound.id});
     packet=inner;inner=null;protectedLeg=true;
    }
    if(d.id!=="hq")return;
    if(incoming&&!reply)return deny(event,d,"translation","New inbound connections cannot claim a PAT reply mapping.");
    if(publish&&!reply){
     if(inbound.id!=="uplink"||!config.publish||config.alias!==packet.destinationIP||config.target!==find(t,"portal","dmz")?.ip)
      return deny(event,d,"translation","No matching static translation for "+packet.destinationIP+" to the DMZ portal.");
     translate(d,event,"dnat",{destinationIP:config.target});
    }
    if(pat&&reply){
     if(inbound.id!=="uplink"||!config.reverseState||!binding||!rows.includes(binding)||binding.until<=now||
      binding.peerIP!==packet.sourceIP||binding.peerPort!==packet.sourcePort||packet.destinationIP!==binding.publicIP||
      packet.destinationPort!==binding.publicPort)
      return deny(event,d,"translation","No matching reverse PAT state for "+tuple(packet)+".");
     translate(d,event,"dnat",{destinationIP:binding.privateIP,destinationPort:binding.privatePort});
    }
   }
   function track(d,selected,event){
    const route=selected.route;
    if(!protectedFlow||!config.failover||available(t,"primary")||!available(t,"standby"))return;
    const x=circuits.standby,l=x[d.id];
    if(!l||!["hq","plant"].includes(d.id)||route.link!==circuits.primary[d.id]||route.type!=="static")return;
    const next=iface(d,l);
    if(!next)return;
    selected.route={...route,type:"floating",link:l,nextHop:d.id==="hq"?x.remote:x.local};
    selected.iface=next;event(d.id,"failover","Tracked primary circuit down. Selected standby for "+route.network+"/"+route.prefix+".",{link:l});
   }
   function leave(d,out,route,intf,event){
    const local=d.id==="hq",remote=d.id==="plant";
    if(protectedFlow&&((local&&secure!==reply)||(remote&&secure===reply))){
     const name=Object.keys(circuits).find(id=>circuits[id][d.id]===out.id);
     if(!name)return deny(event,d,"route","Protected destination selected "+out.id+". Public fallback forbidden.");
     const x=circuits[name],source=local?x.local:x.remote,target=local?x.remote:x.local;
     if(!available(t,name))return deny(event,d,"tunnel",name+" transport unavailable. No plaintext fallback.");
     if(route.nextHop!==target||intf.ip!==source||intf.prefix!==30)
      return deny(event,d,"route","Wrong tunnel next hop or local transit address on "+out.id+".");
     if(config[name]!=="up")return deny(event,d,"tunnel",name+" tunnel "+config[name]+". Protected traffic discarded.");
     const a=local?packet.sourceIP:packet.destinationIP,b=local?packet.destinationIP:packet.sourceIP;
     if(net(ipNumber(a),24)!==ipNumber("10.70.10.0")||net(ipNumber(b),24)!==ipNumber(config.selector))
      return deny(event,d,"tunnel","Protected selectors do not match the inner addresses. Discarded.");
     if(!config.exempt)return deny(event,d,"translation","Missing private-flow NAT exemption. Translation stopped before WAN egress.");
     channel=x;inner=packet;
     packet={sourceIP:source,destinationIP:target,transport:"Tunnel",circuit:name};
     event(d.id,"encapsulate",name+" · "+tuple(inner)+" inside "+source+" → "+target,{link:out.id,circuit:name});
    }
    if(!local)return;
    if(publish&&reply){
     if(out.id!=="uplink"||packet.sourceIP!==config.target)
      return deny(event,d,"route","Published service requires the original outside path.");
     translate(d,event,"snat",{sourceIP:config.alias});
    }
    if(pat&&!reply){
     if(out.id!=="uplink"||intf.ip!==OUT)return deny(event,d,"route","PAT requires the enterprise outside interface.");
     if(!config.pat||packet.transport!=="TCP")return deny(event,d,"translation","No matching outbound TCP PAT rule.");
     binding=rows.find(r=>r.privateIP===packet.sourceIP&&r.privatePort===packet.sourcePort&&r.peerIP===packet.destinationIP&&r.peerPort===packet.destinationPort);
     if(!binding){
      let port=config.first;
      while(rows.some(r=>r.publicPort===port))port++;
      if(port>=config.first+config.size)return deny(event,d,"translation","PAT pool exhausted. All "+config.size+" ports are reserved.");
      binding={privateIP:packet.sourceIP,privatePort:packet.sourcePort,publicIP:intf.ip,publicPort:port,
       peerIP:packet.destinationIP,peerPort:packet.destinationPort,state:"opening",until:now+240};
      rows.push(binding);
     }
     translate(d,event,"snat",{sourceIP:binding.publicIP,sourcePort:binding.publicPort});
    }
   }
   function arrive(dest,event){
    const target=device(t,reply?c.from:c.to);
    if(protectedFlow&&!protectedLeg)return deny(event,target,"tunnel","Expected private-site tunnel was absent.");
    if((pat||publish)&&!translated)return deny(event,target,"translation","The flow missed its required translation.");
    if(packet.destinationIP!==dest.ip)return deny(event,target,"route","Packet does not address the receiving interface.");
    if(pat&&direction==="ack"&&binding){binding.state="established";binding.until=now+7440;}
   }
   return {enter,leave,track,arrive,get packet(){return packet;}};
  }
  lan.boundary={leg};
 }
 function run(t){
  if(t.version!==7)fail("Choose an edge project.");
  const audit=m.parse(t),checks=[],entries={},pool=m.eth.session();
  const role=(id,r,z)=>device(audit,id)?.role===r&&device(audit,id)?.zone===z;
  const gateway=role("hq","ngfw","Management"),plant=role("plant","ngfw","Management");
  const partner=role("partner","server","Cloud")&&role("isp","router","Cloud");
  const clients=role("client","workstation","IT")&&role("peer","workstation","IT");
  const privateSites=gateway&&plant&&clients&&role("history","historian","DMZ");
  function trace(id,project,from,to,service="HTTPS",key=m.eth.session(),cuts=[]){
   const q={from,to,service,reply:true};
   const app={messages:[{text:"Synthetic status request"},{reply:true,text:"Synthetic status reply"}]};
   const r={...q,...m.run(project,q,key,undefined,app)};
   entries[id]={trace:r,tables:m.eth.tables(key),cuts};
   return r;
  }
  const event=(r,id,action,direction="forward")=>r.events.find(e=>e.device===id&&e.action===action&&e.direction===direction);
  const frames=(r,links)=>r.packets.filter(e=>e.action==="frame"&&e.protocol==="IPv4"&&links.includes(e.link));
  const allow=(r,id)=>{
   const rule=event(r,id,"allow")?.matchedRule;
   return !!rule&&rule.from===device(t,r.from)?.zone&&rule.to===device(t,r.to)?.zone&&
    rule.source===r.from&&rule.destination===r.to&&rule.service===r.service;
  };
  const complete=r=>!r.omitted&&r.reason==="delivered"&&r.returnReason==="delivered"&&r.ackReason==="delivered"&&r.messages?.length===2;
  const blocked=(r,id)=>!r.omitted&&r.reason==="policy"&&event(r,id,"deny")&&
   r.packets.some(p=>p.peer===id&&p.protocol==="IPv4"&&p.action==="frame"&&p.direction==="forward");
  function add(id,title,ok,good,bad,selected=id){
   const r=entries[selected].trace;
   checks.push({id,title,pass:!!ok,trace:selected,detail:ok?good:
    id==="scope"||r.reason==="delivered"||r.reason==="policy"||r.reason==="tunnel"&&id==="loss"?bad:r.why});
  }
  const published=trace("publish",audit,"partner","portal");
  const external=frames(published,publicLinks);
  const staticOK=complete(published)&&allow(published,"hq")&&partner&&gateway&&role("portal","server","DMZ")&&
   event(published,"hq","dnat")&&event(published,"hq","snat","reply")&&external.length===10&&
   external.every(f=>["reply","response"].includes(f.direction)?f.sourceIP===PUB:f.destinationIP===PUB);
  add("publish","Static NAT · HTTPS",staticOK,PUB+" ↔ "+audit.edge.target+" · both directions verified.",
   "Check the exact public permit, published address and translated response.");
  const ssh=trace("ssh",audit,"partner","portal","SSH");
  add("ssh","Public SSH denied",blocked(ssh,"hq")&&event(ssh,"hq","dnat")&&gateway&&partner,
   "The alias resolved. Enterprise policy denied SSH before the DMZ.","Require a denial at hq after destination translation.");
  for(const id of ["client","peer"]){
   const r=trace(id,audit,id,"partner","HTTPS",pool),mapping=table(audit,pool).find(x=>x.privateIP===device(audit,id)?.interfaces[0]?.ip);
   const outside=frames(r,publicLinks);
   const ok=gateway&&clients&&partner&&complete(r)&&allow(r,"hq")&&mapping?.state==="established"&&
    event(r,"hq","snat")&&event(r,"hq","dnat","reply")&&outside.length===10&&outside.every(p=>
     ["reply","response"].includes(p.direction)?p.destinationIP===OUT&&p.destinationPort===mapping.publicPort:
      p.sourceIP===OUT&&p.sourcePort===mapping.publicPort);
   add(id,"Outbound PAT · "+id,ok,mapping?mapping.privateIP+":"+mapping.privatePort+" ↔ "+OUT+":"+mapping.publicPort:"No binding.",
    "Verify both TCP directions, address ownership and the endpoint-specific allow.");
  }
  const bindings=table(audit,pool);
  const unsolicited=trace("unsolicited",audit,"partner","client","HTTPS",pool);
  add("unsolicited","Unsolicited inbound",partner&&gateway&&unsolicited.reason==="translation"&&
   event(unsolicited,"hq","discard")&&frames(unsolicited,["uplink"]).some(f=>f.peer==="hq"&&f.destinationIP===OUT&&f.flags==="SYN"),
   "An inbound SYN to the PAT address had no authorized return state.","Expected an unsolicited SYN rejection at hq.");
  const stages=[
   ["normal","Primary path",[],"primary"],["backup","Primary cut",["primary"],"standby"],
   ["loss","Both paths cut",["primary","reserve"],null],["restored","Primary restored",[],"primary"],
   ["down","Tunnel disabled",[],null]
  ];
  const guards=[["peerDeny","Other client denied","peer","history","hq"],
   ["direct","Direct OT denied","client","plc","hq"],["lateral","DMZ to OT denied","history","plc","plant"]];
  const evidence=[];
  for(const [id,title,cuts,path] of stages){
   const copy=m.copy(audit);
   for(const l of cuts)if(cable(copy,l))cable(copy,l).up=false;
   if(id==="down")copy.edge.primary="down";
   const r=trace(id,copy,"client","history","HTTPS",undefined,cuts);
   const wan=frames(r,[...networkLinks,...publicLinks]);
   const exposed=wan.filter(p=>p.transport!=="Tunnel"||p.sourcePort!==undefined||p.message!==undefined||p.service!==undefined);
   const tunnel=circuits[path];
   const safe=!r.omitted&&!exposed.length&&privateSites&&allow(r,"hq");
   const ok=path?safe&&complete(r)&&allow(r,"plant")&&wan.length===10&&
    wan.every(f=>f.circuit===path&&[tunnel.hq,tunnel.plant].includes(f.link)&&
     (["reply","response"].includes(f.direction)?f.sourceIP===tunnel.remote&&f.destinationIP===tunnel.local:
       f.sourceIP===tunnel.local&&f.destinationIP===tunnel.remote))&&
    r.events.filter(e=>e.action==="decapsulate").length===5&&(id!=="backup"||event(r,"hq","failover")):
    safe&&r.reason==="tunnel"&&event(r,"hq","discard")&&wan.length===0&&
    (id==="down"?available(copy,"primary")&&r.why.includes("tunnel down"):!available(copy,"primary")&&!available(copy,"standby"));
   add(id,title,ok,path?"Five protected TCP legs on "+path+". No exposed inner traffic.":"Discarded at hq before any WAN transmission.",
    path?"Check the selected circuit, scoped policies and protected reply.":"Verify the explicit discard at hq and the absence of WAN frames.");
   const decisions=[];
   for(const [guard,,from,to,gate] of guards){
    const key=id+"-"+guard,x=trace(key,copy,from,to,"HTTPS",undefined,cuts);
    const valid=privateSites&&role("plc","plc","OT")&&blocked(x,gate)&&!frames(x,[...networkLinks,...publicLinks]).length;
    decisions.push({id:guard,trace:key,pass:!!valid});
   }
   evidence.push({id,title,path,cuts,frames:wan.length,exposed:exposed.length,pass:!!ok,decisions});
  }
  for(const [id,title,,,gate] of guards){
   const decisions=evidence.map(s=>s.decisions.find(x=>x.id===id)),bad=decisions.find(x=>!x.pass);
   add(id,title,!bad,"Denied at "+gate+" in all five stages.","Require a forward denial at "+gate+" before any WAN traffic.",(bad||decisions[0]).trace);
  }
  // A policy deny alone cannot prove an intact or isolated downstream cell.
  const reference=preset(),issues=[];
  for(const link of reference.links){
   const actual=cable(audit,link.id);
   if(!actual?.up||![actual.a,actual.b].includes(link.a)||![actual.a,actual.b].includes(link.b))
    issues.push("Restore "+link.id+" between "+link.a+" and "+link.b);
  }
  if(audit.links.some(l=>l.kind==="data"&&!cable(reference,l.id)))issues.push("Remove unassessed data links");
  for(const d of reference.devices){
   const actual=device(audit,d.id);
   if(!role(d.id,d.role,d.zone)||!actual.online)issues.push("Restore "+d.id+" role, zone and power");
   for(const rule of actual?.rules||[]){
    if(rule.action==="allow"&&!d.rules.some(expected=>Object.keys(expected).every(k=>rule[k]===expected[k])))
     issues.push("Remove unapproved permit at "+d.id);
   }
  }
  for(const id of ["plc","plant"]){
   const expected=find(reference,id,"cell"),actual=find(audit,id,"cell");
   if(!actual||Object.keys(expected).some(k=>actual[k]!==expected[k]))issues.push("Restore "+id+" cell addressing");
  }
  add("scope","Attachment and permit audit",!issues.length,
   "Reference links and OT addressing intact. Only scoped permits configured. See lateral denial.",
   [...new Set(issues)].join(". ")+". Related trace shows the lateral probe.","normal-lateral");
  return {pass:checks.every(c=>c.pass),checks,bindings,entries,stages:evidence};
 }
 return {preset,configure,validate,attach,table,run};
}
if(typeof module==="object"&&module.exports)module.exports=install;
else root.ZGEdge=install;
})(globalThis);
