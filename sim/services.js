/* Synthetic service commissioning. No network APIs, real certificates or device input. */
(function(root){
"use strict";
function install({m,ipNumber,ipText,net,unicast,usable,idOK}){
 const epoch=Date.UTC(2030,0,1);
 const date=seconds=>new Date(epoch+seconds*1000).toISOString();
 const reject=message=>{throw new Error(message);};
 const sites=["IT","OT"];
 const roles={
  client:["workstation","hmi"],dhcp:["dhcp"],dns:["dns"],time:["ntp"],
  web:["server","historian"],log:["siem","server"],gate:["ngfw","gateway","firewall"],plant:["plc","rtu"]
 };
 const defaults={
  dhcpMode:"online",pool:"10.50.10.100",size:10,occupied:0,lease:600,gateway:"10.50.10.1",resolver:"10.50.20.53",
  dnsMode:"online",name:"portal.it.test",record:"portal.it.test",answer:"10.50.20.80",ttl:60,
  ntpIP:"10.50.20.123",stratum:2,timeMode:"online",skew:-172800,sourceSkew:0,
  san:"portal.it.test",issuer:"Training-CA",trust:"Training-CA",startDay:-1,endDay:30,
  http:308,https:200,logIP:"10.50.20.14",logMode:"online",threshold:6,
  sample:"good",approved:false
 };
 const ranges={size:[1,128],occupied:[0,128],lease:[60,86400],ttl:[0,86400],stratum:[1,16],
  skew:[-604800,604800],sourceSkew:[-604800,604800],startDay:[-365,365],endDay:[-365,365],threshold:[0,7]};
 const modes={dhcpMode:["online","silent","nak"],dnsMode:["online","silent","servfail"],
  timeMode:["online","silent"],logMode:["online","silent"],sample:["good","stale","unavailable"],
  http:[308,200,503],https:[200,404,503]};
 const addresses=["pool","gateway","resolver","answer","ntpIP","logIP"];
 const names=["name","record","san"];
 function validate(t,input){
  if(!input||!sites.includes(input.site)||!input.bindings||Array.isArray(input.bindings))reject("Invalid service project.");
  const site=input.site,bindings={},out={site,bindings};
  const expected=Object.keys(roles).filter(k=>site==="OT"||k!=="plant");
  if(Object.keys(input.bindings).some(k=>!expected.includes(k)))reject("Unknown service binding.");
  const used=new Set();
  for(const key of expected){
   const id=input.bindings[key],d=t.devices.find(x=>x.id===id);
   if(id!==""&&(!idOK(id)||!d||!roles[key].includes(d.role)||used.has(id)))reject("Choose a distinct compatible device for "+key+".");
   bindings[key]=id;used.add(id);
  }
  for(const key of Object.keys(input))if(!["site","bindings"].includes(key)&&!Object.hasOwn(defaults,key))reject("Unexpected service field.");
  for(const k of Object.keys(defaults)){
   const v=input[k];
   if(typeof v!==typeof defaults[k])reject("Missing or invalid "+k+".");
   if(Object.hasOwn(ranges,k)){
    const [min,max]=ranges[k];
    if(!Number.isInteger(v)||v<min||v>max)reject(k+" must be an integer from "+min+" to "+max+".");
   }
   if(Object.hasOwn(modes,k)&&!modes[k].includes(v))reject("Invalid "+k+" setting.");
   if(addresses.includes(k))unicast(v);
   if(names.includes(k)&&(!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+test$/i.test(v)||v.length>253))
    reject("Use a fictional DNS name under .test for "+k+".");
   if(["issuer","trust"].includes(k)&&!/^[A-Za-z][A-Za-z0-9_-]{0,39}$/.test(v))reject("Use a fictional CA label.");
   out[k]=names.includes(k)?v.toLowerCase():v;
  }
  if(out.occupied>out.size||out.startDay>out.endDay)reject("Pool usage or certificate dates are inconsistent.");
  return out;
 }
 function configure(t,edits){
  if(t.version!==5||Object.hasOwn(edits,"site"))reject("Use a commissioning project. Choose a preset to change site.");
  t.commission=validate(t,{...t.commission,...edits});
 }
 function preset(site="IT",fault=false){
  if(!sites.includes(site))reject("Choose IT or OT.");
  const t=m.blank("resilience"),ot=site==="OT";
  t.version=5;
  const dev=(id,role,zone,x,y,label)=>m.addDevice(t,{id,role,zone,x,y,label});
  dev("client",ot?"hmi":"workstation",site,85,132,ot?"Operator HMI":"IT workstation");
  dev("access","switch",site,270,132,"Access switch");
  const fw=dev("edge","ngfw","Management",477,132,"Zone firewall");
  dev("dist","switch","DMZ",687,132,"Service switch");
  dev("dhcp","dhcp",site,128,336,"Lease server");
  if(ot)dev("plc","plc",site,333,420,"Process source");
  dev("web",ot?"historian":"server","DMZ",870,62,ot?"Historian":"Staff portal");
  dev("dns","dns","DMZ",872,260,"DNS authority");
  dev("time","ntp","DMZ",700,415,"Time source");
  dev("log","siem","DMZ",502,534,"Log collector");
  function wire(id,a,b,vlan=10){m.addLink(t,{id,a,b,vlan});}
  const ip=(id,link,addr,gateway="")=>m.setInterface(t,id,link,{ip:addr,prefix:24,gateway});
  wire("desk","client","access");wire("leases","dhcp","access");wire("inside","access","edge");
  wire("outside","edge","dist",20);
  ip("dhcp","leases","10.50.10.2","10.50.10.1");ip("edge","inside","10.50.10.1");ip("edge","outside","10.50.20.1");
  for(const [id,octet] of [["dns",53],["time",123],["log",14],["web",80]]){
   wire(id+"Port","dist",id,20);ip(id,id+"Port","10.50.20."+octet,"10.50.20.1");
  }
  if(ot){wire("cell","access","plc");ip("plc","cell","10.50.10.5","10.50.10.1");}
  const rule=(service,destination,action="allow")=>fw.rules.push(m.validateRule(
   {from:site,to:"DMZ",service,action,source:"client",destination},5));
  rule("DNS","dns");rule("NTP","time");rule("HTTPS","web");rule("Syslog","log");
  rule("HTTP","web",ot?"deny":"allow");
  if(ot)fw.rules.push(m.validateRule({from:"DMZ",to:site,service:"Modbus TCP",action:"allow",source:"web",destination:"plc"},5));
  const name=ot?"history.ot.test":"portal.it.test";
  t.commission=validate(t,{...defaults,site,name,record:name,san:name,bindings:{
   client:"client",dhcp:"dhcp",dns:"dns",time:"time",web:"web",log:"log",gate:"edge",...(ot?{plant:"plc"}:{})}});
  if(fault)configure(t,ot?{stratum:16}:{record:"retired.it.test"});
  for(const [service,want,action] of [["HTTPS","delivered","allow"],["SSH","policy","deny"]])
   m.addCase(t,{from:"client",to:"web",service,want,expectEvent:{device:"edge",action}});
  return t;
 }
 const sessions=new WeakMap();
 function session(){
  const key={};
  sessions.set(key,{signature:null});
  return key;
 }
 function state(t,key){
  const s=sessions.get(key);
  if(!s||t.version!==5)reject("Start a local service session.");
  const signature=JSON.stringify([t.devices.map(({label,x,y,...d})=>d),t.links,t.commission]);
  if(s.signature!==signature)Object.assign(s,{signature,now:0,clock:t.commission.skew,
   lease:null,cache:null,sequence:0,logs:[],ethernet:m.eth.session()});
  return s;
 }
 function advance(t,key,seconds){
  const s=state(t,key);
  if(!Number.isInteger(seconds)||seconds<0||seconds>86400)reject("Advance up to one simulated day.");
  s.now+=seconds;
  if(s.lease&&s.lease.until<=s.now){s.lease=null;s.cache=null;}
  if(s.cache&&s.cache.until<=s.now)s.cache=null;
  m.eth.advance(s.ethernet,seconds);
  return snapshot(s);
 }
 function snapshot(s){
  return m.copy({time:s.now,utc:date(s.now),clientClock:date(s.now+s.clock),offset:s.clock,
   lease:s.lease,cache:s.cache,logs:s.logs});
 }
 function effective(t,key){
  if(t.version!==5)return t;
  const s=state(t,key);
  if(!s.lease)return t;
  const work=m.copy(t),lease=s.lease;
  m.setInterface(work,t.commission.bindings.client,lease.link,lease);
  return work;
 }
 // A single directly attached client and authoritative scope. All four
 // DHCP messages traverse the same Ethernet fabric as the IPv4 probes.
 function acquire(t,s,c,b,client,server){
  const fail=(code,detail)=>({code,detail});
  if(!client||!server)return fail("binding","Bind a client and a lease server.");
  if(!client.online)return fail("offline","The DHCP client is powered off.");
  const cables=t.links.filter(l=>l.kind==="data"&&[l.a,l.b].includes(client.id));
  if(client.interfaces.length||cables.length!==1||server.interfaces.length!==1)
   return fail("interface","Use one unnumbered client cable and one numbered DHCP server interface.");
  if(s.lease)return {ok:true,code:"bound",detail:s.lease.ip+" · existing lease valid for "+(s.lease.until-s.now)+" s."};
  const ci={link:cables[0].id,ip:"0.0.0.0"},si=server.interfaces[0],prefix=si.prefix;
  const lan=m.eth.simulation(t,new Map(t.devices.map(d=>[d.id,d])),s.ethernet,m.controlPlane(t));
  const trace={from:b.client,to:b.dhcp,service:"DHCP",path:[b.client],traversedLinks:[],steps:[],events:[],telemetry:[]};
  function finish(code,detail,ok=false){
   Object.assign(trace,lan.result(),{reason:ok?"delivered":code,why:detail});
   return {ok,code,detail,trace};
  }
  function inspect(d){
   const kind=m.roles[d.role];
   if(kind==="access"&&!c.approved||["web","proxy"].includes(kind))
    return {reason:"control",why:d.id+" does not permit the local exchange."};
  }
  const xid=++s.sequence;
  function send(message,back=false,options={}){
   const sender=back?server:client,receiver=back?client:server,iface=back?si:ci;
   const fields={xid,message,receiverLink:back?ci.link:si.link,transport:"UDP",
    sourceIP:iface.ip,destinationIP:"255.255.255.255",sourcePort:back?67:68,destinationPort:back?68:67,...options};
   lan.log("dhcp",sender.id,message,{...fields,link:iface.link});
   const result=lan.localBroadcast(sender,iface,receiver.id,"DHCP",fields,inspect);
   if(result.reason)return finish(result.reason,message+" did not reach "+receiver.label+". "+result.why);
   trace.steps.push(message);
   if(back){trace.returnPath=[server.id,...result.match.nodes];trace.returnLinks=result.match.links;}
   else{trace.path=[client.id,...result.match.nodes];trace.traversedLinks=result.match.links;}
  }
  let failure=send("DHCPDISCOVER");
  if(failure)return failure;
  if(c.dhcpMode==="silent")return finish("timeout","DISCOVER delivered. No DHCPOFFER received.");
  const first=ipNumber(c.pool),last=first+c.size-1;
  try{
   if(last>0xffffffff||[c.pool,ipText(last)].some(ip=>net(usable(ip,prefix),prefix)!==net(ipNumber(si.ip),prefix)))
    throw Error();
  }catch{return finish("scope","The pool must contain only usable hosts on "+si.ip+"/"+prefix+".");}
  if(c.occupied===c.size)return finish("exhausted","DISCOVER received. No free leases remain.");
  const ip=ipText(first+c.occupied),options={offeredIP:ip,serverIP:si.ip,prefix,gateway:c.gateway,resolver:c.resolver,seconds:c.lease};
  failure=send("DHCPOFFER",true,options)||send("DHCPREQUEST",false,{requestedIP:ip,serverIP:si.ip});
  if(failure)return failure;
  if(c.dhcpMode==="nak")return send("DHCPNAK",true)||finish("nak","Server rejected the requested address. Client remains unnumbered.");
  failure=send("DHCPACK",true,options);
  if(failure)return failure;
  lan.log("arp-probe",client.id,"Checking "+ip+" for a conflicting owner.",{link:ci.link});
  const probe=lan.localBroadcast(client,ci,ip,"ARP probe",{senderIP:ci.ip,targetIP:ip},inspect);
  if(probe.match||probe.conflict){
   lan.log("conflict",client.id,"Another station owns "+ip+".",{link:ci.link});
   const decline=send("DHCPDECLINE",false,{requestedIP:ip,serverIP:si.ip});
   return finish("conflict",ip+" already in use. "+(decline?"DECLINE did not reach the server.":"Client sent DHCPDECLINE."));
  }
  if(probe.reason!=="neighbor")return finish(probe.reason,probe.why);
  if(client.zone!==c.site||server.zone!==c.site)
   return finish("zone","DHCPACK received across an unexpected zone boundary. Check client and server assignment. Lease withheld by the lab.");
  s.lease={link:ci.link,ip,prefix,gateway:c.gateway,resolver:c.resolver,until:s.now+c.lease};
  return finish("ack",ip+"/"+prefix+" · router "+c.gateway+" · DNS "+c.resolver+" · "+c.lease+" s.",true);
 }
 function run(t,key=session()){
  const s=state(t,key),c=t.commission,b=c.bindings,ot=c.site==="OT",steps=[];
  advance(t,key,1);
  let work=t;
  const device=k=>work.devices.find(d=>d.id===b[k]);
  function add(id,title,result){
   const {code,detail,trace,ok,skipped,...data}=result;
   const step={id,title,status:skipped?"skipped":ok?"pass":"fail",code,detail,...data};
   if(trace)Object.assign(step,{trace,tables:m.eth.tables(s.ethernet)});
   steps.push(step);
   return step;
  }
  const skip=(id,title,detail)=>add(id,title,{skipped:true,code:"dependency",detail});
  const dhcp=acquire(t,s,c,b,device("client"),device("dhcp"));
  add("dhcp","DHCP lease",dhcp);
  if(dhcp.ok)work=effective(t,key);
  const control=m.controlPlane(work);
  // Each exchange has a specific receiver. An unbound or misaddressed
  // service cannot answer on behalf of a different endpoint.
  function exchange(from,to,ip,service,payload,reply=true,deny=false){
   const src=device(from),dst=device(to),gate=device("gate");
   if(!src||!dst||!gate)return {code:"binding",detail:"Bind "+from+", "+to+" and the expected firewall."};
   if(src.interfaces.length!==1||dst.interfaces.length!==1)
    return {code:"interface",detail:"Use one numbered interface on "+src.label+" and "+dst.label+"."};
   if(ip&&dst.interfaces[0].ip!==ip)
    return {code:"address",detail:ip+" does not identify "+dst.label+". No exchange with this service."};
   const query={from:src.id,to:dst.id,service,reply,authorized:c.approved};
   const trace={...query,...m.run(work,query,s.ethernet,control,payload)};
   const match=trace.events.some(e=>e.device===gate.id&&e.direction==="forward"&&e.action===(deny?"deny":"allow"));
   if(deny&&trace.reason==="delivered")
    return {trace,code:"exposed",detail:"Unexpected connection from "+src.label+" to "+dst.label+". "+trace.why};
   if(trace.reason!==(deny?"policy":"delivered"))return {trace,code:trace.reason,detail:trace.why};
   if(!match)return {trace,code:"boundary",detail:"Required "+(deny?"denial":"allow")+" at "+gate.label+" was absent."};
   const expectedZone=role=>role==="client"||role==="plant"?c.site:"DMZ";
   if(src.zone!==expectedZone(from)||dst.zone!==expectedZone(to))
    return {trace,code:"zone",detail:"Check endpoint zones for the "+c.site+" and DMZ boundary."};
   return {trace,ok:true};
  }
  function clock(){
   const silent=c.timeMode==="silent",stratum=c.stratum;
   const result=exchange("client","time",c.ntpIP,"NTP",{udp:123,request:"NTP client mode 3",
    response:"NTP server mode 4 · stratum "+stratum},!silent);
   if(!result.ok)return result;
   if(silent)return {...result,ok:false,code:"timeout",detail:"No NTP reply. Clock unchanged."};
   if(stratum===16)return {...result,ok:false,code:"unsynchronized",detail:"Stratum 16 rejected. Check the time source before trusting timestamps."};
   const local=(s.now+s.clock)*1000,remote=(s.now+c.sourceSkew)*1000;
   const timestamps=[local,remote+10,remote+12,local+22], [t1,t2,t3,t4]=timestamps;
   const correction=((t2-t1)+(t3-t4))/2,delay=(t4-t1)-(t3-t2);
   s.clock+=correction/1000;
   const ok=Math.abs(s.clock)<=1;
   return {...result,ok,timestamps,correction,delay,code:ok?"sync":"skew",
    detail:"Stratum "+stratum+" · "+correction/1000+" s adjustment · "+delay+" ms delay. "+
    (ok?"Clock within 1 s of lab UTC.":"Source differs from lab UTC by "+s.clock+" s.")};
  }
  function lookup(){
   if(s.cache)return {ok:true,code:"cache",address:s.cache.ip,detail:c.name+" → "+s.cache.ip+" · cached for another "+(s.cache.until-s.now)+" s."};
   const silent=c.dnsMode==="silent",error=c.dnsMode==="servfail"?"SERVFAIL":c.name!==c.record?"NXDOMAIN":"";
   const answer=error||"A "+c.answer+" · TTL "+c.ttl;
   const result=exchange("client","dns",s.lease.resolver,"DNS",{udp:53,request:"DNS A? "+c.name,response:"DNS "+answer},!silent);
   if(!result.ok)return result;
   if(silent||error)return {...result,ok:false,code:error.toLowerCase()||"timeout",
    detail:c.name+" · "+(error||"no DNS response")+" from "+s.lease.resolver+"."};
   if(c.ttl)s.cache={ip:c.answer,name:c.name,until:s.now+c.ttl};
   return {...result,code:"answer",address:c.answer,detail:c.name+" · "+answer+" s."};
  }
  const request=text=>({text}),response=text=>({text,reply:true});
  function web(address,secure){
   const status=secure?c.https:c.http,deny=!secure&&ot;
   const messages=[],checks=[];
   const url="https://"+c.name+"/";
   if(secure){
    const clock=s.now+s.clock;
    if(c.san!==c.name)checks.push("name");
    if(c.issuer!==c.trust)checks.push("issuer");
    if(clock<c.startDay*86400)checks.push("not-yet-valid");
    if(clock>c.endDay*86400)checks.push("expired");
    messages.push(request("TLS ClientHello · "+c.name),response("TLS server certificate · SAN "+c.san+" · "+c.issuer));
    if(checks.length)messages.push(request("TLS alert · "+checks.join(", ")));
    else messages.push(request("TLS trust checks passed"));
   }
   if(!checks.length)messages.push(request("GET / · Host "+c.name),response("HTTP "+status+(status===308?" · Location "+url:"")));
   const result=exchange("client","web",address,secure?"HTTPS":"HTTP",{messages},true,deny);
   if(!result.ok)return result;
   if(deny)return {...result,code:"denied",detail:"Cleartext connection denied at "+b.gate+". No GET delivered."};
   if(secure)result.certificate={host:c.name,san:c.san,issuer:c.issuer,trust:c.trust,
    notBefore:date(c.startDay*86400),notAfter:date(c.endDay*86400),checkedAt:date(s.now+s.clock)};
   if(checks.length)return {...result,ok:false,code:checks[0],checks,detail:"TLS rejected · "+checks.join(", ")+". No GET sent. Check SAN, issuer and client time."};
   const ok=status===(secure?200:308);
   return {...result,ok,code:String(status),detail:(secure?"TLS identity, issuer and dates accepted. ":"")+
    "HTTP "+status+(status===308?" → "+url:ok?" · GET / succeeded.":secure?" · check the service.":" · expected a 308 redirect.")};
  }
  function sample(){
   const good=c.sample==="good",at=date(s.now-(good?0:900));
   const reply=c.sample==="unavailable"?"Sample unavailable":"Synthetic level · 62 % · "+at;
   const result=exchange("web","plant",null,"Modbus TCP",{messages:[request("Read fictional level sample"),response(reply)]});
   if(!result.ok)return result;
   return {...result,ok:good,code:c.sample,detail:reply+(c.sample==="stale"?" · stale by 15 min.":"")};
  }
  function log(){
   const problems=steps.filter(x=>x.status==="fail").map(x=>x.id+"="+x.code);
   const severity=problems.length?3:6,pri=16*8+severity;
   const record="<"+pri+">1 "+date(s.now+s.clock)+" "+b.client+" ZeroGuard - LAB - "+(problems.join(" ")||"commissioned");
   const result=exchange("client","log",c.logIP,"Syslog",{udp:514,request:record},false);
   if(!result.ok)return result;
   if(c.logMode==="silent"||severity>c.threshold)return {...result,ok:false,record,severity,
    code:c.logMode==="silent"?"discard":"filtered",detail:"UDP arrived. "+(c.logMode==="silent"?"Collector inactive.":"Severity "+severity+" filtered by collector.")};
   s.logs.push({received:date(s.now),collector:b.log,record});
   if(s.logs.length>20)s.logs.shift();
   return {...result,record,severity,code:"stored",detail:"Collector stored severity "+severity+" · one-way UDP/514. No sender acknowledgment."};
  }
  const leaseNeeded="No bound lease. Inspect the DHCP exchange.";
  const needsLease=(id,title,action)=>dhcp.ok?add(id,title,action()):skip(id,title,leaseNeeded);
  needsLease("ntp","Time synchronization",clock);
  const dns=needsLease("dns","DNS lookup",lookup);
  for(const [id,title] of [["http",ot?"Block cleartext":"HTTP redirect"],["https","HTTPS & trust"]]){
   if(dns.status!=="pass")skip(id,title,"Resolve "+c.name+" before testing the web service.");
   else add(id,title,web(dns.address,id==="https"));
  }
  if(ot)add("sample","Historian read",sample());
  // Prove a separate forbidden flow actually meets the expected control.
  function guard(source="client"){
   const [target,service]=ot?["plant","Modbus TCP"]:["web","SSH"];
   const result=exchange(source,target,null,service,{messages:[]},true,true);
   return result.ok?{...result,code:"denied",detail:b[source]+" → "+b[target]+" · "+service+" denied at "+b.gate+"."}:result;
  }
  if(ot){
   add("guard","Block DNS → process",guard("dns"));
   add("guardTime","Block time → process",guard("time"));
   add("guardLog","Block log → process",guard("log"));
  }
  else needsLease("guard","Block SSH",guard);
  needsLease("syslog","Syslog receipt",log);
  return {site:c.site,pass:steps.every(step=>step.status==="pass"),steps,state:snapshot(s)};
 }
 return {validate,configure,preset,session,advance,effective,run,roles,modes,ranges};
}
if(typeof module==="object"&&module.exports)module.exports=install;
else root.ZGServices=install;
})(globalThis);
