/* ZeroGuard Network Lab — deterministic, local-only educational simulation. */
(function(root){
"use strict";
const eth=typeof module==="object"&&module.exports?require("./ethernet.js"):root.ZGEthernet;
const convergence=typeof module==="object"&&module.exports?require("./convergence.js"):root.ZGConvergence;
const edgeModule=typeof module==="object"&&module.exports?require("./edge.js"):root.ZGEdge;
const assuranceModule=typeof module==="object"&&module.exports?require("./assurance.js"):root.ZGAssurance;
const serviceModule=typeof module==="object"&&module.exports?require("./services.js"):root.ZGServices;
const roles={
 workstation:"endpoint",server:"endpoint",hmi:"endpoint",plc:"endpoint",rtu:"endpoint",historian:"endpoint",iot:"endpoint",cloud:"endpoint",ai:"endpoint",dns:"endpoint",dhcp:"endpoint",directory:"endpoint",ntp:"endpoint",backup:"endpoint",
 switch:"l2",wireless:"l2",router:"l3",firewall:"policy",ngfw:"policy",ips:"inline",waf:"web",proxy:"proxy",vpn:"access",ztna:"access",nac:"access",diode:"diode",dlp:"dlp",gateway:"policy",
 ids:"sensor",ndr:"sensor",tap:"sensor",edr:"hostcontrol",epp:"hostcontrol",xdr:"hostcontrol",siem:"console",soar:"console",nms:"console",cmc:"console",manager:"console",pam:"access",pki:"access"
};
const services=["ICMP","HTTPS","DNS","DHCP","NTP","SSH","RDP","OPC UA","Modbus TCP","DNP3","IEC 61850 MMS","Syslog","MQTT","HTTP"];
const zones=["IT","DMZ","OT","xIoT","AI","Cloud","Management"];
const copy=x=>JSON.parse(JSON.stringify(x));
const invalid=(m)=>{throw new Error(m);};
function flag(value,fallback,name){if(value===undefined)return fallback;if(typeof value!=="boolean")invalid(name+" must be boolean.");return value;}
const isEndpoint=d=>roles[d.role]==="endpoint"||roles[d.role]==="console";
const isObserver=d=>["sensor","hostcontrol"].includes(roles[d.role]);
const idOK=id=>typeof id==="string"&&/^[a-zA-Z][a-zA-Z0-9_-]{0,39}$/.test(id);
const blank=(model="abstract")=>({version:model==="resilience"?4:model==="ethernet"?3:model==="ipv4"?2:1,devices:[],links:[],cases:[]});
function addDevice(t,d){
 if(!idOK(d.id)||t.devices.some(x=>x.id===d.id)||typeof d.role!=="string"||!Object.hasOwn(roles,d.role)||!zones.includes(d.zone))invalid("Invalid or duplicate device.");
 if(t.devices.length>=100)invalid("Lab supports up to 100 devices.");
 const a={id:d.id,label:String(d.label||d.id).slice(0,56),role:d.role,zone:d.zone,vlan:Number(d.vlan??10),online:flag(d.online,true,"online"),mode:d.mode===undefined?"observe":d.mode,rules:[],x:Number(d.x??100),y:Number(d.y??100)};
 if(!Number.isInteger(a.vlan)||a.vlan<1||a.vlan>4094||!["observe","prevent"].includes(a.mode)||!Number.isFinite(a.x)||!Number.isFinite(a.y))invalid("Invalid settings.");
 if(d.rules!==undefined){if(!Array.isArray(d.rules)||d.rules.length>50)invalid("Invalid rules.");a.rules=d.rules.map(r=>validateRule(r,t.version));}
 if(routedMode(t)){a.interfaces=[];a.routes=[];}
 if(d.closedServices!==undefined){
  if(t.version<3||!isEndpoint(a))invalid("TCP listeners require Ethernet endpoints.");
  a.closedServices=closedList(d.closedServices);
 }else if(t.version>=3&&isEndpoint(a))a.closedServices=[];
 if(t.version>=4&&a.role==="switch")a.priority=convergence.priority(d.priority===undefined?32768:d.priority);
 else if(d.priority!==undefined)invalid("Bridge priority requires a resilience switch.");
 t.devices.push(a);return a;
}
function validateRule(r,version=1){
 if(!r||!["allow","deny"].includes(r.action)||!["any",...zones].includes(r.from)||!["any",...zones].includes(r.to)||!["any",...services].includes(r.service))invalid("Invalid policy rule.");
 if((version===3||version===4)&&Object.keys(r).some(k=>!["from","to","service","action","source","destination"].includes(k)))
  invalid("Unknown policy field. Check source and destination selectors.");
 const rule={from:r.from,to:r.to,service:r.service,action:r.action};
 for(const key of ["source","destination"])if(r[key]!==undefined){
  if(![3,4,5,6,7].includes(version)||!idOK(r[key]))invalid("Endpoint policy selectors require project version 3 or later and valid IDs.");
  rule[key]=r[key];
 }
 return rule;
}
function addLink(t,l){
 if(!idOK(l.id)||t.links.some(x=>x.id===l.id)||t.links.length>=200)invalid("Invalid link or link limit.");
 const a=t.devices.find(d=>d.id===l.a), b=t.devices.find(d=>d.id===l.b);
 if(!a||!b||a===b)invalid("Choose different devices.");
 const kind=l.kind||"data",medium=l.medium||"Copper",vlan=Number(l.vlan??10);
 if(!["data","mirror","telemetry"].includes(kind)||!["Copper","Fiber","Wireless","Virtual"].includes(medium)||!Number.isInteger(vlan)||vlan<1||vlan>4094)invalid("Invalid link settings.");
 if(kind==="data"&&(isObserver(a)||isObserver(b)))invalid("Passive and host sensors do not forward traffic.");
 if(kind==="mirror"&&!(roles[b.role]==="sensor"||roles[b.role]==="hostcontrol"))invalid("Mirror destination must be a sensor.");
 if(kind==="telemetry"&&roles[b.role]!=="console")invalid("Telemetry destination must be a console.");
 if(kind==="data"&&(a.role==="wireless"||b.role==="wireless")&&medium!=="Wireless"&&medium!=="Copper")invalid("Access point supports wireless clients or copper uplink in this model.");
 if(t.links.some(x=>x.kind===kind&&((x.a===a.id&&x.b===b.id)||(x.a===b.id&&x.b===a.id))))invalid("Duplicate connection.");
 const link={id:l.id,a:a.id,b:b.id,kind,medium,vlan,up:flag(l.up,true,"up")};
 if(t.version>=3&&kind==="data"){
  if(l.vlan!==undefined&&!Number.isInteger(l.vlan))invalid("Use a numeric VLAN ID.");
  eth.configure(t,link,l.ports,isAddressable,vlan);
  delete link.vlan;
 }
 if(t.version>=4&&kind==="data"){
  Object.assign(link,convergence.settings(t,link,l.cost===undefined?10:l.cost,l.routing===undefined?"off":l.routing,isRouter));
  convergence.vlans([...t.links,link]);
 }else if(l.cost!==undefined||l.routing!==undefined)invalid("Convergence settings require resilience data cables.");
 if(l.capture!==undefined)link.capture=captureSettings(t,link,l.capture);
 t.links.push(link);
}
function captureSettings(t,link,c){
 const by=id=>t.devices.find(d=>d.id===id);
 if(![3,4].includes(t.version)||link?.kind!=="mirror"||roles[by(link.b)?.role]!=="sensor"||
    isObserver(by(link.a)))invalid("Choose an Ethernet or resilience mirror to an IDS, NDR or TAP.");
 if(!c||Object.keys(c).length!==2||!Object.hasOwn(c,"port")||!Object.hasOwn(c,"direction")||
    !["rx","tx","both"].includes(c.direction)||typeof c.port!=="string"||
    (c.port!==""&&!attached(dataCable(t,c.port),link.a)))invalid("Select an attached data cable and capture direction.");
 return {port:c.port,direction:c.direction};
}
function setCapture(t,id,settings){
 const l=t.links.find(x=>x.id===id),v=captureSettings(t,l,settings);
 l.capture=v;
}
function captureFrames(t,lan,c){
 const active=t.links.filter(l=>l.capture?.port&&l.up&&t.devices.some(d=>d.id===l.b&&d.online));
 if(!active.length)return;
 lan.listen(p=>{
  for(const l of active){
   if(l.capture.port!==p.link)continue;
   const side=p.device===l.a?"tx":p.peer===l.a?"rx":null;
   if(!side||l.capture.direction!=="both"&&side!==l.capture.direction)continue;
   const meta={direction:p.direction,sourceFrame:p.n,mirror:l.id,port:p.link,side,source:l.a};
   lan.log("copied",l.b,l.a+" "+side+" on "+p.link+" · frame #"+p.n+" via "+l.id,meta);
   if(c.marker===true&&p.direction==="forward")lan.log("alert",l.b,"Synthetic marker on copied frame #"+p.n,meta);
  }
 });
}
function parse(raw){
 if(!raw||![1,2,3,4,5,6,7].includes(raw.version)||!Array.isArray(raw.devices)||!Array.isArray(raw.links)||!Array.isArray(raw.cases)||raw.devices.length>100||raw.links.length>200||raw.cases.length>100)invalid("Invalid project format.");
 const t=blank(raw.version>=4?"resilience":raw.version===3?"ethernet":raw.version===2?"ipv4":"abstract");
 if(raw.version>=5)t.version=raw.version;
 if(raw.version!==7&&raw.edge!==undefined)invalid("Boundary settings require an edge project.");
 if(raw.version!==6&&raw.assurance!==undefined)invalid("Assurance settings require a v6 project.");
 if(raw.version!==5&&raw.commission!==undefined)invalid("Service configuration requires a commissioning project.");
 raw.devices.forEach(d=>{
  if(t.version>=4&&d.role==="switch"&&d.priority===undefined)invalid("Missing bridge priority.");
  addDevice(t,d);
 });
 raw.links.forEach(l=>{
  if(t.version>=4&&l.kind==="data"&&(l.cost===undefined||l.routing===undefined))invalid("Missing cable convergence settings.");
  if(t.version>=3&&l.kind==="data"&&(!l.ports||l.vlan!==undefined))invalid("Ethernet cables require explicit ports, with no cable VLAN.");
  if(t.version>=3&&!["data","mirror","telemetry"].includes(l.kind))invalid("Choose an Ethernet connection type.");
  if(l.ports!==undefined&&(t.version<3||l.kind!=="data"))invalid("Port configuration requires Ethernet data links.");
  // Resolve capture ports after all cables, regardless of import order.
  const {capture,...link}=l;
  addLink(t,link);
 });
 for(const l of raw.links)if(l.capture!==undefined)setCapture(t,l.id,l.capture);
 if(routedMode(t)){
  for(const d of raw.devices){
   if(!Array.isArray(d.interfaces)||!Array.isArray(d.routes)||d.interfaces.length>200||d.routes.length>100)invalid("Invalid interface or route arrays.");
   const seen=new Set();
   for(const i of d.interfaces){
    if(!i||seen.has(i.link))invalid("Duplicate or missing interface.");
    seen.add(i.link);setInterface(t,d.id,i.link,i);
   }
   for(const r of d.routes)addRoute(t,d.id,r);
  }
 }
 raw.cases.forEach(c=>addCase(t,c));
 if(raw.requirements!==undefined)t.requirements=api.design.validate(t,raw.requirements);
 if(t.version>=3){
  for(const d of t.devices)for(const rule of d.rules)for(const id of [rule.source,rule.destination])
   if(id&&!t.devices.some(endpoint=>endpoint.id===id&&isEndpoint(endpoint)))invalid("Unknown policy endpoint.");
 }
 if(t.version>=5){
  if(t.version===5)t.commission=api.lab.validate(t,raw.commission);
  else if(t.version===6)t.assurance=api.assurance.validate(t,raw.assurance);
  else t.edge=api.edge.validate(raw.edge);
 }
 return t;
}
function addCase(t,c){
 const source=t.devices.find(d=>d.id===c?.from&&isEndpoint(d)),target=t.devices.find(d=>d.id===c?.to&&isEndpoint(d));
 const reasons=routedMode(t)?["delivered","policy","offline","control","design","address","neighbor","route","return","loop"]:["delivered","policy","offline","path","control","design"];
 if(t.version>=3)reasons.push("ttl","refused");
 if(t.version===7)reasons.push("translation","tunnel");
 if(!c||!source||!target||source===target||!services.includes(c.service)||!reasons.includes(c.want)||t.cases.length>=100)invalid("Invalid test case.");
 const result={from:c.from,to:c.to,service:c.service,want:c.want,marker:flag(c.marker,false,"marker"),authorized:flag(c.authorized,false,"authorized")};
 flag(c.reply,true,"reply");
 if(routedMode(t)){
  result.sourceInterface=c.sourceInterface===undefined?"":c.sourceInterface;result.targetInterface=c.targetInterface===undefined?"":c.targetInterface;result.reply=flag(c.reply,true,"reply");
  if(typeof result.sourceInterface!=="string"||typeof result.targetInterface!=="string")invalid("Interface selection must be a cable ID.");
  if(result.sourceInterface&&!source.interfaces.some(i=>i.link===result.sourceInterface)||result.targetInterface&&!target.interfaces.some(i=>i.link===result.targetInterface))invalid("Saved test selects an interface not configured on its endpoint.");
 }
 if(t.version>=3)result.ttl=ttlValue(c.ttl);
 if(c.expectEvent!==undefined){
  const e=c.expectEvent;
  if(t.version<3||!e||!actions.includes(e.action)||!t.devices.some(d=>d.id===e.device)||
     Object.keys(e).some(k=>!["action","device","link"].includes(k))||
     (e.link!==undefined&&!attached(dataCable(t,e.link),e.device)))invalid("Select a valid event, device and optional attached cable.");
  result.expectEvent={...e};
 }
 t.cases.push(result);
}
function trace(t,c){
 const by=new Map(t.devices.map(d=>[d.id,d])),src=by.get(c.from),dst=by.get(c.to),events=[],steps=[],path=[],traversedLinks=[];
 const finish=(reason,why)=>({reason,why,path,traversedLinks,steps:[...steps,why],events});
 if(!src||!dst||src===dst||!isEndpoint(src)||!isEndpoint(dst)||!services.includes(c.service))return finish("invalid","Select two distinct endpoints and a modeled service.");
 if(src.online!==true||dst.online!==true)return finish("offline","Source or destination is offline.");
 const queue=[{at:src.id,vlan:src.vlan,path:[src.id],links:[]}],seen=new Set([src.id+":"+src.vlan]);let route;
 // Discover a physical candidate without evaluating policy. Never search for a policy bypass.
 while(queue.length){
  const p=queue.shift(),dev=by.get(p.at),type=roles[dev.role];
  if(p.at===dst.id){if(p.vlan===dst.vlan){route=p;break;}continue;}
  if(isEndpoint(dev)&&dev!==src)continue;
  for(const l of t.links){
   if(l.kind!=="data"||l.up!==true)continue;
   const next=l.a===p.at?l.b:l.b===p.at?l.a:null,n=by.get(next);
   if(!n||n.online!==true||p.path.includes(next))continue;
   const routed=["l3","policy"].includes(type);
   if(!routed&&l.vlan!==p.vlan)continue;
   const key=next+":"+l.vlan;
   if(seen.has(key))continue;seen.add(key);
   queue.push({at:next,vlan:l.vlan,path:[...p.path,next],links:[...p.links,l]});
  }
 }
 if(!route)return finish("path","No active VLAN-compatible data path; inspect links, VLANs, endpoints and intermediate availability.");
 let zoneBoundary=false;
 for(let i=0;i<route.path.length;i++){
  const d=by.get(route.path[i]),kind=roles[d.role];path.push(d.id);if(i>0)traversedLinks.push(route.links[i-1].id);steps.push(d.label+" · "+d.role);
  if(i>0&&route.links[i-1].vlan!==route.links[i]?.vlan&&i<route.path.length-1)steps.push("VLAN transition via "+d.label);
  if(kind==="policy"){
   zoneBoundary=true;const r=d.rules.find(r=>(r.from==="any"||r.from===src.zone)&&(r.to==="any"||r.to===dst.zone)&&(r.service==="any"||r.service===c.service));
   events.push({device:d.id,action:r?.action==="allow"?"allow":"deny",detail:"Ordered zone policy"});
   if(r?.action!=="allow")return finish("policy",d.label+": default or explicit deny.");
  }
  if(kind==="diode"&&i>0&&route.links[i-1].b!==d.id)return finish("control",d.label+": inbound direction disallowed.");
  if(kind==="diode"&&route.links[i]&&route.links[i].a!==d.id)return finish("control",d.label+": outbound direction disallowed.");
  if(kind==="access"&&c.authorized!==true)return finish("control",d.label+": synthetic authorization absent.");
  if(kind==="web"&&c.service!=="HTTPS")return finish("control",d.label+": non-web service unsupported.");
  if(kind==="proxy"&&c.service!=="HTTPS")return finish("control",d.label+": non-web proxy service unsupported.");
  if(c.marker===true&&["inline","web","dlp","policy"].includes(kind)){
   events.push({device:d.id,action:d.mode==="prevent"?"blocked":"observed",detail:"Synthetic safety marker"});
   if(d.mode==="prevent")return finish("control",d.label+": synthetic marker blocked.");
  }
  for(const l of t.links.filter(l=>l.a===d.id&&l.kind==="mirror"&&l.up===true)){
   const sensor=by.get(l.b);if(sensor.online!==true||c.marker!==true)continue;
   const host=roles[sensor.role]==="hostcontrol";
   events.push({device:sensor.id,action:host&&sensor.mode==="prevent"?(d.zone==="OT"?"review":"contained"):"alert",detail:"Synthetic observation at "+d.id});
   if(host&&sensor.mode==="prevent"&&d.zone!=="OT"&&isEndpoint(d))return finish("control",sensor.label+": synthetic endpoint containment.");
  }
 }
 if(src.zone!==dst.zone&&!zoneBoundary)return finish("design","Cross-zone flow lacks a modeled policy boundary (design safety gate, not a physical packet drop).");
 return finish("delivered","Synthetic forward flow delivered; no TCP state, real packets or return-path implementation.");
}
function withTelemetry(t,result){
 const delivered=[];
 for(const e of result.events)for(const l of t.links.filter(l=>l.kind==="telemetry"&&l.a===e.device&&l.up===true)){
  const target=t.devices.find(d=>d.id===l.b);
  if(target?.online===true)delivered.push({...e,collector:target.id});
 }
 return {...result,telemetry:delivered};
}
function run(t,c,session,control=t.version>=4?controlPlane(t):null,application=null){
 if(!c||["marker","authorized","reply"].some(key=>c[key]!==undefined&&typeof c[key]!=="boolean")){
  const why="Flow flags must be boolean when supplied.";return {reason:"invalid",why,path:[],traversedLinks:[],steps:[why],events:[],telemetry:[]};
 }
 if(t.version<3)return withTelemetry(t,routedMode(t)?traceIPv4(t,c):trace(t,c));
 ttlValue(c.ttl);
 const lan=eth.simulation(t,new Map(t.devices.map(d=>[d.id,d])),session,control);
 if(t.version===3||t.version===4)captureFrames(t,lan,c);
 if(t.version===7)api.edge.attach(t,c,lan,session);
 const result=traceIPv4(t,c,lan,application);
 if(c.marker===true&&[3,4].includes(t.version))
  for(const p of lan.result().packets)if(p.action==="alert"&&p.sourceFrame)result.events.push({...p});
 if(t.version===6)return {...result,...lan.result(),telemetry:[]};
 return withTelemetry(t,{...result,...lan.result()});
}
function assess(t,c,control,session){
  const result=run(t,c,session,control),expected=c.expectEvent;
  const eventMatched=!expected||result.packets.some(p=>p.device===expected.device&&p.action===expected.action&&
    (expected.link===undefined||expected.link===p.link));
  return {...c,...result,...(expected?{eventMatched}:{}),pass:result.reason===c.want&&eventMatched};
}
function acceptance(t,control=t.version>=4?controlPlane(t):null){
 return t.cases.map(c=>assess(t,c,control));
}
function preset(track="OT"){
 const t=blank(),ot=track==="OT",a=ot?"hmi":"workstation",b=ot?"historian":"server",z=ot?"OT":"IT";
 const device=(id,role,zone,vlan,x,y)=>addDevice(t,{id,role,zone,vlan,x,y});
 device("client",a,z,10,80,90);device("sw1","switch",z,10,260,90);
 device("edge","ngfw","Management",10,450,90);device("sw2","switch","DMZ",20,640,90);
 device("service",b,"DMZ",20,830,90);device("sensor","ndr","Management",10,450,235);device("collector","siem","Management",10,640,235);
 if(ot)device("plc","plc",z,10,260,235);
 const link=(id,a,b,vlan,kind="data")=>addLink(t,{id,a,b,vlan,kind,medium:kind==="data"?"Copper":"Virtual"});
 link("l1","client","sw1",10);link("l2","sw1","edge",10);link("l3","edge","sw2",20);link("l4","sw2","service",20);link("mirror","sw1","sensor",10,"mirror");link("log","sensor","collector",10,"telemetry");
 if(ot){link("local","sw1","plc",10);addCase(t,{from:"client",to:"plc",service:"OPC UA",want:"delivered"});}
 t.devices[2].rules.push(validateRule({from:z,to:"DMZ",service:"HTTPS",action:"allow"}));
 addCase(t,{from:"client",to:"service",service:"HTTPS",want:"delivered"});addCase(t,{from:"client",to:"service",service:"SSH",want:"policy"});
 return t;
}

// Explicit routed project (version 2). The old graph-only version remains
// readable and executable, but cannot be mistaken for routed IP evidence.
const isRouter=d=>["l3","policy"].includes(roles[d.role]);
const isAddressable=d=>isEndpoint(d)||isRouter(d);
const isTransparent=d=>!isAddressable(d)&&!isObserver(d);
const routedMode=t=>t.version===2||t.version>=3;
function ipNumber(ip){
 if(typeof ip!=="string"||! /^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$/.test(ip))invalid("Use a dotted-decimal IPv4 address.");
 const bytes=ip.split(".").map(Number);if(bytes.some(x=>x>255))invalid("IPv4 octets must be 0–255.");
 return bytes.reduce((n,x)=>n*256+x,0);
}
function ipText(n){return [24,16,8,0].map(s=>(n>>>s)&255).join(".");}
function mask(prefix){return prefix===0?0:(0xffffffff<<(32-prefix))>>>0;}
function net(ip,prefix){return (ip&mask(prefix))>>>0;}
function onLink(x,y,prefix){return net(x,prefix)===net(y,prefix);}
function prefixValue(value,min=0,max=32){
 if(typeof value==="string"&& !/^\d{1,2}$/.test(value))invalid("Enter a numeric prefix length.");
 if(!["number","string"].includes(typeof value))invalid("Invalid IPv4 prefix length.");
 const p=Number(value);
 if(value===null||value===undefined||typeof value==="boolean"||!Number.isInteger(p)||p<min||p>max)invalid("Invalid IPv4 prefix length.");
 return p;
}
function unicast(ip){
 const n=ipNumber(ip),first=n>>>24;
 if(first===0||first===127||first>=224)invalid("Use a unicast IPv4 address.");
 if((n>>>16)===0xa9fe)invalid("IPv4 link-local addressing is outside the routed model.");
 return n;
}
function usable(ip,prefix){
 const n=unicast(ip),network=net(n,prefix),broadcast=(network|(~mask(prefix)))>>>0;
 if(n===network||n===broadcast)invalid("Interface address is a subnet or broadcast address.");
 return n;
}
function distinctOnLinkNeighbor(iface,ip){
 const local=ipNumber(iface.ip),target=ipNumber(ip),network=net(local,iface.prefix),broadcast=(network|(~mask(iface.prefix)))>>>0;
 return target!==local&&target!==network&&target!==broadcast&&onLink(local,target,iface.prefix);
}
function setLinkVlan(t,id,value){
 if(t.version>=3)invalid("Configure individual Ethernet ports.");
 const l=t.links.find(x=>x.id===id),vlan=Number(value);
 if(!l||l.kind!=="data"||typeof value==="boolean"||value===null||value===""||typeof value==="string"&&!/^\d+$/.test(value)||!Number.isInteger(vlan)||vlan<1||vlan>4094)invalid("Choose a data cable and VLAN 1–4094.");
 l.vlan=vlan;return l;
}
function dataCable(t,id){return t.links.find(l=>l.id===id&&l.kind==="data");}
function attached(l,id){return l&&(l.a===id||l.b===id);}
function setInterface(t,id,link,config){
 if(!routedMode(t))invalid("IPv4 interfaces require a routed project.");
 const d=t.devices.find(x=>x.id===id),l=dataCable(t,link);
 if(!d||!isAddressable(d)||!attached(l,id))invalid("Choose a data cable end on an endpoint or routed device.");
 if(!config||typeof config.ip!=="string")invalid("IPv4 address required.");
 const prefix=prefixValue(config.prefix,1,30),ip=ipText(usable(config.ip,prefix));
 let gateway="";
 if(config.gateway!==undefined&&config.gateway!==""){
  if(!isEndpoint(d))invalid("Configure a static or default route on routers, not an interface gateway.");
  gateway=ipText(unicast(config.gateway));
 }
 const item={link,ip,prefix,gateway},i=d.interfaces.findIndex(x=>x.link===link);
 if(i<0)d.interfaces.push(item);else d.interfaces[i]=item;
 return item;
}
function addRoute(t,id,config){
 if(!routedMode(t))invalid("Static routes require a routed project.");
 const d=t.devices.find(x=>x.id===id);
 if(!d||!isRouter(d)||!config||d.routes.length>=100)invalid("Choose a router or security gateway with room for a route.");
 const prefix=prefixValue(config.prefix),address=ipNumber(config.network);
 if(address!==net(address,prefix))invalid("Route destination must be the subnet's network address.");
 const network=ipText(address),nextHop=ipText(unicast(config.nextHop));
 if(!d.interfaces.some(i=>i.link===config.link))invalid("Configure the outbound interface before adding the route.");
 if(d.routes.some(r=>r.network===network&&r.prefix===prefix))invalid("Duplicate static destination/prefix; remove the old route first.");
 const route={network,prefix,nextHop,link:config.link};d.routes.push(route);return route;
}
function removeInterface(t,id,link){
 const d=t.devices.find(x=>x.id===id);
 if(!routedMode(t)||!d)return;
 d.interfaces=d.interfaces.filter(i=>i.link!==link);
 d.routes=d.routes.filter(r=>r.link!==link);
 t.cases=t.cases.filter(c=>!(c.from===id&&c.sourceInterface===link||c.to===id&&c.targetInterface===link));
}
function removeLink(t,id){
 for(const l of t.links)if(l.capture?.port===id)l.capture.port="";
 if(t.version===6&&t.assurance.capture===id)t.assurance.capture="";
 if(routedMode(t))for(const d of t.devices)removeInterface(t,d.id,id);
 t.links=t.links.filter(l=>l.id!==id);
 t.cases=t.cases.filter(c=>c.expectEvent?.link!==id);
}
function removeDevice(t,id){
 if(t.version>=3)for(const d of t.devices)d.rules=d.rules.filter(r=>r.source!==id&&r.destination!==id);
 if(t.version===5)for(const key of Object.keys(t.commission.bindings))
  if(t.commission.bindings[key]===id)t.commission.bindings[key]="";
 for(const l of [...t.links])if(l.a===id||l.b===id)removeLink(t,l.id);
 t.devices=t.devices.filter(d=>d.id!==id);
 t.cases=t.cases.filter(c=>c.from!==id&&c.to!==id&&c.expectEvent?.device!==id);
}
// Neighbor search is on ONE modeled access VLAN and stops at every L3
// boundary. Transparent appliances relay; endpoints/routers never bridge.
// No actual ARP traffic, MAC learning, or packet capture is emitted.
function neighbor(t,by,node,iface,target){
 const first=dataCable(t,iface.link);
 if(!first||first.up!==true)return {reason:"neighbor",why:node.label+": outgoing interface cable is down."};
 const vlan=first.vlan,queue=[],seen=new Set(),matches=[];
 function other(l,id){return l.a===id?l.b:l.b===id?l.a:null;}
 function enqueue(id,l,nodes,links){
  const d=by.get(id);if(!d||d.online!==true||isObserver(d))return;
  const key=isAddressable(d)?id+":"+l.id:id;
  if(seen.has(key))return;seen.add(key);
  queue.push({d,ingress:l,nodes:[...nodes,d.id],links:[...links,l.id]});
 }
 enqueue(other(first,node.id),first,[],[]);
 // Stable traversal order ensures the path is reproducible regardless of
 // JSON connection-array order. No policy-driven alternate path search.
 const cables=t.links.filter(l=>l.kind==="data"&&l.up===true&&l.vlan===vlan).sort((a,b)=>a.id<b.id?-1:a.id>b.id?1:0);
 for(let k=0;k<queue.length;k++){
  const q=queue[k],d=q.d;
  if(d.id===node.id)continue;
  if(isAddressable(d)){
   const inbound=d.interfaces.find(i=>i.link===q.ingress.id);
   if(inbound?.ip===target)matches.push({...q,iface:inbound});
   continue;
  }
  if(!isTransparent(d))continue;
  for(const l of cables){const id=other(l,d.id);if(id&&l.id!==q.ingress.id)enqueue(id,l,q.nodes,q.links);}
 }
 if(matches.length>1)return {reason:"neighbor",why:node.label+": duplicate IP "+target+" on reachable VLAN "+vlan+"."};
 if(matches.length===0)return {reason:"neighbor",why:node.label+": no active neighbor owns "+target+" on VLAN "+vlan+"; check cabling, addressing and device power."};
 return {match:matches[0]};
}
function selectInterface(d,link){
 if(link)return d.interfaces.find(i=>i.link===link)||null;
 return d.interfaces.length===1?d.interfaces[0]:null;
}
function selectRoute(t,d,dest,control){
 const address=ipNumber(dest);
 const routes=[
  ...d.interfaces.map(i=>({network:ipText(net(ipNumber(i.ip),i.prefix)),prefix:i.prefix,nextHop:dest,link:i.link,type:"connected"})),
  ...d.routes.map(r=>({...r,type:"static"})),
  ...(control?.routes.get(d.id)||[])
 ].filter(r=>onLink(ipNumber(r.network),address,r.prefix));
 if(!routes.length)return {error:d.label+": no route to "+dest+"."};
 // Longest prefix first, connected preference only for equal prefixes.
 // This model refuses equally specific/equal-preference ambiguity (no ECMP).
 const preference={connected:0,static:1,"link-state":2};
 routes.sort((a,b)=>b.prefix-a.prefix||preference[a.type]-preference[b.type]);
 const best=routes[0];
 if(best.pending)return {error:d.label+": link-state route to "+dest+" pending convergence."};
 if(routes[1]&&routes[1].prefix===best.prefix&&routes[1].type===best.type)
  return {error:d.label+": ambiguous equally specific routes to "+dest+"."};
 const iface=d.interfaces.find(i=>i.link===best.link);
 if(!iface)return {error:d.label+": chosen route has no configured interface."};
 return {route:best,iface};
}
function traceIPv4(t,c,lan,application){
 const by=new Map(t.devices.map(d=>[d.id,d])),src=by.get(c.from),dst=by.get(c.to),events=[],routeDecisions=[];
 const empty=()=>({path:[],traversedLinks:[],steps:[],why:"",reason:"invalid",boundaries:0});
 const reject=(why,reason="invalid")=>({reason,why,path:[],traversedLinks:[],steps:[why],events,routeDecisions,returnPath:[],returnLinks:[],returnSteps:[],returnReason:null,symmetric:null});
 if(!src||!dst||src===dst||!isEndpoint(src)||!isEndpoint(dst)||!services.includes(c.service))return reject("Choose distinct endpoints and a modeled service.");
 if(src.online!==true||dst.online!==true)return reject("Source or destination is offline.","offline");
 const s=selectInterface(src,c.sourceInterface),d=selectInterface(dst,c.targetInterface);
 if(!s||!d)return reject("Configure an IPv4 interface on both endpoints; choose an interface explicitly on multi-interface endpoints.","address");
 if(s.ip===d.ip)return reject("Source and destination have the same IPv4 address.","address");
 const states=new Set(),marker=c.marker===true;
 const tcp=lan&&tcpPorts[c.service];
 const refused=tcp&&dst.closedServices.includes(c.service);
 const confirmed=new Set();
 if(t.version===6)api.assurance.listen(t,c,lan,events);
 function segment(direction,payload){
  if(!lan)return {};
  const seq=lan.sequence,reply=direction==="reply"||direction==="response";
  const common={sourceIP:reply?d.ip:s.ip,destinationIP:reply?s.ip:d.ip,service:c.service};
  if(c.service==="ICMP")return {...common,transport:"ICMP",type:reply?0:8,code:0,identifier:1,sequence:seq};
  if(application?.udp){
   const port=49152+(seq%16384);
   return {...common,transport:"UDP",sourcePort:reply?application.udp:port,destinationPort:reply?port:application.udp,
    message:reply?application.response:application.request};
  }
  if(!tcp)return {...common,transport:"service label"};
  const port=49152+(seq%16384),client=seq*100,server=seq*100+50;
  if(payload)return {...common,transport:"TCP",sourcePort:reply?tcp:port,destinationPort:reply?port:tcp,
    flags:"PSH-ACK",message:payload};
  const fields=reply?(refused?{flags:"RST-ACK",sequence:0,ack:client+1}:{flags:"SYN-ACK",sequence:server,ack:client+1}):
    direction==="ack"?{flags:"ACK",sequence:client+1,ack:server+1}:{flags:"SYN",sequence:client,ack:null};
  return {...common,transport:"TCP",sourcePort:reply?tcp:port,destinationPort:reply?port:tcp,...fields};
 }
 function walk(origin,target,startIface,destIface,direction,payload){
  const res=empty(),visits=new Set(),from=origin.zone,to=target.zone,isReply=direction==="reply"||direction==="response";
  let current=origin,inbound=null,iface=startIface;
  let packet=segment(direction,payload);
  const leg=lan?.boundary?.leg(packet,direction,isReply);
  if(leg)packet=leg.packet;
  if(isReply)confirmed.clear();
  let ttl=c.ttl??64;
  const event=(device,action,detail,fields={})=>{
   events.push({device,action,detail,direction,...fields});
   lan?.log(action,device,detail,{direction,...fields});
  };
  const finish=(reason,why)=>{lan?.log(reason, res.path.at(-1)||origin.id,why,{direction});res.reason=reason;res.why=why;res.steps.push(why);return res;};
  const observe=(dev)=>{
   if(!marker||direction!=="forward")return null;
   if(t.version===6)return dev===origin?api.assurance.endpoint(t,dev,event):null;
   for(const l of t.links.filter(l=>l.kind==="mirror"&&!l.capture&&l.a===dev.id&&l.up===true)){
    const sensor=by.get(l.b);
    if(sensor?.online!==true)continue;
    const host=roles[sensor.role]==="hostcontrol",prevention=host&&sensor.mode==="prevent"&&isEndpoint(dev);
    event(sensor.id,prevention?(dev.zone==="OT"?"review":"contained"):"alert","Synthetic observation at "+dev.id);
    if(prevention&&dev.zone!=="OT")return sensor.label+": synthetic endpoint containment.";
   }return null;
  };
  function apply(dev,incoming,outgoing){
   const kind=roles[dev.role];
   if(kind==="policy"){
    const key=dev.id+"|"+incoming.id+"|"+outgoing.id;
    if(direction==="ack"||direction==="request"){
     if(!states.has(key))return {reason:"policy",why:dev.label+": no SYN state for ACK."};
     event(dev.id,"allow",payload?"Application message matches forward-session state":"ACK matches forward-session state");res.boundaries++;
    }else if(isReply){
     const reverse=dev.id+"|"+outgoing.id+"|"+incoming.id;
     if(!states.has(reverse)){event(dev.id,"deny","No matching forward-session state for this interface pair.");return {reason:"policy",why:dev.label+": reply lacks matching state on reversed interfaces."};}
     confirmed.add(reverse);
     event(dev.id,"allow","Synthetic matching return-session state");res.boundaries++;
    }else{
     const rule=dev.rules.find(r=>(!r.source||r.source===origin.id)&&(!r.destination||r.destination===target.id)&&(r.from==="any"||r.from===from)&&(r.to==="any"||r.to===to)&&(r.service==="any"||r.service===c.service));
     const allowed=rule?.action==="allow";
     event(dev.id,allowed?"allow":"deny",rule?"First matching ordered zone policy · rule "+(dev.rules.indexOf(rule)+1):"Default deny",(t.version>=6||t.requirements?.length)&&rule?{matchedRule:{...rule}}:{});
     if(!allowed)return {reason:"policy",why:dev.label+": default or explicit deny."};
     states.add(key);res.boundaries++;
    }
   }
   if(kind==="diode"&&incoming&&incoming.b!==dev.id||kind==="diode"&&outgoing&&outgoing.a!==dev.id)
    return {reason:"control",why:dev.label+": one-way direction disallowed."};
   if(kind==="access"&&c.authorized!==true)return {reason:"control",why:dev.label+": synthetic session authorization absent."};
   if(["web","proxy"].includes(kind)&&c.service!=="HTTPS")return {reason:"control",why:dev.label+": modeled web appliance supports HTTPS flows only."};
   if(marker&&direction==="forward"&&["inline","web","dlp","policy"].includes(kind)){
    event(dev.id,dev.mode==="prevent"?"blocked":"observed","Synthetic safety marker",t.version===6?{link:incoming.id,egress:outgoing.id}:{});
    if(dev.mode==="prevent")return {reason:"control",why:dev.label+": synthetic marker blocked."};
   }
   return null;
  }
  res.path.push(origin.id);res.steps.push(origin.label+" · "+startIface.ip+"/"+startIface.prefix);
  const startBlock=observe(origin);if(startBlock)return finish("control",startBlock);
  // Every L3 hop reevaluates its own route. Bound loops explicitly instead
  // of allowing an alternative graph path to mask wrong forwarding.
  for(let hop=0;hop<64;hop++){
   let route;
   if(current===origin){
    const destination=packet.destinationIP??destIface.ip;
    const direct=onLink(ipNumber(iface.ip),ipNumber(destination),iface.prefix),gateway=iface.gateway;
    if(!direct&&!gateway)return finish("route",origin.label+": destination is off-link and no default gateway is configured.");
    route={network:direct?ipText(net(ipNumber(iface.ip),iface.prefix)):"0.0.0.0",prefix:direct?iface.prefix:0,nextHop:direct?destination:gateway,link:iface.link,type:direct?"connected":"gateway"};
   }else{
    if(visits.has(current.id))return finish("loop",current.label+": forwarding loop detected.");
    visits.add(current.id);
    if(lan&&--ttl===0)return finish("ttl",current.label+": IPv4 TTL expired before forwarding.");

    if(leg){
     const fault=leg.enter(current,inbound,event);
     if(fault)return finish(fault.reason,fault.why);
     packet=leg.packet;
    }
    const selected=selectRoute(t,current,packet.destinationIP??destIface.ip,lan?.control);
    if(leg&&!selected.error)leg.track(current,selected,event);
    if(selected.error)return finish("route",selected.error);
    ({route,iface}=selected);
    const out=dataCable(t,iface.link);
    if(!out)return finish("route",current.label+": selected route has no data cable.");
    routeDecisions.push({direction,device:current.id,ingress:inbound.id,egress:out.id,prefix:route.network+"/"+route.prefix,type:route.type,nextHop:route.nextHop,...(route.metric?{metric:route.metric,origin:route.origin}:{})});
    res.steps.push(current.label+" selects "+route.network+"/"+route.prefix+" ("+route.type+") via "+route.nextHop+" on "+out.id);
    const denied=apply(current,inbound,out);if(denied)return finish(denied.reason,denied.why);
    if(leg){
     const fault=leg.leave(current,out,route,iface,event);
     if(fault)return finish(fault.reason,fault.why);
     packet=leg.packet;
    }
   }
   if(current===origin){routeDecisions.push({direction,device:current.id,ingress:null,egress:iface.link,prefix:route.network+"/"+route.prefix,type:route.type,nextHop:route.nextHop});res.steps.push(origin.label+" selects "+route.type+" neighbor "+route.nextHop);}
   if(!distinctOnLinkNeighbor(iface,route.nextHop))
    return finish("route",current.label+": next hop "+route.nextHop+" is not a usable, distinct on-link neighbor of "+iface.ip+"/"+iface.prefix+".");
   lan?.log("route",current.id,route.type+" via "+route.nextHop+(route.metric?" · cost "+route.metric:""),{direction,link:iface.link,ttl,...packet});
   const found=lan?lan.resolve(current,iface,route.nextHop,direction,{...packet,ttl},apply):neighbor(t,by,current,iface,route.nextHop);
   if(found.reason)return finish(found.reason,found.why);
   const {match}=found;
   for(let i=0;i<match.nodes.length;i++){
    const node=by.get(match.nodes[i]),inCable=dataCable(t,match.links[i]),outCable=i+1<match.links.length?dataCable(t,match.links[i+1]):null;
    res.path.push(node.id);res.traversedLinks.push(inCable.id);
    const vlan=lan?match.vlans[i]:inCable.vlan;
    res.steps.push(node.label+(vlan?" · VLAN "+vlan:" · untagged")+(node===match.d?" · "+match.iface.ip:""));
    if(!lan&&isTransparent(node)){
     const denied=apply(node,inCable,outCable);if(denied)return finish(denied.reason,denied.why);
    }
    const blocked=observe(node);if(blocked)return finish("control",blocked);
   }
   inbound=match.ingress;current=match.d;
   if(current===target&&match.iface.link===destIface.link){
    if(leg){
     const fault=leg.arrive(destIface,event);
     if(fault)return finish(fault.reason,fault.why);
    }
    if(lan&&isReply&&confirmed.size!==states.size)
     return finish("design","Reply missed a forward firewall. Symmetric inspection was not verified.");
    if(from!==to&&!res.boundaries)return finish("design","Cross-zone "+direction+" lacks a modeled policy boundary; design evidence only.");
    return finish("delivered",isReply?"Synthetic reply reached its original IPv4 interface.":"Synthetic forward flow reached the selected IPv4 interface.");
   }
   if(!isRouter(current))return finish("neighbor",current.label+" owns the chosen neighbor IP but cannot forward to the selected destination.");
  }
  return finish("loop","Modeled IPv4 hop limit reached.");
 }
 const f=walk(src,dst,s,d,"forward");
 let reply=null,ack=null,why=f.why,reason=f.reason,symmetric=null;
 if(f.reason==="delivered"&&c.reply!==false){
  reply=walk(dst,src,d,s,"reply");
  if(reply.reason!=="delivered"){reason="return";why="Forward delivered; reply failed ("+reply.reason+"): "+reply.why;}
  else{
   symmetric=JSON.stringify(f.traversedLinks)===JSON.stringify([...reply.traversedLinks].reverse());
   why="Synthetic IPv4 request and reply delivered ("+(symmetric?"symmetric":"asymmetric")+" paths); no real packets or transport handshake.";
  }
 }else if(f.reason==="delivered")why="Synthetic one-way IPv4 delivery; reply not requested or verified.";
 if(lan&&reason==="delivered"){
  if(refused&&reply){
   why=dst.label+" refused TCP port "+tcp+". RST-ACK reached the initiator.";
   reason="refused";
   lan.log("refused",dst.id,why,{direction:"reply"});
  }else if(tcp&&reply){
   ack=walk(src,dst,s,d,"ack");
   if(ack.reason!=="delivered"){reason=ack.reason;why="TCP final ACK failed. "+ack.why;}
   else why="Synthetic TCP handshake completed · SYN → SYN-ACK → ACK. No application data.";
  }else if(tcp)why="Only SYN delivered. No TCP connection verified.";
  else if(c.service==="ICMP")why=reply?"ICMP echo request and matching echo reply delivered.":"Echo request delivered. No echo reply verified.";
  else why=reply?"Synthetic service request and reply delivered. Service label only.":"Synthetic one-way delivery. Service label only.";
 }
 const messages=[];
 if(application&&reason==="delivered"){
  if(application.udp)why=reply?"UDP request and reply delivered.":"One-way UDP datagram delivered.";
  else if(tcp&&ack?.reason==="delivered"){
   for(const message of application.messages){
    const back=message.reply===true,direction=back?"response":"request";
    const leg=back?walk(dst,src,d,s,direction,message.text):walk(src,dst,s,d,direction,message.text);
    messages.push({...message,reason:leg.reason,links:leg.traversedLinks});
    if(leg.reason!=="delivered"){reason=back?"return":leg.reason;why=message.text+" failed. "+leg.why;break;}
    lan.log("application",back?src.id:dst.id,message.text,{direction});
   }
   if(reason==="delivered")why="TCP established · "+messages.length+" synthetic application messages delivered.";
  }
 }
 return {reason,why,...(application?{messages}:{}),...(lan?{ackPath:ack?.path||[],ackLinks:ack?.traversedLinks||[],ackReason:ack?.reason||null}:{}),path:f.path,traversedLinks:f.traversedLinks,steps:f.steps,events,routeDecisions,returnPath:reply?.path||[],returnLinks:reply?.traversedLinks||[],returnSteps:reply?.steps||[],returnReason:reply?.reason||null,symmetric};
}
function routedPreset(track="OT"){
 const t=preset(track);t.version=2;for(const d of t.devices){d.interfaces=[];d.routes=[];}
 function address(id,link,ip,gateway=""){setInterface(t,id,link,{ip,prefix:24,gateway});}
 address("client","l1","10.10.10.20","10.10.10.1");address("edge","l2","10.10.10.1");
 address("edge","l3","10.10.20.1");address("service","l4","10.10.20.20","10.10.20.1");
 if(track==="OT")address("plc","local","10.10.10.30","10.10.10.1");
 addDevice(t,{id:"core",label:"Management router",role:"router",zone:"Management",vlan:20,x:640,y:360});
 addDevice(t,{id:"remote",label:"Remote management",role:"server",zone:"Management",vlan:30,x:830,y:360});
 addLink(t,{id:"l5",a:"sw2",b:"core",vlan:20});addLink(t,{id:"l6",a:"core",b:"remote",vlan:30});
 address("core","l5","10.10.20.254");address("core","l6","10.10.30.1");address("remote","l6","10.10.30.20","10.10.30.1");
 addRoute(t,"edge",{network:"10.10.30.0",prefix:24,nextHop:"10.10.20.254",link:"l3"});
 addRoute(t,"core",{network:"0.0.0.0",prefix:0,nextHop:"10.10.20.1",link:"l5"});
 t.devices.find(d=>d.id==="edge").rules.push(validateRule({from:track==="OT"?"OT":"IT",to:"Management",service:"HTTPS",action:"allow"}));
 const cases=t.cases;t.cases=[];for(const c of cases)addCase(t,c);
 addCase(t,{from:"client",to:"remote",service:"HTTPS",want:"delivered"});
 return t;
}

function setPort(t,id,link,input){
 const l=dataCable(t,link);
 if(t.version<3||!attached(l,id))invalid("Choose an Ethernet data port.");
 const side=l.a===id?"a":"b";
 const previous=l.ports;
 eth.configure(t,l,{...l.ports,[side]:input},isAddressable);
 if(t.version>=4)try{convergence.vlans(t.links);}catch(e){l.ports=previous;throw e;}
}
function toEthernet(raw){
 if(raw.version!==2)invalid("Choose a routed IPv4 project to upgrade.");
 const t=parse(raw);
 t.version=3;
 for(const d of t.devices)if(isEndpoint(d))d.closedServices=[];
 // Build ports on a copy. Do not mutate the original IPv4 project.
 const links=t.links;
 t.links=[];
 for(const link of links)addLink(t,link);
 const cases=t.cases;
 t.cases=[];
 for(const c of cases)addCase(t,c);
 return t;
}
function ttlValue(value=64){
 if(!Number.isInteger(value)||value<1||value>255)invalid("Use an integer IPv4 TTL of 1–255.");
 return value;
}
const tcpPorts=Object.freeze({"HTTP":80,"HTTPS":443,"SSH":22,"RDP":3389,"Modbus TCP":502,"OPC UA":4840,"MQTT":1883});
const actions=["allow","deny","blocked","contained","observed","alert","review","prune","drop","arp-failed","arp-reply","conflict","unicast","flood","refused","ttl","delivered","copied","snat","dnat","encapsulate","decapsulate","discard","failover"];
function closedList(list){
 if(!Array.isArray(list)||new Set(list).size!==list.length||list.some(s=>typeof s!=="string"||!Object.hasOwn(tcpPorts,s)))invalid("Choose distinct modeled TCP services.");
 return [...list];
}
function setClosedServices(t,id,list){
 const d=t.devices.find(x=>x.id===id);
 if(t.version<3||!d||!isEndpoint(d))invalid("Choose an Ethernet endpoint.");
 d.closedServices=closedList(list);
}
function ethernetPreset(repair=false){
 const t=blank("ethernet");
 function dev(id,role,zone,x,y,label){return addDevice(t,{id,role,zone,x,y,label});}
 dev("hmi","hmi","OT",100,90,"Operator HMI");
 dev("west","switch","OT",315,180,"West switch");
 dev("east","switch","OT",635,180,"East switch");
 dev("plc","plc","OT",850,90,"Line PLC");
 dev("visitor","workstation","IT",100,285,"Visitor laptop");
 dev("desk","server","IT",850,285,"IT server");
 const fw=dev("edge","ngfw","Management",315,430,"OT firewall");
 dev("history","historian","DMZ",635,430,"Historian");
 dev("sensor","ndr","Management",315,550,"OT monitor");
 dev("collector","siem","Management",635,550,"Event console");
 const link=(id,a,b,vlan=10,kind="data")=>addLink(t,{id,a,b,vlan,kind,medium:kind==="data"?"Copper":"Virtual"});
 link("w1","hmi","west");link("w2","visitor","west",20);
 link("uplink","west","east");link("e1","east","plc");link("e2","east","desk",20);
 link("inside","west","edge");link("outside","edge","history",30);
 link("span","west","sensor",10,"mirror");link("log","sensor","collector",10,"telemetry");
 const trunk={mode:"trunk",native:null,allowed:[10,20]};
 setPort(t,"west","uplink",trunk);
 setPort(t,"east","uplink",repair?{...trunk,allowed:[20]}:trunk);
 setPort(t,"west","w1",{mode:"access",vlan:10,secureMac:eth.mac("hmi","w1")});
 const ip=(id,link,ip,gateway="")=>setInterface(t,id,link,{ip,prefix:24,gateway});
 ip("hmi","w1","10.10.10.10","10.10.10.1");ip("plc","e1","10.10.10.11","10.10.10.1");
 // Overlapping lab subnets intentionally expose accidental bridging.
 ip("visitor","w2","10.10.10.21");ip("desk","e2","10.10.10.22");
 ip("edge","inside","10.10.10.1");ip("edge","outside","10.10.30.1");
 ip("history","outside","10.10.30.10","10.10.30.1");
 fw.rules.push(validateRule({from:"OT",to:"DMZ",service:"HTTPS",action:"allow"}));
 fw.mode="prevent";
 const check=(from,to,service,want,extra={})=>addCase(t,{from,to,service,want,...extra});
 check("hmi","plc","ICMP","delivered");
 check("visitor","desk","ICMP","delivered");
 check("visitor","plc","ICMP","neighbor",{expectEvent:{action:"prune",device:"east",link:"e1"}});
 check("hmi","history","HTTPS","delivered");
 check("plc","history","SSH","policy",{expectEvent:{action:"deny",device:"edge"}});
 check("hmi","history","HTTPS","control",{marker:true,expectEvent:{action:"blocked",device:"edge"}});
 check("hmi","history","HTTPS","ttl",{ttl:1,expectEvent:{action:"ttl",device:"edge"}});
 setClosedServices(t,"desk",["SSH"]);
 check("visitor","desk","SSH","refused",{expectEvent:{action:"refused",device:"desk"}});
 return t;
}

function toResilience(raw){
 if(raw.version!==3)invalid("Upgrade an Ethernet project.");
 const t=parse(raw);
 t.version=4;
 for(const d of t.devices)if(d.role==="switch")d.priority=32768;
 for(const l of t.links)if(l.kind==="data"){l.cost=10;l.routing="off";}
 convergence.vlans(t.links);
 return t;
}
function setPriority(t,id,value){
 const d=t.devices.find(x=>x.id===id);
 if(t.version<4||d?.role!=="switch")invalid("Select a resilience switch.");
 d.priority=convergence.priority(value);
}
function setConvergence(t,id,cost,routing){
 const link=dataCable(t,id),config=convergence.settings(t,link,cost,routing,isRouter);
 Object.assign(link,config);
}
function controlPlane(t,previous=null,phase="stable"){
 const network=i=>ipText(net(ipNumber(i.ip),i.prefix));
 return convergence.calculate(t,{eth,network,isRouter},previous,phase);
}
function resiliencePreset(){
 const t=blank("resilience");
 const dev=(id,role,zone,x,y,label,priority)=>addDevice(t,{id,role,zone,x,y,label,priority});
 dev("hmi","hmi","OT",95,75,"Operator HMI");
 dev("west","switch","OT",295,75,"West switch",0);
 dev("east","switch","OT",575,75,"East switch",4096);
 dev("spare","switch","OT",430,202,"Standby switch",8192);
 dev("plc","plc","OT",840,75,"Line PLC");
 const edge=dev("edge","ngfw","Management",750,251,"OT firewall");
 dev("north","router","Management",530,345,"North router");
 dev("south","router","Management",790,500,"South router");
 dev("core","router","DMZ",370,500,"DMZ router");
 dev("history","historian","DMZ",105,500,"Historian");
 dev("sensor","ndr","Management",115,217,"OT monitor");
 dev("siem","siem","Management",115,345,"Event console");
 const link=(id,a,b,routing="off",cost=10,vlan=10)=>addLink(t,{id,a,b,routing,cost,vlan});
 const address=(id,link,ip,prefix=24,gateway="")=>setInterface(t,id,link,{ip,prefix,gateway});
 link("operator","hmi","west");link("line","east","plc");
 link("primary","west","east");link("reserveA","west","spare");link("reserveB","spare","east");
 link("inside","east","edge","advertise");
 link("outside","core","history","advertise",10,30);
 address("hmi","operator","10.10.10.10",24,"10.10.10.1");
 address("plc","line","10.10.10.11",24,"10.10.10.1");
 address("edge","inside","10.10.10.1");
 address("core","outside","10.10.30.1");
 address("history","outside","10.10.30.10",24,"10.10.30.1");
 function transit(id,a,b,n,cost){
  link(id,a,b,"transit",cost);
  address(a,id,"192.0.2."+(n+1),30);address(b,id,"192.0.2."+(n+2),30);
 }
 transit("northA","edge","north",0,10);
 transit("northB","north","core",4,10);
 transit("southA","edge","south",8,25);
 transit("southB","south","core",12,10);
 addLink(t,{id:"span",a:"west",b:"sensor",kind:"mirror",medium:"Virtual"});
 addLink(t,{id:"log",a:"sensor",b:"siem",kind:"telemetry",medium:"Virtual"});
 edge.mode="prevent";
 edge.rules.push(validateRule({from:"OT",to:"DMZ",service:"HTTPS",action:"allow"}));
 const check=(to,service,want,extra={})=>addCase(t,{from:"hmi",to,service,want,...extra});
 check("history","HTTPS","delivered",{expectEvent:{action:"allow",device:"edge"}});
 check("plc","ICMP","delivered");
 check("history","SSH","policy",{expectEvent:{action:"deny",device:"edge"}});
 check("history","HTTPS","control",{marker:true,expectEvent:{action:"blocked",device:"edge"}});
 check("history","HTTPS","ttl",{ttl:2});
 return t;
}

// Each stage is a cold, reproducible snapshot. Never mutate the student's
// project or mark the release resilient on the strength of a disconnected test.
function drill(project,id,index=0){
 if(project.version<4)invalid("Choose a resilience project.");
 const t=parse(project),link=dataCable(t,id),probe=t.cases[index];
 if(!link?.up||[link.a,link.b].some(x=>!t.devices.find(d=>d.id===x).online))
  invalid("Choose a connected data cable with both devices powered.");
 if(!Number.isInteger(index)||!probe||probe.want!=="delivered"||!probe.reply)
  invalid("Save or select a two-way delivery test.");
 const stages=[];
 const guards=t.cases.map((c,i)=>c.expectEvent&&(
  (c.want==="policy"&&c.expectEvent.action==="deny")||
  (c.want==="control"&&c.expectEvent.action==="blocked"))?i:-1).filter(i=>i>=0);
 function record(name,prior=null,phase="stable"){
  const control=controlPlane(t,prior,phase);
  const {ports,adjacencies,advertisements,learned}=control;
  const selectedSession=eth.session();
  let trace;
  const checks=t.cases.map((c,i)=>{
   const r=assess(t,c,control,i===index?selectedSession:undefined);
   if(i===index)trace=r;
   const match=c.expectEvent&&r.packets.find(e=>e.device===c.expectEvent.device&&e.action===c.expectEvent.action&&
     (!c.expectEvent.link||e.link===c.expectEvent.link));
   return {index:i,from:c.from,to:c.to,service:c.service,want:c.want,actual:r.reason,pass:r.pass,why:r.why,
     forward:r.traversedLinks,reply:r.returnLinks,ack:r.ackLinks,matched:match||null,
     reached:r.path.includes(c.to),omitted:r.omitted};
  });
  const bypass=guards.filter(i=>checks[i].reached);
  stages.push({name,phase,up:link.up,ports,adjacencies,advertisements,learned,checks,trace,tables:eth.tables(selectedSession),bypass,
    passed:checks.filter(r=>r.pass).length,protected:guards.filter(i=>checks[i].pass).length});
  return control;
 }
 const before=record("Baseline");
 link.up=false;
 record("Failure detected",before,"detect");record("Learning and SPF",before,"learn");
 const outage=record("Backup active");
 link.up=true;
 record("Link restored",outage,"detect");record("Resynchronizing",outage,"learn");record("Recovered");
 const [initial,,,backup,,,final]=stages;
 const stable=[initial,backup,final];
 const path=r=>[r.traversedLinks,r.returnLinks,r.ackLinks];
 const faults=[];
 if(!path(initial.trace).flat().includes(id))faults.push("The baseline probe did not use this cable.");
 if(stable.some(x=>x.passed!==x.checks.length))faults.push("One or more steady-state acceptance tests failed.");
 if(!backup.trace.pass||path(backup.trace).flat().includes(id))faults.push("No verified two-way backup path.");
 if(JSON.stringify(path(initial.trace))!==JSON.stringify(path(final.trace)))faults.push("The original path did not recover.");
 if(stages.some(x=>x.bypass.length))faults.push("Traffic expected to be denied reached the protected destination.");
 if(stages.some(x=>x.checks.some(c=>c.omitted)))faults.push("Packet evidence was truncated.");
 return {link:id,index,stages,guards,pass:faults.length===0,faults};
}
// Conservative pairwise containment. A zone selector is independent of an ID.
function policyReview(t,id){
 const rules=t.devices.find(d=>d.id===id&&roles[d.role]==="policy")?.rules||[];
 return rules.map((rule,i)=>{
  const issues=[];
  for(const [key,zone] of [["source","from"],["destination","to"]]){
   if(!rule[key])continue;
   const d=t.devices.find(n=>n.id===rule[key]&&isEndpoint(n));
   if(!d||rule[zone]!=="any"&&d.zone!==rule[zone])issues.push("Check "+key+" device and zone.");
  }
  if(rule.source&&rule.source===rule.destination)issues.push("Identical endpoints cannot form a flow.");
  const prior=rules.findIndex((r,j)=>j<i&&["from","to","service"].every(k=>r[k]==="any"||r[k]===rule[k])&&
   ["source","destination"].every(k=>!r[k]||r[k]===rule[k]));
  if(prior>=0)issues.push("Shadowed by rule "+(prior+1)+" ("+rules[prior].action+").");
  return issues;
 });
}
const api={setCapture,policyReview,resiliencePreset,drill,toResilience,setPriority,setConvergence,controlPlane,eth,setClosedServices,actions,setPort,toEthernet,ethernetPreset,tcpPorts,roles,services,zones,blank,copy,addDevice,addLink,addCase,validateRule,parse,run,acceptance,preset,routedPreset,setInterface,removeInterface,addRoute,removeLink,removeDevice,setLinkVlan};
const designModule=typeof module==="object"&&module.exports?require("./design.js"):root.ZGDesign;
if(designModule)api.design=designModule(api);
if(edgeModule)api.edge=edgeModule({m:api,ipNumber,unicast,net});
if(assuranceModule)api.assurance=assuranceModule(api);
if(serviceModule)api.lab=serviceModule({m:api,ipNumber,ipText,net,unicast,usable,idOK});
if(typeof module==="object"&&module.exports)module.exports=api;else root.ZGSim=api;
})(globalThis);
