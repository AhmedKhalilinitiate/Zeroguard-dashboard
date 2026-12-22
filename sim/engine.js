/* ZeroGuard Network Lab — deterministic, local-only educational simulation. */
(function(root){
"use strict";
const roles={
 workstation:"endpoint",server:"endpoint",hmi:"endpoint",plc:"endpoint",rtu:"endpoint",historian:"endpoint",iot:"endpoint",cloud:"endpoint",ai:"endpoint",dns:"endpoint",dhcp:"endpoint",directory:"endpoint",ntp:"endpoint",backup:"endpoint",
 switch:"l2",wireless:"l2",router:"l3",firewall:"policy",ngfw:"policy",ips:"inline",waf:"web",proxy:"proxy",vpn:"access",ztna:"access",nac:"access",diode:"diode",dlp:"dlp",gateway:"policy",
 ids:"sensor",ndr:"sensor",tap:"sensor",edr:"hostcontrol",epp:"hostcontrol",xdr:"hostcontrol",siem:"console",soar:"console",nms:"console",cmc:"console",manager:"console",pam:"access",pki:"access"
};
const services=["ICMP","HTTPS","DNS","DHCP","NTP","SSH","RDP","OPC UA","Modbus TCP","DNP3","IEC 61850 MMS","Syslog","MQTT"];
const zones=["IT","DMZ","OT","xIoT","AI","Cloud","Management"];
const copy=x=>JSON.parse(JSON.stringify(x));
const invalid=(m)=>{throw new Error(m);};
const isEndpoint=d=>roles[d.role]==="endpoint"||roles[d.role]==="console";
const isObserver=d=>["sensor","hostcontrol"].includes(roles[d.role]);
const idOK=id=>typeof id==="string"&&/^[a-zA-Z][a-zA-Z0-9_-]{0,39}$/.test(id);
const blank=()=>({version:1,devices:[],links:[],cases:[]});
function addDevice(t,d){
 if(!idOK(d.id)||t.devices.some(x=>x.id===d.id)||!Object.hasOwn(roles,d.role)||!zones.includes(d.zone))invalid("Invalid or duplicate device.");
 if(t.devices.length>=100)invalid("Lab supports up to 100 devices.");
 const a={id:d.id,label:String(d.label||d.id).slice(0,56),role:d.role,zone:d.zone,vlan:Number(d.vlan??10),online:d.online!==false,mode:d.mode||"observe",rules:[],x:Number(d.x??100),y:Number(d.y??100)};
 if(!Number.isInteger(a.vlan)||a.vlan<1||a.vlan>4094||!["observe","prevent"].includes(a.mode)||!Number.isFinite(a.x)||!Number.isFinite(a.y))invalid("Invalid settings.");
 if(d.rules!==undefined){if(!Array.isArray(d.rules)||d.rules.length>50)invalid("Invalid rules.");a.rules=d.rules.map(r=>validateRule(r));}
 t.devices.push(a);return a;
}
function validateRule(r){
 if(!r||!["allow","deny"].includes(r.action)||!["any",...zones].includes(r.from)||!["any",...zones].includes(r.to)||!["any",...services].includes(r.service))invalid("Invalid policy rule.");
 return {from:r.from,to:r.to,service:r.service,action:r.action};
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
 if(kind==="data"&&a.role==="wireless"&&medium!=="Wireless"&&medium!=="Copper")invalid("Access point supports wireless clients or copper uplink in this model.");
 if(t.links.some(x=>x.kind===kind&&((x.a===a.id&&x.b===b.id)||(x.a===b.id&&x.b===a.id))))invalid("Duplicate connection.");
 t.links.push({id:l.id,a:a.id,b:b.id,kind,medium,vlan,up:l.up!==false});
}
function parse(raw){
 if(!raw||raw.version!==1||!Array.isArray(raw.devices)||!Array.isArray(raw.links)||!Array.isArray(raw.cases)||raw.cases.length>100)invalid("Invalid project format.");
 const t=blank();raw.devices.forEach(d=>addDevice(t,d));raw.links.forEach(l=>addLink(t,l));raw.cases.forEach(c=>addCase(t,c));return t;
}
function addCase(t,c){
 if(!c||!t.devices.some(d=>d.id===c.from&&isEndpoint(d))||!t.devices.some(d=>d.id===c.to&&isEndpoint(d))||c.from===c.to||!services.includes(c.service)||!["delivered","policy","offline","path","control","design"].includes(c.want)||t.cases.length>=100)invalid("Invalid test case.");
 t.cases.push({from:c.from,to:c.to,service:c.service,want:c.want,marker:!!c.marker,authorized:!!c.authorized});
}
function trace(t,c){
 const by=new Map(t.devices.map(d=>[d.id,d])),src=by.get(c.from),dst=by.get(c.to),events=[],steps=[],path=[],traversedLinks=[];
 const finish=(reason,why)=>({reason,why,path,traversedLinks,steps:[...steps,why],events});
 if(!src||!dst||src===dst||!isEndpoint(src)||!isEndpoint(dst)||!services.includes(c.service))return finish("invalid","Select two distinct endpoints and a modeled service.");
 if(!src.online||!dst.online)return finish("offline","Source or destination is offline.");
 const queue=[{at:src.id,vlan:src.vlan,path:[src.id],links:[]}],seen=new Set([src.id+":"+src.vlan]);let route;
 // Discover a physical candidate without evaluating policy. Never search for a policy bypass.
 while(queue.length){
  const p=queue.shift(),dev=by.get(p.at),type=roles[dev.role];
  if(p.at===dst.id){if(p.vlan===dst.vlan){route=p;break;}continue;}
  if(isEndpoint(dev)&&dev!==src)continue;
  for(const l of t.links){
   if(l.kind!=="data"||!l.up)continue;
   const next=l.a===p.at?l.b:l.b===p.at?l.a:null,n=by.get(next);
   if(!n||!n.online||p.path.includes(next))continue;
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
  if(kind==="access"&&!c.authorized)return finish("control",d.label+": synthetic authorization absent.");
  if(kind==="web"&&c.service!=="HTTPS")return finish("control",d.label+": non-web service unsupported.");
  if(kind==="proxy"&&c.service!=="HTTPS")return finish("control",d.label+": non-web proxy service unsupported.");
  if(c.marker&&["inline","web","dlp","policy"].includes(kind)){
   events.push({device:d.id,action:d.mode==="prevent"?"blocked":"observed",detail:"Synthetic safety marker"});
   if(d.mode==="prevent")return finish("control",d.label+": synthetic marker blocked.");
  }
  for(const l of t.links.filter(l=>l.a===d.id&&l.kind==="mirror"&&l.up)){
   const sensor=by.get(l.b);if(!sensor.online||!c.marker)continue;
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
 for(const e of result.events)for(const l of t.links.filter(l=>l.kind==="telemetry"&&l.a===e.device&&l.up)){
  const target=t.devices.find(d=>d.id===l.b);
  if(target?.online)delivered.push({...e,collector:target.id});
 }
 return {...result,telemetry:delivered};
}
function run(t,c){return withTelemetry(t,trace(t,c));}
function acceptance(t){return t.cases.map(c=>{const result=run(t,c);return {...c,...result,pass:result.reason===c.want};});}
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
const api={roles,services,zones,blank,copy,addDevice,addLink,addCase,validateRule,parse,run,acceptance,preset};
if(typeof module==="object"&&module.exports)module.exports=api;else root.ZGSim=api;
})(globalThis);
