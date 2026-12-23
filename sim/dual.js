/* Fixed, fictional analyst — firewall — router — DMZ service circuit. */
(function(root){
"use strict";
const node=typeof module==="object"&&module.exports;
const m=node?require("./engine.js"):root.ZGSim;
function requireValue(ok,message){if(!ok)throw Error(message);}
function parse(s){
 const bad="Enter a hexadecimal IPv6 address with at most one ::.";
 requireValue(typeof s==="string"&&s.length<=39&&/^[0-9a-f:]+$/i.test(s),bad);
 const parts=s.split("::"),groups=x=>x?x.split(":"):[];
 const left=groups(parts[0]),right=groups(parts[1]),gap=8-left.length-right.length;
 requireValue(parts.length===1?gap===0:parts.length===2&&gap>0,bad);
 const words=[...left,...Array(gap).fill("0"),...right];
 requireValue(words.every(w=>/^[0-9a-f]{1,4}$/i.test(w)),bad);
 return BigInt("0x"+words.map(w=>w.padStart(4,"0")).join(""));
}
function format(n){
 requireValue(typeof n==="bigint"&&n>=0n&&n<1n<<128n,"Invalid address value.");
 const words=n.toString(16).padStart(32,"0").match(/..../g).map(w=>parseInt(w,16).toString(16));
 let start=-1,len=1;
 for(let i=0;i<8;i++){
  let k=i;while(words[k]==="0")k++;
  if(k-i>len){start=i;len=k-i;}
 }
 return start<0?words.join(":"):words.slice(0,start).join(":")+"::"+words.slice(start+len).join(":");
}
function prefix(s){
 const bad="Enter an aligned IPv6 network and prefix length 0–128.";
 requireValue(typeof s==="string"&&s.length<=43,bad);
 const [a,b,...extra]=s.split("/");
 requireValue(!extra.length&&typeof b==="string"&&/^(0|[1-9]\d{0,2})$/.test(b)&&Number(b)<=128,bad);
 const base=parse(a),shift=128n-BigInt(b);
 requireValue((base>>shift)<<shift===base,bad);
 return {base,length:Number(b),text:format(base)+"/"+b,contains:n=>n>>shift===base>>shift};
}
const defaults={ra:"valid",lan:"2001:db8:10::/64",server:"2001:db8:30::80",
 forward:"2001:db8:30::/64",reverse:"2001:db8:10::/64",nd:"ready",limit:64,
 ipv4:"scoped",ipv6:"scoped",v4return:"present",transit:"up"};
const policy=["scoped","open","deny"];
const options={ra:["valid","silent","badHop","noAuto","zeroLifetime","duplicate"],
 nd:["ready","gateway","transit","server","return"],ipv4:policy,ipv6:policy,
 v4return:["present","missing"],transit:["up","down"]};
const preset=()=>({...defaults,reverse:"2001:db8:11::/64",ipv6:"open"});
const docs=prefix("2001:db8::/32"),dmz=prefix("2001:db8:30::/64"),wan=parse("2001:db8:20::");
function validate(raw){
 requireValue(raw&&Object.keys(raw).length===Object.keys(defaults).length&&Object.keys(defaults).every(k=>Object.hasOwn(raw,k)),"Invalid dual-stack settings.");
 const c={...raw};
 for(const [key,values] of Object.entries(options))requireValue(values.includes(c[key]),"Invalid "+key+" setting.");
 requireValue(Number.isInteger(c.limit)&&c.limit>=1&&c.limit<=255,"Hop limit must be 1–255.");
 for(const k of ["lan","forward","reverse"]){
  const p=prefix(c[k]);
  requireValue(p.length>=32&&docs.contains(p.base),"Use documentation networks inside 2001:db8::/32.");
  if(k==="lan")requireValue(p.length===64&&p.base!==wan&&!dmz.contains(p.base),"Advertise a distinct /64 outside transit and DMZ.");
  c[k]=p.text;
 }
 const server=parse(c.server);
 requireValue(dmz.contains(server)&&server>dmz.base+1n,"Use a DMZ host in 2001:db8:30::/64 above ::1.");
 c.server=format(server);
 return c;
}
function ipv4(c,service){
 const t=m.blank("resilience");
 for(const [id,role,zone] of [["analyst","workstation","IT"],["gate","ngfw","Management"],["core","router","Management"],["portal","server","DMZ"]])
  m.addDevice(t,{id,role,zone});
 function link(id,a,b,left,right,gwA="",gwB=""){
  m.addLink(t,{id,a,b,vlan:10,up:id!=="transit"||c.transit==="up"});
  m.setInterface(t,a,id,{ip:left,prefix:24,gateway:gwA});
  m.setInterface(t,b,id,{ip:right,prefix:24,gateway:gwB});
 }
 link("desk","analyst","gate","192.0.2.16","192.0.2.1","192.0.2.1");
 link("transit","gate","core","198.51.100.1","198.51.100.2");
 link("dmz","core","portal","203.0.113.1","203.0.113.80","","203.0.113.1");
 m.addRoute(t,"gate",{network:"203.0.113.0",prefix:24,nextHop:"198.51.100.2",link:"transit"});
 if(c.v4return==="present")m.addRoute(t,"core",{network:"192.0.2.0",prefix:24,nextHop:"198.51.100.1",link:"transit"});
 if(c.ipv4!=="deny")t.devices.find(d=>d.id==="gate").rules.push({from:"IT",to:"DMZ",service:c.ipv4==="open"?"any":"HTTPS",action:"allow"});
 const r=m.run(t,{from:"analyst",to:"portal",service,reply:true});
 const verdict=r.events.find(e=>e.device==="gate"&&e.direction==="forward"&&["allow","deny"].includes(e.action));
 const pass=!r.omitted&&(service==="SSH"?r.reason==="policy"&&verdict?.action==="deny":
  r.reason==="delivered"&&r.returnReason==="delivered"&&r.ackReason==="delivered"&&verdict?.action==="allow");
 return {service,family:4,pass:!!pass,reason:r.reason,detail:r.why,
  events:r.packets.map(p=>[p.direction||"local",p.device,p.action,p.detail].join(" · "))};
}
function provision(c){
 const events=["Analyst → ff02::2 · Router Solicitation from fe80::10"];
 const stop=detail=>({events,pass:false,detail,reason:"configuration"});
 if(c.ra==="silent")return stop("No Router Advertisement received.");
 const hop=c.ra==="badHop"?254:255,lifetime=c.ra==="zeroLifetime"?0:1800;
 events.push("Gate fe80::1 · RA hop limit "+hop+" · router lifetime "+lifetime+" s · "+c.lan+" · L=1 A="+Number(c.ra!=="noAuto"));
 if(hop!==255)return stop("Discarded RA with invalid hop limit.");
 if(c.ra==="noAuto")return stop("Autonomous flag clear. No SLAAC address.");
 const host=format(prefix(c.lan).base+16n);
 events.push("DAD · NS from :: to ff02::1:ff00:10 for tentative "+host);
 if(c.ra==="duplicate"){events.push("Conflicting Neighbor Advertisement for "+host);return stop("Duplicate address. Candidate rejected.");}
 events.push("DAD complete · assigned "+host);
 if(!lifetime)return {...stop("Address assigned but no default router."),host};
 return {events,host,pass:true,detail:host+" via fe80::1",reason:"configured"};
}
function ipv6(c,setup,service){
 const events=[...setup.events],port=service==="HTTPS"?443:22;
 const end=(reason,detail,pass=false)=>({service,family:6,events,reason,detail,pass});
 if(!setup.pass)return end("configuration",setup.detail);
 const cache=new Set();
 function resolve(key,iface,ip){
  const scope=iface+" → "+ip;
  if(cache.has(scope)){events.push(scope+" · neighbor cache hit");return true;}
  events.push(scope+" · Neighbor Solicitation");
  if(c.nd===key){events.push(scope+" · INCOMPLETE · no advertisement");return false;}
  events.push(scope+" · Neighbor Advertisement · REACHABLE");cache.add(scope);return true;
 }
 let state=false;
 for(const leg of ["SYN","SYN-ACK","ACK"]){
  const back=leg==="SYN-ACK",src=back?c.server:setup.host,dst=back?setup.host:c.server;
  let hops=c.limit;
  events.push(leg+" · "+src+" → "+dst+" · TCP "+(back?port+" → 49152":"49152 → "+port));
  if(!resolve(back?"portalGW":"gateway",back?"Portal/DMZ":"Analyst/LAN","fe80::1"))
   return end("neighbor","Cannot resolve the default router on the LAN.");
  const first=back?"Core":"Gate",last=back?"Gate":"Core";
  if(--hops===0)return end("hop",leg+" expired at "+first+".");
  const route=prefix(back?c.reverse:c.forward);
  if(!route.contains(parse(dst)))return end(back?"return":"route",first+" · "+route.text+" misses "+dst+" on "+leg+".");
  events.push(first+" · static "+route.text+" · hop limit "+hops);
  if(leg==="SYN"){
   state=c.ipv6==="open"||c.ipv6==="scoped"&&port===443;
   events.push("Gate · IPv6 "+c.ipv6+" · "+(state?"allow":"deny")+" TCP "+port);
   if(!state)return end("policy","Gate denied IPv6 TCP "+port+" before transit.",service==="SSH");
  }else if(!back&&state)events.push("Gate · existing IPv6 forward state");
  if(c.transit==="down")return end("link","Gate–Core transit is down.");
  if(!resolve(back?"return":"transit",first+"/transit",back?"fe80::1":"fe80::2"))
   return end(back?"return":"neighbor",leg+" · unresolved transit next hop at "+first+".");
  if(--hops===0)return end("hop",leg+" expired at "+last+".");
  events.push(last+" · connected "+(back?c.lan:dmz.text)+" · hop limit "+hops);
  if(back&&state)events.push("Gate · matched reverse IPv6 state for this TCP exchange");
  if(!resolve(back?"analyst":"server",last+(back?"/LAN":"/DMZ"),dst))return end("neighbor",leg+" · destination neighbor unresolved.");
  events.push(leg+" delivered to "+dst);
 }
 return end("delivered","IPv6 TCP "+port+" handshake completed.",service==="HTTPS");
}
function run(raw){
 const config=validate(raw),setup=provision(config),checks=[{...setup,service:"SLAAC",family:6}];
 for(const family of [4,6])for(const service of ["HTTPS","SSH"])
  checks.push(family===4?ipv4(config,service):ipv6(config,setup,service));
 return {config,checks,pass:checks.every(x=>x.pass)};
}
const api={parse,format,prefix,preset,options,run};
if(node)module.exports=api;else root.ZGDual=api;
})(globalThis);
