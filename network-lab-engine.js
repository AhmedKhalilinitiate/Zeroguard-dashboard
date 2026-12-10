(function (root) {
"use strict";
function build(profile="ot"){
const itMode=profile==="it";
const devices = {
  desk:{name:"IT workstation",type:"host",net:"IT",x:100,y:75},
  jump:{name:"DMZ jump host",type:"host",net:"DMZ",x:100,y:200},
  relay:{name:"DMZ historian relay",type:"host",net:"DMZ",x:100,y:325},
  hmi:{name:"Operator HMI",type:"host",net:"OT",x:900,y:145},
  plc:{name:"Training PLC",type:"host",net:"OT",x:900,y:300},
  it:{name:"IT switch",type:"switch",x:330,y:75},
  dmz:{name:"DMZ switch",type:"switch",x:330,y:260},
  fw:{name:"Zone firewall",type:"firewall",x:510,y:175},
  ot:{name:"OT switch",type:"switch",x:710,y:225}
};
const zoneNames=itMode?{IT:"User",DMZ:"DMZ",OT:"Server"}:{IT:"IT",DMZ:"DMZ",OT:"OT"};
if(itMode){
  const names={desk:"User workstation",jump:"DMZ reverse proxy",relay:"DMZ log collector",
    hmi:"Application server",plc:"Management server",it:"User switch",ot:"Server switch"};
  for(const [id,name] of Object.entries(names))devices[id].name=name;
}
const nets={IT:10,DMZ:20,OT:30};
const controlService=itMode?"SSH":"OPC UA";
const services=["ICMP","HTTPS",controlService];
const ports={};
function port(device,name,media="Copper",vlan){ports[device+"."+name]={device,name,media,vlan};}
for(const [d,p] of Object.entries(devices)) if(p.type==="host")port(d,"eth0");
for(const [d,names] of Object.entries({it:["e1","e2"],dmz:["e1","e2","e3"],ot:["e1","e2","sfp1"]}))
  for(const name of names)port(d,name,name.startsWith("sfp")?"Fiber":"Copper",nets[d.toUpperCase()]);
port("fw","it");port("fw","dmz");port("fw","ot","Fiber");
const hostIds=Object.keys(devices).filter(k=>devices[k].type==="host");
const cablePlan=[
  ["desk.eth0","it.e1"],["it.e2","fw.it"],["jump.eth0","dmz.e1"],["relay.eth0","dmz.e2"],
  ["dmz.e3","fw.dmz"],["fw.ot","ot.sfp1"],["hmi.eth0","ot.e1"],["plc.eth0","ot.e2"]
];
const planRules=[
  {from:"desk",to:"jump",service:"HTTPS",action:"allow"},
  {from:"hmi",to:"relay",service:"HTTPS",action:"allow"},
  ...(itMode?[{from:"jump",to:"hmi",service:"HTTPS",action:"allow"}]:[])
];
const cases=[
  {from:"desk",to:"jump",service:"HTTPS",want:"delivered"},
  {from:"hmi",to:"relay",service:"HTTPS",want:"delivered"},
  {from:itMode?"plc":"hmi",to:itMode?"hmi":"plc",service:controlService,want:"delivered"},
  ...(itMode?[{from:"jump",to:"hmi",service:"HTTPS",want:"delivered"},{from:"desk",to:"hmi",service:"HTTPS",want:"policy"}]:[]),
  {from:"desk",to:"plc",service:controlService,want:"policy"},
  {from:"jump",to:"hmi",service:"ICMP",want:"policy"},
  {from:"relay",to:"hmi",service:"HTTPS",want:"policy"}
];
function initial(preset="blank"){
  const config={links:[],vlans:Object.fromEntries(Object.entries(ports).filter(([,p])=>p.vlan).map(([id,p])=>[id,p.vlan])),
    gateways:Object.fromEntries(hostIds.map(id=>[id,devices[id].net])),rules:[]};
  if(preset!=="blank"){
    for(const [a,b] of cablePlan)connect(config,a,b,ports[a].media);
    config.rules=planRules.map(r=>({...r}));
  }
  if(preset==="fault"){if(itMode)config.gateways.hmi="none";else config.vlans["ot.sfp1"]=20;}
  return config;
}
function connect(config,a,b,media){
  if(!Object.hasOwn(ports,a)||!Object.hasOwn(ports,b)||ports[a].device===ports[b].device)return "Choose ports on two different devices.";
  if(config.links.some(link=>[link.a,link.b].includes(a)||[link.a,link.b].includes(b)))return "A selected port is already occupied.";
  if(ports[a].media!==media||ports[b].media!==media)return "Cable type does not match both port types.";
  config.links.push({a,b,media});
  return "";
}
function l2(config,start,end){
  const queue=[[start]],seen=new Set([start]);
  while(queue.length){
    const path=queue.shift(),last=path.at(-1);
    if(last===end)return path;
    const next=[];
    for(const {a,b} of config.links){
      if(a===last)next.push(b);
      if(b===last)next.push(a);
    }
    const dev=ports[last].device;
    if(devices[dev].type==="switch"){
      for(const p of Object.keys(ports))if(ports[p].device===dev&&config.vlans[p]===config.vlans[last])next.push(p);
    }
    for(const p of next)if(!seen.has(p)){seen.add(p);queue.push([...path,p]);}
  }
  return null;
}
function check(config,from,to,service){
  const trace=[],path=[];
  const finish=(reason,text)=>({reason,trace:[...trace,text],path});
  if(!hostIds.includes(from)||!hostIds.includes(to)||from===to||!services.includes(service))
    return finish("invalid","Select two distinct endpoints and a modeled service.");
  const source=devices[from],dest=devices[to],a=from+".eth0",b=to+".eth0";
  trace.push(source.name+" initiates "+service+" to "+dest.name+".");
  if(!config.links.some(l=>l.a===a||l.b===a))return finish("physical","Source port is unplugged.");
  if(!config.links.some(l=>l.a===b||l.b===b))return finish("physical","Destination port is unplugged.");
  function segment(start,end,zone){
    const p=l2(config,start,end);
    return p&&p.every(id=>devices[ports[id].device].type!=="switch"||config.vlans[id]===nets[zone])?p:null;
  }
  if(source.net===dest.net){
    const local=segment(a,b,source.net);
    if(!local)return finish("vlan","Same-subnet frame cannot reach its destination: check cables and access VLAN.");
    path.push(...local);return finish("delivered","Same VLAN: delivered without crossing the firewall. No firewall policy was evaluated.");
  }
  if(config.gateways[from]!==source.net)return finish("route","The source default gateway does not belong to its subnet.");
  const ingress="fw."+source.net.toLowerCase(),egress="fw."+dest.net.toLowerCase();
  const inbound=segment(a,ingress,source.net);
  if(!inbound)return finish("vlan","Cannot reach the firewall ingress: check the access VLAN and uplink cables.");
  path.push(...inbound);
  trace.push("Ingress "+zoneNames[source.net]+" → routed egress "+zoneNames[dest.net]+".");
  const index=config.rules.findIndex(r=>(r.from===from||r.from==="any")&&(r.to===to||r.to==="any")&&(r.service===service||r.service==="any"));
  if(index<0||config.rules[index].action!=="allow")return finish("policy",index<0?"Firewall dropped flow: no matching rule (default deny).":"Firewall dropped flow: explicit deny at rule "+(index+1)+".");
  trace.push("Firewall allowed the session by first-match rule "+(index+1)+".");
  const outbound=segment(egress,b,dest.net);
  if(!outbound)return finish("vlan","Policy allows this flow, but the firewall egress cannot reach the destination. Check its VLAN and uplink.");
  path.push(...outbound);
  if(config.gateways[to]!==dest.net)return finish("route","Forward path exists but the destination lacks the correct return gateway.");
  return finish("delivered","Delivered. The modeled stateful reply follows the reverse path; a new reverse session still needs policy.");
}
function acceptance(config){
  return cases.map(c=>{
    const result=check(config,c.from,c.to,c.service);
    const pass=result.reason===c.want;
    return {...c,label:devices[c.from].name+" → "+devices[c.to].name,...result,pass};
  });
}
return {profile,zoneNames,devices,ports,services,nets,hostIds,cablePlan,initial,connect,check,acceptance};
}
const model={...build(),build};
if(typeof module==="object"&&module.exports)module.exports=model;
else root.ZeroGuardNetworkLab=model;
})(globalThis);
