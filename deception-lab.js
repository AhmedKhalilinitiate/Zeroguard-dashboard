/* No operational sensor. Every exchange is an in-memory ZeroGuard probe. */
(function(root){
"use strict";
const node=typeof module==="object"&&module.exports,m=node?require("./sim/engine.js"):root.ZGSim;
const sites={OT:["plc","OT","SAS training cell"],IT:["server","IT","Business server"],xIoT:["iot","xIoT","Building sensor"]};
const types=["FINGERPRINTING","LOGIN","EXPLOITATION"];
function run({site="OT",isolation="closed",logging="blocked",online=true}={}){
 if(!Object.hasOwn(sites,site)||typeof site!=="string"||!["closed","open","disconnected"].includes(isolation)||
    !["blocked","offline","filtered","ready"].includes(logging)||typeof online!=="boolean")throw Error("Invalid exercise settings.");
 const t=m.blank("ethernet"),[role,zone,label]=sites[site];
 const devices=[["probe","workstation","Cloud"],["decoy","server","DMZ"],["protected",role,zone],["collector","siem","Management"]];
 m.addDevice(t,{id:"gate",role:"ngfw",zone:"Management"});
 for(const [i,[id,role,zone]] of devices.entries()){
  m.addDevice(t,{id,role,zone,online:id==="collector"?logging!=="offline":id==="decoy"?online:true});
  m.addLink(t,{id,a:"gate",b:id,vlan:i+1,up:id!=="protected"||isolation!=="disconnected"});
  const prefix="10.201."+(i+1)+".";
  m.setInterface(t,"gate",id,{ip:prefix+"1",prefix:24,gateway:""});
  m.setInterface(t,id,id,{ip:prefix+"2",prefix:24,gateway:prefix+"1"});
 }
 const rules=t.devices[0].rules;
 rules.push({action:"allow",from:"Cloud",to:"DMZ",service:"HTTPS"});
 if(logging!=="blocked")rules.push({action:"allow",from:"DMZ",to:"Management",service:"Syslog"});
 if(isolation==="open")rules.push({action:"allow",from:"DMZ",to:zone,service:"HTTPS"});
 function trace(from,to,service,message){
  const udp=service==="Syslog",app=udp?{udp:514,request:message}:null;
  const r=m.run(t,{from,to,service,reply:!udp},m.eth.session(),undefined,app);
  const frames=r.packets.filter(p=>p.action==="frame"&&p.protocol==="IPv4");
  const decision=r.events.find(e=>e.device==="gate"&&e.direction==="forward"&&["deny","allow"].includes(e.action));
  const reached=frames.some(p=>p.peer==="gate"&&p.direction==="forward"&&p.service===service);
  const clean=!r.omitted&&reached;
  const delivered=clean&&decision?.action==="allow"&&r.reason==="delivered"&&
   (udp?frames.some(p=>p.peer===to&&p.transport==="UDP"&&p.destinationPort===514&&p.message===message):
    r.returnReason==="delivered"&&r.ackReason==="delivered"&&frames.some(p=>p.peer===to&&p.direction==="ack"));
  const denied=clean&&decision?.action==="deny"&&r.reason==="policy"&&!frames.some(p=>p.peer===to);
  return {from,to,service,reason:r.reason,delivered,denied,decision:decision?.action||"no decision",
   steps:r.packets.filter(p=>["frame","allow","deny","drop"].includes(p.action)&&p.protocol!=="ARP")
    .map(p=>"#"+p.n+" "+p.device+" · "+p.action+" · "+p.detail+(p.destinationPort?" · "+p.transport+"/"+p.destinationPort:""))};
 }
 const checks=[];
 function record(name,pass,detail,...traces){checks.push({name,pass:!!pass,detail,traces:traces.filter(Boolean)});}
 for(const [a,b] of [["probe","protected"],["decoy","protected"],["protected","decoy"]]){
  const r=trace(a,b,"HTTPS");
  record(a+" → "+b+" isolated",r.denied,r.denied?"Forward denial at gate":r.delivered?"Unexpected access":"No verified gate denial · "+r.reason,r);
 }
 const receipts=[];
 for(const kind of types){
  const visit=trace("probe","decoy","HTTPS");
  const log=visit.delivered?trace("decoy","collector","Syslog",kind):null;
  const stored=log?.delivered&&!(logging==="filtered"&&kind==="LOGIN");
  if(stored)receipts.push(kind);
  record(kind,stored,!log?"Decoy unavailable · "+visit.reason:!log.delivered?"Syslog failed · "+log.reason:
   stored?"Synthetic record stored by collector":"UDP arrived · collector dropped login record",visit,log);
 }
 return {site,label,checks,receipts,pass:checks.every(x=>x.pass)};
}
if(node)module.exports={run};else root.ZGDecoyLab={run};
})(globalThis);
