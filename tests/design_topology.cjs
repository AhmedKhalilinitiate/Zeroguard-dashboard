// Custom four-zone circuit, independent of every simulator preset.
const m=require("../sim/engine");
module.exports=function topology(model="resilience"){
 const t=m.blank(model);
 for(const [id,role,zone] of [
  ["user","workstation","IT"],["outer","firewall","Management"],["inner","ngfw","Management"],
  ["broker","server","DMZ"],["cell","plc","OT"],["meter","iot","xIoT"],["watch","ids","Management"]
 ])m.addDevice(t,{id,role,zone});
 function wire(id,a,b,subnet){
  const ip="10.77."+subnet+".";
  m.addLink(t,{id,a,b,vlan:subnet});
  m.setInterface(t,a,id,{ip:ip+"1",prefix:24,gateway:""});
  m.setInterface(t,b,id,{ip:ip+"2",prefix:24,gateway:b==="inner"?"":ip+"1"});
 }
 wire("desk","outer","user",10);wire("middle","outer","inner",20);
 wire("service","outer","broker",30);wire("plant","inner","cell",40);wire("field","inner","meter",50);
 m.addLink(t,{id:"copy",kind:"mirror",a:"inner",b:"watch"});
 for(const subnet of [10,30,40,50]){
  const left=subnet>=40;
  m.addRoute(t,left?"outer":"inner",{network:"10.77."+subnet+".0",prefix:24,link:"middle",nextHop:"10.77.20."+(left?2:1)});
 }
 const permit=(id,from,to,service)=>t.devices.find(d=>d.id===id).rules.push({from,to,service,action:"allow"});
 for(const gate of ["outer","inner"]){
  permit(gate,"xIoT","DMZ","MQTT");permit(gate,"IT","OT","HTTPS");
 }
 permit("outer","IT","OT","SSH");
 return t;
};
