/* Version 4 training control plane. Pure calculations, no timers or network I/O. */
(function(root){
"use strict";
const fail = message => {throw new Error(message);};
const compare = (a,b) => a<b?-1:a>b?1:0;
const byId = (a,b) => compare(a.id,b.id);
const switchPort = (device,link,vlan) => [device,link,vlan].join("/");
const routeKey = r => [r.device,r.network,r.prefix].join("/");
const pathKey = r => [r.nextHop,r.link,r.metric,r.origin,...r.path].join("/");
function priority(n){
 if(!Number.isInteger(n)||n<0||n>61440||n%4096)fail("Bridge priority must be 0–61440 in steps of 4096.");
 return n;
}
function settings(t,l,cost,routing,isRouter){
 if(t.version!==4||l?.kind!=="data")fail("Choose a resilience data cable.");
 if(!Number.isInteger(cost)||cost<1||cost>65535)fail("Cable cost must be an integer from 1 to 65535.");
 const routers=t.devices.filter(d=>(d.id===l.a||d.id===l.b)&&isRouter(d)).length;
 if(!["off","transit","advertise"].includes(routing)||
    (routing==="transit"&&routers!==2)||(routing==="advertise"&&routers!==1))
  fail("Transit needs a router at each end. Advertise needs one router on a stub network.");
 return {cost,routing};
}
function vlans(links){
 const set=new Set();
 for(const l of links){
  if(l.kind!=="data")continue;
  for(const p of [l.ports.a,l.ports.b]){
   if(p.mode==="access")set.add(p.vlan);
   if(p.mode==="trunk")for(const vlan of p.allowed)set.add(vlan);
   if(set.size>64)fail("A resilience project supports 64 distinct VLANs. Reduce membership before upgrading.");
  }
 }
 return Array.from(set).sort((a,b)=>a-b);
}
const admits = (port,vlan) => port.mode==="access"?port.vlan===vlan:port.mode==="trunk"&&port.allowed.includes(vlan);
const peer = (link,id) => link.a===id?link.b:link.a;
function graph(nodes,edges){
 const g=new Map(nodes.map(d=>[d.id,[]]));
 for(const e of edges){g.get(e.a).push(e);g.get(e.b).push(e);}
 return g;
}
// Positive symmetric costs. Switch election prefers the advertising bridge
// on an equal-cost parent choice. SPF prefers first-hop ID for routing ties.
function paths(g,start,rank,tree=false){
 const best=new Map([[start,{distance:0,path:[],first:start,parent:null}]]),todo=new Set([start]);
 while(todo.size){
  let id;
  for(const x of todo){
   if(id===undefined||best.get(x).distance<best.get(id).distance||
      (best.get(x).distance===best.get(id).distance&&rank(x,id)<0))id=x;
  }
  todo.delete(id);
  const here=best.get(id);
  for(const link of g.get(id)){
   const next=peer(link,id),old=best.get(next),distance=here.distance+link.cost;
   const first=id===start?next:here.first;
   if(old&&(distance>old.distance||distance===old.distance&&
      (tree?rank(id,old.parent):rank(first,old.first))>=0))continue;
   best.set(next,{distance,first,parent:id,path:[...here.path,link.id]});
   todo.add(next);
  }
 }
 return best;
}
function spanning(t,links,eth,by,up,old,phase){
 const switches=t.devices.filter(d=>d.role==="switch");
 const rank=(x,y)=>by.get(x).priority-by.get(y).priority||compare(x,y);
 switches.sort((a,b)=>rank(a.id,b.id));
 const portMap=new Map(),ports=[];
 const switchLinks=links.filter(l=>by.get(l.a).role==="switch"||by.get(l.b).role==="switch");
 for(const vlan of vlans(links)){
  const valid=l=>up(l)&&!eth.mismatch(l)&&admits(l.ports.a,vlan)&&admits(l.ports.b,vlan);
  const trunks=switchLinks.filter(l=>by.get(l.a).role==="switch"&&by.get(l.b).role==="switch"&&valid(l));
  const g=graph(switches,trunks),election=new Map();
  for(const d of switches){
   if(!d.online||election.has(d.id))continue;
   for(const [id,p] of paths(g,d.id,rank,true))election.set(id,{root:d.id,...p});
  }
  for(const l of switchLinks)for(const id of [l.a,l.b]){
   if(by.get(id).role!=="switch"||!admits(eth.end(l,id),vlan))continue;
   const local=election.get(id),other=peer(l,id),remote=election.get(other);
   const joined=by.get(other).role==="switch";
   let role="designated",state="forwarding";
   if(!up(l)){role="disabled";state="down";}
   else if(eth.mismatch(l)||(joined&&!valid(l))){role="inconsistent";state="discarding";}
   else if(joined){
    if(local.parent===other)role="root";
    else if(local.distance>remote.distance||(local.distance===remote.distance&&rank(id,other)>0)){
     role="alternate";state="discarding";
    }
   }
   const key=switchPort(id,l.id,vlan);
   if(old&&state==="forwarding"&&old.portMap.get(key)?.state!=="forwarding")
    state=phase==="detect"?"discarding":"learning";
   const row={device:id,link:l.id,peer:other,vlan,root:local?.root??null,
              distance:local?.distance??null,role,state,cost:l.cost};
   ports.push(row);portMap.set(key,row);
  }
 }
 return {ports,portMap};
}
function linkState(t,links,isRouter,network,by,up,old,phase){
 const routers=t.devices.filter(d=>isRouter(d)&&d.online).sort(byId);
 const adjacencies=[],advertisements=[],eligible=[],learned=[];
 const ip=(id,l)=>by.get(id).interfaces.find(i=>i.link===l.id);
 for(const l of links){
  if(l.routing==="off")continue;
  if(l.routing==="transit"){
   const a=ip(l.a,l),b=ip(l.b,l);
   let state="full",reason="";
   if(!up(l)){state="down";reason="Link or router down";}
   else if(!a||!b||a.prefix!==30||b.prefix!==30||a.ip===b.ip||network(a)!==network(b)){
    state="down";reason="Requires two distinct addresses on the same /30";
   }
   const row={link:l.id,a:l.a,b:l.b,cost:l.cost,state,reason,network:a?network(a):null};
   adjacencies.push(row);
  }else{
   const device=isRouter(by.get(l.a))?l.a:l.b,iface=ip(device,l);
   const active=up(l)&&!!iface;
   advertisements.push({link:l.id,device,network:iface?network(iface):null,prefix:iface?.prefix??null,
     cost:l.cost,active,reason:active?"":iface?"Link or peer down":"Missing interface"});
  }
 }
 const transitCounts=new Map();
 for(const a of adjacencies)if(a.state==="full")
  transitCounts.set(a.network,1+(transitCounts.get(a.network)||0));
 for(const a of adjacencies){
  if(a.state!=="full")continue;
  if(transitCounts.get(a.network)>1){
   a.state="down";a.reason="Transit subnet reused";continue;
  }
  eligible.push({...a,id:a.link});
  if(old&&!old.adjacencies.some(b=>b.link===a.link&&b.state==="full"))
   a.state=phase==="detect"?"init":"exchange";
 }
 const g=graph(routers,eligible),routes=new Map();
 for(const router of routers){
  const reachable=paths(g,router.id,compare),candidates=new Map();
  for(const stub of advertisements){
   if(!stub.active||stub.device===router.id)continue;
   const path=reachable.get(stub.device);
   if(!path)continue;
   const link=path.path[0],via=ip(path.first,{id:link});
   const route={device:router.id,network:stub.network,prefix:stub.prefix,link,nextHop:via.ip,
     metric:path.distance+stub.cost,origin:stub.device,path:[...path.path,stub.link],type:"link-state"};
   const key=routeKey(route),prior=candidates.get(key);
   if(!prior||prior.metric>route.metric||prior.metric===route.metric&&compare(route.origin,prior.origin)<0)
    candidates.set(key,route);
  }
  routes.set(router.id,Array.from(candidates.values()));
  learned.push(...candidates.values());
 }
 if(old){
  const former=new Map(old.learned.map(r=>[routeKey(r),r]));
  for(const r of learned){
   const prior=former.get(routeKey(r));
   if(!prior||pathKey(prior)!==pathKey(r))r.pending=true;
  }
 }
 return {adjacencies,advertisements,learned,routes};
}
function calculate(t,api,old=null,phase="stable"){
 if(t.version!==4)fail("Choose a resilience project.");
 const by=new Map(t.devices.map(d=>[d.id,d]));
 const links=t.links.filter(l=>l.kind==="data").sort(byId);
 const up=l=>l.up&&by.get(l.a).online&&by.get(l.b).online;
 const stp=spanning(t,links,api.eth,by,up,old,phase);
 const spf=linkState(t,links,api.isRouter,api.network,by,up,old,phase);
 return {phase,...stp,...spf,port:(device,link,vlan)=>stp.portMap.get(switchPort(device,link,vlan))};
}
const api={priority,settings,vlans,calculate};
if(typeof module==="object"&&module.exports)module.exports=api;
else root.ZGConvergence=api;
})(globalThis);
