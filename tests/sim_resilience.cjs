// Resilience v4. Loaded by the existing sim_ipv4.test.cjs CI entry point.
const test=require("node:test"),assert=require("node:assert/strict"),m=require("../sim/engine.js");
const lab=m.resiliencePreset,control=m.controlPlane;
const device=(t,id)=>t.devices.find(d=>d.id===id);
const link=(t,id)=>t.links.find(l=>l.id===id);
const port=(c,id,link,vlan=10)=>c.ports.find(p=>p.device===id&&p.link===link&&p.vlan===vlan);
const route=(c,id="edge",target="10.10.30.0")=>c.learned.find(r=>r.device===id&&r.network===target);
const service=(t,i=0)=>m.run(t,t.cases[i]);
const adjacency=(c,id)=>c.adjacencies.find(a=>a.link===id);
const transit=(t,id,cost)=>m.setConvergence(t,id,cost,"transit");
const setIP=(t,id,cable,ip,prefix=30)=>m.setInterface(t,id,cable,{ip,prefix});
const metrics=t=>service(t).routeDecisions.filter(r=>r.direction==="forward"&&r.type==="link-state");

test("v1–v3 do not opt in and a v3 upgrade is a separate, round-trippable project",()=>{
 for(const legacy of [m.preset(),m.routedPreset(),m.ethernetPreset()]){
  const t=m.copy(legacy);assert.deepEqual(m.parse(t),legacy);
  assert.ok(m.acceptance(t).every(r=>r.pass));assert.throws(()=>m.drill(t,"primary"));
  if(legacy.version===3){
   const upgraded=m.toResilience(t);assert.deepEqual(t,legacy);assert.equal(upgraded.version,4);
   assert.deepEqual(m.parse(m.copy(upgraded)),upgraded);
   assert.ok(m.acceptance(upgraded).every(r=>r.pass));
   assert.ok(upgraded.links.every(l=>l.kind!=="data"||l.routing==="off"));
  }
 }
 assert.deepEqual(m.parse(m.copy(lab())),lab());assert.deepEqual(m.parse(m.blank("resilience")),m.blank("resilience"));
});
test("a VLAN tree elects the lowest bridge, one root port and a single alternate",()=>{
 const t=lab(),view=control(t);assert.ok(view.ports.every(p=>p.root==="west"));
 assert.deepEqual(view.ports.filter(p=>p.role==="root").map(p=>p.device).sort(),["east","spare"]);
 assert.equal(port(view,"spare","reserveB").role,"alternate");
 assert.equal(port(view,"spare","reserveB").state,"discarding");
 assert.equal(port(view,"east","reserveB").role,"designated");
 assert.equal(port(view,"spare","reserveA").distance,10);
 const r=service(t,1);
 assert.deepEqual(r.traversedLinks,["operator","primary","line"]);
 assert.ok(r.packets.some(p=>p.action==="stp-block"&&p.link==="reserveB"));
 assert.ok(!r.packets.some(p=>p.action==="mac-learn"&&p.link==="reserveB"));
});
test("root election, equal-cost tie and priority are independent of array order",()=>{
 const t=lab();m.setPriority(t,"west",32768);assert.ok(control(t).ports.every(p=>p.root==="east"));
 m.setPriority(t,"spare",4096);const before=control(t);
 assert.ok(before.ports.every(p=>p.root==="east"));
 t.links.reverse();t.devices.reverse();
 assert.deepEqual(control(t).ports,before.ports);assert.deepEqual(control(t).learned,before.learned);
 m.setPriority(t,"spare",0);assert.ok(control(t).ports.every(p=>p.root==="spare"));
});
test("cost and root failure change the actual forwarding tree and restoration returns traffic",()=>{
 const t=lab();m.setConvergence(t,"primary",21,"off");
 assert.deepEqual(service(t,1).traversedLinks,["operator","reserveA","reserveB","line"]);
 m.setConvergence(t,"primary",10,"off");assert.ok(service(t,1).traversedLinks.includes("primary"));
 m.setPriority(t,"west",32768);m.setPriority(t,"spare",0);
 device(t,"spare").online=false;const c=control(t);
 assert.equal(port(c,"east","primary").root,"east");assert.equal(port(c,"west","reserveA").state,"down");
 assert.equal(service(t).reason,"delivered");
});
test("trunks calculate independent VLAN trees and never restore a pruned VLAN by flooding",()=>{
 const t=lab();
 const set=(id,l,allowed)=>m.setPort(t,id,l,{mode:"trunk",native:null,allowed});
 for(const id of ["primary","reserveA","reserveB"]){
  const l=link(t,id);set(l.a,id,[10,20]);set(l.b,id,[10,20]);
 }
 set("west","primary",[10]);
 const c=control(t);assert.equal(port(c,"east","primary",20).role,"inconsistent");
 assert.equal(port(c,"spare","reserveB",10).state,"discarding");
 assert.equal(port(c,"spare","reserveB",20).state,"forwarding");
 for(const [d,l] of [["west","operator"],["east","line"]])m.setPort(t,d,l,{mode:"access",vlan:20});
 assert.deepEqual(service(t,1).traversedLinks,["operator","reserveA","reserveB","line"]);
 set("spare","reserveB",[10]);assert.equal(service(t,1).reason,"neighbor");
});
test("a split tree independently elects a root per component and disables disconnected ports",()=>{
 const t=lab();link(t,"primary").up=link(t,"reserveA").up=false;
 const c=control(t);assert.equal(port(c,"west","operator").root,"west");
 assert.equal(port(c,"spare","reserveB").root,"east");
 assert.equal(port(c,"east","primary").state,"down");assert.equal(service(t).reason,"neighbor");
});
test("valid /30 adjacencies learn only announced stubs and use their metrics on each leg",()=>{
 const t=lab(),c=control(t);assert.equal(c.adjacencies.length,4);assert.ok(c.adjacencies.every(a=>a.state==="full"));
 assert.equal(c.advertisements.length,2);assert.equal(c.learned.length,6);
 assert.equal(route(c).metric,30);assert.equal(route(c).nextHop,"192.0.2.2");
 assert.deepEqual(route(c).path,["northA","northB","outside"]);
 assert.equal(route(c,"core","10.10.10.0").nextHop,"192.0.2.5");
 assert.deepEqual(metrics(t).map(r=>r.metric),[30,20]);
 const r=service(t);assert.equal(r.reason,"delivered");assert.equal(r.ackReason,"delivered");
 assert.deepEqual(r.returnLinks,[...r.traversedLinks].reverse());assert.deepEqual(r.ackLinks,r.traversedLinks);
});
test("SPF ties, router outages, recovery and disabled transit are deterministic",()=>{
 const t=lab();transit(t,"southA",10);
 assert.equal(route(control(t)).link,"northA");
 t.links.reverse();t.devices.reverse();assert.equal(route(control(t)).link,"northA");
 device(t,"north").online=false;
 assert.equal(adjacency(control(t),"northB").state,"down");assert.equal(route(control(t)).link,"southA");
 assert.equal(service(t).reason,"delivered");device(t,"north").online=true;
 assert.equal(route(control(t)).link,"northA");
 m.setConvergence(t,"northA",10,"off");assert.equal(adjacency(control(t),"northA"),undefined);
 assert.equal(route(control(t)).link,"southA");
});
test("invalid transit addressing and duplicate networks cannot manufacture full adjacencies",()=>{
 for(const [ip,prefix] of [["192.0.2.1",30],["192.0.2.6",30],["192.0.2.2",29]]){
  const t=lab();setIP(t,"north","northA",ip,prefix);
  assert.equal(adjacency(control(t),"northA").state,"down");
  assert.equal(route(control(t)).link,"southA");
 }
 const t=lab();setIP(t,"edge","southA","192.0.2.1");setIP(t,"south","southA","192.0.2.2");
 const c=control(t);for(const id of ["southA","northA"])assert.match(adjacency(c,id).reason,/reused/);
 assert.equal(service(t).reason,"route");
 m.removeInterface(t,"north","northB");assert.equal(adjacency(control(t),"northB").state,"down");
});
test("disabling stub advertisement withdraws the route and its return path independently",()=>{
 const t=lab();m.setConvergence(t,"inside",10,"off");
 assert.equal(service(t).reason,"return");assert.equal(service(t).returnReason,"route");
 m.setConvergence(t,"outside",10,"off");assert.equal(service(t).reason,"route");
 assert.equal(control(t).learned.length,0);
});
test("connected and static routes retain precedence at equal prefix, longest prefix wins",()=>{
 const t=lab();m.addRoute(t,"edge",{link:"southA",network:"0.0.0.0",prefix:0,nextHop:"192.0.2.10"});
 assert.equal(metrics(t)[0].egress,"northA");
 m.addRoute(t,"edge",{link:"southA",network:"10.10.30.0",prefix:24,nextHop:"192.0.2.10"});
 assert.equal(service(t).routeDecisions[1].type,"static");
 assert.equal(service(t).routeDecisions[1].egress,"southA");
 link(t,"southA").up=false;
 assert.equal(service(t).reason,"neighbor");
});
test("L2 drill shows staged blocking and learning before forwarding in each direction",()=>{
 const t=lab(),saved=m.copy(t),r=m.drill(t,"primary");
 assert.ok(r.pass);assert.deepEqual(t,saved);assert.deepEqual(m.drill(t,"primary"),r);
 assert.deepEqual(r.stages.map(s=>s.trace.reason),["delivered","neighbor","neighbor","delivered","neighbor","neighbor","delivered"]);
 assert.deepEqual(r.stages.slice(0,4).map(s=>port(s,"spare","reserveB").state),["discarding","discarding","learning","forwarding"]);
 assert.deepEqual(r.stages.slice(4).map(s=>port(s,"west","primary").state),["discarding","learning","forwarding"]);
 assert.ok(r.stages[3].trace.traversedLinks.includes("reserveB"));
 assert.ok(!r.stages[3].trace.returnLinks.includes("primary"));
 assert.ok(!r.stages[3].trace.ackLinks.includes("primary"));
 for(const i of [0,3,6]){
  const s=r.stages[i];assert.equal(s.passed,5);assert.equal(s.protected,2);
  assert.equal(s.tables.time,s.trace.clock);assert.ok(s.tables.mac.length&&s.tables.arp.length);
  assert.equal(s.checks[2].matched.device,"edge");assert.equal(s.checks[3].matched.action,"blocked");
 }
});
test("L3 recovery gates changed routes until adjacency synchronization, preserving local traffic",()=>{
 const t=lab(),r=m.drill(t,"northA");assert.ok(r.pass);
 assert.deepEqual(r.stages.map(s=>adjacency(s,"northA").state),["full","down","down","down","init","exchange","full"]);
 for(const i of [1,2,4,5]){
  const s=r.stages[i];assert.equal(s.trace.reason,"route");assert.equal(route(s).pending,true);
  assert.ok(s.checks[1].pass);assert.ok(!s.trace.traversedLinks.includes("northA"));
 }
 const s=r.stages[3];assert.equal(route(s).metric,45);
 assert.deepEqual(route(s).path,["southA","southB","outside"]);assert.equal(s.passed,5);
 assert.equal(route(r.stages[6]).metric,30);
});
test("failed or irrelevant drills, one-way cases and missing or disabled links cannot earn credit",()=>{
 const t=lab();
 assert.match(m.drill(t,"reserveA").faults[0],/did not use/);
 assert.equal(m.drill(t,"outside").pass,false);assert.equal(m.drill(t,"operator").pass,false);
 assert.equal(m.drill(t,"northA",1).pass,false);assert.equal(m.drill(t,"primary",1).pass,true);
 for(const v of ["log","span","missing"])assert.throws(()=>m.drill(t,v));
 for(const v of [-1,"0",2,3,99])assert.throws(()=>m.drill(t,"primary",v));
 t.cases[0].reply=false;assert.throws(()=>m.drill(t,"primary"));
 link(t,"primary").up=false;assert.throws(()=>m.drill(t,"primary",1));
});
test("a reached protected destination or the wrong blocker fails defensive evidence",()=>{
 const t=lab();device(t,"edge").rules.unshift(m.validateRule({from:"any",to:"any",service:"SSH",action:"allow"}));
 const r=m.drill(t,"northB");assert.equal(r.pass,false);assert.ok(r.stages[3].bypass.includes(2));
 assert.ok(r.faults.some(f=>f.includes("protected")));
 const a=lab();a.cases[3].expectEvent.device="north";const edge=m.drill(a,"primary");
 assert.equal(edge.pass,false);assert.equal(edge.stages[3].checks[3].matched,null);
});
test("v4 import and edits reject missing fields, coerced settings and unsupported routing roles",()=>{
 for(const change of [t=>delete device(t,"west").priority,t=>device(t,"west").priority=1,
  t=>device(t,"west").priority="0",t=>device(t,"hmi").priority=4096,
  t=>delete link(t,"primary").cost,t=>link(t,"primary").cost=true,t=>link(t,"primary").cost=[],
  t=>link(t,"primary").routing="transit",t=>link(t,"northA").routing="advertise",
  t=>link(t,"inside").routing="unknown",t=>delete link(t,"outside").routing,t=>link(t,"log").cost=1]){
  const t=lab();change(t);assert.throws(()=>m.parse(t));
 }
 const t=lab(),backup=m.copy(t);
 for(const bad of [1,65536,-1,true,null,["4096"]])assert.throws(()=>m.setPriority(t,"west",bad));
 for(const bad of [0,65536,1.5,"10",null])assert.throws(()=>m.setConvergence(t,"inside",bad,"advertise"));
 assert.throws(()=>m.setPort(t,"west","primary",{mode:"trunk",allowed:Array.from({length:65},(_,i)=>i+1),native:null}));
 assert.deepEqual(t,backup);
});

test("learning accepts source MACs without relaying a frame across the new port",()=>{
 const t=lab();
 m.addCase(t,{from:"plc",to:"hmi",service:"ICMP",want:"delivered"});
 const r=m.drill(t,"primary",5);
 assert.ok(r.pass);
 const learn=r.stages[2],match=e=>e.device==="spare"&&e.link==="reserveB";
 assert.ok(!r.stages[1].tables.mac.some(match));
 assert.ok(learn.tables.mac.some(match));
 assert.ok(learn.trace.packets.some(e=>match(e)&&e.action==="stp-block"));
 assert.ok(!learn.trace.packets.some(e=>e.action==="frame"&&e.link==="reserveA"));
});
test("browser switches between isolated drill tables and the live session, then invalidates stale reports",()=>{
 const fs=require("node:fs"),path=require("node:path"),{JSDOM}=require("jsdom"),dir=path.join(__dirname,"../sim");
 const dom=new JSDOM(fs.readFileSync(path.join(dir,"index.html"),"utf8"),{url:"https://example.test/sim/",runScripts:"outside-only"});
 const w=dom.window,$=id=>w.document.getElementById(id),errors=[];
 w.addEventListener("error",e=>errors.push(e.message));
 for(const script of w.document.scripts)w.eval(fs.readFileSync(path.join(dir,script.getAttribute("src").split("?")[0]),"utf8"));
 w.confirm=()=>true;
 const set=(id,v)=>{$(id).value=v;$(id).dispatchEvent(new w.Event("change",{bubbles:true}));};
 $("resilience").click();
 assert.equal($("cut").value,"primary");
 $("drill-run").click();assert.match($("drill-outcome").textContent,/PASS/);
 assert.equal($("stages").children.length,7);assert.match($("stage-report").textContent,/reserveB/);
 assert.match($("table-mode").textContent,/Backup active/);
 assert.match($("clock").textContent,/Snapshot 1 s/);assert.notEqual($("totals").textContent,"0 MAC · 0 ARP");
 assert.equal($("table-controls").hidden,true);
 $("stages").children[2].click();assert.match($("tree-table").textContent,/learning/);
 assert.match($("trace").textContent,/NEIGHBOR/);
 $("exit-drill").click();assert.equal($("totals").textContent,"0 MAC · 0 ARP");
 assert.equal($("table-controls").hidden,false);
 $("trace-flow").click();const live=$("totals").textContent;
 set("cut","northA");$("drill-run").click();$("stages").children[5].click();
 assert.match($("neighbors").textContent,/exchange/);assert.match($("spf-table").textContent,/pending/);
 $("exit-drill").click();assert.equal($("totals").textContent,live);
 $("drill-run").click();set("metric-link","northA");set("metric","99");$("metric-form").querySelector("button").click();
 assert.equal($("drill-export").disabled,true);assert.equal($("drill-view").hidden,true);
 assert.match($("spf-table").textContent,/southA/);
 $("ethernet").click();assert.equal($("exercise").hidden,true);
 $("resilience-upgrade").click();$("run-cases").click();assert.match($("cases").textContent,/8\/8 passed/);
 $("resilience-blank").click();assert.equal($("drill-run").disabled,true);
 assert.deepEqual(errors,[]);w.close();
});
