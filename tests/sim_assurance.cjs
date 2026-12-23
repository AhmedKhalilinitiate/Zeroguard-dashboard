// V6 assurance. Included by the routed CI entry point.
const test=require("node:test"),assert=require("node:assert/strict");
const m=require("../sim/engine.js"),a=m.assurance;
const dev=(t,id)=>t.devices.find(d=>d.id===id);
const link=(t,id)=>t.links.find(l=>l.id===id);
const check=(r,id)=>r.checks.find(c=>c.id===id);
const trace=(r,id)=>r.traces[id].trace;
const rec=(r,id)=>r.records.find(e=>e.id===id);
const gaps=r=>r.checks.filter(c=>!c.pass).map(c=>c.id);
const trial=(changes,site="IT")=>{const t=a.preset(site);a.configure(t,changes);return a.run(t);};

for(const site of ["IT","OT"])test(site+" architecture round trip, deterministic evidence and fixed acceptance checks",()=>{
 const t=a.preset(site),original=m.copy(t);
 assert.deepEqual(m.parse(original),t);
 const r=a.run(t);assert.equal(r.pass,true);assert.equal(r.checks.length,9);
 assert.deepEqual(r,a.run(m.parse(original)));assert.deepEqual(t,original);
 assert.ok(m.acceptance(t).every(x=>x.pass));assert.equal(r.records.length,6);
 assert.equal(r.evidence.length,site==="OT"?9:5);
 assert.ok(r.evidence.every(o=>o.result==="modeled"&&o.remaining&&o.checks.length&&o.url.startsWith("https://")));
 assert.equal(m.drill(t,"inside").pass,false);
 const fault=a.preset(site,true);fault.cases=[];fault.report={pass:true};fault.records=r.records;
 const result=a.run(m.parse(fault));assert.equal(result.pass,false);
 assert.deepEqual(gaps(result),[site==="IT"?"passive":"agent","logs","incident"]);
 assert.equal(result.evidence.find(o=>o.ref.includes("DE.AE-03")).result,"gap");
 assert.equal(trace(result,"normal").reason,"delivered");
});
test("SPAN direction is local to the selected source, TAP is bidirectional, no ARP-only credit",()=>{
 for(const capture of ["desk","inside","other","outside"]){
  for(const method of ["SPAN","TAP"])for(const direction of ["rx","tx","both"]){
   const r=trial({capture,method,direction});
   const correct=["desk","inside"].includes(capture),both=method==="TAP"||direction==="both";
   const sees=both||direction===(capture==="desk"?"rx":"tx");
   assert.equal(check(r,"passive").pass,correct&&both);
   assert.equal(rec(r,"copiedAlert").generated,correct&&sees);
   assert.ok(check(r,"prevent").pass);
   const normal=trace(r,"normal");
   for(const e of normal.events.filter(e=>e.action==="copied")){
    const frame=normal.packets[e.frame-1];
    assert.equal(frame.protocol,"IPv4");assert.equal(frame.action,"frame");
    assert.equal(frame.link,capture);assert.equal(e.source,"access");
    if(!both)assert.equal(direction==="rx"?frame.peer:frame.device,"access");
   }
  }
 }
});
test("a passive device in prevent mode cannot stop traffic, downstream capture misses the stopped marker",()=>{
 const t=a.preset();dev(t,"ids").mode="prevent";dev(t,"ips").mode="observe";
 let r=a.run(t);
 assert.equal(trace(r,"marker").reason,"delivered");
 assert.ok(check(r,"passive").pass&&!check(r,"prevent").pass);
 dev(t,"ips").mode="prevent";link(t,"monitor").a="dist";a.configure(t,{capture:"app"});
 r=a.run(m.parse(t));assert.equal(check(r,"passive").pass,false);
 assert.ok(trace(r,"normal").events.some(e=>e.action==="copied"));
 assert.ok(!trace(r,"marker").events.some(e=>e.device==="ids"));
 assert.equal(check(r,"prevent").pass,true);
});
test("wrong enforcer and empty downstream paths never earn IPS credit",()=>{
 for(const id of ["agent","edge"]){
  const t=a.preset();dev(t,id).mode="prevent";
  const r=a.run(t);assert.equal(trace(r,"marker").reason,"control");
  assert.equal(check(r,"prevent").pass,false);assert.equal(rec(r,"ipsStop").generated,false);
  assert.equal(r.incident.ok,false);assert.equal(m.acceptance(t)[3].pass,false);
 }
 const t=a.preset();dev(t,"ips").online=false;
 const r=a.run(t);assert.equal(r.pass,false);assert.ok(!check(r,"prevent").pass);
 assert.equal(check(r,"normal").pass,false);
});
test("named IPS credit needs the inbound frame, scoped firewall decision and egress drop",()=>{
 const r=trial({}),x=trace(r,"marker"),block=x.events.find(e=>e.action==="blocked");
 assert.equal(block.device,"ips");assert.equal(block.link,"outside");assert.equal(block.egress,"inspected");
 assert.ok(x.packets.some(p=>p.protocol==="IPv4"&&p.action==="frame"&&p.peer==="ips"&&p.link===block.link));
 assert.ok(x.packets.some(p=>p.action==="drop"&&p.device==="ips"&&p.link===block.egress));
 assert.ok(!x.packets.some(p=>p.protocol==="IPv4"&&p.peer==="web"));
 const normal=trace(r,"normal");assert.equal(normal.messages.length,2);
 assert.equal(normal.ackReason,"delivered");assert.ok(normal.returnPath.includes("ips"));
});
test("a broad allow does not prove endpoint policy even if both individually forbidden flows are denied",()=>{
 const t=a.preset(),fw=dev(t,"edge");
 delete fw.rules[0].destination;
 let r=a.run(t);assert.equal(trace(r,"normal").reason,"delivered");
 assert.ok(!check(r,"normal").pass&&check(r,"peer").pass&&check(r,"ssh").pass);
 assert.ok(rec(r,"ipsStop").stored);
 delete fw.rules[0].source;
 r=a.run(t);assert.ok(!check(r,"peer").pass);assert.equal(trace(r,"peer").reason,"delivered");
 fw.rules.unshift(m.validateRule({from:"any",to:"any",service:"any",action:"deny"}));
 r=a.run(t);assert.ok(!check(r,"normal").pass&&!check(r,"prevent").pass);
});
test("a decoy gateway causing the same deny reason cannot satisfy an edge decision",()=>{
 const t=a.preset();const fw=dev(t,"edge");fw.id="otherGate";
 for(const l of t.links)for(const side of ["a","b"])if(l[side]==="edge")l[side]="otherGate";
 m.addDevice(t,{id:"edge",zone:"Management",role:"ngfw"});
 const r=a.run(m.parse(t));
 for(const id of ["ssh","peer"]){
  assert.equal(trace(r,id).reason,"policy");assert.ok(!check(r,id).pass);
 }
 assert.ok(!check(r,"normal").pass&&!check(r,"prevent").pass&&!r.pass);
});
test("host association is unique, agent containment stays advisory on the OT HMI",()=>{
 for(const site of ["IT","OT"]){
  const t=a.preset(site);dev(t,"agent").mode="prevent";
  let r=a.run(t);
  assert.equal(trace(r,"marker").events[0].action,site==="OT"?"review":"contained");
  assert.equal(r.pass,site==="OT");
  m.addLink(t,{id:"secondHost",a:"peer",b:"agent",kind:"mirror"});
  r=a.run(t);assert.equal(check(r,"agent").pass,false);assert.ok(!r.health.agent.active);
  m.removeLink(t,"host");assert.equal(a.run(t).pass,false);
 }
});
test("heartbeat boundary, disabled agent and enrollment affect the manager independently",()=>{
 assert.ok(trial({age:5}).pass);
 for(const changes of [{age:6},{enrolled:false},{running:false}]){
  const r=trial(changes);assert.ok(!check(r,"agent").pass&&!r.health.agent.reported);
  assert.ok(!rec(r,"status").stored&&!r.incident.ok);
  assert.ok(check(r,"normal").pass&&check(r,"prevent").pass);
 }
});
test("local generation survives a manager outage or a broken reporting connection",()=>{
 for(const id of ["agentFeed","edgeFeed","idsFeed","ipsFeed","manager"]){
  const t=a.preset();if(id==="manager")dev(t,id).online=false;else link(t,id).up=false;
  const r=a.run(t);
  assert.equal(r.pass,false);assert.ok(check(r,"normal").pass&&check(r,"passive").pass);
  for(const e of r.records){
   assert.equal(e.generated,true);
   assert.equal(e.received,id!=="manager"&&id!==e.source+"Feed");
   assert.equal(e.stored,e.received);
   if(!e.received)assert.ok(!e.trace);
  }
 }
});
test("updates require a reachable manager, enrollment for agents and working distribution",()=>{
 for(const id of ["agent","ips"]){
  const t=a.preset();
  a.configure(t,{updatesAvailable:false});assert.equal(a.update(t,id),false);
  let r=a.run(t);assert.equal(r.health[id].revision,"failed");
  assert.ok(check(r,"prevent").pass&&!r.pass);
  a.configure(t,{updatesAvailable:true});link(t,id+"Feed").up=false;
  assert.equal(a.update(t,id),false);link(t,id+"Feed").up=true;
  assert.ok(a.update(t,id));assert.equal(a.run(t).pass,true);
  dev(t,"manager").online=false;assert.equal(a.update(t,id),false);
 }
 const t=a.preset();a.configure(t,{enrolled:false});assert.equal(a.update(t,"agent"),false);
 assert.equal(a.update(t,"ips"),true);assert.throws(()=>a.update(t,"web"));
});
test("stored records have matching UDP frames, no reply, a manager permit and independent source frames",()=>{
 const r=trial({});
 for(const e of r.records){
  const s=trace(r,e.trace);assert.equal(s.returnReason,null);
  assert.equal(s.events.find(p=>p.action==="allow").matchedRule.source,"manager");
  assert.ok(s.packets.some(p=>p.action==="frame"&&p.peer==="siem"&&p.destinationPort===514&&p.message.includes(e.id)));
  if(e.frame){
   const p=trace(r,"marker").packets[e.frame-1];
   assert.equal(e.key,[p.sourceIP,p.sourcePort,p.destinationIP,p.destinationPort,p.transport].join("/"));
  }
 }
 assert.equal(new Set(r.records.filter(e=>e.key).map(e=>e.frame)).size,3);
});
test("collector state, wrong scoped policy, outage and filters are distinguishable",()=>{
 for(const mode of ["offline","stopped","cable","rule","broad"]){
  const t=a.preset();
  if(mode==="offline")dev(t,"siem").online=false;
  if(mode==="stopped")a.configure(t,{collecting:false});
  if(mode==="cable")link(t,"logs").up=false;
  if(mode==="rule")dev(t,"edge").rules.pop();
  if(mode==="broad")delete dev(t,"edge").rules[1].source;
  const r=a.run(t);assert.ok(check(r,"normal").pass&&check(r,"prevent").pass);
  assert.ok(r.records.every(e=>e.received&&e.stored===(mode==="broad")));
  assert.equal(check(r,"logs").pass,false);
  if(mode==="broad")assert.ok(r.records.every(e=>!e.scoped)&&r.incident.ok);
  assert.equal(trace(r,"status").reason,({offline:"offline",stopped:"delivered",cable:"neighbor",rule:"policy",broad:"delivered"})[mode]);
 }
 for(const filter of ["agent","edge","ips","ids","heartbeat"]){
  const r=trial({filter});assert.ok(!check(r,"logs").pass);
  assert.equal(r.incident.ok,["edge","heartbeat"].includes(filter));
  assert.equal(r.records.filter(x=>!x.stored).length,["agent","edge"].includes(filter)?2:1);
 }
});
test("correlation requires distinct, delivered, matching sources in an inclusive 30-second window",()=>{
 const r=trial({});assert.equal(r.incident.ok,true);
 assert.equal(a.correlate([...r.records.filter(x=>x.source!=="ids"),rec(r,"ipsStop")]).ok,false);
 assert.equal(a.correlate(r.records.map(e=>({...e,stored:false}))).ok,false);
 for(const skew of [-30,-29,0,29,30]){
  const x=trial({skew});assert.equal(x.incident.ok,Math.abs(skew)<=29);assert.ok(check(x,"logs").pass);
 }
 const mismatch=trial({wrongFlow:true});assert.ok(check(mismatch,"logs").pass&&!mismatch.incident.ok);
});
test("typed commissioning and assurance schemas stay distinct and disposable",()=>{
 for(const legacy of [m.preset(),m.routedPreset(),m.ethernetPreset(),m.resiliencePreset(),m.lab.preset()]){
  assert.deepEqual(m.parse(m.copy(legacy)),legacy);
  assert.throws(()=>m.parse({...legacy,assurance:a.preset().assurance}));
 }
 const t=a.preset(),before=m.copy(t);
 for(const edit of [{running:"true"},{age:-1},{skew:700},{capture:"agentFeed"},{filter:"all"},{direction:"in"},
  {method:"inline"},{enrolled:1},{age:5.2},{ipsUpdate:"installed"},{collecting:null},{report:{pass:true}}]){
  assert.throws(()=>a.configure(t,edit));assert.deepEqual(t,before);
  assert.throws(()=>m.parse({...before,assurance:{...before.assurance,...edit}}));
 }
 assert.throws(()=>m.parse({...t,commission:m.lab.preset().commission}));
 assert.throws(()=>m.parse({...t,assurance:undefined}));
 m.removeLink(t,"inside");assert.equal(t.assurance.capture,"");
 assert.equal(a.run(m.parse(t)).pass,false);
});
test("removing any required device or attachment prevents a complete assurance score",()=>{
 const original=a.preset("OT");
 for(const d of original.devices){
  const t=m.copy(original);m.removeDevice(t,d.id);
  assert.equal(a.run(m.parse(t)).pass,false,d.id);
 }
 for(const l of original.links){
  const t=m.copy(original);m.removeLink(t,l.id);
  assert.equal(a.run(m.parse(t)).pass,false,l.id);
 }
});
test("audit UI distinguishes network acceptance, configuration failures, evidence and stale exports",()=>{
 const fs=require("node:fs"),path=require("node:path"),{JSDOM}=require("jsdom"),dir=path.join(__dirname,"../sim");
 const w=new JSDOM(fs.readFileSync(path.join(dir,"index.html"),"utf8"),{url:"https://example.test/sim/",runScripts:"outside-only"}).window;
 const $=id=>w.document.getElementById(id),click=id=>$(id).click();
 const edit=(id,v)=>{$(id).value=v;$(id).dispatchEvent(new w.Event("input",{bubbles:true}));};
 w.confirm=()=>true;
 for(const s of w.document.scripts)w.eval(fs.readFileSync(path.join(dir,s.getAttribute("src").split("?")[0]),"utf8"));
 click("assure-it");click("run-cases");
 assert.match($("cases").textContent,/4\/4/);assert.match($("audit-score").textContent,/6\/9/);
 edit("audit-capture","inside");assert.ok($("audit-export").disabled);click("audit-apply");
 assert.match($("audit-score").textContent,/9\/9/);assert.ok(!$("audit-export").disabled);
 click("record-ipsStop");assert.match($("timeline").textContent,/ips blocked/);
 click("assure-ot");assert.match($("audit-health").textContent,/failed/);
 assert.match($("objectives").textContent,/IEC 62443/);
 edit("audit-filter","none");click("audit-apply");click("update-agent");
 assert.match($("audit-score").textContent,/9\/9/);
 edit("audit-age","6");click("audit-apply");assert.match($("audit-detail").textContent,/6 min/);
 click("audit-test-ssh");assert.match($("timeline").textContent,/deny/);
 const draft=JSON.parse(w.localStorage.getItem("zg-workspace-v1"));
 assert.equal(draft.assurance.age,6);assert.ok(!draft.report);
 click("resilience");assert.ok($("audit").hidden&&$("audit-map").hidden&&$("audit-ledger").hidden);
 w.close();
});
