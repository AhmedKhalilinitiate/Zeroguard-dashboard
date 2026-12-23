const test=require("node:test"),assert=require("node:assert/strict");
const m=require("../sim/engine"),d=m.design,topology=require("./design_topology.cjs");
const device=(t,id)=>t.devices.find(x=>x.id===id);
const mqtt={from:"meter",to:"broker",service:"MQTT",action:"allow",gate:"inner",mirror:"inner",sensor:"watch"};
const ssh={...mqtt,from:"user",to:"cell",service:"SSH",action:"deny"};
function setup(model){
 const t=topology(model);
 for(const req of [mqtt,{...mqtt,gate:"outer"},ssh])d.add(t,req);
 return t;
}
const rows=t=>d.run(t).evidence.rows;
test("custom Ethernet and resilience designs require both boundaries, bidirectional mirror and exact deny",()=>{
 for(const model of ["ethernet","resilience"]){
  const t=setup(model),saved=m.copy(t);
  assert.deepEqual(m.parse(t),t);
  const r=d.run(t);assert.ok(r.evidence.pass,JSON.stringify(r.evidence));
  assert.deepEqual(r.evidence.rows.map(x=>x.copies.length),[3,3,1]);
  for(const {row,trace} of r.entries){
   for(const c of row.copies)assert.equal(trace.packets[c.frame-1].protocol,"IPv4");
   for(const x of row.decisions)assert.equal(trace.packets[x.event-1].action,row.requirement.action);
  }
  assert.deepEqual(t,saved);
  if(model==="ethernet")assert.ok(d.run(m.toResilience(t)).evidence.pass);
 }
});
test("wrong gate, transit loss, missing route and reverse failure are separate diagnoses",()=>{
 const t=setup();device(t,"outer").rules.pop();
 const wrong=rows(t)[2];assert.equal(wrong.reason,"policy");assert.equal(wrong.pass,false);
 assert.match(wrong.errors.join(),/denied at outer/);
 const a=setup();a.links.find(l=>l.id==="middle").up=false;
 assert.ok(rows(a).every(r=>!r.pass));
 const b=setup();device(b,"outer").routes=[];
 assert.equal(rows(b)[0].reason,"return");assert.equal(rows(b)[2].reason,"route");
 assert.ok(rows(b).every(r=>!r.pass));
});
test("stale attachment, off-path mirror, sensor power and zone drift never silently pass",()=>{
 for(const edit of [
  t=>t.links.find(l=>l.id==="copy").up=false,
  t=>device(t,"watch").online=false,
  t=>t.links.find(l=>l.id==="copy").a="outer",
  t=>m.removeDevice(t,"watch"),t=>m.removeDevice(t,"inner"),t=>m.removeDevice(t,"meter"),
  t=>device(t,"meter").zone="IT"
 ]){
  const t=setup();edit(t);assert.equal(rows(t).length,3);assert.equal(rows(t)[0].pass,false);
 }
 const t=topology();t.links.find(l=>l.id==="copy").a="cell";
 d.add(t,{...mqtt,mirror:"cell"});assert.equal(rows(t)[0].outcome,true);assert.equal(rows(t)[0].visible,false);
});
test("project evidence replay recomputes a changed policy and ignores forged passes",()=>{
 const t=setup(),bundle=JSON.parse(JSON.stringify(d.bundle(t)));
 assert.equal(d.replay(bundle).matches,true);
 device(bundle.project,"inner").rules.push({from:"IT",to:"OT",service:"SSH",action:"allow"});
 const r=d.replay(bundle);assert.equal(r.matches,false);assert.equal(r.result.evidence.pass,false);
 assert.equal(r.result.evidence.rows[2].reason,"delivered");
 bundle.evidence.rows=[];assert.equal(d.replay(bundle).matches,false);
});
test("empty, ambiguous, unsupported and malformed architecture input cannot earn credit",()=>{
 const t=topology();assert.throws(()=>d.run(t));assert.throws(()=>d.bundle(t));
 for(const extra of [{service:"DNS"},{action:"block"},{sensor:"meter"},{gate:"broker"},{sourceInterface:"invalid"},{mirror:""}])
  assert.throws(()=>d.add(t,{...mqtt,...extra}));
 d.add(t,mqtt);assert.throws(()=>d.add(t,mqtt));assert.throws(()=>d.add(t,{...mqtt,action:"deny",gate:"outer"}));
 for(const patch of [{gate:true},{other:1},{targetZone:"any"},{sourceInterface:0},{sensor:"inner"}])
  assert.throws(()=>m.parse({...t,requirements:[{...t.requirements[0],...patch}]}));
 assert.throws(()=>m.parse({...m.edge.preset(),requirements:t.requirements}));
 assert.throws(()=>m.parse({...t,requirements:Array(33).fill(t.requirements[0])}));
});
test("ICMP uses two legs, sensor visibility stays unassessed without an explicit monitor",()=>{
 const t=topology();
 for(const gate of ["inner","outer"])device(t,gate).rules[0].service="ICMP";
 d.add(t,{...mqtt,service:"ICMP",sensor:"",mirror:""});
 const [r]=rows(t);assert.equal(r.pass,true);assert.equal(r.visible,null);assert.equal(r.decisions.length,2);
});
test("replay detects permit widening or changed address even with identical successful service outcomes",()=>{
 const b=d.bundle(setup());
 const rule=device(b.project,"inner").rules[0];rule.service="any";
 const wider=d.replay(b);assert.equal(wider.matches,false);assert.ok(wider.result.evidence.pass);
 assert.deepEqual(wider.result.evidence.rows[0].broad,["inner"]);
 rule.service="MQTT";device(b.project,"meter").interfaces[0].ip="10.77.50.77";
 const changed=d.replay(b);assert.equal(changed.matches,false);assert.equal(changed.result.evidence.rows[0].exchange[0].source,"10.77.50.77");
});
