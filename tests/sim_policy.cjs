const test=require("node:test"),assert=require("node:assert/strict"),m=require("../sim/engine");
const rules=t=>t.devices.find(d=>d.id==="edge").rules;
test("first match and same-zone negative probe require separate repairs",()=>{
 const t=m.design.exercise(),score=()=>m.design.run(t).evidence.rows.map(r=>r.pass);
 assert.match(m.policyReview(t,"edge")[1][0],/Shadowed/);
 assert.deepEqual(score(),[false,false]);
 rules(t).reverse();assert.deepEqual(score(),[true,false]);
 rules(t).pop();assert.deepEqual(score(),[true,true]);
 assert.ok(m.design.replay(m.design.bundle(t)).matches);
});
test("selector mistakes cannot broaden a rule during import",()=>{
 for(const patch of [{source:"west"},{source:"absent"},{soruce:"hmi"}]){
  const t=m.design.exercise();Object.assign(rules(t)[1],patch);
  assert.throws(()=>m.parse(t));
 }
 const t=m.design.exercise();t.requirements[0].exact="false";assert.throws(()=>m.parse(t));
});
test("exact denial requires explicit enforcement and survives project replay",()=>{
 const t=m.design.exercise();rules(t).shift();
 t.requirements[1].exact=true;
 assert.equal(m.design.run(t).evidence.rows[1].pass,false);
 rules(t).push({...rules(t)[0],source:"plc",action:"deny"});
 assert.ok(m.design.replay(m.design.bundle(t)).result.evidence.pass);
 m.removeDevice(t,"plc");
 assert.equal(rules(t).length,1);
 assert.equal(m.design.run(m.parse(t)).evidence.rows[1].pass,false);
});
test("Ethernet selectors survive upgrade, mismatched zones warn, partial overlap stays actionable",()=>{
 const t=m.ethernetPreset(),r=rules(t);
 r[0].source="hmi";r[0].destination="history";
 r.push({from:"OT",to:"DMZ",service:"HTTPS",action:"deny"});
 assert.deepEqual(m.policyReview(t,"edge"),[[],[]]);
 assert.deepEqual(rules(m.toResilience(t)),r);
 t.devices.find(d=>d.id==="hmi").zone="IT";
 assert.match(m.policyReview(t,"edge")[0][0],/zone/);
});
