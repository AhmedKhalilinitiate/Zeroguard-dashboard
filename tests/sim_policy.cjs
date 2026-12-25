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
