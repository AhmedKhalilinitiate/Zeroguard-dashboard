const test=require("node:test"),assert=require("node:assert/strict");
const m=require("../sim/engine"),ops=require("../sim/maintenance");
const fresh=()=>ops.start(ops.exercise(),"border");
function reboot(s,version="Lab-2"){
 s.step("approve",true);s.step("stage",version);s.step("restart");
}
test("checkpoint requires the selected live firewall's monitored allow and deny and a passing baseline",()=>{
 for(const change of [t=>delete t.requirements,t=>t.requirements.splice(0,1),t=>t.requirements.splice(1,1),
  t=>t.devices.find(d=>d.id==="border").online=false]){
  const t=ops.exercise();change(t);assert.throws(()=>ops.start(t,"border"));
 }
 for(const id of ["plant","history","missing"])assert.throws(()=>ops.start(ops.exercise(),id));
 const t=ops.exercise();t.links.find(l=>l.kind==="mirror").up=false;
 const s=ops.start(t,"border");assert.equal(s.view().phase,"blocked");
 assert.equal(s.view().updateAccepted,false);assert.throws(()=>s.step("approve",true));
});
test("sessions and reports isolate the editable topology and historical packet traces",()=>{
 const t=ops.exercise(),before=m.copy(t),s=ops.start(t,"border");
 const report=s.report();report.checkpoint.devices=[];report.history[0].evidence.pass=false;
 const step=s.step("power");step.actions.push("verify");
 assert.deepEqual(t,before);t.devices=[];
 assert.deepEqual(s.report().checkpoint,before);
 assert.equal(s.report().history[0].evidence.pass,true);
 assert.deepEqual(s.view().history[1].evidence.rows.map(r=>r.pass),[false,false,true,true]);
 assert.equal(s.inspect(0,0).trace.reason,"delivered");assert.notEqual(s.inspect(1,0).trace.reason,"delivered");
 assert.throws(()=>s.inspect(99,0));assert.throws(()=>s.step("verify"));
 s.step("restore");assert.throws(()=>s.step("approve",true));assert.equal(s.step("verify").phase,"ready");
});
test("stale consent, invalid ports and skipped or out-of-order steps fail without mutating the session",()=>{
 const s=fresh(),before=s.view();
 for(const a of ["stage","restart","health","fail","verify","rollback","bogus"])assert.throws(()=>s.step(a));
 for(const a of ["true",false,1,null])assert.throws(()=>s.step("approve",a));
 for(const a of ["control","span","none"])assert.throws(()=>s.step("interface",a));
 assert.deepEqual(s.view(),before);s.step("approve",true);
 for(const v of ["Lab-1","Lab-3","unknown"])assert.throws(()=>s.step("stage",v));
 assert.throws(()=>s.inspect(1,0));assert.equal(s.view().phase,"approved");
});
test("two hops after interface recovery retain verified rollback to original checkpoint",()=>{
 const s=fresh();s.step("interface","transit");s.step("restore");s.step("verify");
 for(const v of ["Lab-2","Lab-3"]){
  reboot(s,v);assert.equal(s.view().updateAccepted,false);
  s.step("health");assert.equal(s.view().updateAccepted,false);
  const verified=s.step("verify");assert.ok(verified.updateAccepted);assert.equal(verified.revision,v);
 }
 assert.throws(()=>s.step("approve",true));
 assert.equal(s.step("rollback").rollbackVerified,false);
 const r=s.step("verify");assert.equal(r.phase,"recovered");assert.ok(r.rollbackVerified);
 assert.equal(r.revision,"Lab-1");assert.equal(r.updateAccepted,false);
});
test("failed restart or rule migration requires rollback and fresh verification",()=>{
 for(const fault of ["fail","drift"]){
  const s=fresh();reboot(s);s.step(fault);
  if(fault==="drift"){
   assert.equal(s.view().history.at(-1).evidence.rows[0].reason,"policy");
   s.step("verify");
  }
  assert.equal(s.view().phase,"failed");assert.equal(s.view().updateAccepted,false);
  assert.throws(()=>s.step("health"));s.step("rollback");
  assert.equal(s.view().rollbackVerified,false);assert.ok(s.step("verify").rollbackVerified);
 }
});
test("both editable project models accept a non-example firewall with independently configured requirements",()=>{
 for(const model of ["ethernet","resilience"]){
  const t=require("./design_topology.cjs")(model);
  for(const [from,to,service,action] of [["meter","broker","MQTT","allow"],["user","cell","SSH","deny"]])
   m.design.add(t,{from,to,service,action,gate:"inner",mirror:"inner",sensor:"watch"});
  const s=ops.start(t,"inner");reboot(s);s.step("health");assert.ok(s.step("verify").updateAccepted);
 }
});
