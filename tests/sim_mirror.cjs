const test=require("node:test"),assert=require("node:assert/strict"),m=require("../sim/engine");
const snap=t=>m.design.run(t).evidence.rows;
const span=t=>t.links.find(l=>l.id==="span");
test("capture direction follows the selected source port, including a denied forward frame",()=>{
 const t=m.design.mirrorExercise();
 for(const [direction,legs,deny] of [["rx",["forward","ack"],true],["tx",["reply"],false],["both",["forward","reply","ack"],true]]){
  m.setCapture(t,"span",{port:"operator",direction});
  const {entries}=m.design.run(t);
  assert.deepEqual(entries[0].row.copies.map(c=>c.direction),legs);
  assert.equal(entries[0].row.pass,direction==="both");
  assert.equal(entries[1].row.pass,deny);
  for(const {row,trace} of entries){
   assert.ok(row.enforced&&row.outcome);
   for(const c of row.copies){
    const p=trace.packets[c.event-1];assert.equal(p.action,"copied");assert.equal(p.sourceFrame,c.frame);
    assert.equal(trace.packets[c.frame-1].link,"operator");
   }
  }
 }
});
test("capture loss is passive, and unavailable copies never generate synthetic alerts",()=>{
 const t=m.design.mirrorExercise(),probe={from:"hmi",to:"history",service:"HTTPS",marker:true};
 assert.ok(m.run(t,probe).telemetry.some(p=>p.device==="sensor"&&p.action==="alert"));
 for(const edit of [p=>span(p).up=false,p=>p.devices.find(d=>d.id==="sensor").online=false,
  p=>span(p).capture.direction="tx",p=>span(p).capture.port="reserveA"]){
  const copy=m.copy(t);edit(copy);
  assert.equal(snap(copy)[0].outcome,true);assert.equal(snap(copy)[0].visible,false);
  assert.ok(!m.run(copy,probe).events.some(e=>e.device==="sensor"&&e.action==="alert"));
 }
});
test("port selection survives reordering and deletion cannot broaden it",()=>{
 const t=m.design.mirrorExercise();m.setCapture(t,"span",{port:"operator",direction:"both"});
 t.links.reverse();assert.equal(m.design.run(m.parse(t)).evidence.pass,true);
 const b=m.design.bundle(t);delete span(b.project).capture;
 const replay=m.design.replay(b);assert.ok(!replay.matches&&!replay.result.evidence.pass);
 span(t).capture.port="primary";assert.equal(snap(t)[0].visible,false);
 m.removeLink(t,"primary");assert.equal(span(m.parse(t)).capture.port,"");
 assert.ok(!snap(t)[0].pass);
});
test("reject bad direction, wrong attachment, wrong link type and malformed capture imports",()=>{
 const t=m.design.mirrorExercise();
 for(const patch of [{direction:true},{direction:"all"},{port:"inside"},{port:"span"},{port:1},{other:true}]){
  const copy=m.copy(t);Object.assign(span(copy).capture,patch);assert.throws(()=>m.parse(copy));
 }
 assert.throws(()=>m.setCapture(t,"operator",{port:"operator",direction:"both"}));
 const bad=m.copy(t);bad.requirements[0].capturePort=true;assert.throws(()=>m.parse(bad));
 const v7=m.edge.preset();v7.links[0].capture={port:"",direction:"both"};assert.throws(()=>m.parse(v7));
});
test("legacy whole-device projects remain readable and v3 port settings survive upgrade",()=>{
 const t=m.ethernetPreset(),mirror=span(t);
 assert.equal(mirror.capture,undefined);assert.deepEqual(m.parse(t),t);
 const port=t.links.find(l=>l.kind==="data"&&[l.a,l.b].includes(mirror.a)).id;
 m.setCapture(t,mirror.id,{port,direction:"rx"});
 assert.deepEqual(span(m.toResilience(t)).capture,{port,direction:"rx"});
});
