const test=require("node:test"),assert=require("node:assert/strict"),m=require("../sim/engine");
const e=m.edge,dev=(t,id)=>t.devices.find(d=>d.id===id);
const flow=(t,key,from="client",to="partner",reply=true)=>m.run(t,{from,to,service:"HTTPS",reply},key);
test("edge commissioning isolates pool exhaustion and standby mismatch",()=>{
 const t=e.preset(true);
 assert.deepEqual(m.parse(m.copy(t)),t);
 assert.deepEqual(e.run(t).checks.filter(c=>!c.pass).map(c=>c.id),["peer","backup"]);
 e.configure(t,{size:2,standby:"up"});
 const before=m.copy(t),r=e.run(t);
 assert.equal(r.pass,true);assert.equal(r.checks.length,14);
 assert.deepEqual(r.stages.map(s=>s.frames),[10,10,0,10,0]);
 assert.ok(r.stages.every(s=>!s.exposed&&s.decisions.every(d=>d.pass)));
 assert.ok(m.acceptance(t).every(c=>c.pass));assert.deepEqual(t,before);
});
test("edge imports and edits reject ambiguous or out-of-range settings atomically",()=>{
 const t=e.preset(),original=m.copy(t);
 for(const patch of [{pat:1},{size:1.1},{first:65535},{size:129},{alias:"198.51.100.3"},
 {target:"10.70.20.255"},{selector:"10.80.20.1"},{primary:"on"},{unknown:true}]){
  assert.throws(()=>e.configure(t,patch));assert.deepEqual(t,original);
  assert.throws(()=>m.parse({...t,edge:{...t.edge,...patch}}));
 }
 assert.throws(()=>m.parse({...t,version:6}));
});
test("edge PAT final port, opening and established timeouts, reverse state and pool reuse",()=>{
 for(const reply of [true,false]){
  const t=e.preset(),key=m.eth.session();e.configure(t,{first:65535,size:1});
  assert.equal(flow(t,key,"client","partner",reply).reason,"delivered");
  const [row]=e.table(t,key);assert.equal(row.remaining,reply?7440:240);
  assert.equal(row.publicPort,65535);
  assert.equal(flow(t,key,"peer").reason,"translation");
  m.eth.advance(key,row.remaining-2);assert.equal(e.table(t,key)[0].remaining,1);
  m.eth.advance(key,1);assert.equal(e.table(t,key).length,0);
  assert.equal(flow(t,key,"peer").reason,"delivered");
  assert.equal(flow(t,key,"partner","peer").reason,"translation");
  e.configure(t,{reverseState:false});assert.equal(e.table(t,key).length,0);
  const result=flow(t,key);assert.equal(result.reason,"return");assert.equal(result.returnReason,"translation");
  assert.equal(e.table(t,key)[0].state,"opening");
 }
});
test("edge publishing follows the configured DMZ host and requires ISP routing",()=>{
 const t=e.preset();dev(t,"portal").interfaces[0].ip="10.70.20.30";
 assert.equal(flow(t,undefined,"partner","portal").reason,"translation");
 e.configure(t,{target:"10.70.20.30"});
 assert.match(e.run(t).checks[0].detail,/10\.70\.20\.30/);
 dev(t,"isp").routes=[];assert.equal(flow(t,undefined,"partner","portal").reason,"route");
});
test("edge wrong route, selector and NAT exemption cannot expose private traffic",()=>{
 for(const [change,expected] of [
  [t=>dev(t,"hq").routes.splice(1,1),"route"],
  [t=>dev(t,"plant").routes=[],"return"],
  [t=>t.edge.exempt=false,"translation"],[t=>t.edge.selector="10.80.30.0","tunnel"],
  [t=>t.edge.primary="mismatch","tunnel"]]){
  const t=e.preset();change(t);const r=flow(t,undefined,"client","history");
  assert.equal(r.reason,expected);
  for(const p of r.packets.filter(p=>p.action==="frame"&&p.protocol==="IPv4"&&["primary","primaryIn","uplink","reserve","reserveIn"].includes(p.link))){
   assert.equal(p.transport,"Tunnel");assert.equal(p.service,undefined);assert.equal(p.sourcePort,undefined);
  }
 }
});
test("edge requires every attachment, device and scoped permit even if other controls deny",()=>{
 const t=e.preset();
 for(const x of [...t.links,...t.devices]){
  const prop=x.a?"up":"online";x[prop]=false;assert.equal(e.run(t).pass,false,x.id);x[prop]=true;
 }
 for(const d of t.devices){const copy=m.copy(t);m.removeDevice(copy,d.id);assert.equal(e.run(copy).pass,false,d.id);}
 dev(t,"plant").rules.push({source:"peer",destination:"plc",from:"IT",to:"OT",action:"allow",service:"SSH"});
 assert.deepEqual(e.run(t).checks.filter(c=>!c.pass).map(c=>c.id),["scope"]);
 dev(t,"hq").rules.unshift({from:"any",to:"any",service:"any",action:"allow"});
 assert.ok(e.run(t).checks.filter(c=>["direct","ssh","peerDeny","normal"].includes(c.id)).every(c=>!c.pass));
});
