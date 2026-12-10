const assert=require("node:assert/strict"),test=require("node:test"),fs=require("node:fs"),path=require("node:path");
const {JSDOM}=require("jsdom");
const model=require("../network-lab-engine.js");
for(const track of ["ot","it"])test(track+" acceptance and failures",()=>{
  const lab=model.build(track),blank=lab.initial();
  assert.ok(lab.acceptance(blank).every(r=>!r.pass));
  assert.match(lab.connect(blank,"fw.ot","ot.sfp1","Copper"),/type/);
  assert.equal(lab.connect(blank,"fw.ot","ot.sfp1","Fiber"),"");
  assert.match(lab.connect(blank,"ot.sfp1","fw.ot","Fiber"),/occupied/);
  const c=lab.initial("reference");
  assert.equal(lab.acceptance(c).length,track==="it"?8:6);
  assert.ok(lab.acceptance(c).every(r=>r.pass));
  c.rules.unshift({from:"any",to:"any",service:"any",action:"deny"});
  assert.match(lab.check(c,"desk","jump","HTTPS").trace.at(-1),/rule 1/);
  const fault=lab.initial("fault");
  assert.equal(lab.check(fault,"hmi","relay","HTTPS").reason,track==="it"?"route":"vlan");
  fault.gateways.hmi="OT";fault.vlans["ot.sfp1"]=30;
  assert.ok(lab.acceptance(fault).every(r=>r.pass));
});
test("browser forms: connect, trace, fault recovery and report",()=>{
  const root=path.resolve(__dirname,"..");
  const dom=new JSDOM(fs.readFileSync(path.join(root,"network-lab.html"),"utf8"),{
    url:"https://example.test/network-lab.html?track=it",runScripts:"outside-only"
  });
  const w=dom.window,d=w.document,$=id=>d.getElementById(id);
  for(const name of ["network-lab-engine.js","network-lab.js"]) w.eval(fs.readFileSync(path.join(root,name),"utf8"));
  const submit=id=>$(id).dispatchEvent(new w.Event("submit",{bubbles:true,cancelable:true}));
  $("port-a").value="fw.ot";$("port-b").value="ot.sfp1";submit("cable-form");assert.match($("notice").textContent,/Cable type/);
  $("medium").value="Fiber";submit("cable-form");assert.match($("cables").textContent,/Fiber/);
  $("fault").click();$("verify").click();assert.match($("acceptance").textContent,/6\/8/);
  $("trace-from").value="hmi";$("trace-to").value="relay";submit("trace-form");assert.match($("trace").textContent,/Stopped: route/);
  $("host").value="hmi";$("gateway").value="OT";submit("gateway-form");assert.equal($("export").disabled,true);
  $("verify").click();assert.match($("acceptance").textContent,/8\/8/);
  submit("trace-form");assert.match($("trace").textContent,/Delivered/);
  assert.ok($("network-map").querySelector('[stroke="#ffda88"]'));
  assert.equal($("export").disabled,false);
  w.URL.createObjectURL=blob=>{assert.equal(blob.type,"application/json");return "blob:mock";};
  w.URL.revokeObjectURL=()=>{};
  w.HTMLAnchorElement.prototype.click=function(){assert.equal(this.download,"zeroguard-it-acceptance.json");};
  $("export").click();
  w.close();
});
