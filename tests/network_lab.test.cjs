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
  for(const name of ["network-lab-engine.js","control-lab.js","network-lab.js"]) w.eval(fs.readFileSync(path.join(root,name),"utf8"));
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

test("device controls: visibility, inline enforcement, endpoint safety and management scope",()=>{
  const ctl=require("../control-lab.js"),c=ctl.initial(),lab=model.build("ot");
  const base=lab.check(lab.initial("reference"),"desk","jump","HTTPS");
  const input={track:"ot",from:"desk",to:"jump",signal:"test",zone:"IT"};
  c.ids="IT";c.cmc=true;
  const monitor=ctl.evaluate(base,c,input);
  assert.equal(monitor.decision,"delivered");
  assert.ok(monitor.events.some(x=>x.source==="Passive IDS"));
  assert.ok(monitor.stages.some(x=>x.includes("passive alert visible")));
  c.firewall="fortinet";c.manager="cmc";c.pending="prevent";
  assert.equal(ctl.push(c).ok,false);assert.equal(c.active,"observe");
  c.manager="panorama";assert.equal(ctl.push(c).ok,false);
  c.manager="fortimanager";assert.equal(ctl.push(c).ok,true);
  assert.equal(ctl.evaluate(base,c,input).decision,"ips");
  assert.equal(ctl.evaluate(base,c,{...input,signal:"normal"}).decision,"delivered");
  c.active="observe";c.endpoint="contain";c.siem=false;
  const ot=ctl.evaluate(base,c,input);assert.equal(ot.siemReceived,0);
  assert.equal(ot.decision,"delivered");assert.ok(ot.events.some(e=>e.decision==="review"));
  assert.equal(ctl.evaluate(base,c,{...input,track:"it"}).decision,"endpoint");
  const blank=lab.check(lab.initial(),"desk","jump","HTTPS");
  assert.equal(ctl.evaluate(blank,c,input).events.length,0);
});
test("browser controls show what was applied, stopped and rolled back",()=>{
 const root=path.resolve(__dirname,".."),file=n=>fs.readFileSync(path.join(root,n),"utf8");
 const dom=new JSDOM(file("network-lab.html"),{url:"https://example.test/network-lab.html?track=ot",runScripts:"outside-only"});
 const w=dom.window,$=id=>w.document.getElementById(id);
 for(const n of ["network-lab-engine.js","control-lab.js","network-lab.js"])w.eval(file(n));
 $("reference").click();$("control-signal").value="test";$("ids-mirror").value="IT";
 $("control-run").click();assert.match($("control-result").textContent,/Passive IDS/);
 $("fw-model").value="paloalto";$("fw-model").dispatchEvent(new w.Event("change"));
 $("fw-manager").value="panorama";$("ips-policy").value="prevent";$("push").click();$("control-run").click();
 assert.match($("control-result").textContent,/Control result: ips/);
 $("rollback").click();assert.equal($("control-export").disabled,true);$("control-run").click();
 assert.match($("control-result").textContent,/Control result: delivered/);w.close();
});
