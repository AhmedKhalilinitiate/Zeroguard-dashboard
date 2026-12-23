// Service commissioning via the existing CI entry point.
const test=require("node:test"),assert=require("node:assert/strict");
const m=require("../sim/engine.js"),lab=m.lab;
const device=(t,id)=>t.devices.find(d=>d.id===id);
const link=(t,id)=>t.links.find(l=>l.id===id);
const step=(r,id)=>r.steps.find(x=>x.id===id);
const packets=(r,id)=>step(r,id).trace?.packets||[];
const edge=(t)=>device(t,"edge");
const run=(edits={},site="IT")=>{
 const t=lab.preset(site);lab.configure(t,edits);return lab.run(t);
};
const decision=(x,action)=>x.trace.events.some(e=>e.device==="edge"&&e.action===action&&e.direction==="forward");

for(const site of ["IT","OT"])test(site+" cold commissioning is deterministic and keeps DHCP state outside the project",()=>{
 const t=lab.preset(site),before=m.copy(t),key=lab.session();
 assert.deepEqual(m.parse(before),t);
 const r=lab.run(t,key);assert.deepEqual(r,lab.run(m.parse(before)));
 assert.equal(r.pass,true);assert.equal(r.steps.length,site==="IT"?7:10);
 assert.deepEqual(t,before);
 assert.ok(r.steps.every(x=>x.status==="pass"&&x.trace.packets.length&&x.trace.omitted===0));
 assert.ok(r.steps.slice(1).every(x=>decision(x,x.code==="denied"?"deny":"allow")));
 assert.equal(device(t,"client").interfaces.length,0);
 assert.equal(device(lab.effective(t,key),"client").interfaces[0].gateway,"10.50.10.1");
 assert.ok(m.acceptance(t).every(x=>!x.pass));
 assert.ok(m.acceptance(lab.effective(t,key)).every(x=>x.pass));
 assert.equal(m.drill(lab.effective(t,key),"desk").pass,false);
 assert.ok(!lab.run(lab.preset(site,true)).pass);
});
test("DHCP messages use local VLAN broadcasts, client and server ports, scope and options",()=>{
 const r=run({occupied:4}),p=packets(r,"dhcp"),sequence=p.filter(e=>e.action==="dhcp");
 assert.deepEqual(sequence.map(e=>e.message),["DHCPDISCOVER","DHCPOFFER","DHCPREQUEST","DHCPACK"]);
 assert.deepEqual(sequence.map(e=>[e.sourcePort,e.destinationPort]),[[68,67],[67,68],[68,67],[67,68]]);
 assert.equal(sequence[0].sourceIP,"0.0.0.0");
 assert.ok(sequence.every(e=>e.destinationIP==="255.255.255.255"&&e.xid===1));
 assert.equal(sequence[1].offeredIP,"10.50.10.104");
 assert.equal(sequence[2].requestedIP,r.state.lease.ip);
 assert.equal(sequence[3].resolver,"10.50.20.53");
 assert.ok(!p.some(e=>e.link==="outside"));
 assert.ok(p.some(e=>e.action==="frame"&&e.protocol==="ARP probe"&&e.senderIP==="0.0.0.0"));
 assert.deepEqual(step(r,"dhcp").trace.traversedLinks,["desk","leases"]);
});
for(const [edits,code] of [[{dhcpMode:"silent"},"timeout"],[{dhcpMode:"nak"},"nak"],[{occupied:10},"exhausted"],
 [{pool:"10.50.10.251"},"scope"],[{pool:"10.50.10.0"},"scope"],[{pool:"10.50.20.100"},"scope"],
 [{pool:"10.50.10.2"},"conflict"],[{pool:"10.50.10.1"},"conflict"]])
 test("DHCP refuses "+JSON.stringify(edits)+" without fabricating dependent exchanges",()=>{
  const r=run(edits);assert.equal(step(r,"dhcp").code,code);
  assert.equal(r.pass,false);assert.equal(r.state.lease,null);
  assert.ok(r.steps.slice(1).every(x=>x.status==="skipped"&&!x.trace));
  if(code==="nak")assert.equal(step(r,"dhcp").trace.steps.at(-1),"DHCPNAK");
  if(code==="conflict")assert.ok(packets(r,"dhcp").some(e=>e.message==="DHCPDECLINE"));
 });
test("DHCP requires working Ethernet in the expected security zone",()=>{
 for(const [apply,code] of [
  [t=>m.setPort(t,"access","leases",{mode:"access",vlan:20}),"neighbor"],
  [t=>m.setPort(t,"access","desk",{mode:"access",vlan:10,secureMac:"02:00:00:00:00:ab"}),"control"],
  [t=>device(t,"dhcp").online=false,"neighbor"],[t=>link(t,"desk").up=false,"neighbor"],
  [t=>device(t,"dhcp").zone="DMZ","zone"],[t=>device(t,"client").zone="Management","zone"],
  [t=>m.setInterface(t,"client","desk",{ip:"10.50.10.12",prefix:24}),"interface"]
 ]){
  const t=lab.preset();apply(t);const r=lab.run(t);
  assert.equal(step(r,"dhcp").code,code);assert.equal(r.state.lease,null);
 }
});
test("bad DHCP options fail at their respective dependencies",()=>{
 const r=run({gateway:"10.50.20.1"});
 assert.equal(step(r,"dhcp").status,"pass");assert.equal(step(r,"dns").code,"route");
 assert.equal(step(r,"ntp").code,"route");assert.equal(step(r,"syslog").code,"route");
 assert.equal(step(run({gateway:"10.50.10.45"}),"dns").code,"neighbor");
 const rr=run({resolver:"10.50.20.80"});
 assert.equal(step(rr,"dns").code,"address");assert.equal(step(rr,"ntp").status,"pass");
 assert.equal(step(rr,"https").status,"skipped");
});
test("cache and lease expire at their exact virtual boundaries, immutable snapshots and separate sessions",()=>{
 const t=lab.preset(),a=lab.session(),b=lab.session(),r=lab.run(t,a);
 r.state.lease.ip="10.0.0.1";r.state.logs.length=0;
 const second=lab.run(t,a);assert.equal(second.state.logs.length,2);
 assert.equal(step(second,"dhcp").code,"bound");assert.equal(step(second,"dns").code,"cache");
 assert.equal(second.state.lease.ip,"10.50.10.100");
 assert.equal(lab.advance(t,a,58).cache.until,61);
 assert.equal(lab.advance(t,a,1).cache,null);
 assert.equal(lab.advance(t,a,539).lease.until,601);
 assert.equal(lab.advance(t,a,1).lease,null);
 assert.equal(device(lab.effective(t,a),"client").interfaces.length,0);
 assert.equal(step(lab.run(t,a),"dhcp").code,"ack");
 assert.equal(lab.advance(t,b,0).time,0);
 const zero=run({ttl:0});assert.equal(zero.state.cache,null);
 for(const n of [86401,0.5,-1,"60"])assert.throws(()=>lab.advance(t,a,n));
});
test("edits invalidate state and stale approvals while dragging does not",()=>{
 const t=lab.preset(),key=lab.session();lab.run(t,key);
 device(t,"client").x=90;assert.equal(step(lab.run(t,key),"dns").code,"cache");
 edge(t).rules.find(r=>r.service==="DNS").action="deny";
 const r=lab.run(t,key);assert.equal(step(r,"dns").code,"policy");assert.equal(r.state.logs.length,1);
 assert.equal(r.state.cache,null);assert.equal(r.pass,false);
 lab.configure(t,{dhcpMode:"nak"});assert.equal(lab.advance(t,key,0).lease,null);
});
test("DNS A, NTP and syslog run over UDP, with real reverse legs only for responders",()=>{
 const r=run();
 for(const [id,port] of [["dns",53],["ntp",123],["syslog",514]]){
  const frames=packets(r,id).filter(p=>p.action==="frame"&&p.transport==="UDP");
  const f=frames.find(x=>x.direction==="forward"),b=frames.find(x=>x.direction==="reply");
  assert.equal(f.destinationPort,port);
  if(id==="syslog"){assert.ok(!b);assert.equal(step(r,id).trace.returnReason,null);}
  else{assert.equal(b.sourcePort,port);assert.equal(b.destinationPort,f.sourcePort);}
 }
 assert.equal(step(r,"ntp").correction,172800000);
 assert.equal(step(r,"ntp").delay,20);assert.equal(r.state.offset,0);
 assert.equal(r.state.utc,r.state.clientClock);
 assert.equal(step(run({timeMode:"silent"}),"ntp").trace.returnReason,null);
});
test("DNS errors and misdirection never earn web credit",()=>{
 for(const [edits,code] of [[{record:"missing.it.test"},"nxdomain"],[{dnsMode:"silent"},"timeout"],[{dnsMode:"servfail"},"servfail"]]){
  const r=run(edits);
  assert.equal(step(r,"dns").code,code);assert.equal(r.state.cache,null);
  for(const id of ["http","https"])assert.equal(step(r,id).status,"skipped");
 }
 for(const answer of ["10.50.20.53","10.50.20.98"]){
  const r=run({answer});assert.equal(step(r,"dns").code,"answer");
  assert.equal(step(r,"https").code,"address");assert.ok(!step(r,"http").trace);
 }
 assert.ok(run({record:"PORTAL.it.TEST"}).pass);
});
for(const [edits,code] of [[{stratum:16},"not-yet-valid"],[{sourceSkew:172800,endDay:1},"expired"],
 [{san:"wrong.it.test"},"name"],[{trust:"Different-CA"},"issuer"],[{endDay:0},"expired"]])
 test("trust failure "+JSON.stringify(edits)+" stops GET after TLS alert",()=>{
  const r=run(edits),x=step(r,"https");
  assert.equal(x.code,code);assert.equal(x.status,"fail");
  assert.equal(x.certificate.checkedAt,r.state.clientClock);assert.equal(x.trace.ackReason,"delivered");assert.match(x.trace.messages.at(-1).text,/TLS alert/);
  assert.ok(!packets(r,"https").some(e=>e.message?.includes("GET /")));
 });
test("certificate dates are inclusive and time-source health is graded independently",()=>{
 for(const [startDay,endDay] of [[0,30],[-1,0]]){
  const r=run({startDay,endDay,skew:-1,stratum:16});assert.equal(step(r,"https").code,"200");
  assert.equal(step(r,"ntp").status,"fail");assert.equal(r.pass,false);
 }
 const r=run({skew:0,timeMode:"silent"});assert.equal(step(r,"https").status,"pass");assert.equal(r.pass,false);
});
test("TCP acknowledgments precede all data and each application leg crosses the firewall",()=>{
 const r=run(),x=step(r,"https").trace;
 assert.deepEqual(x.messages.map(a=>!!a.reply),[false,true,false,false,true]);
 assert.ok(x.messages.every(a=>a.links.includes("inside")&&a.links.includes("outside")&&a.reason==="delivered"));
 const frames=x.packets.filter(p=>p.action==="frame"&&p.link==="desk"&&p.transport==="TCP");
 assert.deepEqual(frames.slice(0,3).map(e=>e.flags),["SYN","SYN-ACK","ACK"]);
 assert.ok(frames.slice(3).every(f=>f.flags==="PSH-ACK"&&f.message));
 assert.equal(x.events.filter(e=>["request","response"].includes(e.direction)&&e.device==="edge").length,5);
 assert.match(step(r,"http").trace.messages.at(-1).text,/308 .*https:\/\/portal.it.test/);
 for(const edits of [{http:200},{http:503},{https:404},{https:503}])assert.equal(run(edits).pass,false);
});
test("closed ports and broken reply paths do not exchange service data",()=>{
 const t=lab.preset();m.setClosedServices(t,"web",["HTTP","HTTPS"]);
 for(const x of lab.run(t).steps.filter(x=>x.id.startsWith("http"))){
  assert.equal(x.code,"refused");assert.deepEqual(x.trace.messages,[]);
 }
 m.setClosedServices(t,"web",[]);device(t,"web").interfaces[0].gateway="";
 const x=step(lab.run(t),"https");assert.equal(x.code,"return");assert.deepEqual(x.trace.messages,[]);
});
test("the collector grades one-way delivery, severity policy and bounded retention separately",()=>{
 const t=lab.preset(),key=lab.session();let r;
 for(let n=0;n<22;n++)r=lab.run(t,key);
 assert.equal(r.state.logs.length,20);assert.equal(r.state.logs[0].received,"2030-01-01T00:00:03.000Z");
 assert.match(r.state.logs.at(-1).record,/^<134>1 .* client ZeroGuard - LAB - commissioned$/);
 for(const [edits,code] of [[{threshold:5},"filtered"],[{logMode:"silent"},"discard"],[{logIP:"10.50.20.13"},"address"]]){
  const result=run(edits);assert.equal(step(result,"syslog").code,code);assert.equal(result.state.logs.length,0);
  if(code!=="address")assert.equal(step(result,"syslog").trace.reason,"delivered");
 }
 const failed=run({threshold:3,dnsMode:"servfail"});
 assert.match(failed.state.logs[0].record,/^<131>1 .*dns=servfail/);
 assert.equal(run({threshold:2,dnsMode:"servfail"}).state.logs.length,0);
});
test("OT read-only sample takes a separate DMZ to OT path, stale and unavailable samples fail",()=>{
 const r=run({},"OT"),x=step(r,"sample");
 assert.equal(x.trace.from,"web");assert.equal(x.trace.to,"plc");
 assert.deepEqual(x.trace.messages.map(m=>m.text),["Read fictional level sample","Synthetic level · 62 % · 2030-01-01T00:00:01.000Z"]);
 assert.ok(packets(r,"sample").some(e=>e.destinationPort===502));
 assert.equal(step(r,"http").trace.messages.length,0);
 for(const sample of ["stale","unavailable"]){
  const failed=run({sample},"OT");assert.equal(step(failed,"sample").status,"fail");assert.equal(failed.pass,false);
 }
 const t=lab.preset("OT");link(t,"desk").up=false;
 const outage=lab.run(t);assert.equal(step(outage,"sample").status,"pass");assert.equal(outage.pass,false);
});
test("all positive services fail closed when the ordered rule or the required firewall is missing",()=>{
 for(const [id,protocol,site] of [["dns","DNS"],["ntp","NTP"],["http","HTTP"],["https","HTTPS"],["syslog","Syslog"],["sample","Modbus TCP","OT"]]){
  const t=lab.preset(site);
  edge(t).rules.unshift(m.validateRule({from:"any",to:"any",service:protocol,action:"deny"}));
  const r=lab.run(t),x=step(r,id);assert.equal(x.code,"policy",id);assert.ok(decision(x,"deny"));assert.equal(r.pass,false);
  if(id==="syslog")assert.equal(r.state.logs.length,0);
 }
 const t=lab.preset();m.addDevice(t,{id:"decoy",role:"firewall",zone:"IT"});
 lab.configure(t,{bindings:{...t.commission.bindings,gate:"decoy"}});
 const r=lab.run(t);assert.equal(r.pass,false);assert.equal(step(r,"guard").code,"boundary");
 assert.equal(step(r,"dns").code,"boundary");
});
test("guard checks distinguish unauthorized connections, isolation, power and a named denial",()=>{
 const probes=[["dns","guard"],["time","guardTime"],["log","guardLog"]];
 for(const [source,id] of probes){
  const t=lab.preset("OT"),rule=m.validateRule({from:"DMZ",to:"OT",service:"Modbus TCP",action:"allow",source,destination:"plc"},5);
  edge(t).rules.unshift(rule);
  let r=lab.run(m.parse(t));assert.equal(r.pass,false);assert.equal(step(r,id).code,"exposed");
  for(const [other,x] of probes)if(other!==source)assert.equal(step(r,x).code,"denied");
  m.setClosedServices(t,"plc",["Modbus TCP"]);
  assert.equal(step(lab.run(t),id).code,"refused");
  device(t,source).online=false;
  assert.equal(step(lab.run(t),id).code,"offline");
 }
 const t=lab.preset("OT");edge(t).rules.find(r=>r.service==="HTTP").action="allow";
 assert.equal(step(lab.run(t),"http").code,"exposed");
 link(t,"inside").up=false;
 const broken=lab.run(t);
 assert.equal(step(broken,"dns").code,"neighbor");
 assert.equal(step(broken,"http").status,"skipped");
});
test("an inline authorization control sees DHCP and all routed exchanges",()=>{
 const t=lab.preset();m.removeLink(t,"desk");
 m.addDevice(t,{id:"accessGate",role:"nac",zone:"IT"});
 m.addLink(t,{id:"admit",a:"client",b:"accessGate"});
 m.addLink(t,{id:"patched",a:"accessGate",b:"access"});
 assert.equal(step(lab.run(t),"dhcp").code,"control");
 lab.configure(t,{approved:true});assert.equal(lab.run(t).pass,true);
});
test("unbound roles after deletion remain editable and cannot silently authorize a different host",()=>{
 for(const id of ["client","plc","dhcp","time","dns","web","log","edge"]){
  const t=lab.preset("OT");m.removeDevice(t,id);
  assert.ok(!Object.values(t.commission.bindings).includes(id));
  assert.ok(!edge(t)?.rules.some(r=>r.source===id||r.destination===id));
  const r=lab.run(m.parse(t));assert.equal(r.pass,false,id);
 }
});
test("strict versioned imports and configuration validation reject malformed service data atomically",()=>{
 const t=lab.preset(),before=m.copy(t);
 for(const edit of [{approved:1},{approved:"false"},{site:"OT"},{sample:"write"},{pool:"127.0.0.1"},
  {ttl:1.1},{threshold:-1},{stratum:17},{size:2,occupied:3},{startDay:100},{issuer:"<img>"},{name:"real.example.com"},
  {record:"example..test"},{logMode:"false"},{unknown:true},{bindings:{...t.commission.bindings,client:"web"}},
  {bindings:{...t.commission.bindings,other:"web"}},{bindings:null},{bindings:{}}]){
  assert.throws(()=>lab.configure(t,edit));assert.deepEqual(t,before);
 }
 for(const edit of [x=>delete x.commission,x=>delete x.commission.lease,x=>x.version=4,
  x=>edge(x).rules[0].destination="edge",x=>edge(x).rules[0].source=null,x=>edge(x).rules[0].source="missing"]){
  const x=m.copy(before);edit(x);assert.throws(()=>m.parse(x));
 }
 for(const project of [m.preset(),m.routedPreset(),m.ethernetPreset(),m.resiliencePreset()]){
  assert.deepEqual(m.parse(m.copy(project)),project);assert.ok(m.acceptance(project).every(r=>r.pass));
  assert.throws(()=>m.parse({...project,commission:t.commission}));
 }
});
test("service UI diagnoses both exercises, drops stale evidence and keeps runtime state out of storage",()=>{
 const fs=require("node:fs"),path=require("node:path"),{JSDOM}=require("jsdom"),dir=path.join(__dirname,"../sim");
 const dom=new JSDOM(fs.readFileSync(path.join(dir,"index.html"),"utf8"),{url:"https://example.test/sim/",runScripts:"outside-only"});
 const w=dom.window,$=id=>w.document.getElementById(id),click=id=>$(id).click();
 const edit=(id,v)=>{$(id).value=v;$(id).dispatchEvent(new w.Event("input",{bubbles:true}));};
 const draft=()=>JSON.parse(w.localStorage.getItem("zg-workspace-v1"));
 w.confirm=()=>true;
 for(const s of w.document.scripts)w.eval(fs.readFileSync(path.join(dir,s.getAttribute("src").split("?")[0]),"utf8"));
 click("commission-it");assert.match($("step-summary").textContent,/NXDOMAIN/);
 click("step-edit");assert.ok($("settings-dns").open);
 edit("svc-record","outside.example");click("service-apply");assert.match($("service-error").textContent,/test/);
 assert.equal($("service-export").disabled,true);
 edit("svc-record","portal.it.test");click("service-apply");
 assert.match($("service-score").textContent,/7\/7/);
 assert.deepEqual(device(draft(),"client").interfaces,[]);
 click("run-cases");assert.match($("cases").textContent,/2\/2/);
 click("commission-run");click("check-dns");assert.match($("step-summary").textContent,/cached/);
 assert.equal($("event-tools").hidden,true);
 click("ten-minutes");assert.equal($("service-export").disabled,true);
 click("run-cases");assert.match($("cases").textContent,/0\/2/);
 click("commission-ot");click("check-https");assert.match($("timeline").textContent,/TLS alert/);
 assert.doesNotMatch($("timeline").textContent,/GET \//);
 edit("svc-stratum","2");click("service-apply");assert.match($("service-score").textContent,/10\/10/);
 click("check-https");assert.match($("service-facts").textContent,/DNS SAN · history.ot.test/);
 click("check-ntp");assert.match($("service-facts").textContent,/T4 · Client receive/);
 click("check-guardTime");assert.match($("timeline").textContent,/deny/);
 click("restart");assert.equal($("service-export").disabled,true);assert.match($("service-state").textContent,/No lease/);
 click("resilience");assert.equal($("commissioning").hidden,true);click("run-cases");assert.match($("cases").textContent,/5\/5/);
 w.close();
});
