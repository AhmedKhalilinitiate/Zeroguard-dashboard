const assert=require("node:assert/strict"),test=require("node:test"),m=require("../sim/engine.js");
const device=(t,id,role,zone="IT")=>m.addDevice(t,{id,role,zone});
const link=(t,id,a,b,vlan=10)=>m.addLink(t,{id,a,b,vlan});
const ip=(t,id,cable,address,gateway="",prefix=24)=>m.setInterface(t,id,cable,{ip:address,prefix,gateway});
const find=(t,id)=>t.devices.find(d=>d.id===id);
const flow=(from="client",to="remote",service="HTTPS",extra={})=>({from,to,service,...extra});
const pair=(middle="switch")=>{const t=m.blank("ipv4");device(t,"a","workstation");device(t,"mid",middle);device(t,"b","server");
 link(t,"la","a","mid");link(t,"lb","mid","b");ip(t,"a","la","10.0.0.10");ip(t,"b","lb","10.0.0.20");return t;};
test("both routed examples independently verify symmetric request/reply and preserve v2 JSON",()=>{
 for(const track of ["IT","OT"]){const t=m.routedPreset(track);assert.equal(t.version,2);assert.deepEqual(m.parse(m.copy(t)),t);
 const results=m.acceptance(t);assert.equal(results.length,track==="OT"?4:3);assert.ok(results.every(r=>r.pass));
 const result=m.run(t,flow());assert.equal(result.reason,"delivered");assert.equal(result.returnReason,"delivered");assert.equal(result.symmetric,true);
 assert.deepEqual(result.path,["client","sw1","edge","sw2","core","remote"]);assert.deepEqual(result.returnPath,[...result.path].reverse());
 assert.deepEqual(result.routeDecisions.map(r=>[r.device,r.type]),[["client","gateway"],["edge","static"],["core","connected"],["remote","gateway"],["core","static"],["edge","connected"]]);}
});
test("legacy projects remain unmodified and explicitly use forward-only graph model",()=>{
 const t=m.preset("OT");assert.equal(t.version,1);assert.deepEqual(m.parse(m.copy(t)),t);assert.ok(m.acceptance(t).every(r=>r.pass));assert.match(m.run(t,flow("client","service")).why,/no TCP state/);
});
test("same-subnet endpoint delivery does not use a default gateway or routed hop",()=>{
 const t=m.routedPreset("OT");ip(t,"client","l1","10.10.10.20");ip(t,"plc","local","10.10.10.30");find(t,"edge").online=false;
 const r=m.run(t,flow("client","plc","OPC UA"));assert.equal(r.reason,"delivered");assert.deepEqual(r.path,["client","sw1","plc"]);assert.equal(r.routeDecisions[0].type,"connected");
});
test("an off-subnet destination needs an on-link, non-self default gateway",()=>{
 for(const gateway of ["","10.200.1.1","10.10.10.20"]){const t=m.routedPreset();ip(t,"client","l1","10.10.10.20",gateway);const r=m.run(t,flow());assert.equal(r.reason,"route");}
 const t=m.routedPreset();ip(t,"client","l1","10.10.10.20","10.10.10.99");assert.equal(m.run(t,flow()).reason,"neighbor");
});
test("missing destination default route is a return failure, never a delivered session",()=>{
 const t=m.routedPreset();ip(t,"remote","l6","10.10.30.20");const r=m.run(t,flow());assert.equal(r.reason,"return");assert.equal(r.returnReason,"route");assert.equal(r.path.at(-1),"remote");assert.match(r.why,/Forward delivered; reply failed/);
 assert.equal(m.run(t,flow("client","remote","HTTPS",{reply:false})).reason,"delivered");
});
test("router static route removal and unreachable explicit next hop fail decisively",()=>{
 const t=m.routedPreset();find(t,"edge").routes=[];assert.equal(m.run(t,flow()).reason,"route");
 m.addRoute(t,"edge",{network:"10.10.30.0",prefix:24,nextHop:"10.10.99.1",link:"l3"});assert.equal(m.run(t,flow()).reason,"route");
});
test("longest prefix precedes route type and no route fallback occurs after neighbor failure",()=>{
 const t=m.routedPreset();m.addRoute(t,"edge",{network:"0.0.0.0",prefix:0,nextHop:"10.10.20.99",link:"l3"});
 assert.equal(m.run(t,flow()).reason,"delivered");
 m.addRoute(t,"edge",{network:"10.10.30.20",prefix:32,nextHop:"10.10.20.99",link:"l3"});
 const r=m.run(t,flow());assert.equal(r.reason,"neighbor");assert.ok(r.routeDecisions.some(d=>d.device==="edge"&&d.prefix==="10.10.30.20/32"));
});
test("equal-prefix connected route wins over static; ambiguous connected routes are explicit",()=>{
 const t=m.routedPreset();m.addRoute(t,"edge",{network:"10.10.20.0",prefix:24,nextHop:"10.10.20.99",link:"l3"});
 assert.equal(m.run(t,flow("client","service")).reason,"delivered");
 device(t,"extra","switch","DMZ");link(t,"extra-cable","edge","extra",21);ip(t,"edge","extra-cable","10.10.20.2");
 const r=m.run(t,flow("client","service"));assert.equal(r.reason,"route");assert.match(r.why,/ambiguous/);
});
test("duplicate neighbor address on the same L2 segment fails rather than arbitrarily selecting a device",()=>{
 const t=m.routedPreset();device(t,"extra","server","DMZ");link(t,"dup","sw2","extra",20);ip(t,"extra","dup","10.10.20.20");
 const r=m.run(t,flow("client","service"));assert.equal(r.reason,"neighbor");assert.match(r.why,/duplicate IP/);
});
test("endpoints do not bridge between data links during neighbor discovery",()=>{
 const t=pair("workstation");ip(t,"mid","la","10.0.0.30");ip(t,"mid","lb","10.0.0.31");
 assert.equal(m.run(t,flow("a","b")).reason,"neighbor");
});
test("VLAN discontinuity, unplugged interface, router outage and endpoint outage",()=>{
 const t=m.routedPreset();t.links.find(l=>l.id==="l2").vlan=999;assert.equal(m.run(t,flow()).reason,"neighbor");
 t.links.find(l=>l.id==="l2").vlan=10;t.links.find(l=>l.id==="l1").up=false;assert.equal(m.run(t,flow()).reason,"neighbor");
 t.links.find(l=>l.id==="l1").up=true;find(t,"core").online=false;assert.equal(m.run(t,flow()).reason,"neighbor");
 find(t,"core").online=true;find(t,"remote").online=false;assert.equal(m.run(t,flow()).reason,"offline");
});
test("most-specific static route can create a routing loop and is bounded with a diagnostic",()=>{
 const t=m.routedPreset();m.addRoute(t,"core",{network:"10.10.30.20",prefix:32,nextHop:"10.10.20.1",link:"l5"});
 const r=m.run(t,flow());assert.equal(r.reason,"loop");assert.match(r.why,/loop detected/);assert.ok(r.path.length<25);
});
test("ordered policy rejects first match, and reply via a different firewall lacks session state",()=>{
 const t=m.routedPreset();find(t,"edge").rules.unshift(m.validateRule({from:"OT",to:"Management",service:"HTTPS",action:"deny"}));
 assert.equal(m.run(t,flow()).reason,"policy");find(t,"edge").rules.shift();
 device(t,"alt","ngfw","Management");link(t,"alt20","alt","sw2",20);link(t,"alt10","alt","sw1",10);ip(t,"alt","alt20","10.10.20.253");ip(t,"alt","alt10","10.10.10.253");
 find(t,"core").routes=[];m.addRoute(t,"core",{network:"0.0.0.0",prefix:0,nextHop:"10.10.20.253",link:"l5"});
 find(t,"alt").rules.push(m.validateRule({from:"any",to:"any",service:"any",action:"allow"}));
 const r=m.run(t,flow());assert.equal(r.reason,"return");assert.equal(r.returnReason,"policy");assert.match(r.why,/reply lacks matching state/);
});
test("routed synthetic marker raises passive telemetry and a prevention event without real traffic",()=>{
 const t=m.routedPreset();find(t,"edge").mode="prevent";const r=m.run(t,flow("client","service","HTTPS",{marker:true}));
 assert.equal(r.reason,"control");assert.ok(r.events.some(e=>e.device==="sensor"&&e.action==="alert"));assert.ok(r.events.some(e=>e.device==="edge"&&e.action==="blocked"));assert.equal(r.telemetry.length,1);
});
test("one-way link cannot claim a bidirectional session through a diode",()=>{
 const t=pair("diode");assert.equal(m.run(t,flow("a","b","HTTPS",{reply:false})).reason,"delivered");
 const r=m.run(t,flow("a","b"));assert.equal(r.reason,"return");assert.equal(r.returnReason,"control");
});
test("unprotected cross-zone delivery is a design outcome, not a firewall block",()=>{
 const t=pair();find(t,"b").zone="DMZ";assert.equal(m.run(t,flow("a","b")).reason,"design");
});
test("multi-interface endpoints require an explicit selection",()=>{
 const t=m.routedPreset();device(t,"unused","switch","OT");link(t,"extra","client","unused",40);ip(t,"client","extra","10.40.0.20");
 assert.equal(m.run(t,flow()).reason,"address");
 assert.equal(m.run(t,flow("client","remote","HTTPS",{sourceInterface:"l1"})).reason,"delivered");
 assert.equal(m.run(t,flow("client","remote","HTTPS",{sourceInterface:"bogus"})).reason,"address");
});
test("strict address/route syntax, import validation, removal of dependent configuration",()=>{
 const t=m.routedPreset();
 for(const bad of ["10.0.0.256","010.0.0.1","10.10.10.0","10.10.10.255","224.0.0.1"])assert.throws(()=>ip(t,"client","l1",bad));
 assert.throws(()=>ip(t,"client","l1","10.1.1.2","",31));
 assert.throws(()=>ip(t,"sw1","l1","10.1.1.2"));
 assert.throws(()=>ip(t,"edge","l2","10.10.10.1","10.10.10.2"));
 assert.throws(()=>m.addRoute(t,"edge",{network:"10.0.0.1",prefix:24,nextHop:"10.10.20.2",link:"l3"}));
 assert.throws(()=>m.addRoute(t,"edge",{network:"10.10.30.0",prefix:24,nextHop:"10.10.20.2",link:"l3"}));
 const bad=m.copy(t);bad.devices[0].interfaces.push({...bad.devices[0].interfaces[0]});assert.throws(()=>m.parse(bad));
 m.addCase(t,flow("client","remote","HTTPS",{sourceInterface:"l1",targetInterface:"l6",want:"delivered"}));
 m.removeLink(t,"l1");assert.equal(find(t,"client").interfaces.length,0);assert.ok(!t.cases.some(c=>c.sourceInterface==="l1"));assert.deepEqual(m.parse(m.copy(t)),t);
 m.removeDevice(t,"core");assert.ok(!t.links.some(l=>l.a==="core"||l.b==="core"));assert.deepEqual(m.parse(m.copy(t)),t);
});
test("routed UI: load example, trace, modify gateway, edit routes, save acceptance evidence",()=>{
 const fs=require("node:fs"),path=require("node:path"),{JSDOM}=require("jsdom"),dir=path.join(__dirname,"../sim");
 const dom=new JSDOM(fs.readFileSync(path.join(dir,"index.html"),"utf8"),{url:"https://example.test/sim/",runScripts:"outside-only"}),w=dom.window,$=id=>w.document.getElementById(id);
 for(const f of ["engine.js","ui.js"])w.eval(fs.readFileSync(path.join(dir,f),"utf8"));
 w.confirm=()=>true;
 const set=(id,v)=>{$(id).value=v;$(id).dispatchEvent(new w.Event("change",{bubbles:true}));};
 const submit=id=>$(id).dispatchEvent(new w.Event("submit",{bubbles:true,cancelable:true}));
 assert.equal($("ip-config").hidden,true);$("routed-ot").click();assert.equal($("ip-config").hidden,false);assert.match($("model-mode").textContent,/Routed IPv4/);
 $("run-cases").click();assert.match($("cases").textContent,/4\/4 passed/);assert.equal($("evidence").disabled,false);
 set("from","client");set("to","remote");set("service","HTTPS");submit("flow-form");assert.match($("trace").textContent,/DELIVERED/);assert.match($("trace").textContent,/Reply · delivered/);assert.match($("trace").textContent,/10\.10\.30\.0\/24/);
 set("ip-device","client");set("ip-link","l1");assert.equal($("ip-address").value,"10.10.10.20");set("ip-gateway","");submit("interface-form");assert.equal($("evidence").disabled,true);submit("flow-form");assert.match($("trace").textContent,/no default gateway/);
 set("ip-gateway","10.10.10.1");submit("interface-form");submit("flow-form");assert.match($("trace").textContent,/DELIVERED/);
 set("route-device","edge");set("route-link","l3");set("route-network","10.10.30.20");set("route-prefix","32");set("route-next-hop","10.10.20.99");submit("route-form");submit("flow-form");assert.match($("trace").textContent,/NEIGHBOR/);
 const route=[...$("route-list").querySelectorAll(".link-row")].find(r=>r.textContent.includes("10.10.30.20/32"));route.querySelector("button").click();submit("flow-form");assert.match($("trace").textContent,/DELIVERED/);
 $("run-cases").click();assert.match($("cases").textContent,/4\/4 passed/);w.URL.createObjectURL=()=> "blob:ipv4";w.URL.revokeObjectURL=()=>{};w.HTMLAnchorElement.prototype.click=function(){assert.equal(this.download,"zeroguard-acceptance.json")};$("evidence").click();
 const project=JSON.parse(w.localStorage.getItem("zg-workspace-v1"));assert.equal(project.version,2);assert.deepEqual(m.parse(project),project);
 $("it").click();assert.equal($("ip-config").hidden,true);$("run-cases").click();assert.match($("cases").textContent,/2\/2 passed/);
 w.close();
});
