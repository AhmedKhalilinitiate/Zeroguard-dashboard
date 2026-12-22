const assert=require("node:assert/strict"),test=require("node:test"),m=require("../sim/engine.js");
const add=(t,id,role,zone="IT",vlan=10)=>m.addDevice(t,{id,role,zone,vlan});
const link=(t,id,a,b,vlan=10,kind="data")=>m.addLink(t,{id,a,b,vlan,kind});
const flow=(from="a",to="b",service="HTTPS",extra={})=>({from,to,service,...extra});
const baseline=(role)=>{const t=m.blank();add(t,"a","workstation");add(t,"middle",role);add(t,"b","server");link(t,"la","a","middle");link(t,"lb","middle","b");return t;};
for(const [role,kind] of Object.entries(m.roles))test("role contract: "+role,()=>{
 if(kind==="endpoint"||kind==="console"){const t=m.blank();add(t,"a",role);add(t,"b","server");link(t,"l","a","b");assert.equal(m.run(t,flow()).reason,"delivered");return;}
 if(kind==="sensor"||kind==="hostcontrol"){const t=baseline("switch");add(t,"sensor",role);add(t,"log","siem");link(t,"m","a","sensor",10,"mirror");link(t,"loglink","sensor","log",10,"telemetry");assert.equal(m.run(t,flow("a","b","HTTPS",{marker:true})).telemetry.length,1);assert.throws(()=>link(t,"bad","sensor","b"),/do not forward/);return;}
 const t=baseline(role),d=t.devices[1];if(kind==="policy")d.rules=[m.validateRule({from:"IT",to:"IT",service:"HTTPS",action:"allow"})];
 const normal=m.run(t,flow("a","b","HTTPS",{authorized:true}));assert.equal(normal.reason,"delivered");
 if(kind==="policy"){d.rules.unshift({from:"any",to:"any",service:"any",action:"deny"});assert.equal(m.run(t,flow()).reason,"policy");}
 if(["inline","dlp","web"].includes(kind)){d.mode="prevent";assert.equal(m.run(t,flow("a","b","HTTPS",{marker:true})).reason,"control");}
 if(kind==="web"||kind==="proxy")assert.equal(m.run(t,flow("a","b","DNS")).reason,"control");
 if(kind==="access")assert.equal(m.run(t,flow()).reason,"control");
 if(kind==="diode")assert.equal(m.run(t,flow("b","a")).reason,"control");
 d.online=false;assert.equal(m.run(t,flow()).reason,"path");
});
test("preset acceptance, failure, telemetry and edit roundtrip",()=>{
 for(const z of ["IT","OT"]){const t=m.preset(z);assert.ok(m.acceptance(t).every(x=>x.pass));assert.deepEqual(m.parse(m.copy(t)),t);
 const marker=flow("client","service","HTTPS",{marker:true});assert.equal(m.run(t,marker).telemetry.length,1);t.devices.find(d=>d.id==="collector").online=false;assert.equal(m.run(t,marker).telemetry.length,0);
 t.links.find(l=>l.id==="l3").up=false;assert.equal(m.run(t,marker).reason,"path");t.links.find(l=>l.id==="l3").up=true;
 t.devices.find(d=>d.id==="edge").mode="prevent";assert.equal(m.run(t,marker).reason,"control");}
});
test("VLAN separation and explicit unprotected-cross-zone result",()=>{
 const t=baseline("switch");t.devices[2].zone="DMZ";assert.equal(m.run(t,flow()).reason,"design");
 t.devices[2].vlan=20;assert.equal(m.run(t,flow()).reason,"path");
 t.links[1].vlan=20;assert.equal(m.run(t,flow()).reason,"path");
 t.devices[1].role="router";assert.equal(m.run(t,flow()).reason,"design");
});
test("bad project and role inputs rejected",()=>{
 const t=m.preset();assert.throws(()=>m.addDevice(t,{id:"__proto__",role:"server",zone:"IT"}));assert.throws(()=>m.addLink(t,{id:"bad",a:"client",b:"service",vlan:5000}));assert.throws(()=>m.parse({version:1,devices:[],links:[{}],cases:[]}));assert.throws(()=>m.validateRule({from:"OT",to:"DMZ",service:"bad",action:"allow"}));
});
test("OT endpoint containment is review; IT synthetic block",()=>{
 const t=baseline("switch");add(t,"sensor","edr");link(t,"m","a","sensor",10,"mirror");t.devices.at(-1).mode="prevent";const c=flow("a","b","HTTPS",{marker:true});assert.equal(m.run(t,c).reason,"control");t.devices[0].zone=t.devices[2].zone="OT";assert.equal(m.run(t,c).reason,"delivered");assert.equal(m.run(t,c).events[0].action,"review");
});
test("workspace DOM exercise: add device/link, trace, outage and test export",()=>{
 const fs=require("node:fs"),path=require("node:path"),{JSDOM}=require("jsdom"),dir=path.join(__dirname,"../sim");
 const dom=new JSDOM(fs.readFileSync(path.join(dir,"index.html"),"utf8"),{url:"https://example.test/sim/",runScripts:"outside-only"}),w=dom.window,$=id=>w.document.getElementById(id);
 for(const f of ["engine.js","ui.js"])w.eval(fs.readFileSync(path.join(dir,f),"utf8"));
 const set=(id,v)=>$(id).value=v, submit=id=>$(id).dispatchEvent(new w.Event("submit",{bubbles:true,cancelable:true}));
 set("from","client");set("to","service");set("service","HTTPS");submit("flow-form");assert.match($("trace").textContent,/DELIVERED/);
 $("run-cases").click();assert.match($("cases").textContent,/3\/3 passed/);assert.equal($("evidence").disabled,false);
 w.URL.createObjectURL=()=> "blob:test";w.URL.revokeObjectURL=()=>{};w.HTMLAnchorElement.prototype.click=function(){assert.equal(this.download,"zeroguard-acceptance.json")};$("evidence").click();
 set("device-id","workstation2");set("role","workstation");set("zone","OT");submit("device-form");assert.match($("devices").textContent,/workstation2/);assert.equal($("evidence").disabled,true);
 set("link-from","workstation2");set("link-to","sw1");submit("link-form");assert.match($("links").textContent,/workstation2/);
 set("from","workstation2");set("to","service");set("service","HTTPS");submit("flow-form");assert.match($("trace").textContent,/DELIVERED/);
 const power=[...$("devices").querySelectorAll(".card")].find(x=>x.textContent.startsWith("edge"));power.querySelector("button").click();submit("flow-form");assert.match($("trace").textContent,/PATH/);w.close();
});
