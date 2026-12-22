// Loaded by the existing sim_ipv4.test.cjs CI entry point.
const test=require("node:test"),assert=require("node:assert/strict"),m=require("../sim/engine.js");
const {eth}=m, campus=()=>m.ethernetPreset(), flow=(t,i=0,extra={},session)=>m.run(t,{...t.cases[i],...extra},session);
const device=(t,id)=>t.devices.find(d=>d.id===id),cable=(t,id)=>t.links.find(l=>l.id===id);
const trunk=(allowed=[10,20],native=null)=>({mode:"trunk",allowed,native});
const act=(r,action)=>r.packets.filter(p=>p.action===action);
const frames=(r,protocol)=>act(r,"frame").filter(p=>!protocol||p.protocol===protocol);
const ip=(t,id,link,address,gateway="")=>m.setInterface(t,id,link,{ip:address,prefix:24,gateway});
const add=(t,id,role="switch")=>m.addDevice(t,{id,role,zone:"OT"});
const wire=(t,id,a,b,vlan=10)=>m.addLink(t,{id,a,b,vlan});
function chain(role){
 const t=m.blank("ethernet");
 add(t,"a","workstation");add(t,"mid",role);add(t,"b","server");
 wire(t,"la","a","mid");wire(t,"lb","mid","b");
 ip(t,"a","la","10.0.0.10");ip(t,"b","lb","10.0.0.20");
 m.addCase(t,{from:"a",to:"b",service:"HTTPS",want:"delivered"});
 return t;
}
test("Ethernet v3 round-trips and a v2 upgrade does not modify source projects",()=>{
 for(const z of ["OT","IT"]){
  const old=m.routedPreset(z),before=m.copy(old),t=m.toEthernet(old);
  assert.equal(t.version,3);assert.deepEqual(old,before);
  assert.deepEqual(m.parse(m.copy(t)),t);assert.ok(m.acceptance(t).every(r=>r.pass));
  assert.equal(m.parse(before).version,2);
 }
 const t=campus();assert.deepEqual(m.parse(m.copy(t)),t);
 assert.throws(()=>m.toEthernet(m.preset()));
 assert.throws(()=>m.setLinkVlan(t,"uplink",30));
});
test("healthy campus and two independent failures on a pruned trunk, then repair",()=>{
 const t=m.ethernetPreset(true),broken=m.acceptance(t);
 assert.deepEqual(broken.map(r=>r.pass),[false,true,true,true,false,true,true,true]);
 assert.match(broken[0].why,/Ingress excludes VLAN 10/);
 assert.ok(act(broken[4],"prune").some(p=>p.link==="uplink"));
 m.setPort(t,"east","uplink",trunk());
 const healthy=m.acceptance(t);
 assert.deepEqual(healthy.map(r=>r.reason),["delivered","delivered","neighbor","delivered","policy","control","ttl","refused"]);
 assert.ok(healthy.every(r=>r.pass));
});
test("an overlapping subnet on isolated VLAN 20 receives no VLAN 10 broadcast",()=>{
 const t=campus(),r=flow(t);
 assert.deepEqual(frames(r,"ARP request").map(p=>p.link).sort(),["e1","inside","uplink","w1"]);
 assert.ok(frames(r).every(p=>p.vlan===10&&p.tag===(p.link==="uplink"?10:null)));
 assert.ok(frames(r,"ARP request").every(p=>p.dst==="ff:ff:ff:ff:ff:ff"));
 assert.deepEqual(frames(r,"ARP reply").map(p=>p.link),["e1","uplink","w1"]);
 assert.ok(!frames(flow(t,2)).some(p=>p.link==="e1"));
 m.setPort(t,"east","e1",{mode:"access",vlan:20});
 assert.equal(flow(t,2).reason,"design");
 assert.equal(m.acceptance(t)[2].pass,false);
});
test("native VLAN is untagged, non-native stays tagged and mismatches are guarded",()=>{
 const t=campus();
 m.setPort(t,"west","uplink",trunk([20,10],10));
 assert.match(flow(t).why,/native VLAN mismatch/);
 m.setPort(t,"east","uplink",trunk([10,20],10));
 assert.equal(flow(t).reason,"delivered");
 assert.ok(frames(flow(t)).every(p=>p.tag===null));
 assert.ok(frames(flow(t,1)).filter(p=>p.link==="uplink").every(p=>p.tag===20));
 m.setPort(t,"east","uplink",{mode:"access",vlan:10});
 assert.match(flow(t).why,/access\/trunk mismatch/);
 m.setPort(t,"west","uplink",{mode:"access",vlan:20});
 assert.ok(act(flow(t),"prune").some(p=>p.link==="uplink"));
 assert.match(flow(t,1).why,/access VLAN mismatch/);
});
test("exhaustive two-switch access and tagged-trunk matrix agrees with membership intersection",()=>{
 let n=0;
 for(const src of [10,20,30])for(const dst of [10,20,30])
 for(let left=1;left<8;left++)for(let right=1;right<8;right++){
  const ids=bits=>[10,20,30].filter((_,i)=>bits&(1<<i));
  const t=campus();
  m.setPort(t,"west","w1",{mode:"access",vlan:src});
  m.setPort(t,"east","e1",{mode:"access",vlan:dst});
  m.setPort(t,"west","uplink",trunk(ids(left)));
  m.setPort(t,"east","uplink",trunk(ids(right)));
  const expect=src===dst&&ids(left&right).includes(src);
  const r=flow(t);
  assert.equal(r.reason,expect?"delivered":"neighbor",JSON.stringify({src,dst,left,right}));
  assert.equal(frames(r).some(p=>p.peer==="plc"),expect);
  n++;
 }
 assert.equal(n,441);
});
test("ARP lifecycle, independent aging, unknown unicast flood and passive cache snapshots",()=>{
 const t=campus(),s=eth.session(),run=()=>flow(t,0,{},s);
 const cold=run();assert.equal(act(cold,"arp-request").length,1);assert.equal(act(cold,"arp-reply").length,1);
 assert.equal(eth.tables(s).mac.length,4);assert.equal(eth.tables(s).arp.length,2);
 eth.tables(s).arp[0].mac="bad";
 const warm=run();assert.equal(act(warm,"arp-request").length,0);assert.equal(act(warm,"arp-hit").length,2);
 assert.ok(!frames(warm).some(p=>p.link==="inside"));assert.equal(warm.reason,"delivered");
 assert.equal(eth.advance(s,299).length,0);assert.equal(eth.advance(s,1).length,4);
 assert.equal(eth.tables(s).arp.length,2);
 const unknown=run();assert.equal(unknown.reason,"delivered");
 assert.ok(act(unknown,"flood").some(p=>p.detail.includes("Unknown unicast")));
 assert.ok(frames(unknown,"IPv4").some(p=>p.link==="inside"));
 assert.equal(eth.advance(s,298).length,2);assert.equal(eth.tables(s).arp.length,0);
 assert.equal(act(run(),"arp-request").length,1);
 eth.flush(s,"mac");assert.equal(eth.tables(s).mac.length,0);
 eth.flush(s,"arp");assert.equal(eth.tables(s).arp.length,0);
 for(const v of [-1,0.5,NaN,true,"1",100000])assert.throws(()=>eth.advance(s,v));
});
test("administrative changes invalidate learned state and test runs remain isolated",()=>{
 const t=campus(),s=eth.session();flow(t,0,{},s);const saved=eth.tables(s);
 assert.deepEqual(m.acceptance(t),m.acceptance(t));
 assert.deepEqual(eth.tables(s),saved);assert.equal(m.acceptance(t)[0].clock,1);
 cable(t,"uplink").up=false;
 const r=flow(t,0,{},s);assert.equal(r.reason,"neighbor");assert.equal(act(r,"arp-hit").length,0);
 assert.equal(eth.tables(s).arp.length,0);
 cable(t,"uplink").up=true;device(t,"east").online=false;assert.equal(flow(t,0,{},s).reason,"neighbor");
 device(t,"east").online=true;assert.equal(flow(t,0,{},s).reason,"delivered");
 assert.ok(!JSON.stringify(t).includes("expires"));
});
test("MAC binding enforces before learning and a different block cannot satisfy an edge-specific test",()=>{
 const t=campus(),s=eth.session();
 m.setPort(t,"west","w1",{mode:"access",vlan:10,secureMac:"02:00:00:00:01:23"});
 const r=flow(t,0,{},s);assert.equal(r.reason,"control");
 assert.equal(act(r,"drop")[0].device,"west");assert.equal(eth.tables(s).mac.length,0);
 assert.equal(eth.tables(s).arp.length,0);assert.equal(frames(r).length,1);
 const marker=m.acceptance(t)[5];assert.equal(marker.reason,"control");assert.equal(marker.eventMatched,false);assert.equal(marker.pass,false);
 m.setPort(t,"west","w1",{mode:"access",vlan:10,secureMac:eth.mac("hmi","w1").toUpperCase()});
 assert.equal(m.acceptance(t)[5].pass,true);
});
test("per-VLAN FDBs, ingress exclusion, stable addresses and cable order independence",()=>{
 const t=campus(),s=eth.session();const before=flow(t);
 t.devices.reverse();t.links.reverse();assert.deepEqual(flow(t),before);
 flow(t,0,{},s);flow(t,1,{},s);
 const rows=eth.tables(s).mac.filter(r=>r.device==="west");
 assert.deepEqual(rows.map(r=>r.vlan).sort(),[10,10,20,20]);
 for(const r of rows)assert.match(r.mac,/^02(:[0-9a-f]{2}){5}$/);
 assert.deepEqual(frames(before,"IPv4").map(p=>p.link),["w1","uplink","e1","e1","uplink","w1"]);
});
test("gateway ARP targets the local next hop and each router rewrites the Ethernet header",()=>{
 const t=m.toEthernet(m.routedPreset()),r=flow(t,3);
 assert.equal(r.reason,"delivered");assert.equal(r.ackReason,"delivered");
 assert.deepEqual(act(r,"arp-request").map(p=>p.device),["client","edge","core"]);
 const syn=frames(r,"IPv4").filter(p=>p.flags==="SYN");
 assert.deepEqual(syn.map(p=>p.ttl),[64,64,63,63,62]);
 assert.ok(syn.every(p=>p.destinationIP==="10.10.30.20"));
 assert.deepEqual(syn.map(p=>p.src),["client/l1","client/l1","edge/l3","edge/l3","core/l6"].map(s=>eth.mac(...s.split("/"))));
 assert.deepEqual(r.ackPath,r.path);
});
test("duplicate owners fail, isolated duplicate permitted, no forwarding through an endpoint",()=>{
 const t=campus();ip(t,"desk","e2","10.10.10.11");assert.equal(flow(t).reason,"delivered");
 m.setPort(t,"east","e2",{mode:"access",vlan:10});assert.match(flow(t).why,/duplicate IP/);
 ip(t,"desk","e2","10.10.10.10");assert.match(flow(t).why,/duplicate IP/);
 assert.equal(flow(chain("workstation")).reason,"neighbor");
});
test("a reachable Ethernet loop is bounded, clears state and is not silently treated as STP",()=>{
 const t=campus(),s=eth.session();add(t,"third");wire(t,"alt1","west","third");wire(t,"alt2","third","east");
 const r=flow(t,0,{},s);assert.equal(r.reason,"loop");assert.match(r.why,/STP/);assert.ok(r.packets.length<100);
 assert.deepEqual(eth.tables(s),{time:1,mac:[],arp:[]});
 assert.equal(flow(t,1).reason,"delivered");cable(t,"alt1").up=false;assert.equal(flow(t).reason,"delivered");
});

test("ICMP echo fields correspond and TTL is decremented only at router boundaries",()=>{
 const t=campus(),r=flow(t,0,{ttl:1}),echo=frames(r,"IPv4");
 assert.equal(r.reason,"delivered");
 assert.deepEqual(echo.map(p=>p.type),[8,8,8,0,0,0]);
 assert.ok(echo.every(p=>p.code===0&&p.identifier===echo[0].identifier&&p.sequence===echo[0].sequence&&p.ttl===1));
 assert.equal(flow(t,0,{reply:false}).returnReason,null);
 const expired=flow(t,6);assert.equal(expired.reason,"ttl");assert.equal(act(expired,"ttl")[0].device,"edge");
 assert.ok(!frames(expired).some(p=>p.link==="outside"));
 assert.equal(flow(t,6,{ttl:2}).reason,"delivered");
});
for(const [service,port] of Object.entries(m.tcpPorts))test("TCP handshake and closed listener · "+service,()=>{
 const t=chain("switch"),r=flow(t,0,{service});
 const [syn,synack,ack]=frames(r,"IPv4").filter(p=>p.device!=="mid");
 assert.equal(r.ackReason,"delivered");
 assert.deepEqual([syn.flags,synack.flags,ack.flags],["SYN","SYN-ACK","ACK"]);
 assert.equal(syn.destinationPort,port);assert.equal(synack.sourcePort,port);
 assert.equal(synack.destinationPort,syn.sourcePort);assert.equal(ack.sourcePort,syn.sourcePort);
 assert.equal(syn.sequence+1,synack.ack);assert.equal(ack.sequence,synack.ack);assert.equal(ack.ack,synack.sequence+1);
 m.setClosedServices(t,"b",[service]);
 const closed=flow(t,0,{service}),rst=frames(closed,"IPv4").find(p=>p.direction==="reply");
 assert.equal(rst.flags,"RST-ACK");assert.equal(rst.sequence,0);assert.equal(rst.ack,syn.sequence+1);
 assert.equal(closed.reason,"refused");assert.equal(closed.ackReason,null);
 const forward=flow(t,0,{service,reply:false});
 assert.equal(forward.reason,"delivered");assert.match(forward.why,/Only SYN/);
 assert.ok(frames(forward,"IPv4").every(p=>p.flags==="SYN"));
});
test("a lost RST or SYN-ACK cannot prove a refusal or a connection, and UDP labels do not imply TCP",()=>{
 const t=campus();ip(t,"history","outside","10.10.30.10");
 for(const list of [[],["HTTPS"]]){
  m.setClosedServices(t,"history",list);const r=flow(t,3);
  assert.equal(r.reason,"return");assert.equal(r.returnReason,"route");assert.equal(r.ackReason,null);
 }
 const dns=flow(t,0,{service:"DNS"});
 assert.equal(dns.reason,"delivered");assert.equal(dns.ackReason,null);
 assert.ok(frames(dns,"IPv4").every(p=>p.transport==="service label"&&!p.flags));
});
test("a reply skipping the original firewall cannot verify symmetric inspection, even within one zone",()=>{
 const t=campus();
 device(t,"history").zone="OT";device(t,"edge").rules[0].to="OT";
 add(t,"alt","router");add(t,"south");
 m.removeLink(t,"outside");
 for(const [id,a,b] of [["outside","south","history"],["extra","edge","south"],["rg","south","alt"],["return","alt","west"]])
  wire(t,id,a,b,id==="return"?10:30);
 ip(t,"history","outside","10.10.30.10","10.10.30.2");
 ip(t,"edge","extra","10.10.30.1");ip(t,"alt","rg","10.10.30.2");ip(t,"alt","return","10.10.10.2");
 const r=flow(t,3);assert.equal(r.reason,"return");assert.equal(r.returnReason,"design");assert.equal(r.ackReason,null);
 assert.ok(r.path.includes("edge")&&!r.returnPath.includes("edge"));
});
test("security gates precede further forwarding, passive telemetry and ARP diode behavior",()=>{
 const t=campus(),blocked=flow(t,5);
 assert.equal(blocked.telemetry.length,1);assert.equal(blocked.telemetry[0].collector,"collector");
 assert.ok(!frames(blocked).some(p=>p.link==="outside"));
 const denied=flow(t,4);
 assert.equal(denied.reason,"policy");assert.ok(!frames(denied).some(p=>p.link==="outside"));
 const nac=chain("nac");
 assert.equal(flow(nac).reason,"control");assert.equal(flow(nac,0,{authorized:true}).reason,"delivered");
 assert.ok(!frames(flow(nac),"IPv4").some(p=>p.link==="lb"));
 const diode=flow(chain("diode"),0,{reply:false});
 assert.equal(diode.reason,"control");assert.match(diode.why,/ARP reply/);assert.equal(frames(diode,"IPv4").length,0);
});
test("strict v3 schema rejects malformed ports, ACLs, listeners, assertions and TTL",()=>{
 const t=campus(),before=m.copy(t);
 for(const input of [null,false,{},trunk([]),trunk([1,1]),trunk([true]),trunk(["1"]),trunk([1],2),
   trunk([4095]),trunk([0]),trunk([12.5]),{...trunk(),secureMac:"02:00:00:00:00:01"},{mode:"access",vlan:10,allowed:[10]}])
  assert.throws(()=>m.setPort(t,"west","uplink",input));
 for(const secureMac of [null,[],{},42,"","01:00:00:00:00:01","00:00:00:00:00:00","ff:ff:ff:ff:ff:ff"])
  assert.throws(()=>m.setPort(t,"west","w1",{mode:"access",vlan:10,secureMac}));
 assert.throws(()=>m.setPort(t,"west","w1",trunk()));
 assert.throws(()=>m.setPort(t,"hmi","w1",{mode:"access",vlan:10}));
 for(const v of [true,"64",null,0,256,3.5])assert.throws(()=>flow(t,0,{ttl:v}));
 for(const mutate of [x=>delete x.links[0].ports,x=>delete x.links[0].ports.a,x=>x.links[0].vlan=10,
  x=>x.links[0].ports.b.vlan=false,x=>x.devices[0].role=["hmi"],x=>x.devices[0].interfaces[0].prefix=[24],
  x=>x.cases[0].expectEvent={action:"alert",device:"east",link:"w1"},x=>x.cases[1].expectEvent={action:"made-up",device:"west"},
  x=>x.devices[0].closedServices=["DNS"],x=>x.devices[0].closedServices=["HTTPS","HTTPS"],
  x=>x.devices[1].closedServices=["HTTPS"],x=>x.cases[0].ttl=false]){
  const bad=m.copy(t);mutate(bad);assert.throws(()=>m.parse(bad));
 }
 assert.deepEqual(t,before);
});
test("removing links or devices cleans dependent test event selectors without weakening them",()=>{
 const t=campus();m.removeLink(t,"e1");assert.ok(!t.cases.some(c=>c.expectEvent?.link==="e1"));
 m.removeDevice(t,"edge");assert.ok(!t.cases.some(c=>c.expectEvent?.device==="edge"));
 assert.deepEqual(m.parse(m.copy(t)),t);
});
test("browser controls run the repair, evidence guards, packet inspector, sessions, listeners and project migration",()=>{
 const fs=require("node:fs"),path=require("node:path"),{JSDOM}=require("jsdom"),dir=path.join(__dirname,"../sim");
 const dom=new JSDOM(fs.readFileSync(path.join(dir,"index.html"),"utf8"),{url:"https://example.test/sim/",runScripts:"outside-only"});
 const w=dom.window,$=id=>w.document.getElementById(id),errors=[];
 w.addEventListener("error",e=>errors.push(e.message));
 for(const script of w.document.scripts)w.eval(fs.readFileSync(path.join(dir,script.getAttribute("src").split("?")[0]),"utf8"));
 w.confirm=()=>true;
 const set=(id,v)=>{$(id).value=v;$(id).dispatchEvent(new w.Event("change",{bubbles:true}));};
 const submit=id=>$(id).dispatchEvent(new w.Event("submit",{bubbles:true,cancelable:true}));
 const suite=n=>{$("run-cases").click();assert.ok($("cases").textContent.includes(n+" passed"),$("cases").textContent);};
 $("repair").click();suite("6/8");submit("flow-form");assert.match($("timeline").textContent,/Ingress excludes/);
 set("port","east/uplink");set("allowed","10,10");submit("port-form");assert.match($("port-status").textContent,/distinct/);
 set("allowed","10,20");submit("port-form");assert.equal($("evidence").disabled,true);suite("8/8");
 submit("flow-form");assert.match($("trace").textContent,/DELIVERED/);assert.match($("timeline").textContent,/arp-request/);
 set("filter","frame");$("next").click();assert.match($("packet").textContent,/ARP request/);
 assert.ok($("map").querySelector('[data-link="w1"][stroke="#6bfad3"]'));
 $("overview").click();submit("flow-form");assert.doesNotMatch($("timeline").textContent,/arp-request/);
 $("age-mac").click();assert.match($("totals").textContent,/0 MAC · 2 ARP/);submit("flow-form");
 assert.match($("timeline").textContent,/Unknown unicast/);$("age-arp").click();assert.match($("totals").textContent,/0 MAC · 0 ARP/);
 set("listener-device","history");$("service-list").querySelector('[value="HTTPS"]').checked=false;submit("listener-form");
 set("to","history");set("service","HTTPS");submit("flow-form");assert.match($("trace").textContent,/REFUSED/);
 set("want","refused");set("expect-device","history");set("expect-action","refused");$("add-case").click();
 const stored=JSON.parse(w.localStorage.getItem("zg-workspace-v1"));
 assert.equal(stored.cases.at(-1).expectEvent.device,"history");assert.deepEqual(m.parse(stored),stored);
 $("routed-ot").click();suite("4/4");assert.equal($("inspector").hidden,true);
 $("upgrade").click();suite("4/4");assert.equal($("ports").hidden,false);
 $("ethernet-blank").click();$("run-cases").click();assert.equal($("evidence").disabled,true);
 assert.deepEqual(errors,[]);w.close();
});

test("an unrelated flooded copy dropped by a diode cannot certify a control denial",()=>{
 const t=campus();add(t,"observer","diode");add(t,"unrelated","server");
 wire(t,"offPath","observer","west",20);wire(t,"unused","unrelated","observer",20);
 const r=flow(t,2);
 assert.ok(act(r,"drop").some(p=>p.device==="observer"));
 assert.equal(r.reason,"neighbor");assert.equal(m.acceptance(t)[2].pass,true);
 assert.equal(flow(t,1).reason,"delivered");
 assert.equal(flow(chain("diode"),0,{reply:false}).reason,"control");
});
