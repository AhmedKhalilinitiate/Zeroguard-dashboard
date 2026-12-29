const {test}=require("node:test");
const a=require("node:assert/strict"),d=require("../deception.js"),lab=require("../deception-lab.js");
const id="CVE-2021-44228",base={ts:"2024-02-29 22:42:35",veredict:"EXPLOITATION",cve:id};
const json=JSON.stringify,parse=s=>d.parse(Buffer.from(s)),single=o=>parse(json({...base,...o}));
test("six documented verdicts and optional fields",()=>{
 for(const veredict of ["LOGIN","EXPLOITATION","FINGERPRINTING","ERROR","DISCARD","UNKNOWN"]){
  const [e]=single({veredict,cve:null,dst_port:null}).events;
  a.equal(e.kind,veredict);a.deepEqual(e.ids,[]);a.equal(e.port,null);
 }
 a.deepEqual(single({cve:null,rule:"CVE_2021_44228"}).events[0].ids,[id]);
 a.deepEqual(single({cve:[id,id.toLowerCase()],exploit_ref:"CVE-2022-12345"}).events[0].ids,[id,"CVE-2022-12345"]);
 a.equal(single({exploit_ref:"https://example.invalid"}).events.length,1);
});
test("exact duplicate rows, CRLF, distinct same-second events and UTC order",()=>{
 const s=json(base),next=json({...base,ts:"2024-02-29T22:42:35.001Z"});
 const r=parse([s," "+s+" ",next,json({...base,dst_port:8080}),""].join("\r\n"));
 a.equal(r.duplicates,1);a.equal(r.events.length,3);a.match(r.events[0].time,/001Z$/);
 a.equal(parse("").events.length,0);
});
test("no raw fields, nested pollution, markup or URL retention",()=>{
 const secret="<img src=https://example.invalid/private>";
 const s=json({...base,password:secret,command:secret,headers:[secret],body:secret,src_ip:secret,
  iocs:{hosts:[secret,secret],tools:[secret],urls:[secret]}}).replace("{",'{"__proto__":{"bad":1},');
 const r=parse(s+"\n"+s.replace("EXPLOITATION","LOGIN"));
 a.equal(r.events.length,2);a.equal(r.events[0].aliases.length,3);
 a.deepEqual(r.events[0].aliases,r.events[1].aliases);a.ok(!json(r).includes("private"));a.equal({}.bad,undefined);
 a.deepEqual(Object.keys(r.events[0]).sort(),["aliases","ids","kind","port","time"]);
});
test("untrusted record errors and line diagnostics",()=>{
 for(const [key,values] of Object.entries({
  ts:[false,0,null,"2023-02-29 22:00:00","2024-02-29 24:00:00","2024-02-29T12:00:00","junk"],
  veredict:["toString","__proto__","login",["LOGIN"],"COMPROMISED"],
  dst_port:[false,0,-1,65536,1.1,"80"],iocs:[null,[],{urls:[{}]},{hosts:["x".repeat(2049)]},{tools:Array(33).fill("a")}],
  cve:[{},[false],"CVE-2020-0000","CVE-2020-01234","CVE-2020-123",id+"<",id+",fake",Array(9).fill(id)]
 }))for(const v of values)a.equal(single({[key]:v}).rejected,1,key);
 const r=parse(["null","[]","{","x","1","false",json(base).replace("{",'{"\\u0074s":0,'),
  json({...base,a:JSON.parse("[".repeat(16)+"0"+"]".repeat(16))})].join("\n"));
 a.equal(r.rejected,8);a.deepEqual(r.bad,[1,2,3,4,5]);
});
test("byte, UTF-8, line and record limits fail atomically",()=>{
 a.throws(()=>d.parse(new Uint8Array([255])),/UTF/);
 a.throws(()=>d.parse(new Uint8Array(2097153)),/MiB/);
 a.throws(()=>parse(json(base)+"\n"+"é".repeat(32769)),/64 KiB/);
 a.throws(()=>parse(json(base)+"\n".repeat(5001)),/5,000/);
 a.equal(parse((json(base)+"\n").repeat(5000)).duplicates,4999);
});
test("snapshot provenance, asset unknowns, true zero and no writeback",()=>{
 const v={id,source:["CISA KEV"],inKEV:true,epss:0,product:"Example"};
 const feed={sources:{epss:{ok:true},kev:{ok:true}},vulnerabilities:[v]};
 const original=json(feed),counts=d.aggregate([{cve:id,status:"version-match"},{cve:id,status:"review"}]);
 const get=(x=id,assets=counts)=>d.correlate(x,d.intelligence(feed),assets);
 const r=get();a.equal(r.kev,true);a.equal(r.epss,0);a.equal(r.matches,1);a.equal(r.leads,1);
 a.equal(get(id,null).matches,null);a.equal(get(id,d.aggregate([])).matches,0);
 a.equal(get("CVE-2022-1234").matches,null);
 single({inKEV:false,epss:1});a.equal(json(feed),original);
 v.source=["NVD"];v.epss=null;a.equal(get().kev,null);a.equal(get().epss,null);
 v.inKEV=false;a.equal(get().kev,false);feed.sources.kev.ok=false;a.equal(get().kev,null);
 v.epss=1;feed.sources.epss.ok=false;a.equal(get().epss,null);
 v.nvdRejected=true;a.equal(get().found,false);
});
test("every site demands verified isolation plus all three receipts",()=>{
 for(const site of ["OT","IT","xIoT"]){
  const r=lab.run({site,logging:"ready"});a.ok(r.pass);
  a.deepEqual(r.receipts,["FINGERPRINTING","LOGIN","EXPLOITATION"]);
  for(const c of r.checks.slice(0,3))a.equal(c.traces[0].decision,"deny");
  for(const c of r.checks.slice(3))a.ok(c.traces.length===2&&c.traces.every(t=>t.delivered));
  for(const change of [{online:false},{logging:"blocked"},{logging:"offline"},{logging:"filtered"},{isolation:"open"},{isolation:"disconnected"}])
   a.equal(lab.run({site,logging:"ready",...change}).pass,false);
 }
 for(const change of [{site:"constructor"},{online:"false"},{logging:"none"},{isolation:"allow"}])a.throws(()=>lab.run(change));
});
