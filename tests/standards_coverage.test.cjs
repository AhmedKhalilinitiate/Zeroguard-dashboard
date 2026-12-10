const assert=require("node:assert/strict"),test=require("node:test"),fs=require("node:fs"),path=require("node:path");
const {JSDOM}=require("jsdom");
const catalog=require("../standards-catalog.js"),coverage=require("../standards-coverage.js");
test("authoritative inventories, unique IDs and scope",()=>{
 const totals={csf:106,ecc:200,otcc:169,sp53:1014};
 for(const f of catalog){
   assert.equal(f.rows.length,totals[f.key]);assert.equal(new Set(f.rows.map(r=>r.id)).size,totals[f.key]);
 }
 assert.equal(coverage.resolve("otcc","2-4-1-9","ot",null,true),"Lab evidence");
 assert.equal(coverage.resolve("otcc","2-4-1-9","it",null,true),"Open gap");
 assert.equal(coverage.resolve("ecc","2-5-3-6","ot",null,true),"Mapped only");
 assert.equal(coverage.resolve("csf","PR.IR-01","it",null,false),"Mapped only");
 assert.equal(coverage.resolve("csf","PR.IR-01","it",{kind:"outside"},true),"Lab evidence");
 assert.equal(coverage.resolve("csf","PR.IR-01","it",{kind:"outside",ref:"D-12",note:"Approved"},true),"Excluded");
 assert.equal(coverage.resolve("custom","X-1","ot",{kind:"evidence",ref:"E1",note:"bounded"},false),"Evidence recorded");
});
test("custom baseline validates duplicate IDs and labels",()=>{
 assert.throws(()=>coverage.parse(JSON.stringify({title:"Foo",version:"1",rows:[{id:"AC-1"},{id:"ac-1"}]})),/unique/);
 assert.throws(()=>coverage.parse(JSON.stringify({title:"Foo",rows:[{id:"AC-1"}]})),/version/);
 assert.equal(coverage.parse('{"title":"My scope","version":"1","rows":[{"id":"A.1","group":"Test"}]}').rows[0].id,"A.1");
});
test("both tracks present counts; review, scope and custom controls work",()=>{
 const root=path.resolve(__dirname,".."),file=n=>fs.readFileSync(path.join(root,n),"utf8");
 const dom=new JSDOM(file("standards-coverage.html"),{url:"https://example.test/standards-coverage.html?track=it",runScripts:"outside-only"});
 const w=dom.window,$=id=>w.document.getElementById(id);
 const event=(id,e)=>$(id).dispatchEvent(new w.Event(e,{bubbles:true,cancelable:true}));
 w.localStorage.setItem("zg-lab-network-check-v1:it",JSON.stringify({track:"it",total:8,passed:8,at:"2026-12-10"}));
 for(const n of ["standards-catalog.js","standards-coverage.js"])w.eval(file(n));
 assert.equal($("track").value,"it");assert.equal($("framework").value,"csf");
 assert.match($("metrics").textContent,/Inventory \(outcomes\)106/);
 assert.match($("metrics").textContent,/Lab evidence1/);
 $("filter").value="PR.IR-01";event("filter","input");$("rows").querySelector("button").click();
 const form=$("edit");form.querySelector("select").value="outside";event("edit","submit");
 assert.match($("notice").textContent,/Add a rationale/);
 form.querySelector("input").value="APP-42";form.querySelector("textarea").value="Scope approved";event("edit","submit");
 assert.match($("metrics").textContent,/Excluded1/);
 $("track").value="ot";event("track","change");assert.match($("metrics").textContent,/Excluded0/);
 $("custom").value='{"title":"My program","version":"1","rows":[{"id":"BASE-1","group":"Testing"}]}';
 $("filter").value="";event("import","submit");assert.equal($("framework").value,"custom");assert.match($("metrics").textContent,/Open gap1/);
 assert.match($("rows").textContent,/BASE-1/);
 w.close();
});
