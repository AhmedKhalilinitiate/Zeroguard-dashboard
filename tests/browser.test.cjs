const assert=require('node:assert/strict');
const fs=require('node:fs');
const {JSDOM}=require('jsdom');
const html=fs.readFileSync('index.html','utf8');
const app=fs.readFileSync('app.js','utf8');
const matcher=fs.readFileSync('matcher.js','utf8');
const assets=fs.readFileSync('assets.js','utf8');
const ot=fs.readFileSync('ot-risk.js','utf8');
const excel=fs.readFileSync('xlsx.js','utf8');
const fixture={
 schema:1,generatedAt:new Date().toISOString(),
 vulnerabilities:[
  {id:"CVE-2026-99998",vendor:"Node.js",product:"runtime",source:["NVD"],nvdRejected:true,cvss:10},
  {id:"CVE-2026-99999",published:"2026-10-22",date:"2026-10-22",vendor:"Node.js",product:"runtime",description:"Example recent",source:["NVD"],inKEV:false,category:"it",cvss:8.2,epss:.2},
  {id:"CVE-2024-00001",published:"2024-01-01",vendor:"Multiple vendors",product:"Example",identityEvidence:{vendors:["Vendor Alpha","Vendor Beta"]},source:["NVD"],category:"it"},
  {id:"CVE-2024-00002",published:"2024-01-01",vendor:"Unknown",source:["NVD"],category:"it"},
  {id:"CVE-2025-12345",published:"2025-02-05",date:"2025-02-05",vendor:"Siemens",product:"PLC",description:"Older",source:["CISA KEV"],inKEV:true,category:"ot",kevAction:"Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.",dueDate:"2026-12-20",kevAgencyLinks:["https://www.cisa.gov/known-exploited-vulnerabilities-catalog"],cvss:9.3,epss:.82,action:"Install vendor update",affectedSystems:[{name:"Siemens RUGGEDCOM RSG2100",version:"Version not specified",source:"CISA KEV"}]}
 ],
 sources:{kev:{ok:true,count:1},nvd:{ok:true,count:2},ioc_ipsum:{ok:true,count:1}},
 articles:[{title:"PHP security patch",url:"https://example.org/php",date:"2026-10-22",source:"Test source"}],
 advisories:[{title:"OT advisory",url:"https://example.org/ot",date:"2026-10-22",source:"CISA CSAF OT"}],
 indicators:[{type:"ip",value:"8.8.8.8",date:"2026-10-22",source:"IPsum",threat:"Reputation signal",evidence:"https://github.com/stamparm/ipsum"}],
 reports:[{title:"Node.js update under investigation",url:"https://github.com/advisories/GHSA-aaaa-bbbb-cccc",date:"2026-10-22",source:"GHSA",status:"GHSA; CVE not assigned"}]
};
(async()=>{
 const dom=new JSDOM(html,{url:"https://example.test/",runScripts:"outside-only",pretendToBeVisual:true});
 const {window:w}=dom;
 const requests=[];
 let poll;
 let current=fixture;
 w.setInterval=(fn)=>{poll=fn;return 1;};
 w.fetch=async url=>{
  requests.push(url);
  return {ok:true,json:async()=>url==="data/status.json"?{generatedAt:current.generatedAt}:current};
 };
 w.document.getElementById("detail").showModal=function(){this.open=true;};
 w.localStorage.clear();
 w.eval(fs.readFileSync('v10-core.js','utf8'));
 w.eval(fs.readFileSync('v10-ui.js','utf8'));
 w.eval(matcher);
 w.eval(app);
 w.TextDecoder=require("node:util").TextDecoder;
 w.eval(excel);
 w.eval(ot);
 w.eval(assets);
 await new Promise(resolve=>setTimeout(resolve,100));
 assert.match(w.document.getElementById("v10-changes").textContent,/Baseline created/);
 assert.match(w.document.getElementById("v10-assurance").textContent,/Identity completeness not established/);
 assert.match(w.document.getElementById("stats").textContent,/Tracked CVEs4/,"Overview should load");
 assert.equal(w.document.querySelector("#priority-list button").textContent,"CVE-2025-12345","Overview must place older KEV above a newer unconfirmed CVE");
 assert.match(w.document.getElementById("priority-list").textContent,/CISA KEV · EPSS 82.00%/);
 assert.match(w.document.querySelector("#priority-list").previousElementSibling.textContent,/Not an official or asset-specific risk score/);
 assert.doesNotMatch(w.document.getElementById("priority-list").textContent,/CVE-2026-99998/);
 w.document.querySelector('[data-go="vulnerabilities"][data-sort="priority"]').click();
 assert.equal(w.document.querySelector('#vulnerability-table [aria-label="Sort vulnerabilities"]').value,"priority");
 assert.match(w.document.querySelector("#vulnerability-table tbody tr").textContent,/CVE-2025-12345/);
 const initialSort=w.document.querySelector('#vulnerability-table [aria-label="Sort vulnerabilities"]');
 initialSort.value="date";initialSort.dispatchEvent(new w.Event("change",{bubbles:true}));
 assert.match(w.document.querySelector("#vulnerability-table tbody tr").textContent,/CVE-2026-99999/);
 assert.deepEqual(requests,["data/status.json","data/intelligence.json"]);
 assert.equal(typeof poll,"function");
 await poll();
 assert.deepEqual(requests,["data/status.json","data/intelligence.json","data/status.json"],"No full refresh for unchanged status");
 current={...fixture,generatedAt:new Date(Date.parse(fixture.generatedAt)+1000).toISOString()};
 await poll();
 assert.deepEqual(requests.slice(-2),["data/status.json","data/intelligence.json"],"Changed status must load new content");
 const expected={
  overview:"stats", assets:"asset-stats", vulnerabilities:"vulnerability-table",exploited:"exploited-table",
  ot:"ot-table",advisories:"article-list",emerging:"emerging-list",iocs:"ioc-list",
  bookmarks:"watchlist-table",health:"health-list",about:"about",academy:"academy",architecture:"architecture", "ot-academy":"ot-academy","xiot-academy":"xiot-academy","ai-academy":"ai-academy",labs:"labs"
 };
 for(const [view,container] of Object.entries(expected)){
  const nav=w.document.querySelector('[data-view="'+view+'"]');
  assert.ok(nav,"Missing sidebar navigation: "+view);
  nav.click();
  assert.equal(w.document.getElementById(view).classList.contains("active"),true,"Inactive tab "+view);
  const content=w.document.getElementById(container);
  assert.ok(content,"Missing tab container "+view);
  assert.ok(content.textContent.trim().length>0,"Empty render for "+view);
 }
 const menu=w.document.getElementById("mobile-menu");
 menu.click();assert.equal(menu.getAttribute("aria-expanded"),"true");
 w.document.dispatchEvent(new w.KeyboardEvent("keydown",{key:"Escape"}));
 assert.equal(menu.getAttribute("aria-expanded"),"false");assert.equal(w.document.activeElement,menu);
 w.document.querySelector('[data-view="architecture"]').click();
 assert.equal(new w.URL(w.location.href).searchParams.get("view"),"architecture");
 assert.equal(w.document.querySelector('[data-view="architecture"]').getAttribute("aria-current"),"page");
 assert.equal(w.document.activeElement.id,"view-title");
 w.history.replaceState(null,"","/?view=academy");w.dispatchEvent(new w.PopStateEvent("popstate"));
 assert.ok(w.document.getElementById("academy").classList.contains("active"));
 w.document.querySelector('[data-view="exploited"]').click();
 const action=w.document.querySelector('[aria-label="View recommended action for CVE-2025-12345"]');
 assert.ok(action);action.click();
 const ke=w.document.querySelector(".kev-action-card"),raw=ke.querySelector("details");
 assert.match(ke.querySelector(".kev-recommendation").textContent,/plan to discontinue/);
 assert.match(ke.textContent,/coordinate testing, downtime and rollback/);
 assert.equal(raw.open,false);raw.querySelector("summary").click();assert.equal(raw.open,true);
 assert.match(raw.textContent,/Apply mitigations per vendor instructions/);
 assert.ok(raw.querySelector('a[href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog"]'));
 assert.match(w.document.getElementById("detail-body").textContent,/No product-specific fix verified/);
 w.document.querySelector('[data-view="assets"]').click();
 w.document.getElementById("asset-quick-query").value="Siemens";
 w.document.getElementById("asset-quick-button").click();
 assert.match(w.document.getElementById("asset-quick-results").textContent,/CVE-2025-12345/,"Quick vendor discovery must find matching CVE");
 w.document.getElementById("asset-name").value="Node.js";
 w.document.getElementById("asset-version").value="18.0.0";
 w.document.getElementById("asset-add").click();
 w.document.getElementById("asset-scan").click();
 assert.ok(w.document.getElementById("ot-investigations").textContent.length>0);
 assert.ok(w.document.getElementById("ot-summary").textContent.includes("Assets missing evidence"));
 assert.match(w.document.getElementById("asset-feedback").textContent,/Assessed 1 assets/);
 assert.match(w.document.getElementById("v10-portfolio").textContent,/1 lines/);
 w.document.getElementById("asset-name").value="RUGGEDCOM RSG2100";
 w.document.getElementById("asset-add").click();
 // Imported OT-format devices select OT screening mode, not generic package assessment.
 const reviewAsset=w.ZeroGuardMatcher.parseInventory("id,name,vendor,site,quantity\nsubstation-1,RUGGEDCOM RSG2100,Siemens,9005,6\n","substation.csv");
 assert.equal(reviewAsset[0].site,"9005");
 const risk=w.ZeroGuardOT;
 const lead=w.ZeroGuardMatcher.scan(reviewAsset,fixture.vulnerabilities,{otScreen:true}).findings.find(f=>f.cve==="CVE-2025-12345");
 assert.ok(lead,"Missing OT model lead");
 assert.match(risk.confidence(lead),/firmware unknown/);
 assert.equal(risk.priority(lead,reviewAsset[0]).tier,"Expedited review");
 const saved=risk.makePackage(reviewAsset,new w.Map([[risk.caseKey(lead),risk.sanitizeReview({status:"Under investigation",owner:"OT Team",evidence:"approved network diagram"})]]),"2026-10-25");
 const restored=risk.loadPackage(saved);
 assert.equal(restored.cases.get(risk.caseKey(lead)).owner,"OT Team");
 w.document.querySelector('[data-view="vulnerabilities"]').click();
 const rows=w.document.querySelectorAll("#vulnerability-table tbody tr");
 assert.equal(rows[0].textContent.includes("CVE-2026-99999"),true,"Newest CVE must display first despite lower priority");
 const table=w.document.getElementById("vulnerability-table");
 assert.match(table.textContent,/Vendor Alpha, Vendor Beta/);
 assert.doesNotMatch(table.textContent,/Manufacturer not established|Multiple vendors/);
 const review=table.querySelector('[aria-label="Filter manufacturer evidence"]');
 review.value="review";review.dispatchEvent(new w.Event("change",{bubbles:true}));
 assert.match(table.textContent,/CVE-2024-00002/);
 assert.doesNotMatch(table.textContent,/CVE-2024-00001/);
 table.querySelector("tbody tr td:nth-child(2) button").click();
 assert.match(w.document.getElementById("detail-body").textContent,/needs manufacturer evidence/);
 w.document.getElementById("global-search-open").click();
 const q=w.document.getElementById("global-query");q.value="Node.js";
 w.document.getElementById("global-search-button").click();
 assert.match(w.document.getElementById("global-results").textContent,/CVE-2026-99999/);
 assert.doesNotMatch(w.document.getElementById("global-results").textContent,/CVE-2026-99998/);
 assert.doesNotMatch(w.document.getElementById("vulnerability-table").textContent,/CVE-2026-99998/);
 w.document.querySelector('[data-view="iocs"]').click();
 assert.match(w.document.getElementById("ioc-list").textContent,/8.8.8.8/,"IOC source must render");
 w.document.querySelector('[data-view="emerging"]').click();
 assert.match(w.document.getElementById("emerging-list").textContent,/Node.js/,"Emerging reports must render");
 // Independent edge fixture: source-less/rejected records never get ranked, invalid
 // scores cannot outrank KEV, and equal priority ties are stable by date then ID.
 current={...fixture,generatedAt:new Date(Date.parse(current.generatedAt)+1000).toISOString(),vulnerabilities:[
  {id:"CVE-2026-00001",published:"2026-12-25",source:["NVD"],cvss:10,epss:1},
  {id:"CVE-2020-01001",published:"2020-01-01",inKEV:true,source:["CISA KEV"]},
  {id:"CVE-2024-01002",published:"2024-01-01",inKEV:true,source:["CISA KEV"]},
  {id:"CVE-2024-01003",published:"2024-01-01",inKEV:true,source:["CISA KEV"]},
  {id:"CVE-2026-00002",published:"2026-12-26",source:["GHSA"],cvss:100,epss:100},
  {id:"CVE-2026-00003",published:"2026-12-26",source:["NVD"],inKEV:true,cvss:10,epss:1,nvdRejected:true},
  {id:"CVE-2026-00004",published:"2026-12-26",source:[],inKEV:true,cvss:10,epss:1}
 ]};
 await poll();
 const rank=["CVE-2024-01003","CVE-2024-01002","CVE-2020-01001","CVE-2026-00001","CVE-2026-00002"];
 assert.deepEqual(Array.from(w.document.querySelectorAll("#priority-list button"),b=>b.textContent),rank);
 assert.match(w.document.getElementById("priority-list").textContent,/EPSS N\/A/);
 w.document.querySelector('[data-go="vulnerabilities"][data-sort="priority"]').click();
 assert.deepEqual(Array.from(w.document.querySelectorAll("#vulnerability-table tbody .cve-link"),b=>b.textContent),rank);
 assert.equal(w.document.querySelector('#vulnerability-table [aria-label="Sort vulnerabilities"]').value,"priority");
 console.log("All tabs, global search, sorting, executive ranking, IOC rendering and emerging advisories: PASS");
 w.close();
})().catch(e=>{console.error(e);process.exitCode=1;});
