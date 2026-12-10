const assert=require("node:assert/strict");
const fs=require("node:fs");
const {JSDOM}=require("jsdom");
const dom=new JSDOM(fs.readFileSync("index.html","utf8"),{
 url:"https://zeroguard.example.test/",runScripts:"outside-only",pretendToBeVisual:true
});
const w=dom.window;let networkCalls=0;
w.fetch=()=>{networkCalls++;throw Error("Offline training must never call out to an external source");};
for(const path of ["academy-data.js","lab-data.js","advanced-curriculum.js","lab-engine.js","source-ledger.js","academy.js","academy-tracks.js"])w.eval(fs.readFileSync(path,"utf8"));
(async()=>{
 await new Promise(resolve=>setTimeout(resolve,120));
 for(const page of ["ot-academy","xiot-academy","ai-academy"]){
  assert.ok(w.document.getElementById(page),"Missing dedicated page "+page);
  assert.ok(w.document.querySelector('.nav[data-view="'+page+'"]'),"Missing sidebar navigation");
 }
 assert.match(w.document.getElementById("xiot-academy-curriculum").textContent,/MQTT, messaging and authorization/);
 assert.match(w.document.getElementById("ai-academy-curriculum").textContent,/Defending against prompt injection/);
 assert.match(w.document.getElementById("ot-academy-curriculum").textContent,/Evidence-first OT learning/);
 assert.match(w.document.getElementById("ot-source-records").textContent,/No Mike Holcomb videos or website sources have been verified/);
 assert.ok(w.document.querySelectorAll(".learning-card").length>=24);
 const academy=w.ZeroGuardAcademy;
 academy.openLesson("ai-prompt-defense");
 const reader=w.document.getElementById("academy-reader");
 assert.match(reader.textContent,/Defending against prompt injection/);
 const mod=w.ZeroGuardLearning.modules.find(m=>m.id==="ai-prompt-defense");
 mod.quiz.forEach((q,i)=>{
  const selector='input[name="lesson-'+mod.id+'-'+i+'"][value="'+q.correct+'"]';
  const choice=reader.querySelector(selector);assert.ok(choice);choice.checked=true;
 });
 const grade=[...reader.querySelectorAll("button")].find(b=>b.textContent==="Grade knowledge check");
 assert.ok(grade);grade.click();
 assert.equal(academy.getProgress().lessons["ai-prompt-defense"].passed,true);
 academy.openLab("ai-injection");
 for(const command of ["show search snippet","classify untrusted instructions","enforce data-only context"])academy.runLabCommand(command);
 assert.equal(academy.getProgress().labs["ai-injection"].completed,true);
 academy.openLab("xiot-mqtt");
 for(const command of ["show mqtt acl","restrict sensor-17 publish telemetry/sensor-17","verify mqtt flow"])academy.runLabCommand(command);
 assert.equal(academy.getProgress().labs["xiot-mqtt"].completed,true);
 // Source-review ledger must not scrape a URL or promote metadata into verified content.
 w.document.getElementById("source-title").value="Unreviewed example: title supplied by reviewer";
 w.document.getElementById("source-url").value="https://example.org/unverified-lesson";
 w.document.getElementById("source-save").click();
 assert.match(w.document.getElementById("ot-source-count").textContent,/1 curator-entered sources/);
 const records=w.ZeroGuardAcademyTracks.getSources();
 assert.equal(records.length,1);
 assert.equal(records[0].stage,"Awaiting source verification");
 assert.equal(records[0].rights,"Unassessed");
 assert.equal(networkCalls,0,"No external fetch is allowed in learning or source review");
 console.log("Dedicated xIoT/AI/OT pages, offline learning, quiz, AI & MQTT labs, unverified-source workflow: PASS");
 w.close();
})().catch(e=>{console.error(e);w.close();process.exitCode=1;});
