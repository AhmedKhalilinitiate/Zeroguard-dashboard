const assert=require("node:assert/strict");
const base=require("../academy-data.js");
const labbook=require("../lab-data.js");
const extension=require("../advanced-curriculum.js");
const source=require("../source-ledger.js");
const summary=extension.install(base,labbook);
const engine=require("../lab-engine.js");
assert.ok(extension.entries.length>=20,"Expected substantial xIoT and AI knowledge depth");
assert.ok(extension.modules.length>=12,"Expected multiple original specialized courses");
assert.ok(extension.labs.length>=12,"Expected interactive xIoT/AI/OT scenarios");
const articles=new Set(base.entries.map(x=>x.id));
const moduleIds=new Set(),labIds=new Set(labbook.labs.map(x=>x.id));
for(const m of base.modules){
 assert.ok(!moduleIds.has(m.id),"Duplicate lesson id "+m.id);moduleIds.add(m.id);
 assert.ok(m.refs.every(ref=>articles.has(ref)),"Missing encyclopedia reference for "+m.id);
 assert.ok(labIds.has(m.lab),"Missing linked practice for "+m.id);
 for(const q of m.quiz)assert.ok(q.answers.length>=2&&q.correct>=0&&q.correct<q.answers.length&&q.why,"Invalid assessment in "+m.id);
}
for(const lab of extension.labs){
 assert.ok(lab.topology.length>=2&&lab.goals.length>=2&&lab.hints.length>=2,lab.id);
 const state=engine.replay(lab.id,lab.actions.map(x=>x[0]));
 assert.equal(state.completed,true,"Scenario not completable: "+lab.id);
 assert.ok(state.score>=60&&state.score<=100,"Scenario score invalid: "+lab.id);
 const bad=engine.run(engine.create(lab.id),"ssh admin@production-plc");
 assert.equal(bad.accepted,false,"Live command must never be accepted");
 assert.equal(bad.state.completed,false);
 assert.equal(engine.create(lab.id).history.length,0,"Reset must clear scenario");
}
assert.ok(base.modules.some(x=>x.track==="xIoT Security Academy"));
assert.ok(base.modules.some(x=>x.track==="AI Defense Academy"));
assert.ok(base.modules.some(x=>x.track==="OT / ICS Defense"));
assert.equal(extension.install(base,labbook).modules,summary.modules,"Install must be idempotent");
// Source-review provenance gates
const metadata=source.sanitize({title:"Verified later by curator",url:"https://example.org/original",kind:"Video",category:source.CATEGORIES[0],creatorClaim:"Unverified creator",stage:"Approved for original companion material",rights:"Documented permission"});
assert.equal(metadata.stage,"Awaiting source verification","Missing review proof must prevent approval");
assert.equal(source.mediaEligible(metadata),false);
const annotated=source.sanitize({...metadata,reviewEvidence:"Checked title and scope on original page",rightsEvidence:"Licensed source receipt stored",rights:"Documented permission",stage:"Permissions evidence reviewed"});
assert.equal(source.mediaEligible(annotated),true,"Explicit rights evidence should be recognized as curator claim");
assert.equal(source.cleanUrl("javascript:alert(1)"),"");
assert.equal(source.cleanUrl("http://example.com/video"),"");
assert.equal(source.cleanUrl("https://localhost/secret"),"");
const bundle=source.exportBundle([metadata,annotated]);assert.equal(source.parseBundle(bundle).length,1,"Duplicate canonical URLs deduplicate");
assert.throws(()=>source.parseBundle({sources:[metadata]}));
console.log("Specialized curriculum: "+extension.entries.length+" original topics, "+extension.modules.length+" lessons, "+extension.labs.length+" synthetic labs, source provenance safeguards: PASS");