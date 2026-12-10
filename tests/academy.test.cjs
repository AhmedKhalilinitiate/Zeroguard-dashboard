const assert=require("node:assert/strict");
const handbook=require("../academy-data.js");
const catalogue=require("../lab-data.js");
const engine=require("../lab-engine.js");
assert.ok(handbook.entries.length>=35,"Embedded handbook should have broad coverage");
assert.ok(handbook.modules.length>=12,"Curriculum should include twelve guided lessons");
assert.ok(engine.labs.length>=12,"Lab collection should include twelve scenarios");
const articleIds=new Set(handbook.entries.map(e=>e.id));
const ids=new Set(),tracks=new Set();
for(const entry of handbook.entries){
 assert.ok(entry.title&&entry.summary&&entry.practice&&entry.caution&&entry.points.length>=3,entry.id);
 assert.ok(!ids.has(entry.id),"Duplicate handbook ID "+entry.id);
 ids.add(entry.id);
}
const labs=new Set(engine.labs.map(l=>l.id));
for(const lesson of handbook.modules){
 assert.ok(lesson.body.length>=1&&lesson.quiz.length>=1,"Incomplete module "+lesson.id);
 for(const ref of lesson.refs)assert.ok(articleIds.has(ref),lesson.id+" refers to missing entry "+ref);
 assert.ok(labs.has(lesson.lab),"Missing linked lab "+lesson.id);
 for(const q of lesson.quiz)assert.ok(q.correct>=0&&q.correct<q.answers.length&&q.why,"Bad quiz "+lesson.id);
}
for(const lab of engine.labs){
 assert.ok(lab.goals.length>=2&&lab.actions.length>=3&&lab.topology.length>=2,"Incomplete lab "+lab.id);
 tracks.add(lab.track);
 const flags=new Set(lab.actions.map(a=>a[3]).filter(Boolean));
 for(const [id] of lab.goals)assert.ok(flags.has(id),"Unreachable objective in "+lab.id+": "+id);
 const commands=lab.actions.map(a=>a[0]);
 const done=engine.replay(lab.id,commands);
 assert.equal(done.completed,true,"Lab cannot be completed: "+lab.id);
 assert.ok(done.score>=60&&done.score<=100,"Invalid completion score "+lab.id);
 assert.equal(engine.goalProgress(done).every(x=>x.done),true);
 const initial=engine.create(lab.id);
 const invalid=engine.run(initial,"curl https://real-host.example");
 assert.equal(invalid.accepted,false,"Shell/network attempts must not run");
 assert.deepEqual(invalid.state.flags,{},"Invalid command changed the lab state");
 assert.deepEqual(initial.flags,{},"Previous state mutated");
 const hint=engine.run(initial,"hint");
 assert.ok(hint.output.startsWith("Hint 1:"));
 assert.equal(hint.state.hintsUsed,1);
 assert.equal(engine.create(lab.id).completed,false,"Fresh reset must not inherit completion");
}
for(const track of ["foundation","security","it","ot"])assert.ok(tracks.has(track),"Missing lab category "+track);
assert.equal(engine.labs.length,13);
assert.match(engine.disclaimer,/No packets|no packets/i);
console.log("Academy: "+handbook.entries.length+" handbook topics, "+handbook.modules.length+" lessons and "+engine.labs.length+" safe, completable labs: PASS");

const fs=require("node:fs");
const phase1=require("../docs/research/ot-creator-source-catalog.json");
const html=fs.readFileSync("index.html","utf8");
const lessonIds=new Set([...handbook.modules.map(m=>m.id),...require("../advanced-curriculum.js").modules.map(m=>m.id)]);
assert.equal(phase1.sources.length,13);
assert.equal(new Set(phase1.sources.map(x=>x.id)).size,13);
for(const item of phase1.sources){
 assert.equal(new URL(item.url).protocol,"https:");
 assert.equal(item.rights,"reference-only");
 assert.ok(lessonIds.has(item.lesson),item.id+" must map to an existing lesson");
 assert.ok(html.includes(item.url.replaceAll("&","&amp;")),item.id+" must appear in the Academy");
}
const panel=html.split('id="holcomb-research"')[1].split('</section>')[0];
assert.doesNotMatch(panel,/<iframe|<video|<audio/i);
console.log("Phase 1 source map and local lesson links: PASS");
