(function(root){
"use strict";
root.ZGResilienceUI=function({m,$,get,el,btn,pick,project,effective,changed,draw,show,download}){
 let live=null,current=null,exercise=null,blocked=new Set();
 const cables=()=>project().links.filter(l=>l.kind==="data");
 function table(id,labels,rows){
  if(!rows.length){$(id).replaceChildren(el("p","No entries."));return;}
  const grid=el("table"),head=grid.createTHead().insertRow(),body=grid.createTBody();
  for(const name of labels){const cell=el("th",name);cell.scope="col";head.append(cell);}
  for(const values of rows){
   const row=body.insertRow();
   for(const v of values)row.insertCell().textContent=v??"—";
  }
  $(id).replaceChildren(grid);
 }
 function line(l){
  if(!current)return "";
  if(exercise?.link===l.id&&!current.up)return "down";
  return blocked.has(l.id)?"blocked":"";
 }
 function tree(){
  const ports=current.ports.filter(r=>r.vlan===Number(get("tree-vlan")));
  blocked=new Set(ports.filter(p=>p.state!=="forwarding"&&p.state!=="down").map(p=>p.link));
  table("tree-table",["Switch","Cable","Root","Root cost","Role","State"],ports.map(p=>
   [p.device,p.link,p.root,p.distance,p.role,p.state]));
 }
 $("tree-vlan").onchange=()=>{tree();draw();};
 function inspect(snapshot){
  current=snapshot;
  $("control-stage").textContent=snapshot.name||"Live topology";
  tree();
  table("neighbors",["Cable","Peers","Cost","State","Diagnostic"],snapshot.adjacencies.map(r=>
   [r.link,r.a+" ↔ "+r.b,r.cost,r.state,r.reason||"—"]));
  table("stubs",["Origin","Cable","Prefix","Cost","State"],snapshot.advertisements.map(r=>
   [r.device,r.link,r.network?r.network+"/"+r.prefix:"—",r.cost,r.active?"active":r.reason]));
  table("spf-table",["Router","Prefix","Via","Cost","Origin","Path","State"],snapshot.learned.map(r=>
   [r.device,r.network+"/"+r.prefix,r.nextHop,r.metric,r.origin,r.path.join(" → "),r.pending?"pending":"candidate"]));
 }
 function stage(i){
  const s=exercise.stages[i],summary=$("stage-report");
  inspect(s);
  const primary=s.trace;
  const path=primary.traversedLinks.join(" → ")||"No IP links traversed";
  summary.replaceChildren(el("strong",s.name+" · "+primary.reason),
   el("p",exercise.link+" "+(s.up?"up":"down")+" · "+s.passed+"/"+s.checks.length+" checks · "+
   (exercise.guards.length?s.protected+"/"+exercise.guards.length+" named denials verified":"No named denials tested")),
   el("p",path),el("p",primary.why));
  const details=el("details");details.append(el("summary","Inspect all "+s.checks.length+" checks"));
  for(const c of s.checks){
   const message=c.from+" → "+c.to+" · "+c.service+" · expected "+c.want+" · "+c.actual+
    (c.matched?" at "+c.matched.device+" ("+c.matched.action+")":"");
   details.append(el("p",(c.pass?"PASS":"MISS")+" · "+message+(c.pass?"":" · "+c.why)));
  }
  summary.append(details);
  if(s.bypass.length)summary.append(el("strong","A protected destination was reached."));
  if(s.phase!=="stable")summary.append(el("p","Transition snapshot. A missing denial can mean the probe stopped before reaching the control."));
  for(const [n,button] of Array.from($("stages").children).entries())button.setAttribute("aria-pressed",String(i===n));
  show(primary,s.name,s.tables);
 }
 function clear(){
  exercise=null;$("drill-view").hidden=true;$("drill-export").disabled=true;
  $("stages").replaceChildren();$("stage-report").replaceChildren();
 }
 function exit(){
  if(!exercise)return;
  clear();inspect(live);show(null);
 }
 $("cut").onchange=$("drill-case").onchange=$("exit-drill").onclick=exit;
 $("drill-form").onsubmit=e=>{
  e.preventDefault();
  try{
   exercise=m.drill(effective(),get("cut"),Number(get("drill-case")));
   $("drill-view").hidden=false;$("drill-export").disabled=false;
   $("drill-outcome").textContent=exercise.pass?"PASS · Alternate path verified":"FAIL · "+exercise.faults.join(" ");
   $("drill-outcome").className=exercise.pass?"mint":"amber";
   $("stages").replaceChildren(...exercise.stages.map((s,i)=>{
    const b=btn("",()=>stage(i));
    b.append(el("span",String(i+1).padStart(2,"0")+" · "+s.name),el("strong",s.trace.reason));
    return b;
   }));
   stage(3);
  }catch(err){exit();$("drill-hint").textContent=err.message;}
 };
 $("drill-export").onclick=()=>{
  if(exercise)download("zeroguard-resilience.json",{model:"ZeroGuard v"+project().version+" synthetic convergence snapshots",
   generatedAt:new Date().toISOString(),topology:m.copy(project()),...(project().version===5?{runtimeInterfaces:effective().devices.find(d=>d.id===project().commission.bindings.client)?.interfaces}:{}),exercise});
 };
 function syncBridge(){
  $("priority").value=project().devices.find(d=>d.id===get("bridge"))?.priority??"";
 }
 function syncLink(){
  const cable=cables().find(l=>l.id===get("metric-link"));
  $("metric").value=cable?.cost??"";
  $("routing").value=cable?.routing??"off";
  const routers=project().devices.filter(d=>(cable?.a===d.id||cable?.b===d.id)&&["l3","policy"].includes(m.roles[d.role]));
  $("routing").options[1].disabled=routers.length!==2;
  $("routing").options[2].disabled=routers.length!==1;
 }
 $("bridge").onchange=syncBridge;
 $("metric-link").onchange=syncLink;
 function configure(id,action){
  $(id).onsubmit=e=>{
   e.preventDefault();
   try{
    action();changed("Control plane recalculated. Run the tests and repeat the drill.");
    $("control-status").textContent="Recalculated switch and router paths.";
   }catch(err){$("control-status").textContent=err.message;}
  };
 }
 configure("bridge-form",()=>m.setPriority(project(),get("bridge"),Number(get("priority"))));
 configure("metric-form",()=>m.setConvergence(project(),get("metric-link"),Number(get("metric")),get("routing")));
 function reset(){
  const t=project(),active=t.version>=4;
  $("resilience-upgrade").hidden=t.version!==3;
  for(const id of ["exercise","control-plane","res-key"])$(id).hidden=!active;
  clear();current=live=null;
  if(!active)return;
  live=m.controlPlane(t);
  const options=links=>links.map(l=>[l.id,l.id+" · "+l.a+" ↔ "+l.b]);
  const available=cables().filter(l=>l.up&&[l.a,l.b].every(id=>t.devices.find(d=>d.id===id).online));
  available.sort((a,b)=>Number(b.id==="primary")-Number(a.id==="primary"));
  pick("cut",options(available));
  const tests=t.cases.flatMap((c,i)=>c.want==="delivered"&&c.reply?[[String(i),(i+1)+". "+c.from+" → "+c.to+" · "+c.service]]:[]);
  pick("drill-case",tests);$("drill-run").disabled=!tests.length||!available.length;
  $("drill-hint").textContent=$("drill-run").disabled?"Connect a cable and save a two-way delivery test to run a drill.":
   "Choose a cable on the test path. The drill runs on a copy. Trace or Run saved tests returns to the live topology.";
  pick("bridge",t.devices.filter(d=>d.role==="switch").map(d=>[d.id,d.id]));
  pick("metric-link",options(cables()));
  const vlans=Array.from(new Set(live.ports.map(p=>p.vlan)));
  pick("tree-vlan",vlans.map(v=>[String(v),"VLAN "+v]));
  syncBridge();syncLink();inspect(live);$("control-status").textContent="";
 }
 return {reset,line,exit};
};
})(globalThis);
