(function(root){
"use strict";
root.ZGChangeUI=function({$,get,el,btn,pick,project,open,download}){
 const api=root.ZGMaintenance,dialog=$("change"),status=$("change-status"),error=$("change-error");
 let session=null;
 const actions={power:"Power off",interface:"Disable interface",restore:"Restore service",approve:"Approve window",
  stage:"Stage revision",restart:"Restart firewall",health:"Boot normally",fail:"Fail health check",drift:"Boot without rules",
  verify:"Verify against baseline",rollback:"Restore checkpoint"};
 const help={ready:"Baseline verified. Rehearse an outage or approve an update.",blocked:"Baseline failed. Repair the project and take a new checkpoint.",
  outage:"Inspect the affected flows, then restore service.",restoring:"Service restored. Verify the named controls before staging.",
  approved:"Stage the next revision. Skipping a revision is unsupported.",staged:"Restart to activate the candidate. Traffic may be interrupted.",
  rebooting:"Firewall offline. Review impact and choose a boot outcome.",candidate:"Candidate online. Verify traffic and policy before acceptance.",
  verified:"Update accepted. Compare the paths below, continue if available or roll back.",
  failed:"Change failed. Restore the checkpoint and verify recovery.",rollingBack:"Checkpoint restored. Verification is pending.",
  recovered:"Rollback verified. The original revision is active. No upgrade credited."};
 function inspect(step,row){
  const entry=session.inspect(step,row),trace=entry.trace;
  $("change-trace").textContent=trace.why+"\n"+trace.packets.map(p=>"#"+p.n+" · "+(p.direction||"local")+" · "+p.device+" · "+p.action+" · "+p.detail).join("\n");
  $("change-trace").hidden=false;$("change-trace").focus();$("change-trace").scrollTop=0;
 }
 function evidence(s,step){
  const before=s.history[0].evidence.rows,current=s.history[step].evidence.rows;
  $("change-trace").hidden=true;
  $("change-rows").replaceChildren(...current.map((r,i)=>{
   const x=r.requirement,card=el("article");card.className="result"+(r.pass?"":" bad");
   const previous=before[i];
   card.append(el("strong",x.from+" → "+x.to+" · "+x.service+" · "+x.action+" at "+x.gate),
    el("p","Baseline "+(previous.pass?"PASS":"FAIL")+" → step "+step+" "+(r.pass?"PASS":"FAIL")+" · "+r.reason),
    el("p",r.path.join(" → ")||"No forward path"),
    el("p","Gateway "+r.decisions.length+"/"+previous.decisions.length+" baseline events"+(x.sensor?" · "+x.sensor+" "+r.copies.length+"/"+previous.copies.length+" baseline frames":" · monitoring untested")));
   if(r.errors.length)card.append(el("p",r.errors.join(" ")));
   card.append(btn("Inspect packets",()=>inspect(step,i)));return card;
  }));
 }
 function draw(){
  const s=session.view();
  status.textContent=s.target+" · "+s.phase+" · committed "+s.revision+(s.pending?" · candidate "+s.pending:"");
  $("change-help").textContent=help[s.phase];
  $("change-save").disabled=false;
  $("change-gate").disabled=true;
  $("change-link").parentElement.hidden=!s.actions.includes("interface");
  $("change-revision").parentElement.hidden=!s.actions.includes("stage");
  $("change-consent").parentElement.hidden=!s.actions.includes("approve");
  $("change-consent").checked=false;
  pick("change-link",s.links.map(l=>[l,l]));
  if(s.next)$("change-revision").value=s.next;
  $("change-actions").replaceChildren(...s.actions.map(k=>{
   const b=btn(actions[k],()=>{
    error.textContent="";
    try{
     const value=k==="approve"?$("change-consent").checked:k==="stage"?get("change-revision"):k==="interface"?get("change-link"):undefined;
     session.step(k,value);draw();
    }catch(e){error.textContent=e.message;}
   });
   b.id="change-"+k;return b;
  }));
  const steps=s.history.filter(h=>h.evidence);
  pick("change-step",steps.map(h=>[String(h.step),h.step+" · "+h.operation+" · "+h.evidence.rows.filter(r=>r.pass).length+"/"+h.evidence.rows.length+" checks"]));
  $("change-step").value=String(steps.at(-1).step);
  $("change-step").onchange=()=>evidence(s,Number(get("change-step")));
  $("change-step").onchange();$("change-board").hidden=false;
 }
 function clear(){
  session=null;$("change-gate").disabled=false;$("change-board").hidden=true;$("change-save").disabled=true;
  error.textContent="";status.textContent="No checkpoint";$("change-trace").textContent="";
  $("change-rows").replaceChildren();
 }
 function launch(){
  clear();
  pick("change-gate",project().devices.filter(d=>["firewall","ngfw"].includes(d.role)).map(d=>[d.id,d.id+" · "+d.label]));
  dialog.showModal();
 }
 $("change-start").onclick=launch;
 $("change-example").onclick=()=>{
  if(!root.confirm("Load an editable OT maintenance exercise? Export your draft first to keep it."))return;
  open(api.exercise());$("change-gate").value="";launch();$("change-gate").value="border";
 };
 $("change-reset").onclick=clear;
 $("change-checkpoint").onclick=()=>{
  if(session){error.textContent="End this rehearsal before replacing its checkpoint.";return;}
  try{error.textContent="";session=api.start(project(),get("change-gate"));draw();}
  catch(e){error.textContent=e.message;}
 };
 $("change-save").onclick=()=>{if(session)download("zeroguard-change.json",session.report());};
 $("change-close").onclick=()=>dialog.close();
 dialog.onclose=clear;
};
})(globalThis);
