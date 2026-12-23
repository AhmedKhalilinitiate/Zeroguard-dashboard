(function(root){
"use strict";
root.ZGEdgeUI=function({m,$,get,el,btn,project,open,changed,show,download}){
 let report=null,dirty=false;
 const groups=[
  ["Outbound TCP PAT",{pat:"Enable PAT",first:"First outside port",size:"Pool capacity",reverseState:"Retain reverse state"}],
  ["Static publication",{publish:"Enable static NAT",alias:"Outside alias",target:"Inside DMZ address"}],
  ["Private circuits",{primary:"Primary tunnel",standby:"Standby tunnel",selector:"Remote selector (/24)",failover:"Track primary transport",exempt:"Exempt private traffic from NAT"}]
 ];
 function edit(value){
  dirty=value;
  $("edge-error").textContent=value?"Pending changes. Evidence reflects applied settings.":"";
  $("edge-run").disabled=value;
  $("edge-export").disabled=value||!report;
 }
 function setup(){
  const c=project().edge;
  $("edge-fields").replaceChildren(...groups.map(([title,fields])=>{
   const area=el("fieldset");area.append(el("legend",title));
   for(const [key,text] of Object.entries(fields)){
    const label=el("label",text),value=c[key],bool=typeof value==="boolean";
    const values=bool?[[true,"Yes"],[false,"No"]]:["primary","standby"].includes(key)?
     [["up","Up"],["down","Down"],["mismatch","Peer mismatch"]]:null;
    const input=el(values?"select":"input");input.id="edge-"+key;
    if(values)for(const [v,name] of values){
     const o=el("option",name);o.value=String(v);input.append(o);
    }
    else if(typeof value==="number"){input.type="number";input.min=key==="size"?1:1024;input.max=key==="size"?128:65535;}
    else{input.inputMode="decimal";input.maxLength=15;}
    input.value=String(value);label.append(input);area.append(label);
   }
   return area;
  }));
  edit(false);
 }
 $("edge-edit").onclick=()=>{$("edge-settings").open=true;$("edge-settings").querySelector("summary").focus();};
 $("edge-revert").onclick=setup;
 $("edge-form").oninput=()=>edit(true);
 $("edge-form").onsubmit=e=>{
  e.preventDefault();
  try{
   const t=project(),edits={};
   for(const [k,value] of Object.entries(t.edge)){
    const input=get("edge-"+k);
    if(!input.trim())throw Error("Complete all settings.");
    edits[k]=typeof value==="boolean"?input==="true":typeof value==="number"?Number(input):input.trim();
   }
   m.edge.configure(t,edits);changed("Boundary settings applied. New session started.");run();$("edge-run").focus();
  }catch(err){$("edge-error").textContent=err.message;}
 };
 function deselect(){
  for(const b of $("edge-checks").querySelectorAll("button"))b.setAttribute("aria-pressed","false");
  for(const b of $("edge-paths").querySelectorAll("button"))b.removeAttribute("aria-current");
  $("edge-output").hidden=$("back-to-edge").hidden=true;
 }
 function select(c,stage=null,button=null){
  const id=stage?stage.id+"-"+c.id:c.trace;
  const entry=report.entries[id],r=entry.trace;
  const title=stage?stage.title+" · "+c.title:c.title;
  show(entry,title);deselect();
  $("edge-test-"+c.id).setAttribute("aria-pressed","true");
  if(button)button.setAttribute("aria-current","true");
  $("edge-output").hidden=false;
  $("back-to-edge").hidden=$("edge-trace").hidden=!r.packets?.length;
  $("edge-verdict").textContent=title+" · "+r.reason.toUpperCase();
  $("edge-reason").textContent=stage?r.why:c.detail;
  if(r.packets?.some(p=>["snat","dnat","discard","encapsulate","failover"].includes(p.action))){
   $("filter").value="boundary";$("filter").onchange();
  }
 }
 function table(id,headers,rows){
  const grid=el("table"),head=grid.createTHead().insertRow(),body=grid.createTBody();
  for(const h of headers){const cell=el("th",h);cell.scope="col";head.append(cell);}
  for(const cells of rows){
   const row=body.insertRow();
   for(const item of cells)row.insertCell().append(item);
  }
  $(id).replaceChildren(rows.length?grid:el("p","No PAT entries created."));
 }
 function board(){
  const check=id=>report.checks.find(c=>c.id===id);
  table("edge-table",["Inside","Outside","Partner","State","Idle left"],report.bindings.map(b=>[
   b.privateIP+":"+b.privatePort,b.publicIP+":"+b.publicPort,b.peerIP+":"+b.peerPort,b.state,b.remaining+" s"]));
  table("edge-paths",["Stage","WAN","Exposed","Peer","Direct","Lateral"],report.stages.map(s=>{
   const button=btn(s.title,()=>select(check(s.id),null,button));
   button.className=s.pass?"mint":"amber";button.id="stage-"+s.id;
   const controls=s.decisions.map(g=>{
    const b=btn(g.pass?"Denied":"Check",()=>select(check(g.id),s,b));b.className=g.pass?"mint":"amber";
    b.id="stage-"+s.id+"-"+g.id;return b;
   });
   return [button,String(s.frames),String(s.exposed),...controls];
  }));
 }
 function run(){
  if(dirty)return;
  report=m.edge.run(project());
  $("edge-score").textContent=report.checks.filter(c=>c.pass).length+"/"+report.checks.length+(report.pass?" passed":" · investigate");
  $("edge-score").className=report.pass?"mint":"amber";
  $("edge-checks").replaceChildren(...report.checks.map(c=>{
   const b=btn("",()=>select(c));b.id="edge-test-"+c.id;b.className=c.pass?"pass":"fail";
   b.append(el("span",c.pass?"PASS":"FAIL"),el("strong",c.title));return b;
  }));
  $("edge-board").hidden=false;$("edge-export").disabled=false;
  board();select(report.checks.find(c=>!c.pass)||report.checks.find(c=>c.id==="backup"));
 }
 $("edge-run").onclick=run;
 $("edge-start").onclick=()=>{
  if(!root.confirm("Replace the draft with a site edge exercise? Export first to keep it."))return;
  open(m.edge.preset(true));run();$("edge-lab").scrollIntoView?.({block:"nearest"});
 };
 $("edge-export").onclick=()=>{
  if(report&&!dirty)download("zeroguard-edge.json",{model:"ZeroGuard v7 · synthetic boundary exchanges and cold failover stages",
   generatedAt:new Date().toISOString(),topology:m.copy(project()),report});
 };
 function reset(){
  report=null;deselect();edit(false);
  $("edge-settings").open=false;$("edge-board").hidden=true;
  $("edge-paths").replaceChildren();$("edge-table").replaceChildren();$("edge-checks").replaceChildren();
  $("edge-filter").hidden=$("edge-lab").hidden=project().version!==7;
  if(project().version!==7)return;
  $("edge-score").textContent="Ready";$("edge-score").className="";setup();
 }
 return {reset,deselect};
};
})(globalThis);
