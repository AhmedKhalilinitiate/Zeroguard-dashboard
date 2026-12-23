(()=>{
"use strict";
const d=window.ZGDual,$=id=>document.getElementById(id),dialog=$("dual"),form=$("dual-form");
const fields={lan:"LAN prefix advertised by Gate",server:"Portal IPv6 address",forward:"Gate route via fe80::2",reverse:"Core return via fe80::1",
 ra:"Router advertisement / DAD",nd:"Neighbor discovery",limit:"Initial hop limit · both hosts",transit:"Shared transit",v4return:"Core IPv4 return route",ipv4:"Gate IPv4 policy",ipv6:"Gate IPv6 policy"};
const names={valid:"Valid RA",silent:"No RA",badHop:"RA hop limit 254",noAuto:"Autonomous flag off",zeroLifetime:"Router lifetime zero",
 duplicate:"Duplicate candidate",ready:"All neighbors reply",gateway:"LAN gateway silent",transit:"Core silent on transit",
 server:"Portal silent",return:"Gate silent on transit",up:"Up",down:"Down",present:"Present",missing:"Missing",
 scoped:"HTTPS only",deny:"Deny all",open:"Allow all"};
const el=(tag,text)=>{const n=document.createElement(tag);n.textContent=text;return n;};
for(const [k,title] of Object.entries(fields)){
 const label=el("label",title),values=d.options[k],input=document.createElement(values?"select":"input");
 if(values)for(const v of values)input.add(new Option(names[v],v));
 else{input.maxLength=43;input.spellcheck=false;input.autocomplete="off";}
 input.id="dual-"+k;label.append(input);$("dual-fields").append(label);
}
let report;
function clear(){
 report=null;$("dual-checks").replaceChildren();$("dual-save").disabled=true;
 $("dual-score").textContent="Run to verify";$("dual-result").textContent="";$("dual-events").textContent="";
}
function run(){
 clear();
 try{
  const c={};
  for(const k of Object.keys(fields))c[k]=$("dual-"+k).value.trim();
  if(!/^[1-9]\d{0,2}$/.test(c.limit))throw Error("Enter a hop limit from 1 to 255.");
  c.limit=Number(c.limit);report=d.run(c);
 }catch(e){$("dual-result").textContent=e.message;return;}
 $("dual-save").disabled=false;
 $("dual-score").textContent=report.checks.filter(x=>x.pass).length+"/5 "+(report.pass?"passed":"· investigate");
 const buttons=report.checks.map(check=>{
  const b=el("button",(check.pass?"PASS":"FAIL")+" · IPv"+check.family+" "+check.service);
  b.id="dual-"+check.family+"-"+check.service;b.className=check.pass?"mint":"amber";
  b.onclick=()=>{
   for(const other of buttons)other.setAttribute("aria-pressed",String(b===other));
   $("dual-result").textContent=check.reason.toUpperCase()+" · "+check.detail;
   $("dual-events").textContent=check.events.map((s,i)=>(i+1)+"  "+s).join("\n");
   $("dual-events").scrollTop=0;
  };
  return b;
 });
 $("dual-checks").replaceChildren(...buttons);
 buttons[Math.max(0,report.checks.findIndex(x=>!x.pass))].click();
}
function reset(){for(const [k,v] of Object.entries(d.preset()))$("dual-"+k).value=v;run();}
form.oninput=clear;
form.onsubmit=e=>{e.preventDefault();run();$("dual-result").focus();};
$("dual-reset").onclick=reset;
$("dual-start").onclick=()=>{dialog.showModal();if(!$("dual-lan").value&&!dialog.dataset.started){reset();dialog.dataset.started="1";}};
$("dual-close").onclick=()=>dialog.close();
$("dual-save").onclick=()=>{
 if(!report)return;
 const a=el("a","Download"),url=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:"application/json"}));
 a.href=url;a.download="dual-stack-evidence.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
};
})();
