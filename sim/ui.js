(()=>{"use strict";const m=window.ZGSim,$=id=>document.getElementById(id),get=id=>$(id).value;
let t=m.preset(), last=null, results=null, serial=1,drag=null;
const el=(tag,text)=>{const e=document.createElement(tag);e.textContent=text??"";return e;};
const btn=(label,fn)=>{const b=el("button",label);b.type="button";b.onclick=fn;return b;};
const sv=(tag,attrs,text)=>{const e=document.createElementNS("http://www.w3.org/2000/svg",tag);Object.entries(attrs).forEach(([k,v])=>e.setAttribute(k,v));if(text!==undefined)e.textContent=text;return e;};
function note(s){$("notice").textContent=s;}
function pick(id,options){const s=$(id),v=s.value;s.replaceChildren(...options.map(([id,name])=>{const o=el("option",name);o.value=id;return o;}));if(options.some(x=>x[0]===v))s.value=v;}
const choices=a=>a.map(x=>[x,x]),deviceChoices=a=>a.map(x=>[x.id,x.label+" · "+x.zone]);
const endpoint=d=>["endpoint","console"].includes(m.roles[d.role]);
function saveDraft(){try{localStorage.setItem("zg-workspace-v1",JSON.stringify(t));}catch{}}
function changed(msg){last=results=null;render();saveDraft();note(msg);}
function nextId(){while(t.links.some(l=>l.id==="link"+serial))serial++;return "link"+serial++;}
function draw(){const map=$("map"),by=new Map(t.devices.map(d=>[d.id,d]));map.replaceChildren();
 for(const l of t.links){const a=by.get(l.a),b=by.get(l.b);map.append(sv("line",{x1:a.x,y1:a.y,x2:b.x,y2:b.y,stroke:!l.up?"#bd5960":last?.traversedLinks.includes(l.id)?"#ffcd77":"#66899c","stroke-width":l.kind==="data"?3:2,"stroke-dasharray":l.kind==="mirror"?"8 5":l.kind==="telemetry"?"2 5":"none"}));}
 for(const d of t.devices){const g=sv("g",{transform:"translate("+d.x+" "+d.y+")","data-device":d.id,style:"cursor:grab"});
 const highlighted=last?.path.includes(d.id);g.append(sv("rect",{x:-62,y:-26,width:124,height:52,rx:8,fill:d.online?"#223e50":"#572b35",stroke:highlighted?"#ffd17b":"#739bab","stroke-width":highlighted?3:1}),sv("text",{x:0,y:-4,fill:"#edf6ff","text-anchor":"middle","font-size":12},d.label.slice(0,18)),sv("text",{x:0,y:12,fill:"#9fc8d5","text-anchor":"middle","font-size":11},d.role+" · "+d.zone));g.onpointerdown=e=>{drag=d.id;map.setPointerCapture?.(e.pointerId);};map.append(g);}
}
$("map").onpointermove=e=>{if(!drag)return;const map=$("map"),r=map.getBoundingClientRect(),d=t.devices.find(x=>x.id===drag);if(!d||!r.width||!r.height)return;d.x=Math.round(Math.max(65,Math.min(895,(e.clientX-r.left)/r.width*960)));d.y=Math.round(Math.max(30,Math.min(570,(e.clientY-r.top)/r.height*600)));draw();};
$("map").onpointerup=$("map").onpointercancel=()=>{if(drag){drag=null;saveDraft();}};
function render(){draw();$("summary").textContent=t.devices.length+" devices · "+t.links.length+" links";
 for(const id of ["link-from","link-to"])pick(id,deviceChoices(t.devices));
 for(const id of ["from","to"])pick(id,deviceChoices(t.devices.filter(endpoint)));
 pick("policy-device",deviceChoices(t.devices.filter(d=>m.roles[d.role]==="policy")));
 $("devices").replaceChildren(...t.devices.map(d=>{const box=el("div");box.className="card";const zone=document.createElement("select"),vlan=document.createElement("input");zone.setAttribute("aria-label",d.label+" zone");for(const z of m.zones){const o=el("option",z);o.value=z;zone.append(o);}zone.value=d.zone;vlan.type="number";vlan.min=1;vlan.max=4094;vlan.value=d.vlan;vlan.setAttribute("aria-label",d.label+" VLAN");box.append(el("p",d.label+" · "+d.role+" · "+d.zone+" / VLAN "+d.vlan),btn(d.online?"Power off":"Restore power",()=>{d.online=!d.online;changed("Device state updated.");}),btn("Mode: "+d.mode,()=>{d.mode=d.mode==="observe"?"prevent":"observe";changed("Mode changed; only relevant modeled roles enforce it.");}),btn("Remove",()=>{t.devices=t.devices.filter(x=>x.id!==d.id);t.links=t.links.filter(x=>x.a!==d.id&&x.b!==d.id);t.cases=t.cases.filter(x=>x.from!==d.id&&x.to!==d.id);changed("Device and dependent links/tests removed.");}),zone,vlan,btn("Apply zone/VLAN",()=>{const n=Number(vlan.value);if(!Number.isInteger(n)||n<1||n>4094){note("Enter VLAN 1–4094.");return;}d.zone=zone.value;d.vlan=n;changed("Device zone and VLAN changed.");}));return box;}));
 $("links").replaceChildren(...t.links.map(l=>{const box=el("div",l.a+" → "+l.b+" · "+l.kind+" / "+l.medium+" / "+l.vlan+" ");box.className="link-row";box.append(btn(l.up?"Disconnect":"Reconnect",()=>{l.up=!l.up;changed("Link state changed.");}),btn("Remove",()=>{t.links=t.links.filter(x=>x.id!==l.id);changed("Link removed.");}));return box;}));
 renderRules();renderResults();
}
function renderRules(){const d=t.devices.find(x=>x.id===get("policy-device"));$("rules").replaceChildren(...(d?.rules||[]).map((r,i)=>{const box=el("div",(i+1)+". "+r.from+" → "+r.to+" · "+r.service+" · "+r.action+" ");box.append(btn("Move up",()=>{if(i){[d.rules[i],d.rules[i-1]]=[d.rules[i-1],d.rules[i]];changed("Policy order changed.");}}),btn("Delete",()=>{d.rules.splice(i,1);changed("Rule deleted.");}));return box;}));}
function report(r){const box=el("div");box.className="result"+(r.reason==="delivered"?"":" bad");box.append(el("strong",r.reason.toUpperCase()+" · "+r.why),el("p",r.steps.join(" → ")));for(const e of r.events)box.append(el("p",e.device+" · "+e.action+" · "+e.detail));for(const e of r.telemetry)box.append(el("p",e.collector+" received "+e.device+" · "+e.action));return box;}
function renderResults(){$("trace").replaceChildren(...(last?[report(last)]:[]));$("cases").replaceChildren(...t.cases.map((c,i)=>{const row=el("div",c.from+" → "+c.to+" · "+c.service+" · expected "+c.want+(results?" · "+(results[i].pass?"PASS":"FAIL: "+results[i].reason):""));row.append(btn("Remove test",()=>{t.cases.splice(i,1);changed("Test removed.");}));return row;}));if(results)$("cases").prepend(el("h3",results.filter(x=>x.pass).length+"/"+results.length+" passed"));$("evidence").disabled=!results;}
function form(id,fn){$(id).onsubmit=e=>{e.preventDefault();try{fn();}catch(e){note(e.message);}}}
pick("role",Object.entries(m.roles).map(([r,type])=>[r,r+" · "+type]));pick("zone",choices(m.zones));pick("service",choices(m.services));for(const id of ["rule-from","rule-to"])pick(id,choices(["any",...m.zones]));pick("rule-service",choices(["any",...m.services]));
$("policy-device").onchange=renderRules;
form("device-form",()=>{const n=t.devices.length;m.addDevice(t,{id:get("device-id"),label:get("device-label"),zone:get("zone"),vlan:Number(get("device-vlan")),role:get("role"),x:90+n%6*150,y:85+Math.floor(n/6)%7*75});changed("Device added.");});
form("link-form",()=>{m.addLink(t,{id:nextId(),a:get("link-from"),b:get("link-to"),kind:get("kind"),medium:get("medium"),vlan:Number(get("link-vlan"))});changed("Link connected.");});
form("policy-form",()=>{const d=t.devices.find(x=>x.id===get("policy-device"));if(!d||d.rules.length>=50)throw Error("Choose a gateway with room for a rule.");d.rules.push(m.validateRule({from:get("rule-from"),to:get("rule-to"),service:get("rule-service"),action:get("rule-action")}));changed("Rule added.");});
const flow=()=>({from:get("from"),to:get("to"),service:get("service"),marker:$("marker").checked,authorized:$("authorized").checked,want:get("want")});
form("flow-form",()=>{last=m.run(t,flow());draw();renderResults();});
$("add-case").onclick=()=>{try{m.addCase(t,flow());changed("Acceptance test saved.");}catch(e){note(e.message);}};
$("run-cases").onclick=()=>{results=m.acceptance(t);renderResults();note("Acceptance suite completed.");};
function download(name,payload){const u=URL.createObjectURL(new Blob([JSON.stringify(payload,null,2)],{type:"application/json"})),a=el("a");a.href=u;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(u),1000);}
$("save").onclick=()=>download("zeroguard-topology.json",t);
$("evidence").onclick=()=>{if(results)download("zeroguard-acceptance.json",{model:"ZG synthetic forward flow v1",generatedAt:new Date().toISOString(),topology:m.copy(t),results});};
$("load").onchange=async e=>{try{const f=e.target.files[0];if(!f||f.size>500000)throw Error("Select a JSON project under 500 KB.");t=m.parse(JSON.parse(await f.text()));changed("Project validated and imported.");}catch(err){note(err.message);}finally{e.target.value="";}};
for(const id of ["it","ot","blank"])$(id).onclick=()=>{if(!window.confirm("Replace the current workspace? Export first to retain it."))return;t=id==="blank"?m.blank():m.preset(id.toUpperCase());changed("Workspace loaded.");};
$("catalog").textContent=Object.entries(m.roles).map(([r,k])=>r+" ("+k+")").join(" · ");
try{const raw=localStorage.getItem("zg-workspace-v1");if(raw)t=m.parse(JSON.parse(raw));}catch{}
render();if($("to").options.length>1)$("to").selectedIndex=1;
})();
