/* Isolated, deterministic lab command interpreter: no shell, sockets, eval, or external requests. */
(function(root,factory){const isNode=typeof module!=="undefined"&&!!module.exports;const catalogue=root?.ZeroGuardLabs||(isNode?require("./lab-data.js"):null);const engine=factory(catalogue);if(root)root.ZeroGuardLabEngine=engine;if(isNode)module.exports=engine;})(typeof window!=="undefined"?window:null,function(catalog){
"use strict";
if(!catalog||!Array.isArray(catalog.labs))throw Error("Synthetic lab catalogue is missing");
const map=new Map(catalog.labs.map(lab=>[lab.id,lab]));
const normalize=value=>String(value??"").trim().replace(/\s+/g," ").toLowerCase();
function create(id){if(!map.has(id))throw Error("Unknown synthetic lab: "+String(id));
 return {labId:id,flags:{},history:[],attempts:0,hintsUsed:0,completed:false,score:0,startedAt:new Date().toISOString()};
}
function goalProgress(state){const lab=map.get(state.labId);return lab.goals.map(([id,label])=>({id,label,done:!!state.flags[id]}));}
function complete(state){return goalProgress(state).every(g=>g.done);}
function help(lab){
 return ["Available simulator commands (these do not run on any device):",
  "  help   objectives   topology   status   hint",
  ...lab.actions.map(a=>"  "+a[0])].join("\n");
}
function topology(lab){return lab.topology.map(([name,ip,zone])=>name.padEnd(19)+" "+ip.padEnd(18)+" ["+zone+"]").join("\n");}
function nextHint(lab,state){const hint=lab.hints[Math.min(state.hintsUsed,lab.hints.length-1)];state.hintsUsed++;return "Hint "+state.hintsUsed+": "+hint;}
function run(previous,input){
 const state={...previous,flags:{...previous.flags},history:[...(previous.history||[])],attempts:previous.attempts||0,hintsUsed:previous.hintsUsed||0};
 const lab=map.get(state.labId);if(!lab)throw Error("Invalid lab session");
 const raw=String(input??"").trim();
 if(raw.length>180)return{state,output:"Command exceeds the 180-character sandbox limit.",accepted:false};
 const command=normalize(raw);
 if(!command)return{state,output:"Enter a simulator command. Type help to see available actions.",accepted:false};
 let output,accepted=true;
 if(command==="help")output=help(lab);
 else if(command==="objectives")output="Objectives:\n"+lab.goals.map(([key,label])=>"["+ (state.flags[key]?"x":" ") +"] "+label).join("\n");
 else if(command==="topology")output="Synthetic topology:\n"+topology(lab);
 else if(command==="status")output="Scenario: "+lab.title+"\n"+goalProgress(state).map(x=>(x.done?"DONE ":"OPEN ")+x.label).join("\n")+"\n"+(state.completed?"COMPLETED · Score "+state.score+"/100":"IN PROGRESS");
 else if(command==="hint")output=nextHint(lab,state);
 else{
  const matches=lab.actions.filter(a=>normalize(a[0])===command);
  // Duplicate commands may have a before/after version; prefer the eligible, more specific action.
  const eligible=matches.filter(a=>(a[2]||[]).every(p=>state.flags[p])&&(a[4]===undefined||(a[5]===false?!state.flags[a[4]]:state.flags[a[4]]===a[5])));
  const action=eligible.sort((a,b)=>(b[2]||[]).length-(a[2]||[]).length)[0];
  if(!matches.length){accepted=false;state.attempts++;output="Unknown simulator command. Use help to list allowed actions. No system commands are executed.";}
  else if(!action){accepted=false;state.attempts++;const missing=(matches[0][2]||[]).filter(p=>!state.flags[p]);output="Prerequisites not completed"+(missing.length?": "+missing.join(", "):". Check status or review earlier evidence")+". No state changed.";}
  else{output=action[1];if(action[3])state.flags[action[3]]=true;}
 }
 const wasCompleted=previous.completed;
 if(complete(state)){state.completed=true;state.score=Math.max(60,Math.min(100,100-4*state.hintsUsed-2*state.attempts));if(!wasCompleted)output+="\n\nMISSION COMPLETE · "+state.score+"/100 · All required evidence and actions recorded in this synthetic scenario.";}
 state.history.push({command:raw,output,at:new Date().toISOString(),accepted});
 if(state.history.length>200)state.history=state.history.slice(-200);
 return{state,output,accepted,completedNow:!wasCompleted&&state.completed};
}
function replay(id,commands){let state=create(id);for(const command of commands){state=run(state,command).state;}return state;}
return{create,run,replay,goalProgress,help,topology,labs:catalog.labs,labels:catalog.labels,disclaimer:catalog.disclaimer};
});
