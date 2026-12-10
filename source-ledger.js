/* ZeroGuard curriculum source ledger: metadata only, with rights and provenance gates.
 * No sites/videos are scraped, fetched, downloaded, transformed or copied.
 * All curator entries are self-reported until independently verified. */
(function(root,factory){
 const api=factory();if(root)root.ZeroGuardSourceLedger=api;
 if(typeof module!=="undefined"&&module.exports)module.exports=api;
})(typeof window!=="undefined"?window:null,function(){
"use strict";
const CATEGORIES=[
 "OT architecture and network zones","ICS/OT protocols and passive monitoring",
 "OT hardware and asset evidence","OT attack/defense methodology",
 "OT incident response and recovery","OT educational labs",
 "xIoT devices and embedded security","AI cyber defense","Other security education"
];
const KINDS=["Video","Playlist","Website article","Course/lab","Book/reference","Other"];
const STAGES=[
 "Awaiting source verification","Metadata verified by reviewer",
 "Technical content reviewed by reviewer","Permissions evidence reviewed",
 "Approved for original companion material"
];
const RIGHTS=[
 "Unassessed","Reference/link only","Documented permission","Verified reusable license"
];
function trim(value,max=512){return String(value??"").trim().slice(0,max);}
function cleanUrl(raw){
 const value=trim(raw,1800);
 if(!value)return"";
 try{
  const u=new URL(value);if(u.protocol!=="https:")return"";
  if(u.username||u.password)return"";
  if(["localhost","127.0.0.1","0.0.0.0","::1"].includes(u.hostname))return"";
  return u.href;
 }catch{return"";}
}
function sanitize(raw={}){
 const title=trim(raw.title,240),url=cleanUrl(raw.url);
 if(!title||!url)throw Error("A real title and a valid HTTPS source address are required.");
 const kind=KINDS.includes(raw.kind)?raw.kind:"Other";
 const category=CATEGORIES.includes(raw.category)?raw.category:"Other security education";
 const stage=STAGES.includes(raw.stage)?raw.stage:STAGES[0];
 const rights=RIGHTS.includes(raw.rights)?raw.rights:RIGHTS[0];
 const notes=trim(raw.notes,4000),reviewEvidence=trim(raw.reviewEvidence,2000),rightsEvidence=trim(raw.rightsEvidence,2000);
 let correctedStage=stage;
 // Promotion is controlled by curator evidence, not a title/URL alone.
 if(STAGES.indexOf(correctedStage)>0&&!reviewEvidence)correctedStage=STAGES[0];
 if(STAGES.indexOf(correctedStage)>=3&&
   (!rightsEvidence||!["Documented permission","Verified reusable license"].includes(rights)))
   correctedStage=STAGES[2];
 return{
  id:trim(raw.id,96)||"src-"+Date.now().toString(36),
  title,url,kind,category,creatorClaim:trim(raw.creatorClaim,160)||"Not independently verified",
  published: /^\d{4}-\d{2}-\d{2}$/.test(trim(raw.published))?trim(raw.published):"",
  duration:trim(raw.duration,80),notes,reviewEvidence,rightsEvidence,
  rights,stage:correctedStage,
  reviewedBy:trim(raw.reviewedBy,150),
  updatedAt: /^\d{4}-\d{2}-\d{2}T/.test(trim(raw.updatedAt))?trim(raw.updatedAt):""
 };
}
function mediaEligible(record){
 const x=sanitize(record);
 return STAGES.indexOf(x.stage)>=3&&
  ["Documented permission","Verified reusable license"].includes(x.rights)&&!!x.rightsEvidence;
}
function parseBundle(obj){
 if(!obj||obj.schema!==1||!Array.isArray(obj.sources)||obj.sources.length>2500)throw Error("Invalid source ledger format.");
 const used=new Set(),entries=[];
 for(const original of obj.sources){
  const item=sanitize(original);
  if(!used.has(item.url)){entries.push(item);used.add(item.url);}
 }
 return entries;
}
function exportBundle(sources){
 return{
  schema:1,exportedAt:new Date().toISOString(),sourceReviewPolicy:"Curator-entered notes, not an automated content verification or redistribution license",
  sources:(sources||[]).map(sanitize)
 };
}
function counts(list){
 const categories=Object.fromEntries(CATEGORIES.map(c=>[c,0]));
 for(const item of list||[])if(categories[item.category]!==undefined)categories[item.category]++;
 return {total:(list||[]).length,verified:(list||[]).filter(x=>STAGES.indexOf(x.stage)>=1).length,
  licensingReviewed:(list||[]).filter(mediaEligible).length,categories};
}
return{CATEGORIES,KINDS,STAGES,RIGHTS,cleanUrl,sanitize,mediaEligible,parseBundle,exportBundle,counts};
});
