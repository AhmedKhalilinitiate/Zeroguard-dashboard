const fs=require('node:fs');
const assert=require('node:assert/strict');
const {performance}=require('node:perf_hooks');
const matcher=require('../matcher.js');
const {execFileSync}=require('node:child_process');
// Use the same integrity-checked canonical reader as ingestion and Pages.
const records=JSON.parse(execFileSync('python',['scripts/snapshot_store.py','stdout'],{maxBuffer:300*1024*1024})).vulnerabilities;
const profiles=[['Fortinet','FortiGate 70G'],['Siemens','SIPROTEC 5'],['Schneider Electric','PowerLogic ION9000'],['ABB','Relion 670'],['Hirschmann','RSP35'],['SEL','SEL-351'],['Advantech','UNO-2484G'],['Nozomi Networks','Guardian'],['Microsoft','Windows Server 2019'],['GE','Multilin 850']];
const assets=Array.from({length:500},(_,i)=>({id:'ot-'+i,vendor:profiles[i%profiles.length][0],name:profiles[i%profiles.length][1],site:'SS-'+Math.floor(i/20),version:'',quantity:1}));
const fixture={id:'CVE-2099-9999',vendor:'Hirschmann',product:'RSP35',description:'RSP35 test fixture',affectedSystems:[{name:'Hirschmann RSP35',version:'unknown'}]};
const start=performance.now();
const result=matcher.otScreen(assets,[...records,fixture]);
const ms=performance.now()-start;
assert.equal(result.assets,500);
assert.equal(result.confirmed,0);
assert.equal(result.findings.filter(f=>f.cve===fixture.id&&f.status==='model-lead').length,50);
assert.ok(result.findings.every(f=>f.evidence.versionResult==='unknown'));
console.log(JSON.stringify({assets:500,sourceRecords:records.length,findings:result.findings.length,elapsedMs:Math.round(ms),heapMB:Math.round(process.memoryUsage().heapUsed/1048576),scope:'synthetic OT inventory against collected data; not customer or browser benchmark'}));
assert.ok(ms<60000,'OT screening exceeded 60s budget');
