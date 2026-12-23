"""Independent transition and impact expectations for the OT change rehearsal."""
import itertools
import json
import subprocess

cases = list(itertools.product(["none", "power", "office", "transit"], [1, 2],
                               ["restart", "fail", "drift", "health", "accept"], [False, True]))
js = """
const ops=require("./sim/maintenance");
for(const [outage,hops,stop,rollback] of JSON.parse(require("fs").readFileSync(0,"utf8"))){
 const s=ops.start(ops.exercise(),"border");
 if(outage!=="none"){
  s.step(outage==="power"?"power":"interface",outage);
  s.step("restore");s.step("verify");
 }
 for(let n=1;n<=hops;n++){
  s.step("approve",true);s.step("stage","Lab-"+(n+1));s.step("restart");
  const end=n===hops?stop:"accept";
  if(end!=="restart")s.step(end==="accept"?"health":end);
  if(["accept","drift"].includes(end))s.step("verify");
 }
 if(rollback){s.step("rollback");s.step("verify");}
 const r=s.report();
 console.log(JSON.stringify([r.updateAccepted,r.rollbackVerified,r.history.map(h=>[
   h.operation,h.phase,h.revision,h.online,h.evidence?.rows.map(row=>row.pass)??null])]));
}
"""
lines = subprocess.check_output(["node", "-e", js], input=json.dumps(cases), text=True).splitlines()
assert len(lines) == len(cases)
healthy = [True] * 4
offline = [False, False, True, True]
restricted = [False, True, True, True]
for case, line in zip(cases, lines):
    outage, hops, stop, rollback = case
    expected = []
    version = 1

    def append(operation, phase, evidence=None, online=True):
        expected.append([operation, phase, f"Lab-{version}", online, evidence])

    append("checkpoint", "ready", healthy)
    if outage != "none":
        append("power" if outage == "power" else "interface", "outage",
               restricted if outage == "transit" else offline, outage != "power")
        append("restore", "restoring", healthy)
        append("verify", "ready", healthy)
    for hop in range(1, hops + 1):
        append("approve", "approved")
        append("stage", "staged")
        append("restart", "rebooting", offline, False)
        end = stop if hop == hops else "accept"
        if end == "fail":
            append("fail", "failed", offline, False)
        if end == "drift":
            append("drift", "candidate", restricted)
            append("verify", "failed", restricted)
        if end in ("health", "accept"):
            append("health", "candidate", healthy)
        if end == "accept":
            version += 1
            append("verify", "verified", healthy)
    if rollback:
        version = 1
        append("rollback", "rollingBack", healthy)
        append("verify", "recovered", healthy)
    assert json.loads(line) == [stop == "accept" and not rollback, rollback, expected], (case, line, expected)
print(len(cases), "rehearsal histories, firewall impact and recovery decisions passed")
