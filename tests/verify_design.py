"""Independent decision table for a user-built two-boundary enterprise circuit."""
from itertools import product
import json
import subprocess

cases = list(product(("ethernet", "resilience"), (True, False), (True, False),
                     (True, False), (True, False), ("outer", "inner"), ("allow", "deny"),
                     ("user", "outer", "inner", "cell", "broker", "missing", "off", "none")))
js = """
const topology=require("./tests/design_topology.cjs"),m=require("./sim/engine");
for(const [model,outer,inner,up,reverse,gate,action,location] of JSON.parse(require("fs").readFileSync(0,"utf8"))){
 const t=topology(model),dev=id=>t.devices.find(x=>x.id===id);
 for(const [id,allowed] of [["outer",outer],["inner",inner]])
  dev(id).rules=allowed?[{from:"IT",to:"OT",service:"HTTPS",action:"allow"}]:[];
 t.links.find(l=>l.id==="middle").up=up;
 if(!reverse)dev("inner").routes=[];
 const mirror=["off","missing"].includes(location)?"outer":location==="none"?"":location;
 const link=t.links.find(l=>l.id==="copy");
 link.a=mirror||"user";link.up=location!=="missing";dev("watch").online=location!=="off";
 m.design.add(t,{from:"user",to:"cell",service:"HTTPS",gate,action,mirror,sensor:mirror?"watch":""});
 const report=m.design.run(t),r=report.evidence.rows[0];
 console.log(JSON.stringify([report.evidence.pass,r.outcome,r.enforced,r.visible,r.decisions.length,r.copies.length]));
}
"""
rows = subprocess.check_output(["node", "-e", js], text=True, input=json.dumps(cases)).splitlines()
assert len(rows) == len(cases)
for case, line in zip(cases, rows):
    model, outer, inner, up, reverse, gate, action, location = case
    path = ["user", "outer"]
    if outer and up:
        path.append("inner")
        if inner:
            path.append("cell")
    blocked = "outer" if not outer else "inner" if up and not inner else None
    complete = "cell" in path and reverse
    allow = action == "allow"
    outcome = complete if allow else blocked is not None
    enforced = complete if allow else blocked == gate
    decisions = (3 if complete else int(outer if gate == "outer" else outer and up and inner)) if allow else int(enforced)
    copies = int(location in path)
    if allow and "cell" in path:
        copies += int(location in ("cell", "inner")) if not reverse else 2 * int(location in path)
    visible = None if location == "none" else copies == (3 if allow else 1)
    expected = [outcome and enforced and visible is not False, outcome, enforced, visible, decisions, copies]
    assert json.loads(line) == expected, (case, expected, line)
print(len(rows), "custom policy, path, mirror and return combinations passed")
