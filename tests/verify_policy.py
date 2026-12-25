"""Compare first-match decisions and strict policy credit to a separate decision table."""
import itertools
import json
import subprocess

cases = list(itertools.product(["hmi", "plc", None], ["history", "plc", None],
                               ["HTTPS", "SSH", "any"], ["OT", "any"], ["DMZ", "any"],
                               ["allow", "deny"], [True, False]))
js = """
const m=require("./sim/engine");
for(const [source,destination,service,from,to,action,first] of JSON.parse(require("fs").readFileSync(0,"utf8"))){
 const t=m.design.exercise(),fw=t.devices.find(d=>d.id==="edge");
 const rule={service,from,to,action};
 if(source)rule.source=source;
 if(destination)rule.destination=destination;
 const specific=fw.rules[1];
 fw.rules=first?[rule,specific]:[specific,rule];
 const rows=m.design.run(t).evidence.rows;
 console.log(JSON.stringify(rows.map(r=>[r.reason,r.pass])));
}
"""
rows = subprocess.check_output(["node", "-e", js], input=json.dumps(cases), text=True).splitlines()
assert len(rows) == len(cases)
for case, line in zip(cases, rows):
    source, dest, service, origin, target, action, first = case
    applicable = dest in (None, "history") and service in ("HTTPS", "any")
    override = first and applicable and source != "plc"
    hmi = not override or action == "allow"
    exact = (source, dest, service, origin, target) == ("hmi", "history", "HTTPS", "OT", "DMZ")
    plc = applicable and source != "hmi" and action == "allow"
    expected = [["delivered" if hmi else "policy", hmi and (not override or exact)],
                ["delivered" if plc else "policy", not plc]]
    assert json.loads(line) == expected, (case, line, expected)
print(len(rows), "rule combinations,", len(rows) * 2, "endpoint decisions passed")
