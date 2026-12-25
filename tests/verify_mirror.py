"""Independent visibility expectations for both directions on the OT exercise."""
import itertools
import json
import subprocess

# Each pair is the port's local device and the side of the HMI request.
ports = {
    "operator": ("west", "rx"), "primary": ("west", "tx"), "reserveA": ("west", "tx"),
    "reserveB": ("east", "rx"), "inside": ("edge", "rx"), "northA": ("edge", "tx"),
    "southA": ("edge", "tx"), "outside": ("history", "rx"), "line": ("east", "tx"),
}
bits = (True, False)
cases = list(itertools.product(ports, ("both", "rx", "tx"), bits, bits, bits, bits))
inputs = [[ports[c[0]][0], *c] for c in cases]
js = """
const m=require("./sim/engine");
for(const [source,port,direction,primary,north,power,connected] of JSON.parse(require("fs").readFileSync(0,"utf8"))){
 const t=m.resiliencePreset(),link=id=>t.links.find(l=>l.id===id);
 link("span").a=source;link("span").up=connected;
 link("primary").up=primary;link("northA").up=north;
 t.devices.find(d=>d.id==="sensor").online=power;
 m.setCapture(t,"span",{port,direction});
 for(const [service,action] of [["HTTPS","allow"],["SSH","deny"]])
  m.design.add(t,{from:"hmi",to:"history",service,action,gate:"edge",mirror:source,sensor:"sensor"});
 console.log(JSON.stringify(m.design.run(t).evidence.rows.map(r=>[r.pass,r.outcome,r.copies.map(c=>[c.direction,c.side])])));
}
"""
rows = subprocess.check_output(["node", "-e", js], text=True, input=json.dumps(inputs)).splitlines()
assert len(rows) == len(cases)
for case, line in zip(cases, rows):
    port, direction, primary, north, power, connected = case
    before = {"operator", "inside"} | ({"primary"} if primary else {"reserveA", "reserveB"})
    full = before | {"outside", "northA" if north else "southA"}
    forward = ports[port][1]
    reverse = "rx" if forward == "tx" else "tx"
    expected = []
    for path, legs in [(full, [("forward", forward), ("reply", reverse), ("ack", forward)]),
                       (before, [("forward", forward)])]:
        copies = [[leg, side] for leg, side in legs if port in path and connected and power
                  and direction in (side, "both")]
        expected.append([len(copies) == len(legs), True, copies])
    assert json.loads(line) == expected, (case, expected, line)
print(len(rows), "mirror states and", len(rows) * 2, "flow decisions verified")
