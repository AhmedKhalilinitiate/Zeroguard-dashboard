"""Compare the public flow API against a separate site-connectivity truth table."""
import itertools
import json
import subprocess

NODE = """
const m=require('./sim/engine');
for(const row of JSON.parse(require("fs").readFileSync(0,"utf8"))){
 const [primary,standby,track,exempt,cut,reverse,selector,policy]=row;
 const t=m.edge.preset();
 Object.assign(t.edge,{primary,standby,failover:track,exempt});
 if(!selector)t.edge.selector="10.80.30.0";
 if(!reverse)t.devices.find(d=>d.id==="plant").routes=[];
 if(!policy)t.devices.find(d=>d.id==="hq").rules=[];
 for(const l of t.links)if(cut.includes(l.id))l.up=false;
 const r=m.run(t,{from:"client",to:"history",service:"HTTPS",reply:true});
 const wire=r.packets.filter(p=>p.action==="frame"&&p.protocol==="IPv4"&&
  ["primary","primaryIn","reserve","reserveIn","uplink","partnerNet"].includes(p.link));
 console.log(JSON.stringify([r.reason,r.returnReason,wire.map(p=>[
   p.link,p.direction,p.sourceIP,p.destinationIP,p.transport,p.message,p.service,p.sourcePort,p.destinationPort])]));
}
"""
states = ("up", "down", "mismatch")
bits = (False, True)
cuts = ([], ["primary"], ["primaryIn"], ["reserve"], ["reserveIn"], ["primary", "reserveIn"])
cases = list(itertools.product(states, states, bits, bits, cuts, bits, bits, bits))
rows = subprocess.check_output(["node", "-e", NODE], input=json.dumps(cases), text=True).splitlines()
assert len(rows) == len(cases)
for case, row in zip(cases, rows):
    primary, standby, track, exempt, cut, reverse, selector, policy = case
    backup = any(link.startswith("primary") for link in cut)
    viable = (primary == "up" if not backup else
              track and standby == "up" and "reserveIn" not in cut)
    expected = ("policy" if not policy else "tunnel" if not viable or not selector
                else "translation" if not exempt else "return" if not reverse else "delivered")
    reason, reply, wire = json.loads(row)
    assert reason == expected, (case, expected, reason)
    if expected == "return":
        assert reply == "route", case
    dirs = {"delivered": ["forward", "reply", "ack"], "return": ["forward"]}.get(expected, [])
    ends = ["192.0.2.5", "192.0.2.6"] if backup else ["192.0.2.1", "192.0.2.2"]
    links = ["reserve", "reserveIn"] if backup else ["primary", "primaryIn"]
    frames = []
    for direction in dirs:
        step = -1 if direction == "reply" else 1
        for link in links[::step]:
            frames.append([link, direction, *ends[::step], "Tunnel", None, None, None, None])
    assert frames == wire, (case, frames, wire)
print(len(rows), "site routing, policy, tunnel and WAN frame combinations passed")
