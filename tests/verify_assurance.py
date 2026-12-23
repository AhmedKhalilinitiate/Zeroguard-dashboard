"""Independent expected outcomes for fixed IT/OT defensive exercise fixtures.

Run at repository root with Python 3 and Node. No third-party libraries.
"""
import itertools
import json
import random
import subprocess


# The adapter applies inputs and returns observations. All predictions come
# from the Python truth table below, without access to engine helpers.
DRIVER = """
const m=require("./sim/engine.js"),a=m.assurance;
for(const c of JSON.parse(require("node:fs").readFileSync(0,"utf8"))){
 const t=a.preset(c.site),dev=id=>t.devices.find(d=>d.id===id);
 for(const name of ["agent","edge","ips"])dev(name).mode=c[name]?"prevent":"observe";
 if(c.broad)delete dev("edge").rules[0].source;
 if(c.feed)t.links.find(l=>l.id===c.feed+"Feed").up=false;
 dev("manager").online=c.manager;
 a.configure(t,c.config);
 const r=a.run(m.parse(t)),sample=r.traces.marker.trace;
 const checks=Object.fromEntries(r.checks.map(x=>[x.id,x.pass]));
 const stored=r.records.filter(x=>x.stored).map(x=>x.id).sort();
 const arrivals=r.records.filter(e=>e.trace&&r.traces[e.trace].trace.packets.some(p=>
  p.action==="frame"&&p.peer==="siem"&&p.destinationPort===514&&p.message.includes(e.id))).map(e=>e.id).sort();
 console.log(JSON.stringify({checks,stored,arrivals,pass:r.pass,marker:sample.reason}));
}
"""


def expected(c):
    cfg = c["config"]
    bidirectional = cfg["method"] == "TAP" or cfg["direction"] == "both"
    forward = {"desk": "rx", "inside": "tx"}.get(cfg["capture"])
    local = cfg["running"]
    isolated = c["site"] == "IT" and c["agent"] and local
    detected = bool(forward and not isolated and (bidirectional or cfg["direction"] == forward))
    prevented = not (isolated or c["edge"]) and c["ips"]
    fresh = local and cfg["age"] <= 5
    sources = {
        "status": ("agent", fresh),
        "otherDenied": ("edge", not c["broad"]),
        "sshDenied": ("edge", True),
        "hostAlert": ("agent", local and not isolated),
        "copiedAlert": ("ids", detected),
        "ipsStop": ("ips", prevented),
    }

    def reports(source):
        if source == "agent" and not (fresh and cfg["enrolled"]):
            return False
        return c["manager"] and c["feed"] != source

    arrivals = sorted(k for k, (source, present) in sources.items() if present and reports(source))
    stored = sorted(k for k in arrivals if cfg["collecting"] and cfg["filter"] != sources[k][0]
                    and not (cfg["filter"] == "heartbeat" and k == "status"))
    required = {"hostAlert", "copiedAlert", "ipsStop"}
    # Fixed sources are at 9 s and 11 s. A 30 s inclusive window accepts
    # an IDS timestamp from -19 through 39 seconds, inclusive.
    incident = required.issubset(stored) and not cfg["wrongFlow"] and -29 <= cfg["skew"] <= 29
    checks = dict(normal=not c["broad"], peer=not c["broad"], ssh=True, prevent=prevented,
                  passive=detected and bidirectional,
                  agent=reports("agent") and not isolated and cfg["agentUpdate"] == "current",
                  updates=reports("ips") and cfg["ipsUpdate"] == "current",
                  logs=len(stored) == 6, incident=incident)
    return {"pass": all(checks.values()), "checks": checks, "stored": stored, "arrivals": arrivals,
            "marker": "control" if isolated or c["edge"] or prevented else "delivered"}


def cases():
    healthy = dict(method="SPAN", direction="both", capture="inside", running=True, age=1,
                   enrolled=True, collecting=True, filter="none", wrongFlow=False, skew=0,
                   agentUpdate="current", ipsUpdate="current")
    baseline = dict(site="IT", agent=False, edge=False, ips=True, broad=False, feed="", manager=True)
    bits = [False, True]
    for site, port, method, direction, host, fw, ips, broad in itertools.product(
            ["IT", "OT"], ["desk", "other", "inside"], ["SPAN", "TAP"], ["rx", "tx", "both"],
            bits, bits, bits, bits):
        config = dict(healthy, capture=port, method=method, direction=direction)
        yield dict(baseline, site=site, agent=host, edge=fw, ips=ips, broad=broad, config=config)
    for feed, drop, skew, wrong in itertools.product(
            ["", "ids", "edge", "agent", "ips"], ["none", "agent", "edge", "ids", "ips", "heartbeat"],
            [-30, -29, 0, 29, 30], bits):
        yield dict(baseline, feed=feed, config=dict(healthy, filter=drop, skew=skew, wrongFlow=wrong))
    rng = random.Random(62443)
    for _ in range(512):
        def up():
            return rng.randrange(4) != 0
        config = dict(healthy, age=rng.choice([0, 5, 6]), running=up(), enrolled=up(), collecting=up(),
                      agentUpdate="current" if up() else "failed", ipsUpdate="current" if up() else "pending")
        yield dict(baseline, manager=up(), site=rng.choice(["IT", "OT"]), config=config,
                   feed=rng.choice(["", "ids", "edge", "ips", "agent"]))


def main():
    trials = list(cases())
    proc = subprocess.run(["node", "-e", DRIVER], input=json.dumps(trials), text=True,
                          check=True, capture_output=True, timeout=90)
    rows = proc.stdout.splitlines()
    assert len(rows) == len(trials)
    for scenario, observation in zip(trials, rows):
        prediction = expected(scenario)
        actual = json.loads(observation)
        assert prediction == actual, (scenario, prediction, actual)
    print(f"{len(trials)} architectures, {9 * len(trials)} checks, marker outcomes, UDP arrivals and receipts passed")


if __name__ == "__main__":
    main()
