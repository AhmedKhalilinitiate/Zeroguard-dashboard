"""Independent commissioning expectations. Run with Python 3 and Node at repo root."""
import itertools
import json
import subprocess


# Drive the public API as a black box, collecting outcomes and observed data legs.
DRIVER = """
const m=require('./sim/engine.js');
for(const row of JSON.parse(require('node:fs').readFileSync(0,'utf8'))){
 const {site,edits,permit,drop}=row;
 const t=m.lab.preset(site);
 m.lab.configure(t,edits);
 const edge=t.devices.find(d=>d.id==="edge");
 for(const service of drop)edge.rules=edge.rules.filter(r=>r.service!==service);
 for(const source of permit)edge.rules.unshift(m.validateRule({
  source,from:"DMZ",to:"OT",action:"allow",service:"Modbus TCP",destination:"plc"
 },5));
 const r=m.lab.run(m.parse(t)),state={};
 for(const x of r.steps)state[x.id]=x.status;
 const frames=id=>r.steps.find(x=>x.id===id)?.trace?.packets.filter(e=>e.action==="frame")||[];
 const got=frames("https").some(p=>p.peer==="web"&&p.message?.startsWith("GET "));
 const logs=r.state.logs.length;
 const receipts=frames("syslog").filter(p=>p.peer==="log"&&p.destinationPort===514).length;
 console.log(JSON.stringify({state,pass:r.pass,got,logs,receipts}));
}
"""


def expectations(site, edits, permit, drop):
    """Specification for cold, single-fault and combined-fault trials on the two fixtures."""
    ot = site == "OT"
    status = {}

    def check(name, valid, ready=True):
        status[name] = ("pass" if valid else "fail") if ready else "skipped"

    lease = edits.get("dhcpMode", "online") == "online"
    dns = "DNS" not in drop and edits.get("dnsMode", "online") == "online"
    synced = "NTP" not in drop and edits.get("stratum", 2) < 16
    correct_time = synced or edits.get("skew", -172800) >= -86400
    trusted = edits.get("trust", "Training-CA") == "Training-CA"
    web = "HTTPS" not in drop
    got = lease and dns and correct_time and trusted and web
    check("dhcp", lease)
    check("ntp", synced, lease)
    check("dns", dns, lease)
    check("http", ot or ("HTTP" not in drop and edits.get("http", 308) == 308), lease and dns)
    check("https", got and edits.get("https", 200) == 200, lease and dns)
    if ot:
        check("sample", "Modbus TCP" not in drop and edits.get("sample", "good") == "good")
        for src, name in [("dns", "guard"), ("time", "guardTime"), ("log", "guardLog")]:
            check(name, src not in permit)
    else:
        check("guard", True, lease)
    severity = 3 if "fail" in status.values() else 6
    receipts = int(lease and "Syslog" not in drop)
    stored = bool(receipts and edits.get("logMode", "online") == "online"
                  and severity <= edits.get("threshold", 6))
    check("syslog", stored, lease)
    return dict(state=status, got=got, receipts=receipts, logs=int(stored),
                **{"pass": set(status.values()) == {"pass"}})


def cases():
    faults = [("dhcpMode", "nak"), ("dnsMode", "servfail"), ("stratum", 16),
              ("skew", 0), ("trust", "Other-CA"), ("http", 503),
              ("https", 404), ("threshold", 4), ("logMode", "silent")]
    for site in ["IT", "OT"]:
        for mask in itertools.product([False, True], repeat=len(faults)):
            values = dict(itertools.compress(faults, mask))
            yield dict(site=site, edits=values, permit=[], drop=[])
        protocols = ["DNS", "NTP", "HTTP", "HTTPS", "Syslog"]
        if site == "OT":
            protocols.append("Modbus TCP")
        for mask in itertools.product([False, True], repeat=len(protocols)):
            drop = list(itertools.compress(protocols, mask))
            yield dict(site=site, edits={}, permit=[], drop=drop)
    for state in ["good", "stale", "unavailable"]:
        for mask in itertools.product([False, True], repeat=3):
            permit = list(itertools.compress(["dns", "time", "log"], mask))
            yield dict(site="OT", edits={"sample": state}, permit=permit, drop=[])


def main():
    inputs = list(cases())
    result = subprocess.run(["node", "-e", DRIVER], input=json.dumps(inputs),
                            text=True, capture_output=True, check=True, timeout=90)
    rows = result.stdout.splitlines()
    assert len(inputs) == len(rows)
    total = 0
    for case, row in zip(inputs, rows):
        observed, expected = json.loads(row), expectations(**case)
        assert observed == expected, (case, observed, expected)
        total += len(expected["state"])
    print(f"{len(rows)} combinations, {total} service outcomes, HTTPS GET and syslog evidence passed")


if __name__ == "__main__":
    main()
