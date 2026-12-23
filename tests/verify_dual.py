"""Reference model for the fixed dual-stack circuit. Run from repository root."""
import ipaddress as ip
import itertools
import json
import random
import subprocess

rng = random.Random(4861)
addresses = []
for length in range(129):
    for _ in range(5):
        a = ip.IPv6Address(rng.getrandbits(128))
        network = ip.IPv6Network((a, length), strict=False)
        for candidate in (a, ip.IPv6Address(int(a) ^ (1 << rng.randrange(128)))):
            addresses.append([candidate.exploded.upper(), str(network), str(candidate), candidate in network])
policies = ["scoped", "open", "deny"]
cases = list(itertools.product(policies, policies, ["ready", "gateway", "transit", "return", "server"],
                               ["valid", "badHop", "silent", "duplicate", "noAuto", "zeroLifetime"],
                               [False, True], [False, True], [False, True]))
js = """
const d=require("./sim/dual"),[addresses,cases]=JSON.parse(require("fs").readFileSync(0,"utf8"));
for(const [a,network] of addresses){
 const n=d.parse(a);
 console.log(JSON.stringify([d.format(n),d.prefix(network).contains(n)]));
}
for(const [ipv4,ipv6,nd,ra,forward,reverse,ret] of cases){
 const c={...d.preset(),ipv4,ipv6,nd,ra,v4return:ret?"present":"missing"};
 if(!forward)c.forward="2001:db8:99::/64";
 if(reverse)c.reverse=c.lan;
 const r=d.run(c);
 console.log(JSON.stringify([...r.checks.map(x=>x.pass),r.pass]));
}
"""
lines = subprocess.check_output(["node", "-e", js], text=True, input=json.dumps([addresses, cases])).splitlines()
assert len(lines) == len(addresses) + len(cases)
for row, line in zip(addresses, lines):
    assert json.loads(line) == row[2:], row
for case, line in zip(cases, lines[len(addresses):]):
    v4, v6, nd, ra, forward, reverse, ret = case
    configured = ra == "valid"
    reaches_gate = configured and nd != "gateway" and forward
    expected = [configured, ret and v4 != "deny", v4 != "open",
                reaches_gate and reverse and nd == "ready" and v6 != "deny",
                reaches_gate and v6 != "open"]
    assert json.loads(line) == expected + [all(expected)], (case, line, expected)
print(len(addresses), "IPv6 address and network comparisons,", len(cases), "dual-stack cases passed")
