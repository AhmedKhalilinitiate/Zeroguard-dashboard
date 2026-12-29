"""Independent decision table for every supported combination, without engine helpers."""
import itertools
import json
import subprocess

kinds = ["FINGERPRINTING", "LOGIN", "EXPLOITATION"]
cases = [dict(site=s, isolation=i, logging=l, online=o) for s, i, l, o in itertools.product(
    ["OT", "IT", "xIoT"], ["closed", "open", "disconnected"],
    ["blocked", "offline", "filtered", "ready"], [True, False])]
driver = """
const cases=JSON.parse(require("fs").readFileSync(0,"utf8"));
console.log(JSON.stringify(cases.map(require("./deception-lab.js").run)));
"""
rows = json.loads(subprocess.check_output(["node", "-e", driver], input=json.dumps(cases).encode()))
passed = 0
for c, r in zip(cases, rows, strict=True):
    up = c["online"]
    ingest = up and c["logging"] in ("ready", "filtered")
    login = ingest and c["logging"] == "ready"
    expected = [True, up and c["isolation"] != "open", up and c["isolation"] != "disconnected",
                ingest, login, ingest]
    assert [x["pass"] for x in r["checks"]] == expected, c
    assert r["receipts"] == [k for k, ok in zip(kinds, expected[3:]) if ok], c
    assert r["pass"] == all(expected), c
    for check in r["checks"][3:]:
        traces = check["traces"]
        assert len(traces) == 1 + up and traces[0]["delivered"] == up, c
        if up:
            assert traces[1]["delivered"] == ingest, c
    passed += r["pass"]
assert passed == 3
print("72 configurations, 432 check outcomes, 3 accepted configurations PASS")
