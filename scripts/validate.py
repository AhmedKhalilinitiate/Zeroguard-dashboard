#!/usr/bin/env python3
import json
import re
from datetime import datetime, timezone
from pathlib import Path
import snapshot_store
snapshot=snapshot_store.read(Path(__file__).resolve().parents[1]/"data", allow_missing=True)
if snapshot is None:
    print("No snapshot checked in yet; initial scheduled refresh will create one.")
    raise SystemExit(0)
data=snapshot.document
assert data["schema"]==1
assert datetime.fromisoformat(data["generatedAt"].replace("Z","+00:00")).tzinfo
assert isinstance(data["vulnerabilities"],list) and len(data["vulnerabilities"])>=100
nvd = data.get("sources", {}).get("nvd", {})
if "partial" in nvd:
    assert nvd["ok"] is not nvd["partial"]
    if nvd.get("collectorVersion")==2:
        origin = datetime.fromisoformat(nvd["coverageStart"])
        watermark = datetime.fromisoformat(nvd["completedThrough"]) if nvd.get("completedThrough") else None
        target = datetime.fromisoformat(nvd["catchUpThrough"])
        assert origin <= target
        if watermark is not None:
            assert origin <= watermark <= target
        assert nvd["identityLedgerVerified"] == bool(watermark)
        assert isinstance(nvd["requests"],int) and 0 <= nvd["requests"] <= 100
        if nvd["partial"]:
            cursor = nvd["cursor"]
            assert cursor["version"] == 2
            assert datetime.fromisoformat(cursor["start"]) == (watermark or origin)
            assert datetime.fromisoformat(cursor["start"]) < datetime.fromisoformat(cursor["end"]) <= target
            assert cursor["offset"] == nvd["processed"] == len(cursor.get("seenIds",[]))
        else:
            assert watermark == target and nvd["cursor"] is None and nvd["lagHours"] == 0
    elif nvd["partial"]:
        assert isinstance(nvd.get("cursor"), dict)
        assert nvd["cursor"]["offset"] == nvd["processed"]
    else:
        assert nvd["processed"] >= nvd["totalResults"]
        assert nvd["cursor"] is None
ids=set()
for row in data["vulnerabilities"]:
    assert re.fullmatch(r"CVE-\d{4}-\d{4,}",row["id"])
    assert row["id"] not in ids
    ids.add(row["id"])
    assert isinstance(row["inKEV"],bool)
    for key,maxval in (("cvss",10),("epss",1)):
        val=row.get(key)
        assert val is None or (isinstance(val,(int,float)) and 0<=val<=maxval)
    if row["inKEV"]: assert "CISA KEV" in row["source"]
    remediation=row.get("remediation")
    if remediation and remediation.get("details"):
        assert remediation.get("source","").startswith("CISA CSAF")
        assert remediation.get("advisoryUrl","").startswith("https://raw.githubusercontent.com/cisagov/CSAF/")
        assert row.get("action")==remediation["details"]
    elif row.get("action"):
        raise AssertionError("Generic CISA guidance incorrectly shown as verified vendor action: "+row["id"])
    if row.get("kevAction"):
        assert row["inKEV"], "KEV action on an unverified record"

for item in data.get("articles",[])+data.get("advisories",[]):
    assert item["url"].startswith("https://")
for item in data.get("indicators",[]):
    source=item.get("source","")
    evidence=item.get("evidence","")
    if source=="IPsum / stamparm":
        assert item["type"]=="ip"
        assert evidence=="https://github.com/stamparm/ipsum"
    elif source=="abuse.ch URLhaus":
        assert evidence.startswith("https://urlhaus.abuse.ch/")
    else:
        raise AssertionError("Unknown IOC provenance: "+source)
print("Validated",len(ids),"unique CVEs with separated official KEV guidance and CSAF remediation")

