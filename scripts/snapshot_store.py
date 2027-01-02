#!/usr/bin/env python3
"""Canonical repository snapshot storage; public JSON bytes remain unchanged.

Git is the publication transaction: a failed local write or mismatched pair
cannot pass validation or be deployed. A corrupt canonical gzip never falls
back to a legacy raw file.
"""
import argparse
from dataclasses import dataclass
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import sys
import tempfile

RAW = "intelligence.json"
GZ = "intelligence.json.gz"
STATUS = "status.json"
# Leave 10 MiB of margin below GitHub's hard 100 MiB file limit.
MAX_GZIP = 90 * 1024 * 1024
WARN_GZIP = 50 * 1024 * 1024
# The reconstructed Pages site has a 1 GB total limit. Reserve room for app assets.
MAX_RAW = 700 * 1024 * 1024
SECTIONS = ("vulnerabilities", "articles", "advisories", "reports", "indicators")

@dataclass
class Snapshot:
    raw: bytes
    document: dict
    status: dict

def digest(body):
    return hashlib.sha256(body).hexdigest()

def compact(doc):
    return json.dumps(doc, ensure_ascii=False, separators=(",",":")).encode("utf-8")

def parse(raw):
    if len(raw) > MAX_RAW:
        raise ValueError("Public snapshot exceeds safe artifact size")
    doc = json.loads(raw.decode("utf-8"))
    if not isinstance(doc, dict) or doc.get("schema") != 1 or not isinstance(doc.get("generatedAt"), str):
        raise ValueError("Invalid snapshot schema")
    if not isinstance(doc.get("sources"), dict) or any(not isinstance(doc.get(k), list) for k in SECTIONS):
        raise ValueError("Incomplete snapshot sections")
    ids = [v.get("id") if isinstance(v, dict) else None for v in doc["vulnerabilities"]]
    if any(not isinstance(i,str) or not re.fullmatch(r"CVE-\d{4}-\d{4,}",i) for i in ids) or len(set(ids)) != len(ids):
        raise ValueError("Invalid or duplicate vulnerability ID")
    return doc

def zip_bytes(raw):
    if len(raw) > MAX_RAW:
        raise ValueError("Public snapshot exceeds safe artifact size")
    buf=io.BytesIO()
    # Explicit filename, mtime, and GzipFile avoid OS/filename-dependent headers.
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, compresslevel=6, mtime=0) as f:
        f.write(raw)
    compressed=buf.getvalue()
    if len(compressed) >= MAX_GZIP:
        raise ValueError("Compressed repository snapshot exceeds 90 MiB safety limit")
    if len(compressed) >= WARN_GZIP:
        print("WARNING: compressed snapshot exceeds 50 MiB; prioritize sharding.", file=sys.stderr)
    return compressed

def unzip_bytes(compressed):
    if len(compressed) >= MAX_GZIP:
        raise ValueError("Compressed repository snapshot exceeds 90 MiB safety limit")
    with gzip.GzipFile(fileobj=io.BytesIO(compressed),mode="rb") as f:
        raw=f.read(MAX_RAW+1)
    if len(raw) > MAX_RAW:
        raise ValueError("Public snapshot exceeds safe artifact size")
    return raw

def metadata(raw, compressed):
    return {"format":"gzip-v1","rawBytes":len(raw),"rawSha256":digest(raw),
            "compressedBytes":len(compressed),"compressedSha256":digest(compressed)}

def check_pair(raw, doc, status, compressed=None):
    if not isinstance(status,dict):
        raise ValueError("Invalid status manifest")
    if (status.get("generatedAt") != doc["generatedAt"] or
        type(status.get("records")) != int or status["records"] != len(doc["vulnerabilities"]) or
        status.get("sources") != doc["sources"]):
        raise ValueError("Snapshot/status generation, count or source mismatch")
    if compressed is not None:
        if status.get("storage") != metadata(raw,compressed):
            raise ValueError("Compressed snapshot/status digest or size mismatch")
    elif "storage" in status:
        raise ValueError("Canonical compressed snapshot missing")

def read(directory, allow_missing=False):
    directory=Path(directory); gz=directory/GZ; legacy=directory/RAW; manifest=directory/STATUS
    if not (gz.exists() or legacy.exists() or manifest.exists()):
        if allow_missing: return None
        raise FileNotFoundError("No intelligence snapshot")
    # Require the pair even for a legacy generation. A partial generation is
    # corruption, not an empty initial database.
    status=json.loads(manifest.read_text(encoding="utf-8"))
    compressed=None
    if gz.exists():
        if gz.stat().st_size >= MAX_GZIP:
            raise ValueError("Compressed repository snapshot exceeds 90 MiB safety limit")
        compressed=gz.read_bytes()
        raw=unzip_bytes(compressed)
        if legacy.exists() and (legacy.stat().st_size != len(raw) or legacy.read_bytes()!=raw):
            raise ValueError("Conflicting legacy and canonical snapshots")
    elif legacy.exists():
        if legacy.stat().st_size > MAX_RAW:
            raise ValueError("Legacy snapshot exceeds safe artifact size")
        raw=legacy.read_bytes()
    else:
        raise FileNotFoundError("Status exists but intelligence snapshot is missing")
    doc=parse(raw)
    check_pair(raw,doc,status,compressed)
    return Snapshot(raw,doc,status)

def stage(directory,body):
    with tempfile.NamedTemporaryFile(dir=directory,prefix=".snapshot-",delete=False) as f:
        path=Path(f.name)
        try:
            f.write(body); f.flush(); os.fsync(f.fileno())
        except BaseException:
            path.unlink(missing_ok=True); raise
    return path

def replace_pair(directory, raw, doc, old_status=None):
    directory=Path(directory); directory.mkdir(parents=True,exist_ok=True)
    # Reject existing corruption rather than overwriting the only recoverable data.
    read(directory,allow_missing=True)
    compressed=zip_bytes(raw)
    if unzip_bytes(compressed)!=raw:
        raise ValueError("Compression roundtrip failed")
    status={**(old_status or {}), "generatedAt":doc["generatedAt"], "records":len(doc["vulnerabilities"]),
            "sources":doc["sources"],"storage":metadata(raw,compressed)}
    check_pair(raw,doc,status,compressed)
    packed_status=json.dumps(status,ensure_ascii=False,indent=2).encode("utf-8")
    gz=directory/GZ; manifest=directory/STATUS; legacy=directory/RAW
    targets=(gz,manifest)
    old={p:p.read_bytes() if p.exists() else None for p in targets}
    temp=[]; replaced=[]
    try:
        temp.append(stage(directory,compressed))
        temp.append(stage(directory,packed_status))
        for p,t in zip(targets,temp):
            os.replace(t,p); replaced.append(p)
        # A locally materialized legacy file is not the new canonical record.
        # Remove only after the compressed bytes and new manifest are committed locally.
        legacy.unlink(missing_ok=True)
    except BaseException:
        # Best effort restores the last local pair. Even an abrupt process
        # interruption causes a detectable mismatch; no invalid Git commit.
        for p in reversed(replaced):
            previous=old[p]
            if previous is None: p.unlink(missing_ok=True)
            else:
                restore=stage(directory,previous)
                try: os.replace(restore,p)
                finally: restore.unlink(missing_ok=True)
        raise
    finally:
        for t in temp: t.unlink(missing_ok=True)
    return status

def write_document(directory, document):
    raw=compact(document)
    doc=parse(raw)
    return replace_pair(directory,raw,doc)

def migrate(directory):
    prior=read(directory)
    if (Path(directory)/GZ).exists():
        # Safe repeated migration: require parity, remove only local raw duplicate.
        (Path(directory)/RAW).unlink(missing_ok=True)
        return prior.status
    return replace_pair(directory,prior.raw,prior.document,prior.status)


def public_status(snapshot):
    """Derived overview for the disposable Pages artifact; canonical status unchanged."""
    doc=snapshot.document
    def num(v):
        return type(v) in (int,float) and __import__("math").isfinite(v)
    rows=[v for v in doc["vulnerabilities"] if not v.get("nvdRejected") and v.get("source")]
    def rank(v):
        e,c=v.get("epss"),v.get("cvss")
        return (50 if v.get("inKEV") is True else 0)+(e*20 if num(e) and 0<=e<=1 else 0)+(c*2 if num(c) and 0<=c<=10 else 0)
    top=sorted(rows,key=lambda v:(rank(v), str(v.get("published") or v.get("displayDate") or v.get("date") or ""),v["id"]),reverse=True)[:7]
    cols=("id","vendor","product","cvss","epss","inKEV","identityEvidence")
    counts=[sum(num(v.get("cvss")) and pred(v["cvss"]) for v in rows) for pred in (lambda c:c>=9,lambda c:7<=c<9,lambda c:4<=c<7,lambda c:c<4)]
    counts.append(sum(not num(v.get("cvss")) for v in rows))
    overview={"format":"overview-v1","generatedAt":doc["generatedAt"],"rawSha256":digest(snapshot.raw),
        "active":len(rows),"kev":sum(v.get("inKEV") is True for v in rows),
        "epssHigh":sum(num(v.get("epss")) and v["epss"]>=.5 for v in rows),"severity":counts,
        "priority":[{k:v[k] for k in cols if k in v} for v in top],
        "recent":[{k:a[k] for k in ("url","title","source","date") if k in a} for a in (doc["advisories"] or doc["articles"])[:5]]}
    assert sum(counts)==len(rows)
    return {**snapshot.status,"overview":overview}

def materialize(directory, publish=False):
    directory=Path(directory); prior=read(directory)
    if (directory/RAW).exists():
        if (directory/RAW).read_bytes()!=prior.raw:
            raise ValueError("Existing raw materialization differs")
    else:
        t=stage(directory,prior.raw)
        try: os.replace(t,directory/RAW)
        finally: t.unlink(missing_ok=True)
    if publish:
        # Only the disposable Pages checkout uses this mode. Public contract
        # remains raw JSON, and the repository contains only the gzip.
        (directory/GZ).unlink(missing_ok=True)
        t=stage(directory, json.dumps(public_status(prior),ensure_ascii=False,indent=2).encode('utf-8'))
        try: os.replace(t,directory/STATUS)
        finally: t.unlink(missing_ok=True)
    return prior.status

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("command",choices=("migrate","materialize","publish","stdout"))
    parser.add_argument("--data-dir",type=Path,default=Path(__file__).resolve().parents[1]/"data")
    args=parser.parse_args()
    if args.command=="stdout":
        sys.stdout.buffer.write(read(args.data_dir).raw)
        return
    status=migrate(args.data_dir) if args.command=="migrate" else materialize(args.data_dir,args.command=="publish")
    print(json.dumps({"generatedAt":status["generatedAt"],"records":status["records"],"storage":status.get("storage")}))
if __name__=="__main__":
    main()
