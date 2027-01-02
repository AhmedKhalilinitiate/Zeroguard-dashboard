#!/usr/bin/env python3
"""ZeroGuard v6: authenticated-origin feed collection and conservative normalization.
Runs on GitHub Actions. Uses Python's standard library only.
"""
import csv
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import csaf
import affected
import io
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
DATA.mkdir(exist_ok=True)
NOW = datetime.now(timezone.utc)
UA = "ZeroGuard-v6/1.0 (+https://github.com/AhmedKhalilinitiate/Zeroguard-dashboard)"
CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
OT = ("siemens", "schneider electric", "rockwell", "allen-bradley", "honeywell",
      "yokogawa", "abb", "emerson", "moxa", "advantech", "phoenix contact",
      "omron", "mitsubishi electric", "ge vernova", "industrial", "scada", "plc",
      "modbus", "opc ua", "dnp3", "ics", "operational technology")
CONSUMER = ("android", "apple", "iphone", "ipad", "samsung mobile", "chromium",
            "chrome", "mozilla firefox", "safari", "pixel", "ios", "macos",
            "windows 11", "windows 10", "home router", "tp-link", "netgear")
RSS = {
    "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
    "The Hacker News": "https://feeds.feedburner.com/TheHackersNews",
    "SANS ISC": "https://isc.sans.edu/rssfeed.xml",
}
STATS = {}
IP_SUM = "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt"
GHSA_API = "https://api.github.com/advisories"

def fetch(url, max_bytes=8_000_000, retries=1, timeout=12):
    # Sources are fixed, trusted HTTPS destinations. No user-supplied URLs or proxies.
    if not url.startswith("https://"):
        raise ValueError("HTTPS required")
    for attempt in range(retries + 1):
        try:
            headers = {"User-Agent": UA, "Accept": "application/json,application/xml,text/xml,text/csv,*/*"}
            # Send the Actions token only to the exact GitHub advisory API endpoint.
            if urllib.parse.urlsplit(url).scheme == "https" and urllib.parse.urlsplit(url).netloc == "api.github.com" and urllib.parse.urlsplit(url).path == "/advisories" and os.getenv("GH_ADVISORY_TOKEN"):
                headers["Authorization"] = "Bearer " + os.environ["GH_ADVISORY_TOKEN"]
                headers["X-GitHub-Api-Version"] = "2022-11-28"
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=timeout) as resp:
                if resp.status != 200:
                    raise ValueError("HTTP " + str(resp.status))
                b = resp.read(max_bytes + 1)
                if len(b) > max_bytes:
                    raise ValueError("source too large")
                return b
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, ValueError) as err:
            if attempt == retries:
                raise
            time.sleep(2 + attempt * 3)
    raise RuntimeError("unreachable")

def fetch_json(url):
    return json.loads(fetch(url).decode("utf-8-sig"))

def stamp(value):
    if not value: return ""
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).date().isoformat()
    except ValueError:
        return ""

def score(value, max_value=10):
    try:
        v = float(value)
        return round(v, 4) if 0 <= v <= max_value else None
    except (TypeError, ValueError):
        return None

def category(vendor, product, description):
    s = (vendor + " " + product + " " + description).lower()
    if any(term in s for term in OT): return "ot"
    if any(term in s for term in CONSUMER): return "consumer"
    return "it"

def best_cvss(cve):
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for obj in metrics.get(key, []):
            if obj.get("type") == "Primary":
                d = obj.get("cvssData") or {}
                return score(d.get("baseScore")), str(d.get("vectorString") or "")
        for obj in metrics.get(key, []):
            d = obj.get("cvssData") or {}
            if score(d.get("baseScore")) is not None:
                return score(d.get("baseScore")), str(d.get("vectorString") or "")
    return None, ""

def english(descs):
    for d in descs or []:
        if d.get("lang") == "en": return str(d.get("value") or "")[:1200]
    return ""

def normalize_nvd(raw):
    c = raw.get("cve") or {}
    cid = str(c.get("id") or "")
    if not CVE.fullmatch(cid) or c.get("vulnStatus") in ("Rejected", "REJECT"): return None
    descriptions = english(c.get("descriptions"))
    # NVD doesn't always supply a reliable canonical product/vendor pair.
    weaknesses = [d.get("value","") for w in c.get("weaknesses", []) for d in w.get("description", []) if d.get("lang") == "en"]
    references = [r.get("url") for r in c.get("references", []) if str(r.get("url") or "").startswith("https://")][:6]
    cvss, vector = best_cvss(c)
    return {
        "id": cid, "vendor": "", "product": "", "description": descriptions,
        "action": "", "kevAction": "", "date": stamp(c.get("published")), "modified": stamp(c.get("lastModified")),
        "cvss": cvss, "vector": vector, "epss": None, "percentile": None,
        "inKEV": False, "exploitedKnown": False, "dueDate": "", "ransomwareUse": "",
        "cwe": weaknesses[:5], "references": references, "source": ["NVD"],
        "published": stamp(c.get("published")), "remediationStatus": "unknown",
        "affectedSystems": affected.nvd_configurations(c.get("configurations"),cid)
    }

def load_previous():
    path = DATA / "intelligence.json"
    if not path.exists(): return {}
    try:
        previous = json.loads(path.read_text(encoding="utf-8"))
        return {v["id"]: v for v in previous.get("vulnerabilities", []) if CVE.fullmatch(v.get("id",""))}
    except (OSError, json.JSONDecodeError, KeyError):
        return {}

def kev(records):
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    data = fetch_json(url)
    if not isinstance(data.get("vulnerabilities"), list) or not data["vulnerabilities"]:
        raise ValueError("CISA KEV payload invalid or empty")
    ids = [str(v.get("cveID") or "").upper() for v in data["vulnerabilities"]]
    if any(not CVE.fullmatch(cid) for cid in ids) or len(set(ids)) != len(ids):
        raise ValueError("Invalid or duplicate KEV identifiers")
    if data.get("count") is not None and data["count"] != len(ids):
        raise ValueError("Incomplete KEV catalog")
    active = set(ids)
    for cid, old in records.items():
        if cid not in active and old.get("inKEV"):
            old.update(inKEV=False, exploitedKnown=False, kevAction="", kevAgencyLinks=[], dueDate="", ransomwareUse="")
            old.pop("kevIdentity",None)
            old.pop("_kevIdentity",None)
            old["source"] = [x for x in old.get("source", []) if x != "CISA KEV"]
            old["affectedSystems"] = [x for x in old.get("affectedSystems", []) if x.get("source") != "CISA KEV"]
    for v in data["vulnerabilities"]:
        cid = str(v.get("cveID") or "").upper()
        if not CVE.fullmatch(cid): continue
        old = records.get(cid) or {}
        records[cid] = {
            **old, "id": cid, "vendor": str(v.get("vendorProject") or ""),
            "product": str(v.get("product") or ""),
            "_kevIdentity": {"vendor":str(v.get("vendorProject") or ""), "product":str(v.get("product") or "")},
            "description": str(v.get("shortDescription") or old.get("description") or "")[:1200],
            "kevAction": str(v.get("requiredAction") or "")[:1500],
            "kevAgencyLinks": list(dict.fromkeys(u.rstrip(".,;)") for u in re.findall(r"https://(?:www\.)?cisa\.gov/[^\s<>\"']+", str(v.get("notes") or ""))))[:4],
            "action": (old.get("remediation") or {}).get("details", ""),
            "date": stamp(v.get("dateAdded")), "dueDate": stamp(v.get("dueDate")),
            "ransomwareUse": str(v.get("knownRansomwareCampaignUse") or "Unknown"),
            "inKEV": True, "exploitedKnown": True, "remediationStatus": "unknown",
            "source": sorted(set(old.get("source", [])) | {"CISA KEV"}),
            "cvss": old.get("cvss"), "epss": old.get("epss"),
            "remediation": old.get("remediation"),
            "percentile": old.get("percentile"), "vector": old.get("vector",""),
            "cwe": old.get("cwe", []), "references": old.get("references", []),
            "modified": old.get("modified",""), "published": old.get("published","")
        }
    STATS["kev"] = {"ok": True, "count": len(data["vulnerabilities"]), "url": url}
    return len(data["vulnerabilities"])

def nvd(records):
    """Read small inclusive modified-time slices and advance only verified coverage."""
    base = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    days = max(1, min(int(os.getenv("NVD_DAYS", "7")), 90))
    width = timedelta(hours=max(1, min(int(os.getenv("NVD_WINDOW_HOURS", "12")), 24)))
    budget = max(1, min(100, int(os.getenv("NVD_MAX_PAGES", "40"))))
    catchup_budget = max(budget, min(100, int(os.getenv("NVD_CATCHUP_MAX_PAGES", str(budget)))))
    deadline = time.monotonic() + max(30, min(1200, int(os.getenv("NVD_MAX_SECONDS", "900"))))
    request_timeout = 28
    pacing_seconds = 6.1
    min_width = timedelta(milliseconds=1)
    now = NOW.replace(microsecond=(NOW.microsecond // 1000) * 1000)
    fmt = lambda d: d.astimezone(timezone.utc).replace(tzinfo=None).isoformat(timespec="milliseconds")

    def parse(value):
        if not isinstance(value, str):
            return None
        try:
            d = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return d.astimezone(timezone.utc) if d.tzinfo else d.replace(tzinfo=timezone.utc)
        except ValueError:
            return None

    previous = {}
    try:
        previous = json.loads((DATA / "intelligence.json").read_text(encoding="utf-8")).get("sources", {}).get("nvd") or {}
    except (OSError, ValueError):
        pass
    cursor = previous.get("cursor") or {}
    completed = parse(previous.get("completedThrough"))
    origin = parse(previous.get("coverageStart")) or parse(cursor.get("start")) or completed or now - timedelta(days=days)
    start = completed or origin
    # A v1 offset hasn't reconciled the original interval. Replay from its oldest
    # boundary. Never carry a mutable large-window offset into the small slices.
    target = parse(cursor.get("catchUpThrough")) if cursor.get("version") == 2 else None
    if not target or target <= start or target > now:
        target = now
    start = min(start, target)
    if now - start > timedelta(hours=24):
        budget = catchup_budget
    preferred_ms = previous.get("preferredWindowMs")
    preferred = width if type(preferred_ms) is not int or preferred_ms < 1 else min(width,timedelta(milliseconds=min(preferred_ms,86_400_000)))
    end = min(start + preferred, target)
    prior_end = parse(cursor.get("end"))
    if cursor.get("version") == 2 and parse(cursor.get("start")) == start and prior_end and start < prior_end <= end:
        end = prior_end
    page_size = 250
    if cursor.get("version") == 2 and type(cursor.get("pageSize")) is int:
        page_size = max(1, min(page_size, cursor["pageSize"]))
    requests = slices = visited = offset = 0
    expected = total = None
    ids_seen = set()
    if cursor.get("version") == 2 and end-start <= min_width and parse(cursor.get("start")) == start and parse(cursor.get("end")) == end:
        ledger = cursor.get("seenIds") or []
        if (isinstance(ledger, list) and all(isinstance(v, str) and CVE.fullmatch(v) for v in ledger)
                and len(ledger) == len(set(ledger)) == cursor.get("offset")
                and type(cursor.get("expectedTotal")) is int and cursor["expectedTotal"] > len(ledger) > 0):
            ids_seen, offset, expected = set(ledger), len(ledger), cursor["expectedTotal"]
    error = ""
    stop_reason = ""
    timeout_retries = 0
    retry_pending = False
    while start < target and requests < budget:
        # Hand control back to the rest of ingestion before the workflow timeout
        # can discard the verified watermark. Allow for pacing and one request.
        delay = pacing_seconds if requests else 0
        if time.monotonic() + delay + request_timeout > deadline:
            stop_reason = "time_budget"
            break
        if delay:
            time.sleep(delay)
        params = {"lastModStartDate":fmt(start), "lastModEndDate":fmt(end),
                  "resultsPerPage":page_size, "startIndex":offset}
        requests += 1
        if retry_pending:
            timeout_retries += 1
            retry_pending = False
            error = ""
        try:
            url = base + "?" + urllib.parse.urlencode(params)
            data = json.loads(fetch(url, retries=0, max_bytes=3_000_000, timeout=request_timeout).decode("utf-8-sig"))
            batch, total = data.get("vulnerabilities"), data.get("totalResults")
            if not isinstance(batch, list) or type(total) is not int or total < 0 or data.get("startIndex") != offset:
                raise ValueError("Invalid NVD page metadata")
            # Only use pagination when timestamps cannot be narrowed further.
            # A verified slice normally fits in one response despite feed churn.
            if offset == 0 and total > len(batch) and end-start > min_width and batch:
                midpoint = start + timedelta(milliseconds=int((end-start).total_seconds()*1000)//2)
                end, total = midpoint, None
                continue
            ids = [(item.get("cve") or {}).get("id", "") for item in batch]
            if (expected is not None and total != expected) or ids_seen.intersection(ids) or len(set(ids)) != len(ids):
                offset, expected, ids_seen = 0, None, set()
                raise ValueError("NVD identity/count drift in minimum-width slice; replay required")
            if (offset + len(batch) > total or len(batch)>page_size or
                    not batch and offset < total or any(not CVE.fullmatch(cid) for cid in ids)):
                raise ValueError("Invalid NVD identities or page size")
            # Records must belong to this slice. Don't grant coverage on an API
            # response that ignores the requested time boundaries.
            for item in batch:
                changed = parse(item["cve"].get("lastModified"))
                if changed is None or not start <= changed <= end:
                    raise ValueError("NVD returned an identity outside the verified modified-time slice")
            for item in batch:
                merge_nvd_item(records, item)
            visited += len(batch)
            ids_seen.update(ids)
            expected = total
            offset += len(batch)
            if offset == total == len(ids_seen):
                completed = end
                slices += 1
                # Reuse the width that actually fit, widening gradually on quiet slices.
                # Otherwise every new slice retries the same already-too-dense interval.
                served_width = end-start
                preferred = min(width, served_width*2 if total <= page_size//2 else served_width)
                # Keep sub-minute widths through a dense update burst. Resetting
                # to 15 minutes here repeatedly bisects an interval that just
                # proved too dense. Quiet slices still widen to the normal cap.
                preferred = max(min_width, preferred)
                start = end  # inclusive shared boundary; records upsert by CVE ID
                if start == target and target < now:
                    target = now
                end = min(start + preferred, target)
                offset, expected, total, ids_seen = 0, None, None, set()
        except ValueError as exc:
            if str(exc) == "source too large" and page_size > 1:
                page_size = max(1, page_size // 2)
                continue
            error = str(exc)[:180]
            break
        except (TimeoutError, urllib.error.URLError) as exc:
            cause = exc.reason if isinstance(exc, urllib.error.URLError) else exc
            # Retry the exact page once per run, with normal request pacing.
            # The attempt consumes the existing budget and cannot certify coverage.
            if (isinstance(cause, TimeoutError) and not timeout_retries and requests < budget
                    and time.monotonic() + pacing_seconds + request_timeout <= deadline):
                retry_pending = True
                error = (str(exc) or type(exc).__name__)[:180]
                continue
            error = (str(exc) or type(exc).__name__)[:180]
            break
        except Exception as exc:
            error = str(exc)[:180]
            break
    lag_hours = round(max(0, (now-completed).total_seconds()/3600), 2) if completed else None
    reached_target = completed is not None and completed >= target and not error
    current = reached_target and completed >= now
    if not stop_reason:
        stop_reason = "error" if error else "caught_up" if current else "request_budget"
    new_cursor = None
    if not reached_target:
        new_cursor = {"version":2, "start":fmt(start), "end":fmt(end), "offset":offset,
                      "pageSize":page_size, "catchUpThrough":fmt(target)}
        if offset:
            new_cursor.update(seenIds=sorted(ids_seen), expectedTotal=expected)
    STATS["nvd"] = {"collectorVersion":2, "ok": current, "partial": not current, "count": visited,
                    "requests":requests, "requestBudget":budget, "timeoutRetries":timeout_retries, "stopReason":stop_reason, "verifiedSlices":slices, "preferredWindowMs":int(preferred.total_seconds()*1000), "totalResults": total,
                    "processed":offset, "uniqueProcessed":len(ids_seen),
                    "windowStart":fmt(start), "windowEnd":fmt(end), "pageSize":page_size,
                    "identityLedgerVerified": bool(completed), "coverageStart":fmt(origin),
                    "completedThrough":fmt(completed) if completed else None,
                    "catchUpThrough":fmt(target), "lagHours":lag_hours, "cursor":new_cursor, "error":error,
                    "scope":"Contiguous modified-time slices from coverageStart; not all NVD history or an atomic snapshot", "url":base}
    return visited


def merge_nvd_item(records,item):
    c = item["cve"]
    cid = c["id"]
    if c.get("vulnStatus") in ("Rejected", "REJECT"):
        old = records.setdefault(cid, {"id":cid,"source":[],"inKEV":False,"affectedSystems":[],
                                       "vendor":"","product":"","description":""})
        old["nvdRejected"] = True
        old["affectedSystems"] = [x for x in old.get("affectedSystems", []) if x.get("source") != "NVD CPE"]
        old["source"] = [x for x in old.get("source", []) if x != "NVD"]
        old.update(cvss=None, vector="", cwe=[])
        return
    row = normalize_nvd(item)
    if not row:
        return
    old = records.get(cid)
    if old:
        old.pop("nvdRejected", None)
        for key in ("cvss", "vector", "modified", "published", "cwe", "references"):
            old[key] = row[key]
        if not old.get("inKEV"):
            old["description"] = row["description"]
        old["source"] = sorted(set(old.get("source", [])) | {"NVD"})
        other = [x for x in old.get("affectedSystems", []) if x.get("source") != "NVD CPE"]
        old["affectedSystems"] = affected.combine(row["affectedSystems"], other)
    else:
        records[cid] = row


def backfill_identity(records):
    # Bounded official per-CVE retrieval. Prioritize KEV, then OT, then oldest
    # attempted identity refresh; never synthesize a vendor from prose.
    limit = max(0, min(60, int(os.getenv("IDENTITY_BACKFILL_LIMIT", "12"))))
    candidates = [v for v in records.values() if not v.get("nvdRejected")
                  and v.get("source") and not any(a.get("cpe") for a in v.get("affectedSystems", []))
                  and (not v.get("vendor") or not v.get("product") or not v.get("affectedSystems"))]
    candidates.sort(key=lambda v: (v.get("identityCheckedAt") or "", not v.get("inKEV"),
                                    v.get("category") != "ot", v["id"]))
    attempts = enriched = failures = 0
    for v in candidates[:limit]:
        if attempts: time.sleep(6)
        attempts += 1
        cid = v["id"]
        try:
            url = "https://services.nvd.nist.gov/rest/json/cves/2.0?" + urllib.parse.urlencode({"cveId": cid})
            data = json.loads(fetch(url, retries=0, max_bytes=3_000_000, timeout=28).decode("utf-8-sig"))
            rows = data.get("vulnerabilities") or []
            if len(rows) != 1 or rows[0].get("cve", {}).get("id") != cid:
                raise ValueError("Unexpected CVE identity response")
            c = rows[0]["cve"]
            if c.get("vulnStatus") in ("Rejected", "REJECT"):
                v["nvdRejected"] = True
                v["source"] = [x for x in v.get("source", []) if x != "NVD"]
                v["affectedSystems"] = [x for x in v.get("affectedSystems", []) if x.get("source") != "NVD CPE"]
                v.update(cvss=None, vector="", cwe=[])
            else:
                row = normalize_nvd(rows[0])
                if not row: raise ValueError("Unusable CVE response")
                v["source"] = sorted(set(v.get("source", [])) | {"NVD"})
                v["affectedSystems"] = affected.combine(row["affectedSystems"],
                    [x for x in v.get("affectedSystems", []) if x.get("source") != "NVD CPE"])
                if row["affectedSystems"]: enriched += 1
            v["identityCheckedAt"] = NOW.isoformat(timespec="seconds")
        except Exception:
            failures += 1
            # Avoid a failing record blocking the entire queue.
            v["identityCheckedAt"] = NOW.isoformat(timespec="seconds")
            if failures >= 3: break
    STATS["identity_backfill"] = {"ok": failures == 0, "count": enriched,
        "attempted": attempts, "failed": failures, "eligibleAtStart": len(candidates),
        "scope": "Bounded per-CVE identity refresh, not historical coverage",
        "url": "https://nvd.nist.gov/"}



def backfill_cna(records):
    """Bounded independent official CVE List enrichment; never infer identity."""
    limit = max(0, min(1000, int(os.getenv("CNA_BACKFILL_LIMIT", "250"))))
    candidates = [v for v in records.values() if not v.get("nvdRejected")
                  and v.get("source") and CVE.fullmatch(v["id"])
                  and not (v.get("vendor") and v.get("product") and v.get("affectedSystems"))]
    candidates.sort(key=lambda v: (v.get("cnaCheckedAt") or "", not v.get("inKEV"),
                                    v.get("category") != "ot", v["id"]))
    attempted = enriched = failed = no_evidence = 0
    def retrieve(v):
        cid = v["id"]
        year, number = cid.split("-")[1:]
        url = ("https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/"
               + year + "/" + (number[:-3] or "0") + "xxx/" + cid + ".json")
        data = json.loads(fetch(url, retries=0, max_bytes=3_000_000, timeout=5).decode("utf-8-sig"))
        return affected.cna_affected(data, cid)

    # Small batches bound concurrent requests and stop on a sustained outage.
    with ThreadPoolExecutor(max_workers=8) as pool:
        for offset in range(0, min(limit, len(candidates)), 32):
            batch = candidates[offset:min(offset+32, limit)]
            futures = [pool.submit(retrieve, v) for v in batch]
            for v, future in zip(batch, futures):
                attempted += 1
                try:
                    rows = future.result()
                    retained = [a for a in v.get("affectedSystems", []) if a.get("source") != "CVE CNA"]
                    v["affectedSystems"] = affected.combine(retained, rows)
                    if rows:
                        enriched += 1
                        v["cnaIdentityStatus"] = "affected evidence found"
                    else:
                        no_evidence += 1
                        v["cnaIdentityStatus"] = "no explicit affected product evidence"
                except Exception:
                    failed += 1
                    v["cnaIdentityStatus"] = "retrieval or validation failed"
                v["cnaCheckedAt"] = NOW.isoformat(timespec="seconds")
            if failed >= 10 and failed / attempted >= 0.5: break
    STATS["cna_identity"] = {"ok": failed == 0, "count": enriched, "attempted": attempted,
        "failed": failed, "noEvidence": no_evidence, "eligibleAtStart": len(candidates),
        "scope": "Bounded official CVE List identity enrichment",
        "url": "https://github.com/CVEProject/cvelistV5"}


def epss(records):
    ids = sorted(records)
    count = 0
    for start in range(0, len(ids), 80):
        batch = ids[start:start+80]
        query = urllib.parse.urlencode({"cve": ",".join(batch), "limit": "100"})
        data = fetch_json("https://api.first.org/data/v1/epss?" + query)
        for row in data.get("data", []):
            item = records.get(row.get("cve"))
            if not item: continue
            item["epss"] = score(row.get("epss"), 1)
            item["percentile"] = score(row.get("percentile"), 1)
            if item["epss"] is not None: count += 1
        time.sleep(.25)
    STATS["epss"] = {"ok": True, "count": count, "url": "https://www.first.org/epss/"}

def pubdate(s):
    if not s: return ""
    try:
        import email.utils
        d = email.utils.parsedate_to_datetime(s)
        return d.astimezone(timezone.utc).date().isoformat()
    except (ValueError, TypeError):
        return stamp(s)

def gettext(root, label):
    for child in root:
        if child.tag.split("}")[-1].lower() == label.lower():
            return (child.text or "").strip()
    return ""

def rss():
    articles, advisories = [], []
    seen = set()
    ok = 0
    for name, url in RSS.items():
        try:
            xml = fetch(url, 4_000_000)
            root = ET.fromstring(xml)
            count = 0
            for item in root.iter():
                if item.tag.split("}")[-1] not in ("item", "entry"): continue
                title = gettext(item, "title")[:250]
                link = gettext(item, "link")
                if not link:
                    for x in item:
                        if x.tag.split("}")[-1] == "link" and x.get("href"):
                            link = x.get("href")
                            break
                if not title or not link.startswith("https://") or link in seen: continue
                seen.add(link)
                date = pubdate(gettext(item, "pubDate") or gettext(item, "published") or gettext(item, "updated"))
                record = {"title": title, "url": link, "source": name, "date": date,
                          "reportedZeroDay": bool(re.search(r"\bzero[\s-]?day\b|\b0day\b", title, re.I))}
                articles.append(record)
                if name == "CISA ICS": advisories.append(record)
                count += 1
                if count >= 75: break
            STATS["rss_" + name] = {"ok": True, "count": count, "url": url}
            ok += 1
        except Exception as err:
            STATS["rss_" + name] = {"ok": False, "error": str(err)[:150], "url": url}
    articles.sort(key=lambda r:r["date"], reverse=True)
    advisories.sort(key=lambda r:r["date"], reverse=True)
    STATS["rss"] = {"ok": ok > 0, "sources": ok, "totalSources": len(RSS), "scope": "Independent security publisher RSS; official CISA uses CSAF"}
    return articles[:200], advisories[:100]

def ipsum_indicators():
    """Reputation signals from public IPsum; not proof that an IP is malicious."""
    source = IP_SUM
    lines = fetch(source, max_bytes=4_000_000).decode("utf-8-sig").splitlines()
    indicators = []
    for line in lines:
        if not line or line.startswith("#"):
            continue
        columns = line.split()
        if len(columns) < 2:
            continue
        try:
            addr = ipaddress.ip_address(columns[0])
            appearances = int(columns[1])
        except (ValueError, TypeError):
            continue
        # Feed aggregated blocklists with >=3 independent appearances.
        if addr.version != 4 or not addr.is_global or appearances < 3:
            continue
        indicators.append({
            "type": "ip", "value": str(addr), "date": NOW.date().isoformat(),
            "threat": "Listed on " + str(appearances) + " aggregated blocklists",
            "confidence": "unverified reputation", "status": "reported",
            "source": "IPsum / stamparm", "evidence": "https://github.com/stamparm/ipsum"
        })
        if len(indicators) >= 200:
            break
    if not indicators:
        raise ValueError("IPsum parsed no public high-agreement IP indicators")
    STATS["ioc_ipsum"] = {"ok":True,"count":len(indicators),"url":"https://github.com/stamparm/ipsum",
                          "scope":"Aggregated IP blocklist signals; not independently confirmed IOCs"}
    return indicators


def github_advisories():
    """Capture newly published npm/Packagist advisories including pending-CVE GHSAs."""
    reports = []
    cve_rows = []
    seen = set()
    for ecosystem in ("npm", "composer"):
        source = GHSA_API + "?" + urllib.parse.urlencode({
            "ecosystem": ecosystem, "per_page": "100", "sort": "published", "direction": "desc"
        })
        try:
            results = fetch_json(source)
            if not isinstance(results, list):
                raise ValueError("GitHub advisory endpoint returned invalid data")
            count = 0
            for issue in results:
                if issue.get("withdrawn_at") or issue.get("type") not in ("reviewed", "unreviewed", None):
                    continue
                published = stamp(issue.get("published_at"))
                if published and published < (NOW - timedelta(days=30)).date().isoformat():
                    continue
                ghsa = str(issue.get("ghsa_id") or "").strip()
                url = str(issue.get("html_url") or "")
                if not ghsa.startswith("GHSA-") or not url.startswith("https://github.com/advisories/GHSA-"):
                    continue
                if ghsa in seen:
                    continue
                seen.add(ghsa)
                title = str(issue.get("summary") or ghsa)[:280]
                description = str(issue.get("description") or "")[:1200]
                cveid = str(issue.get("cve_id") or "").upper()
                report = {"title":title,"source":"GitHub Advisory (" + ecosystem + ")",
                    "date": published, "url":url, "advisoryId":ghsa,
                    "cves":[cveid] if CVE.fullmatch(cveid) else [],
                    "status":"published advisory" if CVE.fullmatch(cveid) else "GHSA; CVE not assigned",
                    "ecosystem":ecosystem, "reportedZeroDay":False}
                reports.append(report)
                if CVE.fullmatch(cveid):
                    cve_rows.append({
                        "id":cveid,"description":description or title,
                        "date":published,"source":report["source"],"reference":url,
                        "ecosystem":ecosystem,
                        "affectedSystems":affected.ghsa_versions(issue,url)
                    })
                count += 1
            STATS["ghsa_" + ecosystem] = {"ok":True,"count":count,"url":"https://github.com/advisories",
                "scope":"Published GitHub security advisories for " + ecosystem}
        except Exception as e:
            STATS["ghsa_" + ecosystem] = {"ok":False,"error":str(e)[:160],
                "url":"https://github.com/advisories"}
    reports.sort(key=lambda r:r["date"],reverse=True)
    return reports[:180],cve_rows


def merge_ghsa(records, rows):
    for item in rows:
        cid=item["id"]
        if cid not in records:
            records[cid] = {
                "id":cid,"vendor":"","product":item["ecosystem"],
                "description":item["description"],"date":item["date"],
                "published":item["date"],"source":[item["source"]],
                "references":[item["reference"]],"action":"",
                "kevAction":"","cvss":None,"vector":"","epss":None,
                "percentile":None,"inKEV":False,"exploitedKnown":False,
                "dueDate":"","ransomwareUse":"","cwe":[],
                "remediationStatus":"unknown",
                "affectedSystems":item.get("affectedSystems",[])
            }
        else:
            rec=records[cid]
            rec["source"]=sorted(set(rec.get("source",[]))|{item["source"]})
            refs=rec.get("references") or []
            if item["reference"] not in refs:
                refs.append(item["reference"])
            rec["references"]=refs[:15]
            if not rec.get("description"): rec["description"]=item["description"]
            rec["affectedSystems"]=affected.combine([x for x in rec.get("affectedSystems", []) if x.get("url") != item["reference"]],item.get("affectedSystems"))
            if not rec.get("published"): rec["published"]=item["date"]


def reports_from_news(articles):
    """Rumors remain reports, never created CVEs or proven exploitation."""
    reports=[]
    watched=re.compile(r"\bnode(?:\.?\s*js|js)?\b|\bphp\b|\bnpm\b|\bpackagist\b",re.I)
    security=re.compile(r"vulnerab|security|flaw|zero.day|0.day|exploit|cve-|patch|rce|remote.code|supply.chain|malware",re.I)
    for entry in articles:
        title=str(entry.get("title") or "")
        if watched.search(title) and security.search(title):
            reports.append({**entry,"status":"Reported; verify vendor advisory and CVE",
                "ecosystem":"node/php watch"})
    return reports[:80]

def main():
    previous = load_previous()
    # Preserve previously sourced non-KEV CVEs. The previous implementation
    # removed all of them on EVERY refresh, making new disclosures disappear.
    # Retain previously collected records; this is not a full historical backfill.
    records = previous.copy()  # Preserve collected historical records for legacy OT assets.
    # No newly generated data can be published without a successfully validated KEV catalog.
    try:
        count = kev(records)
        if not count: raise RuntimeError("CISA KEV empty")
    except Exception as e:
        print("FATAL: official KEV unavailable; existing checked-in data preserved:",e,file=sys.stderr)
        sys.exit(2)
    try:
        nvd(records)
    except Exception as e:
        STATS["nvd"] = {"ok":False, "error":str(e)[:180]}
        print("NVD unavailable:",e, file=sys.stderr)
    try:
        csaf_articles, csaf_advisories, csaf_health = csaf.collect(records, fetch_json)
        STATS.update(csaf_health)
    except Exception as err:
        STATS["csaf"] = {"ok": False, "error": str(err)[:160]}
        csaf_articles, csaf_advisories = [], []
    try:
        ghsa_reports, ghsa_rows = github_advisories()
        merge_ghsa(records, ghsa_rows)
    except Exception as e:
        STATS["ghsa"]={"ok":False,"error":str(e)[:150]}
        ghsa_reports=[]
    try:
        backfill_identity(records)
    except Exception as e:
        STATS["identity_backfill"] = {"ok":False, "error":str(e)[:180]}
    try:
        backfill_cna(records)
    except Exception as e:
        STATS["cna_identity"] = {"ok":False, "error":str(e)[:180]}
    try:
        epss(records)
    except Exception as e:
        STATS["epss"] = {"ok":False, "error":str(e)[:180]}
        print("EPSS unavailable:",e, file=sys.stderr)
    try: articles, advisories = rss()
    except Exception as e:
        STATS["rss"] = {"ok":False, "error":str(e)[:180]}
        articles, advisories = [], []
    articles = csaf_articles + articles
    advisories = csaf_advisories + advisories
    articles.sort(key=lambda r: r.get("date") or "", reverse=True)
    reports = ghsa_reports + reports_from_news(articles)
    reports.sort(key=lambda r: r.get("date") or "", reverse=True)
    # Deduplicate by evidence URL, not title: unrelated reports can share headlines.
    seen_urls=set()
    reports=[r for r in reports if r.get("url") and
             (r["url"] not in seen_urls and not seen_urls.add(r["url"]))]

    advisories.sort(key=lambda r: r.get("date") or "", reverse=True)
    try:
        indicators=ipsum_indicators()
    except Exception as e:
        STATS["ioc_ipsum"]={"ok":False,"error":str(e)[:180]}
        indicators=[]
        print("IPsum unavailable:",e,file=sys.stderr)
    # Never wipe existing IOCs on a temporary source outage; mark cached clearly.
    if not indicators:
        try:
            snapshot=json.loads((DATA/"intelligence.json").read_text(encoding="utf-8"))
            indicators=snapshot.get("indicators") or []
            if indicators: STATS["ioc_cache"]={"ok":True,"count":len(indicators),
                "scope":"Previous snapshot, age/freshness unknown until next successful IOC ingest"}
        except (OSError,ValueError):
            pass

    for v in records.values():
        # CVE publication date differs from the date CISA added an older CVE to KEV.
        v["displayDate"] = v.get("published") or v.get("date") or ""
        v["kevAction"] = v.get("kevAction") or (v.get("action", "") if "remediation" not in v and v.get("inKEV") else "")
        verified = v.get("remediation") or {}
        v["action"] = verified.get("details", "")
        v["actionStatus"] = "vendor-specific" if verified.get("details") else "not independently verified"
        affected.finalize(v)
        v["category"] = category(v.get("vendor",""), v.get("product",""), v.get("description",""))
    active = [v for v in records.values() if not v.get("nvdRejected") and v.get("source")]
    STATS["identity_quality"] = {"ok": True, "scope": "Identity evidence coverage, not source availability",
        "count": len(active), "vendorIdentified": sum(bool(v.get("vendor")) for v in active),
        "productIdentified": sum(bool(v.get("product")) for v in active),
        "structuredCPE": sum(any(a.get("cpe") for a in v.get("affectedSystems", [])) for v in active),
        "unknownIdentity": sum(not v.get("vendor") or not v.get("product") for v in active)}
    sorted_rows = sorted(records.values(), key=lambda v:(v.get("displayDate") or "", v["id"]), reverse=True)
    generated = NOW.isoformat(timespec="seconds").replace("+00:00","Z")
    output = {"schema": 1, "generatedAt": generated,
              "sources": STATS, "vulnerabilities": sorted_rows,
              "articles": articles[:230], "advisories": advisories[:100],
              "reports": reports[:200], "indicators": indicators}
    temp = DATA / "intelligence.tmp"
    temp.write_text(json.dumps(output, ensure_ascii=False, separators=(",",":")), encoding="utf-8")
    temp.replace(DATA / "intelligence.json")
    (DATA / "status.json").write_text(json.dumps({"generatedAt":generated, "records":len(sorted_rows), "sources":STATS},indent=2),encoding="utf-8")
    print(json.dumps({"generatedAt":generated, "vulnerabilities":len(sorted_rows),
                      "news":len(articles), "icsAdvisories":len(advisories),
                      "indicators":len(indicators), "sources":STATS},indent=2))
if __name__ == "__main__":
    main()
