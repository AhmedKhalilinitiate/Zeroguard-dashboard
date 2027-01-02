"""Source-backed affected systems for NVD CPE, CISA CSAF, GHSA and KEV.

Never infer confirmed affected systems from vulnerability description or remediation
targets. A system whose status is unknown remains explicitly unknown.
"""
import re
from urllib.parse import unquote

VALID_SOURCES = {"CVE CNA", "NVD CPE", "CISA CSAF OT", "CISA CSAF IT", "GitHub Advisory (npm)", "GitHub Advisory (composer)", "CISA KEV"}
UNKNOWN = "Not identified in connected sources"

def short(value, max_length=200):
    return str(value or "").strip()[:max_length]

def clean_entries(entries, limit=24):
    output, seen = [], {}
    for entry in entries or []:
        if not isinstance(entry, dict): continue
        name = short(entry.get("name"))
        if not name or name in ("*", "-", "Unknown"): continue
        src = short(entry.get("source"), 70)
        if src not in VALID_SOURCES: continue
        version = short(entry.get("version"), 170)
        key=(name.lower(),version.lower(),src,short(entry.get("cpe"),1000),short(entry.get("url"),500))
        url = short(entry.get("url"), 500)
        if url and not url.startswith("https://"):url=""
        row={"name":name,"version":version or "Version not specified","source":src,"url":url,"status":"affected"}
        for field in ("vendor","product","cpe","ecosystem"):
            value=short(entry.get(field),1000 if field=="cpe" else 200)
            if value:row[field]=value
        if src=="NVD CPE":row["applicability"]="configuration review required"
        previous = seen.get(key)
        if previous is not None:
            first = output[previous]
            if row.get("vendor") and not first.get("vendor"):
                first["vendor"] = row["vendor"]
            elif row.get("vendor") and first["vendor"].casefold() != row["vendor"].casefold():
                variant = (*key, row["vendor"].casefold())
                if variant not in seen and len(output) < limit:
                    seen[variant] = len(output)
                    output.append(row)
            if row.get("product") and not first.get("product"):
                first["product"] = row["product"]
            continue
        if len(output) >= limit: continue
        seen[key] = len(output)
        output.append(row)
    return output

def combine(existing, incoming):
    return clean_entries([*(existing or []),*(incoming or [])])

def parts(criteria):
    """Handle CPE 2.3 colon delimiters with escaped colons."""
    return re.split(r"(?<!\\):", str(criteria or ""))

def nvd_configurations(configurations, cve_id):
    results = []
    url = "https://nvd.nist.gov/vuln/detail/" + str(cve_id)
    def visit(node):
        if not isinstance(node,dict):return
        for obj in node.get("cpeMatch") or []:
            if not isinstance(obj,dict) or obj.get("vulnerable") is not True:continue
            cpe=parts(obj.get("criteria"))
            if len(cpe)<6 or cpe[:2]!=["cpe","2.3"]:continue
            kind,vendor,product,version=cpe[2:6]
            if kind not in ("a","o","h") or product in ("*", "-", ""):continue
            friendly=lambda val:val.replace("\\:",":").replace("_"," ").replace("\\","").strip()
            name=(friendly(vendor)+" "+friendly(product)).strip() if vendor not in ("*","-") else friendly(product)
            ranges=[]
            for key,label in (("versionStartIncluding",">="),("versionStartExcluding",">"),("versionEndIncluding","<="),("versionEndExcluding","<")):
                if obj.get(key):ranges.append(label+short(obj[key],70))
            ver=", ".join(ranges) if ranges else ("Version "+friendly(version) if version not in ("*","-","") else "Version not specified")
            results.append({"name":name,"version":ver,"source":"NVD CPE","url":url,
                            "vendor":friendly(vendor) if vendor not in ("*","-","") else "",
                            "product":friendly(product),"cpe":obj.get("criteria")})
        for child in node.get("nodes") or []:
            visit(child)
    for config in configurations or []:
        if isinstance(config,dict):visit(config)
    return clean_entries(results)

def ghsa_versions(advisory, url=None):
    out=[]
    for issue in (advisory.get("vulnerabilities") or []):
        if not isinstance(issue,dict):continue
        package=issue.get("package") or {}
        name=short(package.get("name"))
        ecosystem=short(package.get("ecosystem")).lower()
        if not name or ecosystem not in ("npm","composer"):continue
        ver=short(issue.get("vulnerable_version_range"),170) or "Version not specified"
        out.append({"name":ecosystem+": "+name,"version":ver,
                    "source":"GitHub Advisory ("+ecosystem+")","product":name,"ecosystem":ecosystem,
                    "url":url or advisory.get("html_url") or ""})
    return clean_entries(out)

def csaf_affected(vulnerability, product_names, source, url, product_vendors=None):
    """Only affected or first/last affected statuses. Fixed/non-affected != vulnerable."""
    status=vulnerability.get("product_status") or {}
    ids=[]
    for key in ("known_affected","first_affected","last_affected"):
        ids.extend(status.get(key) or [])
    results=[]
    for pid in dict.fromkeys(ids):
        name=product_names.get(pid)
        if name:
            results.append({"name":name,"version":"See advisory for version applicability",
                            "source":source,"url":url,"vendor":(product_vendors or {}).get(pid, "")})
    return clean_entries(results)

def usable_identity(value):
    return short(value).lower() not in ("","unknown","unspecified","not identified","*","-","multiple products","multiple affected products","multiple vendors","various")

def finalize(record):
    current=clean_entries(record.get("affectedSystems"))
    # Fresh ingestion explicitly supplies the source identity. Finalization is
    # idempotent: never reuse a derived product label as an official KEV claim.
    raw=record.pop("_kevIdentity", None)
    prior=record.get("identityEvidence") or {}
    if record.get("inKEV"):
        if not isinstance(raw,dict):
            raw=record.get("kevIdentity")
        if not isinstance(raw,dict):
            if prior.get("status")=="KEV product family" and prior.get("source")=="CISA KEV":
                raw={"vendor":prior.get("vendor"),"product":prior.get("product")}
            elif not prior:
                raw={"vendor":record.get("vendor"),"product":record.get("product")}
            else:
                raw={}
        vendor=short(raw.get("vendor"))
        product=short(raw.get("product"))
        # Only persist raw provenance for ambiguous claims; concrete families
        # already carry their explicit source identity in identityEvidence.
        if usable_identity(product) and usable_identity(vendor):
            record.pop("kevIdentity",None)
        elif vendor or product:
            record["kevIdentity"]={"vendor":vendor,"product":product}
        else:
            record.pop("kevIdentity",None)
        if usable_identity(product):
            name=(vendor+" "+product).strip() if usable_identity(vendor) and vendor.lower()!=product.lower() else product
            current=combine(current,[{"name":name,"version":"Affected versions not specified in KEV",
                           "source":"CISA KEV",
                           "url":"https://www.cisa.gov/known-exploited-vulnerabilities-catalog"}])
    else:
        vendor=product=""
        record.pop("kevIdentity",None)
    record["affectedSystems"]=current
    record["affectedSystemLabel"]=current[0]["name"] if current else UNKNOWN
    record["affectedSystemCount"]=len(current)
    usable=usable_identity
    if record.get("inKEV") and usable(vendor) and usable(product):
        record.update(vendor=vendor,product=product)
        record["identityEvidence"]={"status":"KEV product family","source":"CISA KEV","vendor":vendor,"product":product}
    else:
        vendors=sorted({x["vendor"] for x in current if usable(x.get("vendor"))},key=str.casefold)
        products=sorted({x.get("product") or x["name"] for x in current if usable(x.get("product") or x["name"])},key=str.casefold)
        kev_vendor=vendor if record.get("inKEV") and usable(vendor) else ""
        manufacturer_only=bool(kev_vendor and not vendors)
        record["vendor"]=(vendors[0] if len(vendors)==1 else "Multiple vendors" if vendors else kev_vendor)
        record["product"]=(products[0] if len(products)==1 else "Multiple affected products" if products else "")
        sources={x["source"] for x in current}
        if manufacturer_only:
            sources.add("CISA KEV")
        record["identityEvidence"]={"status":"KEV manufacturer; product scope requires review" if manufacturer_only else "structured source evidence" if vendors else "product evidence only" if products else "source identity unavailable",
            "source":", ".join(sorted(sources)),
            "vendor":record["vendor"],"product":record["product"],"vendors":vendors,"products":products}
    return record

def cna_affected(record, cid):
    """Accept only published, matching CVE records and explicit affected statuses.
    Preserve complex version conditions as advisory-review requirements."""
    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cid):
        raise ValueError("Invalid CVE identifier")
    meta = record.get("cveMetadata") or {}
    if meta.get("cveId") != cid or meta.get("state") != "PUBLISHED":
        raise ValueError("CVE record identity/state mismatch")
    cna = (record.get("containers") or {}).get("cna") or {}
    rows = []
    def usable(value):
        return short(value).lower() not in ("", "*", "-", "n/a", "na", "unknown", "unspecified", "not applicable", "not identified")
    for item in cna.get("affected") or []:
        if not isinstance(item, dict): continue
        vendor = short(item.get("vendor"))
        product = short(item.get("product"))
        if not usable(product): continue
        if not usable(vendor): vendor = ""
        versions = [v for v in item.get("versions") or [] if isinstance(v, dict)]
        if not any(v.get("status") == "affected" for v in versions) and item.get("defaultStatus") != "affected":
            continue
        rows.append({"name": (vendor + " " + product).strip(), "vendor": vendor,
                     "product": product, "version": "See CNA record for version applicability",
                     "source": "CVE CNA", "url": "https://www.cve.org/CVERecord?id=" + cid})
    return clean_entries(rows)
