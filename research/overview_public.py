import gzip,hashlib,json,time,csv,io
from urllib.request import urlopen, Request
from playwright.sync_api import sync_playwright
HOME="https://ahmedkhalilinitiate.github.io/Zeroguard-dashboard/"
def get(url):return urlopen(Request(url,headers={"Cache-Control":"no-cache","User-Agent":"ZeroGuard-acceptance"}),timeout=120).read()
def sha(x):return hashlib.sha256(x).hexdigest()
status=get(HOME+"data/status.json?accept=46")
m=json.loads(status);o=m["overview"];raw=get(HOME+"data/intelligence.json?accept=46")
assert len(raw)==m["storage"]["rawBytes"] and sha(raw)==m["storage"]["rawSha256"]==o["rawSha256"]
doc=json.loads(raw);assert doc["generatedAt"]==m["generatedAt"]==o["generatedAt"] and len(doc["vulnerabilities"])==m["records"]
head=json.loads(get("https://api.github.com/repos/AhmedKhalilinitiate/Zeroguard-dashboard/commits/main"))["sha"]
compressed=get("https://raw.githubusercontent.com/AhmedKhalilinitiate/Zeroguard-dashboard/"+head+"/data/intelligence.json.gz")
assert gzip.decompress(compressed)==raw,"Public snapshot and current canonical bytes differ"
assert len(compressed)==m["storage"]["compressedBytes"] and sha(compressed)==m["storage"]["compressedSha256"]
active={v["id"] for v in doc["vulnerabilities"] if not v.get("nvdRejected") and v.get("source")}
assert len(active)==o["active"]
print("PUBLIC",head,len(status),len(raw),len(compressed),len(active),m["records"],o["kev"],m["generatedAt"],sha(raw),flush=True)
with sync_playwright() as p:
    b=p.chromium.launch(args=["--no-sandbox"])
    for width in (1440,390):
        ctx=b.new_context(viewport={"width":width,"height":850},service_workers="block",accept_downloads=True)
        page=ctx.new_page();requests=[];errors=[]
        page.on("request",lambda r:requests.append(r.url))
        page.on("pageerror",lambda e:errors.append(str(e)))
        page.goto(HOME+"?verify=pr46")
        page.wait_for_function("document.querySelector('#sync-pill').textContent.includes('details on demand')",timeout=60000)
        assert not any("data/intelligence.json" in r for r in requests)
        stats=page.locator("#stats").text_content();top=page.locator("#priority-list").text_content()
        page.goto(HOME+"?view=academy&verify=pr46")
        page.wait_for_function("document.querySelector('#sync-pill').textContent.includes('details on demand')",timeout=60000)
        assert not any("data/intelligence.json" in r for r in requests)
        page.click("#global-search-open")
        page.fill("#global-query","CVE-2021-44228")
        page.click("#global-search-button")
        page.wait_for_function("document.querySelector('#global-results').textContent.includes('CVE-2021-44228')",timeout=60000)
        assert page.locator("#stats").text_content()==stats and page.locator("#priority-list").text_content()==top
        assert any("data/intelligence.json" in r for r in requests)
        if width==1440:
            with page.expect_download(timeout=60000) as event:page.click("#export-button")
            with open(event.value.path(),encoding="utf-8",newline="") as f:assert {r["id"] for r in csv.DictReader(f)}==active
        page.goto(HOME+"?view=assets&verify=pr46")
        page.wait_for_function("document.querySelector('#sync-pill').textContent.includes('Snapshot current')",timeout=60000)
        assert "Not loaded" not in page.locator("#asset-stats").inner_text()
        page.fill("#asset-name","Apache Log4j2");page.fill("#asset-version","2.14.1")
        page.click("#asset-add");page.click("#asset-scan")
        page.wait_for_function("document.querySelector('#asset-feedback').textContent.includes('Assessed')",timeout=60000)
        assert "CVE-2021-44228" in page.locator("#asset-findings").inner_text()
        assert not errors,errors
        print("PASS PUBLIC",width,"overview/academy on demand, search, asset",flush=True)
        ctx.close()
    b.close()
