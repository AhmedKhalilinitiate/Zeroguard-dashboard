"""Playwright against dashboard entry point and public assets. Use --live to compare Pages bytes."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
import json
import csv
import mimetypes
import os
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright

HOME = "https://ahmedkhalilinitiate.github.io/Zeroguard-dashboard/"
files = set(re.findall(r'(?:src|href)="([^"]+\.(?:css|js|png)(?:\?[^"]*)?)"', Path("index.html").read_text()))
files.update(["", "data/intelligence.json", "data/intelligence.json.gz", "data/status.json", "asset-worker.js", "sw.js"])
mode="gzip"
live_available=set()
cache = {}


def read(name):
    path = urlsplit(name).path or "index.html"
    if path == 'data/intelligence.json':
        sys.path.insert(0, str(Path('scripts').resolve()))
        from snapshot_store import read as read_snapshot
        body = read_snapshot(Path('data')).raw
    elif path == "data/status.json":
        sys.path.insert(0, str(Path("scripts").resolve()))
        import snapshot_store as ss
        body=json.dumps(ss.public_status(ss.read(Path("data"))),ensure_ascii=False,indent=2).encode("utf-8")
    else:
        body = Path(path).read_bytes()
    if "--live" in sys.argv:
        from urllib.request import urlopen
        from urllib.error import HTTPError
        try:
            with urlopen(HOME + name, timeout=120) as response:
                data=response.read()
            assert body==data,path
            live_available.add(path)
        except HTTPError as e:
            if path not in ("data/intelligence.json","data/intelligence.json.gz") or e.code not in (404,410):
                raise
    cache[path] = body


with ThreadPoolExecutor(max_workers=4) as pool:
    list(pool.map(read, files))

if "--live" in sys.argv:
    assert live_available.intersection({"data/intelligence.json","data/intelligence.json.gz"}), "No public snapshot representation available"
requests = []
errors = []


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = urlsplit(self.path).path.lstrip("/") or "index.html"
        if path=="data/intelligence.json" and mode in ("gzip","badgzip","slowgzip"):
            return self.send_error(404)
        if path=="data/intelligence.json.gz" and mode=="raw":
            return self.send_error(404)
        if path not in cache:
            errors.append(path)
            return self.send_error(404)
        body=cache[path]
        if path=="data/intelligence.json.gz" and mode=="slowgzip":time.sleep(4)
        if path=="data/status.json" and mode=="badOverview":
            damaged=json.loads(body);damaged["overview"]["rawSha256"]="0"*64;body=json.dumps(damaged).encode()
        if path=="data/intelligence.json.gz" and mode=="badgzip":
            # Preserve size while corrupting payload. No verified raw fallback.
            body=body[:-1]+bytes([body[-1]^1])
        self.send_response(200)
        self.send_header("Content-Type", mimetypes.guess_type(path)[0] or "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
Thread(target=server.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{server.server_port}/"


def serve(route):
    url = route.request.url
    requests.append(url)
    if not url.startswith(base) or route.request.method != "GET":
        errors.append(url)
        return route.abort()
    route.continue_()


def verify(browser, width, representation):
    global mode
    mode=representation
    start=len(requests)
    ctx = browser.new_context(viewport={"width": width, "height": 850}, service_workers="block")
    ctx.route("**/*", serve)
    page = ctx.new_page()
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.set_default_timeout(12000)
    t0=time.monotonic()
    page.goto(base)
    print("loaded",width,errors,flush=True)
    loc = page.locator
    assert loc('#overview [data-go=vulnerabilities][data-sort=priority]').count()
    def goto(name):
        if loc("#mobile-menu").is_visible() and not page.evaluate("document.querySelector('#sidebar').getBoundingClientRect().right > 50"):
            page.click("#mobile-menu")
        page.click(".nav[data-view="+name+"]")
        loc("#"+name).wait_for()

    page.wait_for_function("document.querySelector(\x27#sync-pill\x27).textContent.includes(\x27details on demand\x27)")
    assert not any("data/intelligence.json" in x for x in requests[start:]), requests[start:]
    overview=loc("#stats").text_content()
    top=loc("#priority-list").text_content()
    print("Overview bytes",len(cache["data/status.json"]),"vs raw",len(cache["data/intelligence.json"]),"latency",round(time.monotonic()-t0,3),"heap",page.evaluate("performance.memory?.usedJSHeapSize||null"),flush=True)
    full_start=time.monotonic()
    goto("deception")
    page.wait_for_function("document.querySelector('#obs-feed').textContent.includes('snapshot ·')")
    assert loc("#stats").text_content()==overview, (overview,loc("#stats").text_content())
    assert loc("#priority-list").text_content()==top, (top,loc("#priority-list").text_content())
    print("Full load latency",round(time.monotonic()-full_start,3),"heap",page.evaluate("performance.memory?.usedJSHeapSize||null"),flush=True)
    page.click("#global-search-open")
    loc("#global-query").wait_for()
    page.fill("#global-query","CVE-2021-44228")
    page.click("#global-search-button")
    assert "CVE-2021-44228" in loc("#global-results").inner_text()
    goto("vulnerabilities")
    loc("#vulnerability-table input[type=search]").fill("CVE-2021-44228")
    page.wait_for_function("document.querySelector('#vulnerability-table').textContent.includes('CVE-2021-44228')")
    if width==1440:
        with page.expect_download() as event:
            page.click("#export-button")
        with open(event.value.path(),encoding="utf-8",newline="") as f:
            exported={row["id"] for row in csv.DictReader(f)}
        full=json.loads(cache["data/intelligence.json"])
        assert exported=={row["id"] for row in full["vulnerabilities"] if not row.get("nvdRejected") and row.get("source")}
    goto("deception")
    page.click("#obs-example")
    assert "CISA KEV listed" in loc("#obs-list").inner_text()
    assert "Assets not assessed" in loc("#obs-list").inner_text()
    page.click('#deception [data-go=assets]')
    page.fill("#asset-name", "Apache Log4j2")
    page.fill("#asset-version", "2.14.1")
    page.fill("#asset-host", "private-host.invalid")
    page.click("#asset-add")
    page.click("#asset-scan")
    page.wait_for_function("document.querySelector('#obs-list').textContent.includes('version matches')")
    with page.expect_download() as event:
        page.click("#asset-export")
    assert "CVE-2021-44228" in Path(event.value.path()).read_text(encoding="utf-8")
    with page.expect_download() as event:
        page.click("#ot-export-package")
    package=json.loads(Path(event.value.path()).read_text(encoding="utf-8"))
    assert package["zeroguardOTAssessment"]==1
    assert package["intelligenceGeneratedAt"]==json.loads(cache["data/intelligence.json"])["generatedAt"]
    assert len(package["assets"])==1 and package["assets"][0]["host"]=="private-host.invalid"
    goto("deception")
    assert "private-host" not in loc("#deception").inner_text()
    before = len(requests)
    storage = "()=>JSON.stringify([localStorage,sessionStorage])"
    saved = page.evaluate(storage)
    raw = '<img src="https://example.invalid/private" onerror="window.pwned=1">'
    def upload(data):
        loc("#obs-file").set_input_files(dict(name="private-log.jsonl", mimeType="text/plain", buffer=data))
        page.wait_for_function("!document.querySelector('#obs-status').textContent.includes('Reading')")
    lines = [json.dumps(dict(ts=f"2025-02-12 03:15:{i:02}", veredict="LOGIN", headers=raw, password=raw,
                             iocs=dict(urls=[raw]), cve="CVE-2021-44228", inKEV=False)) for i in range(11)]
    upload(("\n".join(lines+[lines[0], raw])).encode())
    assert "11 accepted · 1 duplicates · 1 rejected" in loc("#obs-status").inner_text()
    assert "url #1" in loc("#obs-list").inner_text()
    assert "CISA KEV listed" in loc("#obs-list").inner_text()
    assert not loc("#obs-list img,#obs-list a").count()
    assert not page.evaluate("window.pwned") and "example.invalid/private" not in page.content()
    assert not loc("#obs-file").input_value()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth+1")
    page.click("#obs-next")
    assert loc("#obs-list article").count() == 1
    page.select_option("#obs-kind", "ERROR")
    assert "No events match" in loc("#obs-list").inner_text()
    page.click("#obs-clear")
    upload(b"x"*2097153)
    assert "exceeds" in loc("#obs-status").inner_text()
    upload(b"\xff")
    assert "Invalid UTF" in loc("#obs-status").inner_text()
    assert not loc("#obs-list article").count()
    assert "3/6" in loc("#dec-score").inner_text()
    for site in ("OT", "IT", "xIoT"):
        page.select_option("#dec-site", site)
        for logging, boundary, online, score in [
            ("filtered","closed","on",5), ("offline","closed","on",3),
            ("ready","open","on",5), ("ready","disconnected","on",5),
            ("ready","closed","off",1), ("ready","closed","on",6)]:
            page.select_option("#dec-logging", logging)
            page.select_option("#dec-boundary", boundary)
            page.select_option("#dec-online", online)
            assert not loc("#dec-checks details").count()
            page.click("#dec-run")
            assert f"{score}/6" in loc("#dec-score").inner_text()
    loc("#dec-checks summary").last.click()
    evidence = loc("#dec-checks details").last.inner_text()
    assert "UDP/514" in evidence and "TCP/443" in evidence
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth+1")
    assert saved == page.evaluate(storage)
    assert len(requests) == before, requests[before:]
    assert not errors, errors
    urls=requests[start:]
    assert any("data/intelligence.json.gz" in x for x in urls)
    assert ("data/intelligence.json" in [urlsplit(x).path.lstrip("/") for x in urls])==(representation=="raw")
    if representation=="gzip" and width==1440:
        mode="badgzip"
        stats=loc("#stats").text_content()
        assert "Tracked CVEs" in stats
        before_bad=len(requests)
        page.click("#refresh-button")
        page.wait_for_function("document.querySelector('#notice').textContent.includes('SHA-256 mismatch')")
        assert "Previously loaded" in loc("#sync-pill").inner_text()
        assert loc("#stats").text_content()==stats
        assert not any(urlsplit(x).path.endswith("/data/intelligence.json") for x in requests[before_bad:])
        mode="gzip"
        print("Corrupted compressed bytes rejected; previous verified data retained",flush=True)
    print(width, representation, "PASS search, CVE/asset exports, import, assets, privacy, 18 fault/recovery runs", flush=True)
    ctx.close()


with sync_playwright() as engine:
    browser = engine.chromium.launch(executable_path=os.getenv("CHROMIUM"), args=["--no-sandbox"])
    for representation in ("gzip","raw"):
        for width in (1440, 390):
            verify(browser, width, representation)
    mode="gzip"
    start=len(requests)
    context=browser.new_context(viewport={"width":390,"height":850},service_workers="block")
    page=context.new_page();context.route("**/*",serve)
    page.goto(base+"?view=academy")
    page.wait_for_function("document.querySelector('#sync-pill').textContent.includes('details on demand')")
    assert not any("data/intelligence.json" in x for x in requests[start:])
    context.close()
    mode="badOverview"
    start=len(requests)
    context=browser.new_context(service_workers="block")
    page=context.new_page();context.route("**/*",serve);page.goto(base)
    page.wait_for_function("document.querySelector('#notice').textContent.includes('Invalid overview generation')")
    assert "Data unavailable" in page.locator("#sync-pill").inner_text()
    assert not any("data/intelligence.json" in x for x in requests[start:])
    context.close()
    mode="slowgzip"
    context=browser.new_context(viewport={"width":390,"height":850},service_workers="block")
    page=context.new_page();context.route("**/*",serve)
    page.goto(base+"?view=assets",wait_until="domcontentloaded")
    page.locator("#asset-quick-query").fill("fortinet")
    page.click("#asset-quick-button")
    assert "not loaded" in page.locator("#asset-quick-results").inner_text()
    assert "Not loaded" in page.locator("#asset-stats").inner_text()
    page.click("#asset-export")
    assert "before exporting" in page.locator("#asset-feedback").inner_text()
    page.wait_for_function("document.querySelector('#sync-pill').textContent.includes('Snapshot current')",timeout=60000)
    assert "Not loaded" not in page.locator("#asset-stats").inner_text()
    context.close();mode="gzip"
    browser.close()
print("Verified", len(cache), "resources", "Pages" if "--live" in sys.argv else "local")
