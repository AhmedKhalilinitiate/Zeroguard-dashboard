"""Run with Python Playwright from the repo root. --live compares public assets before testing."""
import json
import mimetypes
import os
from pathlib import Path
import subprocess
import sys
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright

HOME = "https://ahmedkhalilinitiate.github.io/Zeroguard-dashboard/"
cache = {}
errors = []


def serve(route):
    url = route.request.url
    if not url.startswith(HOME):
        errors.append(url)
        return route.abort()
    path = urlsplit(url[len(HOME):]).path
    file = Path("sim/index.html" if path == "sim/" else path)
    if file.resolve().parent not in [Path.cwd(), Path.cwd() / "sim"] or file.suffix not in (".html", ".js", ".css"):
        errors.append(url)
        return route.abort()
    if url not in cache:
        data = file.read_bytes()
        if "--live" in sys.argv:
            data = subprocess.check_output(["curl", "--retry", "2", "--max-time", "35", "-fsSL", url])
            assert data == file.read_bytes(), path
        cache[url] = data
    route.fulfill(content_type=mimetypes.guess_type(str(file))[0] + "; charset=utf-8", body=cache[url])


with sync_playwright() as engine:
    browser = engine.chromium.launch(executable_path=os.environ.get("CHROMIUM"), args=["--disable-gpu"])
    for width in (1440, 390):
        page = browser.new_page(viewport={"width": width, "height": 920})
        page.route("**/*", serve)
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on("dialog", lambda d: d.accept())
        page.set_default_timeout(6000)
        page.goto(HOME + "network-lab.html?track=ot", timeout=420000)
        page.locator('a[href="sim/"]').click(timeout=420000)
        page.wait_for_load_state("load", timeout=420000)
        def click(key):
            page.locator("#" + key).click()
        def read(key):
            return page.locator("#" + key).inner_text()
        def select(key, value):
            page.locator("#" + key).select_option(value)
        click("mirror-start")
        assert "1/2" in read("design-score") and "reply · sensor missed" in read("design-rows")
        controls = page.locator("#capture-list")
        controls.locator("select").last.select_option("both")
        controls.get_by_text("Apply capture", exact=True).click()
        assert page.locator("#design-save").is_disabled()
        click("design-run")
        assert "2/2" in read("design-score") and "tx · copy #" in read("design-rows")
        page.locator("#design-rows button").first.click()
        assert "copied" in read("timeline")
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
        page.reload(timeout=420000)
        click("design-run")
        assert "2/2" in read("design-score")
        page.locator("#capture-settings summary").click()
        controls.get_by_text("Use whole device", exact=True).click()
        click("design-run")
        assert "0/2" in read("design-score") and "Expected capture" in read("design-rows")
        print(width, "mirror diagnosis, repair, copies and port pinning passed", flush=True)
        click("scope-start")
        assert "0/2" in read("design-score") and "Shadowed by rule 1" in read("rules")
        assert "first matching allow" in read("design-rows")
        page.locator("#rules").get_by_text("Move up", exact=True).last.click()
        click("design-run")
        assert "1/2" in read("design-score")
        page.locator("#rules").get_by_text("Delete", exact=True).last.click()
        click("design-run")
        assert "2/2" in read("design-score")
        page.locator("#rules").get_by_text("Delete", exact=True).click()
        for key, value in [("rule-from", "OT"), ("rule-to", "DMZ"), ("rule-service", "HTTPS"),
                           ("rule-src", "hmi"), ("rule-dst", "history"), ("rule-action", "allow")]:
            select(key, value)
        page.locator("#policy-form button").click()
        click("design-run")
        assert "2/2" in read("design-score"), read("design-rows")
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
        with page.expect_download() as info:
            click("design-save")
        bundle = json.loads(info.value.path().read_text())
        assert bundle["evidence"]["pass"] and bundle["project"]["requirements"][0]["exact"]
        page.reload(timeout=420000)
        click("design-run")
        assert "2/2" in read("design-score")
        gate = next(d for d in bundle["project"]["devices"] if d["id"] == "edge")
        del gate["rules"][0]["source"]
        page.locator("#load").set_input_files(dict(name="design.json", mimeType="application/json",
                                                   buffer=json.dumps(bundle).encode()))
        page.get_by_text("Evidence differs. Showing recomputed results only.", exact=True).wait_for()
        assert "0/2" in read("design-score")
        for key, score in [("routed-ot", "4/4"), ("ethernet", "8/8"), ("resilience", "5/5")]:
            click(key)
            click("run-cases")
            assert score in read("cases")
        click("commission-it")
        assert "4/7" in read("service-score")
        click("assure-ot")
        assert "6/9" in read("audit-score")
        click("edge-start")
        assert "12/14" in read("edge-score")
        click("dual-start")
        assert "3/5" in read("dual-score")
        click("dual-close")
        click("change-example")
        click("change-checkpoint")
        assert "ready" in read("change-status")
        click("change-power")
        assert "outage" in read("change-status")
        click("change-restore")
        click("change-verify")
        assert "ready" in read("change-status")
        assert not errors, errors
        print(width, "policy repair, replay, legacy probes and maintenance passed", flush=True)
        page.close()
    print(len(cache), "resources verified")
    browser.close()
