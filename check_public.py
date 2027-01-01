"""Read-only smoke test for the staged distribution or a deployed Pages site."""
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
from threading import Thread
from urllib.request import urlopen
import xml.etree.ElementTree as ET

from playwright.sync_api import sync_playwright


def check(base):
    def get(name):
        with urlopen(base+name, timeout=25) as response:
            return response.read()
    status=json.loads(get("status.json"))
    api=json.loads(get("api/v1/cves.json"))
    reports=json.loads(get("api/v1/monthly.json"))
    assert len(reports["months"])==13
    assert len(api["records"])==status["total"]
    assert sum(row["zeroDay"] for row in api["records"])==status["zeroDays"]
    assert any(row["discovered"] for row in api["records"])
    rss=ET.fromstring(get("rss.xml"))
    assert len(rss.findall("channel/item"))==60
    manifest=json.loads(get("manifest.webmanifest"))
    for icon in manifest['icons']:
        assert get(icon['src']).startswith(b'\x89PNG')
    print('Public JSON, RSS and app icons passed',status['total'],status['zeroDays'])
    with sync_playwright() as p:
        browser=p.chromium.launch(channel="chrome",headless=True)
        ctx=browser.new_context(viewport={"width":390,"height":844},is_mobile=True,has_touch=True)
        page=ctx.new_page()
        errors=[]
        page.on("pageerror",lambda error:errors.append(str(error)))
        page.goto(base,wait_until="domcontentloaded")
        assert page.locator('link[rel=manifest]').count()
        page.locator('#shortcuts a[href="#status"]').click()
        page.locator('.reliableRows').wait_for(timeout=5000)
        assert page.locator('[data-failures]').count()>100
        page.locator('#shortcuts a[href="#reports"]').click()
        page.locator('#reportMonth').wait_for(timeout=5000)
        assert page.locator('#reportMonth option').count()==13
        page.locator('#shortcuts a[href="#calendar"]').click()
        page.locator('.calGrid').wait_for(timeout=5000)
        assert page.locator('[data-day]').count()>=28
        if base.startswith("http://localhost:"):
            page.evaluate("navigator.serviceWorker.register('./sw.js')")
        assert page.evaluate("""() => new Promise(resolve=>{
            if (navigator.serviceWorker.controller) return resolve(true);
            navigator.serviceWorker.addEventListener('controllerchange',()=>resolve(true),{once:true});
            setTimeout(()=>resolve(false),18000);
        })"""),"Service worker did not take control"
        page.locator('nav [data-view=analytics]').click()
        page.locator('#caseList [data-case]').first.wait_for()
        assert page.evaluate('document.documentElement.scrollWidth')<=390
        page.screenshot(path='.checks/app-mobile.png')
        page.set_viewport_size({"width":1360,"height":920})
        page.screenshot(path='.checks/app-desktop.png')
        assert page.locator('#measures strong').nth(3).inner_text()!='—'
        assert not errors,errors
        print('App cache',page.evaluate("async()=>[location.href,!!(await caches.match(location.href.split('#')[0]))]"))
        ctx.set_offline(True)
        page.reload(wait_until='domcontentloaded')
        page.locator('#caseList [data-case]').first.wait_for()
        page.locator('nav [data-view=tracker]').click()
        assert page.locator('#rows tr').count()>0
        assert not errors,errors
        print('Service worker, mobile analytics and offline reload passed')
        browser.close()


if __name__=='__main__':
    Path('.checks').mkdir(exist_ok=True)
    if '--live' in sys.argv:
        check('https://vigneshkumarkasani.github.io/ZeroWatch/')
    else:
        handler=partial(SimpleHTTPRequestHandler,directory='_site')
        with ThreadingHTTPServer(('127.0.0.1',0),handler) as server:
            Thread(target=server.serve_forever,daemon=True).start()
            try:
                check(f'http://localhost:{server.server_port}/')
            finally:
                server.shutdown()
