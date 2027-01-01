"""Optional end-to-end checks. Requires Playwright for Python and Chrome."""
import csv
from datetime import datetime, timedelta, timezone
import io
from pathlib import Path
from threading import Thread
from unittest.mock import patch

from playwright.sync_api import sync_playwright

import tracker


def check(page, feeds):
    q = page.locator
    zero, kev = feeds["zero"]["rows"], feeds["kev"]["rows"]
    both = zero.keys() & kev.keys()
    total = len(zero.keys() | kev.keys())
    assert q('#tabs [data-tab=all] .count').inner_text() == f"{total:,}"
    assert q('#tabs [data-tab=zero] .count').inner_text() == f"{len(zero):,}"
    assert q('#tabs [data-tab=kev] .count').inner_text() == f"{len(kev):,}"
    assert q('#query').bounding_box()['width'] > 140
    assert q('#records .i-search').bounding_box()['width'] <= 20
    assert q('#export').inner_text() == 'Export'
    assert q('#export').get_attribute('aria-label') == 'Export CSV'
    assert q('#export .i-export').is_visible()
    # The arrowhead points out of the tray, even though the action saves a CSV.
    assert q('#export .i-export path').evaluate(
        'p => p.getPointAtLength(12).y < p.getPointAtLength(0).y')
    for width in (1440, 1280, 1141, 1024, 960, 820, 721, 720, 390, 350, 320, 288):
        page.set_viewport_size({'width': width, 'height': 900})
        page.wait_for_timeout(80)
        assert page.evaluate('document.documentElement.scrollWidth') <= width, width
        assert q('nav').evaluate('e => e.scrollHeight <= e.clientHeight'), width
        assert q('#tabs button').evaluate_all('buttons => buttons.every(b => b.scrollWidth <= b.clientWidth + 1)'), width
        assert q('#export .i-export').bounding_box()['width'] >= 19
        assert q('#export').evaluate('b => b.scrollWidth <= b.clientWidth'), width
        if width in (1440,390,320):
            page.screenshot(path=f'.checks/{width}.png')
    # The icon and label must activate the same download, including every page.
    q('[data-sort="id"]').click()
    assert q('th[aria-sort="ascending"] .i-up').count() == 1
    with page.expect_download() as download:
        q('#export').click(position={'x': 18, 'y': 21})
    content = download.value.path().read_text(encoding='utf-8-sig')
    exported = list(csv.DictReader(io.StringIO(content)))
    assert [r['CVE'] for r in exported] == sorted(zero, key=lambda k: tuple(map(int, k.split('-')[1:])))
    assert all(r['Evidence link'] for r in exported if zero[r['CVE']].get('row'))
    assert '???' not in {r['Vulnerability type'] for r in exported}
    assert f'{len(zero):,} CVEs' in q('#toast').inner_text()
    q('[data-sort="id"]').click()
    assert q('th[aria-sort="descending"] .i-down').count() == 1
    page.set_viewport_size({'width': 1280, 'height': 900})
    q('[data-sort="cvss"]').click()
    assert q('th[aria-sort="descending"]').inner_text() == 'CVSS'
    q('[data-sort="epss"]').click()
    assert q('th[aria-sort="descending"]').inner_text() == 'EPSS'
    q('nav [data-view="advisories"]').click()
    q('#noticeStats').wait_for()
    q('#publisher').select_option('Apple')
    assert q('.notice').count() > 0
    q('#noticeQuery').fill('invalid-term-00000')
    assert not q('.notice').count()
    q('#noticeQuery').fill('')
    q('#publisher').select_option('')
    page.screenshot(path='.checks/notices.png')
    q('#alertButton').click()
    q('#rules').fill('Chrome')
    q('#saveRules').click()
    assert 'Saved' in q('#savedRules').inner_text()
    page.keyboard.press('Escape')
    page.reload()
    assert q('#unread').is_hidden()
    page.evaluate("""() => {
      feeds.vendors.Apple.items.push({title:'Chrome update for testing',date:'2026-01-01',
        link:'https://example.org/update',ids:[]})
      joinFeeds()
      joinFeeds()
    }""")
    assert q('#unread').is_visible()
    q('#alertButton').click()
    assert q('#inbox .message').count() == 1
    q('#readAlerts').click()
    assert q('#unread').is_hidden()
    page.keyboard.press('Escape')
    q('nav [data-view="tracker"]').click()
    q('[data-tab="kev"]').click()
    q('#query').fill('CVE-2023-34362')
    q('#rows .cve').click()
    assert 'Exploitation observed' in q('.timeline').inner_text()
    assert q('.timeline li').first.locator('time').inner_text() == 'May 27, 2023'
    assert 'EPSS' in q('.scores').inner_text()
    page.keyboard.press('Escape')
    q('#query').fill('')
    q('[data-tab="zero"]').click()
    q('[data-period="6"]').click()
    assert '6 months' in q('#summary').inner_text()
    q('[data-period="0"]').click()
    assert f"{sum(bool(r['patched']) for r in zero.values()):,}" in q('#summary').inner_text()
    q('#chart').hover()
    assert q('#tooltip').is_visible()
    q('.rank').first.click()
    assert q('#vendor').input_value() and q('#filterPanel').is_visible()
    q('#filterPanel .reset').click()
    q('#evidence').select_option('both')
    assert f"{len(both):,} CVEs" in q('#pageinfo').inner_text()
    q('#filterPanel .reset').click()
    q('#filters').click()
    q('[aria-label="Next page"]').click()
    assert q('#pageinfo').inner_text().startswith('16')
    q('[data-sort="date"]').click()
    assert q('th[aria-sort="ascending"]').count() == 1
    chosen = next(key for key in zero if key in kev and zero[key]['advisory'] and zero[key]['patched'])
    page.keyboard.press('/')
    assert q('#query').evaluate('el => document.activeElement === el')
    q('#query').fill(chosen.lower())
    assert q('#rows tr').count() == 1
    q('#rows .cve').click()
    assert q('#detailTitle').inner_text() == chosen
    assert q('#drawer').get_by_text('Vendor advisory').get_attribute('href') == zero[chosen]['advisory']
    q('#setReview').select_option('fixed')
    q('#drawer [data-save]').click()
    page.wait_for_timeout(240)
    page.screenshot(path='.checks/detail.png')
    page.keyboard.press('Escape')
    q('nav [data-view="watchlist"]').click()
    page.wait_for_url('**#watchlist')
    page.reload()
    assert q('#rows tr').count() == 1 and 'Remediated' in q('#rows').inner_text()
    q('#editWatch').click()
    other = next(key for key in kev if key not in zero)
    q('#ids').fill(f'{chosen}, {other.lower()}\n{chosen}\nCVE-2099-9999999')
    assert '3 unique IDs' in q('#preview').inner_text()
    q('#applyWatch').click()
    assert q('#rows tr').count() == 2 and '1 saved ID' in q('#watchHint').inner_text()
    q('#query').fill(chosen)
    with page.expect_download() as download:
        q('#export').click()
    rows = list(csv.DictReader(io.StringIO(download.value.path().read_text(encoding='utf-8-sig'))))
    assert len(rows) == 1 and rows[0]['CVE'] == chosen
    assert rows[0]['Patch date'] == zero[chosen]['patched']
    assert rows[0]['KEV added'] == kev[chosen]['added']
    assert 'NVD publication' in rows[0] and 'EPSS probability' in rows[0]
    assert 'Patch released' in rows[0]['Timeline']
    assert rows[0]['Review status'] == 'Remediated'
    q('#query').fill('')
    q('[data-tab=kev]').click()
    q('#query').fill(other)
    q('#rows .cve').click()
    assert 'No matching Project Zero record' in q('#drawer').inner_text()
    page.keyboard.press('Escape')
    q('nav [data-view=sources]').click()
    q('#sources').get_by_text('Coverage & methodology').wait_for()
    q('#theme').click()
    assert q('html.light').count() == 1
    page.screenshot(path='.checks/sources.png')
    q('nav [data-view=analytics]').click()
    assert q('#measures strong').first.inner_text() == f"{len(zero):,}"
    assert q('#annual button').count() > 0
    q('#annual button').last.click()
    assert q('#analysisYear').input_value()
    q('#resetAnalysis').click()
    q('#analysisVendor').select_option(label="Ivanti")
    assert q('#caseList button').count() >= 3
    q('[data-case="CVE-2025-0282"]').click()
    assert '22.7R2.5' in q('#drawer').inner_text()
    assert 'Mandiant' in q('#drawer').inner_text()
    assert 'undefined' not in q('#drawer').inner_html()
    q('#close').click()
    q('#resetAnalysis').click()
    page.screenshot(path='.checks/trends.png')
    for width in (360,390,768,1024,1280):
        page.set_viewport_size({'width': width,'height':820})
        assert page.evaluate('document.documentElement.scrollWidth') <= width, width
    page.set_viewport_size({'width':1280,'height':860})
    q('nav [data-view=tracker]').click()
    q('#query').fill('no-matching-keywords')
    assert q('#empty').is_visible() and q('#export').is_disabled()


def check_publish_lag(page, hosted, feeds):
    """Model a stale data response behind an already updated status file."""
    assert page.evaluate('[0, 29, 31].map(age => snapshotDelay(0, age * 60000))') == [1800000, 60000, 180000]
    mirror = 'https://raw.githubusercontent.com/vigneshkumarkasani/ZeroWatch/zerowatch-live/'
    now = datetime.now(timezone.utc).replace(microsecond=0)
    def version(minutes):
        return {k: (now - timedelta(minutes=minutes)).isoformat() for k in ('zero','kev')}
    def snapshot(minutes):
        return {**feeds, **{k: {**feeds[k], 'checked': v} for k, v in version(minutes).items()}}
    page.route(hosted + 'status.json', lambda r: r.fulfill(json={'schema':2, 'checked':version(0)}))
    page.route(hosted + 'feeds.json', lambda r: r.fulfill(json=snapshot(40)))
    page.route(mirror + 'status.json', lambda r: r.fulfill(json={'schema':2, 'checked':version(2)}))
    page.route(mirror + 'feeds.json', lambda r: r.fulfill(json=snapshot(2)))
    page.locator('#sync').click()
    page.wait_for_function('() => !syncing && feeds.backup === true', timeout=6000)
    assert page.evaluate('feeds.zero.checked') == version(2)['zero']
    page.route(mirror + 'feeds.json', lambda r: r.fulfill(json=snapshot(30)))
    page.locator('#sync').click()
    page.get_by_text('The published data is older.', exact=False).wait_for(timeout=5000)
    assert page.evaluate('feeds.kev.checked') == version(2)['kev']
    page.route(hosted + 'feeds.json', lambda r: r.fulfill(json={**snapshot(0), 'zero': {'rows':{}}}))
    page.route(mirror + 'feeds.json', lambda r: r.fulfill(json=snapshot(1)))
    page.locator('#sync').click()
    page.wait_for_function("expected => !syncing && feeds.zero.checked === expected",
                           arg=version(1)['zero'], timeout=6000)
    assert page.locator('#rows tr').count() > 0
    page.unroute(mirror + 'feeds.json')


def main():
    Path('.checks').mkdir(exist_ok=True)
    feeds = tracker.load_cache()
    tracker.build(feeds)
    errors = []
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="chrome", headless=True)
        page = browser.new_page()
        page.set_default_timeout(5000)
        page.on('pageerror', lambda error: errors.append(str(error)))
        page.goto(tracker.OUTPUT.as_uri())
        assert page.locator('#sync').is_hidden()
        check(page, feeds)
        print('Portable dashboard passed')
        hosted = 'https://vigneshkumarkasani.github.io/ZeroWatch/'
        page.route("https://raw.githubusercontent.com/vigneshkumarkasani/ZeroWatch/zerowatch-live/**", lambda route: route.abort())
        page.route(hosted+'status.json',lambda route:route.fulfill(json={'schema':2,'checked':{k:feeds[k]['checked'] for k in ('zero','kev')}}))
        page.route(hosted+'sw.js',lambda route:route.abort())
        page.route(hosted, lambda route: route.fulfill(path=tracker.OUTPUT, content_type='text/html'))
        page.route(hosted + 'feeds.json', lambda route: route.fulfill(json=feeds))
        page.goto(hosted)
        with page.expect_response(hosted + 'feeds.json') as snapshot:
            page.locator('#sync').click()
        assert snapshot.value.request.method == 'GET'
        page.get_by_text('You have the latest available snapshot.').wait_for()
        assert page.evaluate('intervalMs') == 1_800_000
        examples = feeds["zero"]["rows"]
        for patched in (True, False):
            cve = next((k for k, r in examples.items() if bool(r["patched"]) == patched), None)
            if not cve:
                continue
            page.goto(hosted + "#" + cve)
            page.locator('#drawer[open]').wait_for()
            assert page.locator('#detailTitle').inner_text() == cve
            label = 'Patch released' if patched else 'Patch date unknown'
            assert label in page.locator('.detailTags').inner_text()
            assert page.locator('#setReview').input_value() == 'open'
            page.keyboard.press('Escape')
            page.wait_for_url(hosted+'#tracker')
        page.locator('nav [data-view=sources]').click()
        page.get_by_text('The main and backup snapshots', exact=False).wait_for()
        page.locator('nav [data-view=tracker]').click()
        check_publish_lag(page, hosted, feeds)
        page.route(hosted + 'feeds.json', lambda route: route.fulfill(status=503))
        page.locator('#sync').click()
        page.get_by_text('Could not load the published update.', exact=False).wait_for()
        assert page.locator('#rows tr').count() > 0
        print('GitHub Pages refresh and offline fallback passed')
        with tracker.ThreadingHTTPServer(('127.0.0.1', 0), tracker.TrackerHandler) as server:
            server.host = f'127.0.0.1:{server.server_port}'
            Thread(target=server.serve_forever, daemon=True).start()
            try:
                with patch.object(tracker, 'sync', return_value=feeds) as mock_sync:
                    page.goto('http://' + server.host + '/')
                    assert page.evaluate('intervalMs') == 1_800_000
                    with page.expect_response('**/sync') as response:
                        page.locator('#sync').click()
                    assert response.value.status == 200 and mock_sync.called
                    page.locator('#toast').wait_for()
                    assert page.request.post('http://' + server.host + '/sync').status == 403
                    assert page.request.get('http://' + server.host + '/data/feeds.json').status == 404
            finally:
                server.shutdown()
        browser.close()
    assert not errors, errors
    print('Local dashboard and refresh route passed')


if __name__ == '__main__':
    main()
