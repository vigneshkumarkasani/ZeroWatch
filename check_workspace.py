"""Browser tests for the review tools, using a disposable offline dashboard."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import json
import time
from unittest.mock import patch

from playwright.sync_api import sync_playwright

import observations
import tracker


def fixture(path):
    data=tracker.load_cache()
    now=datetime.now(timezone.utc)
    stamp=now.isoformat(timespec='seconds')
    data['generated']=stamp
    for f in [data[k] for k in observations.CORE]+list(data['vendors'].values()):
        f['checked']=stamp
        f.pop('error',None)
    chosen=next(k for k in data['zero']['rows'] if k in data['epss']['rows'] and data['zero']['rows'][k]['patched'])
    data['zero']['rows']['CVE-2099-3333']=dict(vendor='Test',product='Test',patched='',type='Unspecified')
    data['epss']['date']=now.date().isoformat()
    observations.observe(data,{},dict.fromkeys([*observations.CORE,*data['vendors']],327),None)
    scores=data['scores']
    idx=scores['ids'].index(chosen)
    for offset in (1,6,26,89):
        row=[None]*len(scores['ids'])
        row[idx]=offset/100
        scores['days'][(now.date()-timedelta(days=offset)).isoformat()]=row
    data['pulse']['events']=[dict(kind='patch',id=chosen,at=int(time.time()))]
    with patch.object(tracker,'OUTPUT',path):
        tracker.build(data)
    return chosen


def run():
    dest=Path('.checks')
    dest.mkdir(exist_ok=True)
    path=dest/'workspace.html'
    chosen=fixture(path)
    with sync_playwright() as pw:
        browser=pw.chromium.launch(channel='chrome',headless=True)
        page=browser.new_page(viewport={'width':1360,'height':925})
        errors=[]
        page.on('pageerror',lambda error:errors.append(str(error)))
        page.set_default_timeout(4000)
        q=page.locator
        def go(url):
            page.goto(path.resolve().as_uri()+'#'+url)
            page.wait_for_function('s=>state.view===s',arg=url)
        def download(button,name):
            with page.expect_download() as d:
                q(button).click()
            d.value.save_as(dest/name)
            return (dest/name).read_bytes()
        go('tracker')
        assert not errors, errors
        page.screenshot(path=dest/'new-home.png')
        q('#sortPriority').click()
        assert q('.prio').first.inner_text()=='Urgent'
        q('#filters').click()
        q('#priority').select_option('2')
        q('#format').select_option('JSON')
        rows=json.loads(download('#export','result.json'))['records']
        assert len(rows)>15 and all(r['priority']=='Urgent' for r in rows)
        q('#format').select_option('PDF')
        pdf=download('#export','selection.pdf')
        assert pdf.startswith(b'%PDF-1.4') and pdf.count(b'/Type /Page ')==(len(rows)+14)//15
        assert all(r['id'].encode() in pdf for r in rows)
        go('unpatched')
        assert q('#tabs').is_hidden() and 'CVE-2099-3333' in q('#rows').inner_text()
        go('pulse')
        q('[data-kind=patch]').click()
        q('#hub [data-record]').first.click()
        assert chosen==q('#detailTitle').inner_text()
        assert '#cve/'+chosen in q('#drawer').get_by_text('Threat Intel Monitor',exact=True).get_attribute('href')
        for days,n in [(7,3),(30,4),(90,5)]:
            q(f'[data-days="{days}"]').click()
            assert q('.spark circle').count()==n
        q('#drawer [data-save]').click()
        q('#drawer [data-profile]').click()
        assert q('#analysisVendor').input_value() and 'Recorded fixes' in q('#vendorProfile').inner_text()
        go('watchlist')
        assert json.loads(download('#backupWatch','test-watch.json'))['ids']==[chosen]
        q('#rows [data-save]').click()
        q('#watchFile').set_input_files(str(dest/'test-watch.json'))
        q('#preview').wait_for()
        assert 'Merged' in q('#preview').inner_text()
        q('#applyWatch').click()
        assert chosen in q('#rows').inner_text()
        q('#watchFile').set_input_files(str(dest/'result.json'))
        page.get_by_text('Invalid watchlist backup.',exact=False).wait_for()
        assert chosen in q('#rows').inner_text()
        go('changes')
        page.reload()
        page.evaluate("""id=>{
          feeds.zero.rows[id].patched='';
          feeds.vendors.Apple.items[0].title+=' revised';
          joinFeeds();showView();
        }""",chosen)
        q('[data-kind=updated]').click()
        assert chosen in q('#hub').inner_text()
        q('[data-kind=notice]').click()
        assert 'Advisory revised' in q('#hub').inner_text()
        go('calendar')
        q('[data-shift="-1"]').click()
        q('#calendarType').select_option('Release')
        q('[data-day]').first.click()
        assert q('[data-day][aria-pressed=true]').count()==1
        go('reports')
        q('#reportMonth').select_option(index=1)
        report=json.loads(download('[data-report=json]','monthly.json'))
        assert all('watchlist' not in row and 'review' not in row for row in report['records'])
        assert download('[data-report=pdf]','monthly.pdf').startswith(b'%PDF-')
        go('status')
        assert q('[data-failures]').count()>100
        q('#byFailures').click()
        assert q('#byFailures').get_attribute('aria-pressed')=='true'
        page.screenshot(path=dest/'new-status.png')
        for route in ['reports','calendar','status','pulse','changes','unpatched','vendors','tracker','watchlist','sources','analytics','advisories']:
            go(route)
            for width in [1360,1024,931,820,721,620,480,390,320,288]:
                page.set_viewport_size({'width':width,'height':880})
                assert page.evaluate('document.documentElement.scrollWidth')<=width,(route,width)
                if width==390 and route in ['calendar','status','reports','unpatched']:
                    page.screenshot(path=dest/('new-'+route+'.png'))
        assert not errors,errors
        browser.close()
        print('Review tools, reports, history, watchlist restore and responsive layouts passed.')


if __name__=='__main__':
    run()
