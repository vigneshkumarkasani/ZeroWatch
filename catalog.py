"""Build the public evidence union and the versioned, read-only data feeds."""
from datetime import date, datetime, timezone
from email.utils import format_datetime
import json
from pathlib import Path
import xml.etree.ElementTree as ET

from enrichment import CVE, link
from observations import monthly

ROOT = Path(__file__).resolve().parent
SITE = 'https://vigneshkumarkasani.github.io/ZeroWatch/'
MIRROR = 'https://raw.githubusercontent.com/vigneshkumarkasani/ZeroWatch/zerowatch-live/'


def read(name):
    return json.loads((ROOT / name).read_text(encoding="utf-8"))


def merge(feeds, prior, reviewed=None):
    """Only an explicit reviewed assessment or a scoped vendor statement qualifies."""
    reviewed = read('evidence.json') if reviewed is None else reviewed
    feed = feeds['zero']
    feeds['events'] = read('events.json')
    feeds['generated'] = datetime.now(timezone.utc).isoformat(timespec='seconds')
    if feed.get('error'):
        return  # Keep the entire last validated union on a partial refresh.
    rows = {k:dict(r) for k,r in feed['rows'].items() if r.get('row')}
    feed['projectCount'] = len(rows)
    chrome = feeds.get('vendors', {}).get('Google Chrome', {})
    # Release feeds are rolling windows. Preserve attributed evidence beyond that window.
    confirmed = dict(prior.get('vendorEvidence', {}))
    for notice in chrome.get('items', []):
        for key in notice.get('inWild', []):
            confirmed.setdefault(key, dict(
                vendor='Google', product='Chrome', type='See Chrome advisory',
                patched=notice['date'], advisory=notice['link'], authority='Chrome Releases',
                proof=notice['link'], patchSource=notice['link'],
                fixed=notice.get('fixed',''), action='Update and restart the browser.'))
    feeds['vendorEvidence'] = confirmed
    for key, data in {**confirmed, **reviewed}.items():
        if (not CVE.fullmatch(key) or not data['authority'] or
                not all(link(data[f]) for f in ('proof','advisory','patchSource'))):
            raise ValueError('Invalid evidence record')
        if data['patched']:
            date.fromisoformat(data['patched'])
        primary = rows.get(key, {})
        rows[key] = {**data, **primary, 'patched': primary.get('patched') or data['patched'],
                     'advisory': primary.get('advisory') or data['advisory']}
    feed['rows'] = rows
    feeds['schema'] = 2
    # Preserve first detection, including undated entries, across cache restores.
    old = prior.get('zero',{}).get('rows',{})
    for key, row in rows.items():
        prev = old.get(key, {})
        first = prev.get('listed') or (row['patched'] if not prior.get('schema') else '')
        row['listed'] = first or feeds['generated'][:10]
        row['changed'] = (feeds['generated'][:10] if not prev.get('patched') and row['patched']
                          and prior.get('schema') else prev.get('changed') or row['listed'])


def record(feeds, key):
    z = feeds['zero']['rows'].get(key, {})
    k = feeds['kev']['rows'].get(key, {})
    n = feeds.get('nvd',{}).get('rows',{}).get(key, {})
    e = feeds.get('epss',{}).get('rows',{}).get(key)
    sources = []
    if z.get('row'):
        sources.append(dict(name='Project Zero',url='https://docs.google.com/spreadsheets/d/1lkNJ0uQwbeC1ZTRrxdtuPLCIl7mlUreoKfSIgajnSyY/edit#gid=1190662839&range=A'+str(z['row'])))
    if z.get('proof'):
        sources.append(dict(name=z['authority'],url=z['proof']))
    return dict(id=key, vendor=(z or k)['vendor'], product=(z or k)['product'],
                zeroDay=bool(z), evidence=sources, events=feeds['events'].get(key,[]),
                discovered=z.get('discovered'), patched=z.get('patched') or None, fixed=z.get('fixed') or None,
                patchSource=z.get('patchSource') or z.get('advisory') or None,
                action=z.get('action') or k.get('action') or None,
                kevAdded=k.get('added'), ransomware='known' if k.get('ransomware') else 'unknown',
                cvss=n.get('score'), epss=e[0] if e else None, url=SITE+'#'+key)


def rss(feeds):
    root = ET.Element('rss',version='2.0')
    chan = ET.SubElement(root,'channel')
    def add(parent, key, value, **attr):
        ET.SubElement(parent,key,**attr).text = value
    add(chan,'title','ZeroWatch · Zero-days and patch updates')
    add(chan,'link',SITE)
    add(chan,'description','Most recent tracked listings and first recorded fixes. Dates are UTC.')
    add(chan,'lastBuildDate',format_datetime(datetime.fromisoformat(feeds['generated']),usegmt=True))
    ranked = sorted(feeds['zero']['rows'].items(),
                    key=lambda pair: (pair[1]['changed'],pair[1]['patched'],pair[0]),reverse=True)
    for key,row in ranked[:60]:
        item = ET.SubElement(chan,'item')
        patch = row['patched']
        status = 'Patch recorded '+patch if patch else 'Patch date unknown'
        add(item,'title',f"{key} · {row['vendor']} {row['product']} · {status}")
        add(item,'link',SITE+'#'+key)
        add(item,'guid',f"zerowatch:{key}:{patch or 'unknown'}",isPermaLink='false')
        add(item,'description',status+'. '+row.get('fixed','')+' '+row.get('action','Check the vendor advisory.'))
        stamp = datetime.fromisoformat(row['changed']).replace(tzinfo=timezone.utc)
        add(item,'pubDate',format_datetime(stamp,usegmt=True))
    return ET.tostring(root,encoding='utf-8',xml_declaration=True)


def export(feeds, folder):
    if not feeds.get('schema'):
        raise ValueError('Refresh the snapshot before publication.')
    for name in ('zero','kev'):
        if not feeds[name].get('rows') or not feeds[name].get('checked'):
            raise ValueError('Missing core catalog')
    api = folder / 'api' / 'v1'
    api.mkdir(parents=True, exist_ok=True)
    ids = sorted(feeds['zero']['rows'].keys() | feeds['kev']['rows'].keys())
    status = dict(schema=2, generated=feeds['generated'],
                  checked={name:feeds[name]['checked'] for name in ('zero','kev')},
                  errors=[name for name in ('zero','kev') if feeds[name].get('error')],
                  total=len(ids), zeroDays=len(feeds['zero']['rows']), backup=MIRROR)
    def write(path, data):
        path.write_text(json.dumps(data,ensure_ascii=False,separators=(',',':')),encoding='utf-8')
    write(folder/'status.json',status)
    write(api/'monthly.json',dict(generated=feeds['generated'], months=feeds.get('monthly') or monthly(feeds)))
    write(api/'cves.json',dict(version=1, status=status, epssDate=feeds['epss'].get('date'),
                               records=[record(feeds,k) for k in ids]))
    (folder/'rss.xml').write_bytes(rss(feeds))


if __name__ == '__main__':
    export(read('data/feeds.json'), ROOT/'_site')
