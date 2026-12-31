import copy
import json
from pathlib import Path
import tempfile
import unittest
import xml.etree.ElementTree as ET

import catalog
import publishers

ID = 'CVE-2024-1234'
LINK = 'https://chromereleases.googleblog.com/2024/01/example.html'


class CatalogTests(unittest.TestCase):
    def sample(self):
        return dict(zero=dict(rows={},checked='2024-01-02T00:00:00+00:00'),
                    kev=dict(rows={ID:dict(vendor="A",product="B",ransomware=True)},
                             checked='2024-01-03T00:00:00+00:00'),epss={})

    def test_only_explicit_chrome_evidence(self):
        xml = f"""<rss><channel><item><title>Stable Channel Update for Desktop</title>
        <pubDate>2024-01-02</pubDate><link>{LINK}</link>
        <description>Other fix CVE-2024-3333. Google is aware that an exploit for {ID} exists in the wild.</description>
        </item></channel></rss>"""
        def parse(s):
            return publishers.parse("Google Chrome",LINK,s.encode())[0]
        item = parse(xml)
        self.assertEqual(item['inWild'],[ID])
        self.assertNotIn('inWild',parse(xml.replace('is aware','is not aware')))
        self.assertNotIn('inWild',parse(xml.replace('chromereleases.googleblog.com','example.org')))
        f = self.sample()
        catalog.merge(f,{},{})
        self.assertFalse(catalog.record(f,ID)['zeroDay'])
        f['vendors'] = {'Google Chrome':{'items':[item]}}
        catalog.merge(f,{},{})
        self.assertEqual(set(f['zero']['rows']),{ID})
        g = self.sample()
        catalog.merge(g,copy.deepcopy(f),{})
        self.assertEqual(g['zero']['rows'],f['zero']['rows'])

    def test_merged_evidence_and_exports(self):
        f = self.sample()
        key = 'CVE-2026-125350'
        f['zero']['rows'][key] = dict(row=12,vendor='Google',product='Chrome',patched='2026-11-09')
        catalog.merge(f,{})
        self.assertEqual(f['zero']['projectCount'],1)
        self.assertEqual(len(catalog.record(f,key)['evidence']),2)
        self.assertIn('22.7R2.5',catalog.record(f,'CVE-2025-0282')['fixed'])
        self.assertIn('Mandiant', catalog.record(f,'CVE-2023-34362')['evidence'][0]['name'])
        self.assertEqual(catalog.record(f,ID)['ransomware'],'known')
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)
            catalog.export(f,path)
            rss = ET.parse(path/'rss.xml')
            ids = [i.text for i in rss.findall('channel/item/guid')]
            self.assertEqual(len(set(ids)),len(f['zero']['rows']))
            api = json.loads((path/'api/v1/cves.json').read_bytes())
            self.assertEqual(len(api['records']),len(ids)+1)

    def test_scoped_package_fixes(self):
        url='https://api.github.com/repos/example/test/security-advisories'
        raw = json.dumps([dict(state='published',published_at='2024-01-02',summary='Fix',
                 html_url='https://github.com/example/test/security/advisories/x',
                 vulnerabilities=[{'package':{'name':'lib'},'patched_versions':'2.1'}])])
        self.assertIn('lib · 2.1',publishers.parse('Example',url,raw.encode())[0]['fixed'])

