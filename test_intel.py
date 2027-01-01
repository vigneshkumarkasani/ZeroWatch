import gzip
from io import BytesIO
import json
import unittest
from unittest.mock import Mock, patch
from zipfile import ZipFile

import enrichment as en
import publishers as pub
import tracker


ID = 'CVE-2026-12345'
URL = 'https://example.org/advisories'


class AdvisoryTests(unittest.TestCase):
    def test_python_backup_keeps_seen_notices_and_excludes_withdrawn(self):
        data = BytesIO()
        with ZipFile(data, "w") as archive:
            for n, cve in enumerate((ID, 'CVE-2026-9876', 'CVE-2026-4444'), 1):
                key = f'PSF-2026-{n}'
                record = dict(id=key, published=f'2026-01-0{n}', aliases=[cve], details='Example')
                if n == 3:
                    record['withdrawn'] = '2026-01-05'
                archive.writestr(f'advisory-database-main/advisories/python/{key}.json', json.dumps(record))
        old = {'items':[dict(date='2026-01-01', ids=[ID], title='Original notice', link=URL)]}
        with patch.object(pub, 'SOURCES', {'Python': URL}), patch('builtins.print'):
            read = Mock(side_effect=[b'bad primary', data.getvalue()])
            feed = pub.refresh({'Python':old}, read)['Python']
            self.assertEqual(read.call_args.args[0], pub.PSF_ARCHIVE)
            self.assertEqual(feed['fallback'], 'PSF database')
            self.assertEqual(len(feed['items']), 2)
            self.assertEqual(feed['items'][0]['ids'], ['CVE-2026-9876'])
            self.assertEqual(feed['items'][1], old['items'][0])
            self.assertEqual(pub.python_backup(data.getvalue(), feed), feed['items'])
            failed = pub.refresh({'Python':old}, lambda _: b'bad data')['Python']
            self.assertTrue(failed['error'])
            self.assertEqual(failed['items'], old['items'])

    def test_recover_after_transient_feed_resets(self):
        read = Mock(side_effect=[pub.URLError(ConnectionResetError()), ConnectionResetError(), b'feed'])
        with patch.object(pub.time, 'sleep') as wait:
            self.assertEqual(pub.read_advisory(URL, read), b'feed')
            self.assertEqual(read.call_count, 3)
            self.assertEqual(wait.call_count, 2)

    def test_bound_retries_and_respect_http_errors(self):
        with patch.object(pub.time, 'sleep'):
            for code, attempts in ((403, 1), (404, 1), (429, 1), (503, 3)):
                with pub.HTTPError(URL, code, 'test', {}, None) as error:
                    read = Mock(side_effect=error)
                    with self.assertRaises(pub.HTTPError):
                        pub.read_advisory(URL, read)
                self.assertEqual(read.call_count, attempts)

    def test_actions_token_only_on_registered_github_urls(self):
        github = next(url for url in pub.SOURCES.values() if url.startswith('https://api.github.com/'))
        with patch.dict('os.environ', {'ZEROWATCH_GITHUB_TOKEN':'fake-token'}), \
                patch('urllib.request.urlopen') as read:
            for url in (github, 'https://api.github.com/other', URL):
                read.return_value.__enter__.return_value.url = url
                read.return_value.__enter__.return_value.read.return_value = b'[]'
                tracker.download(url)
                request = read.call_args.args[0]
                self.assertNotIn('Authorization', request.headers)
                self.assertEqual('Authorization' in request.unredirected_hdrs, url == github)

    def test_authenticated_runner_checks_project_feeds_each_run(self):
        url = 'https://api.github.com/repos/org/example/security-advisories'
        previous = {'Example':dict(url=url, checked=en.now(), items=[])}
        with patch.object(pub,'SOURCES',{'Example':url}), patch.object(pub,'parse', return_value=[]):
            with patch.dict('os.environ',{'ZEROWATCH_GITHUB_TOKEN':''}):
                pub.refresh(previous, lambda _:self.fail('Repeat anonymous fetch'))
            with patch.dict('os.environ',{'ZEROWATCH_GITHUB_TOKEN':'fake-token'}):
                calls = []
                pub.refresh(previous, lambda u:calls.append(u))
                self.assertEqual(calls,[url])

    def test_atom_dates_dedupe_and_links(self):
        sample = b"""<feed xmlns="http://www.w3.org/2005/Atom">
          <entry><title>Update</title><link href="/notice"/><updated>2026-01-03</updated>
          <summary>CVE-2026-12345</summary></entry>
          <entry><title>Prior</title><link href="/notice"/><updated>2026-01-01</updated></entry>
          <entry><title>Bad</title><link href="javascript:alert(1)"/><updated>2026-01-02</updated></entry></feed>"""
        self.assertEqual(pub.parse('Example', URL, sample), [
            dict(title='Update', link='https://example.org/notice', date='2026-01-03', ids=[ID])])

    def test_rss_and_release_table(self):
        rss = b"""<rss><channel><item><title>Product A</title>
          <pubDate>Sun, 28 Jun 2026 08:00:00 GMT</pubDate>
          <link>https://example.org/a</link></item></channel></rss>"""
        self.assertEqual(pub.parse('Example', URL, rss)[0]['date'], '2026-06-28')
        table = b'<tr><td><a href="/update">iOS</a></td><td>Example</td><td>21 Dec 2026</td></tr>'
        self.assertEqual(pub.parse('Apple', URL, table)[0]['date'], '2026-12-21')
        with self.assertRaises(ValueError):
            pub.parse('Example', URL, b'<!ENTITY test "text"><feed/>')

    def test_filter_unpublished_and_withdrawn(self):
        published = dict(state='published', published_at='2026-01-04T00:00:00Z',
                         html_url=URL, summary='Notice', cve_id=ID)
        raw = json.dumps([published, dict(published, state='draft', html_url=URL+'/2'),
                          dict(published, withdrawn_at='2026-01-05', html_url=URL+'/3')]).encode()
        self.assertEqual(len(pub.parse('Example', URL, raw)), 1)

    def test_deallocated_xen_entries(self):
        raw = json.dumps([{'xsas':[{'deallocated':True},dict(xsa='5',public_time='2026-11-09',
                          title='Example update', cve=[ID])]}]).encode()
        self.assertEqual(pub.parse('Xen',URL,raw)[0]['ids'], [ID])

    def test_independent_feed_failure(self):
        old = {'Example':{'items':[{'title':'Previous'}],'checked':'2026-01-01'}}
        with patch.object(pub,'SOURCES',{'Example':URL}), patch('builtins.print'):
            data = pub.refresh(old,lambda _: b'<html/>')
        self.assertTrue(data['Example']['error'])
        self.assertEqual(data['Example']['items'], old['Example']['items'])


class ScoreTests(unittest.TestCase):
    def test_epss_zero_missing_bad_and_rollback(self):
        def blob(score):
            header = '#model_version:x,score_date:2026-12-29T00:00:00Z\ncve,epss,percentile\n'
            return gzip.compress((header + ID + ',' + score + ',0.5\n').encode())
        result = en.parse_epss(blob('0.0'), {ID,'CVE-2026-19999'})
        self.assertEqual(result['rows'], {ID:[0,0.5]})
        for bad in ('-1','1.3','nan'):
            with self.assertRaises(ValueError):
                en.parse_epss(blob(bad), {ID})
        with patch('builtins.print'):
            prior = dict(result, date='2026-12-30')
            self.assertTrue(en.refresh_epss({ID}, prior, lambda _:blob('0.2'))['error'])

    def test_nvd_primary_score_and_metadata(self):
        record = {'id':ID,'published':'2026-12-21T08:00:00','lastModified':'2026-12-22',
                  'metrics':{'cvssMetricV31':[
                      {'type':'Secondary','cvssData':{'version':'3.1','baseScore':6}},
                      {'type':'Primary','source':'example','cvssData':{'version':'3.1','baseScore':7.5}}]},
                  'references':[{'url':URL,'tags':['Vendor Advisory']},
                                {'url':'https://example.org/other','tags':['Exploit','Vendor Advisory']}]}
        raw = json.dumps({'totalResults':1,'vulnerabilities':[{'cve':record}]}).encode()
        data = en.refresh_nvd({ID}, {}, lambda _:raw)
        row = data['rows'][ID]
        self.assertEqual(row['score'],7.5)
        self.assertEqual(row['advisories'],[URL])
        self.assertEqual(row['published'],'2026-12-21')
        self.assertEqual(data['pending'],0)
        self.assertEqual(en.refresh_nvd({ID}, data, lambda _:self.fail('Fresh row fetched'))['rows'], data['rows'])

    def test_nvd_failure_preserves_history(self):
        cached = {'rows':{ID:{'checked':'2001-01-01','score':8}}}
        with patch('builtins.print'):
            data = en.refresh_nvd({ID}, cached, lambda _:b'{}')
        self.assertTrue(data['error'])
        self.assertEqual(data['rows'],cached['rows'])


if __name__ == '__main__':
    unittest.main()
