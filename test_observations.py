import gzip
import unittest
from datetime import datetime
from unittest.mock import patch
import observations as obs

ID='CVE-2026-1234'
STAMP='2027-01-01T00:05:00+00:00'
NOW=int(datetime.fromisoformat(STAMP).timestamp())


def example():
    return dict(schema=2, generated=STAMP,
                zero={'rows':{ID:{'patched':'2026-12-31','discovered':'2026-11-10'}}},
                kev={'rows':{ID:{'added':'2026-12-01','due':'2027-01-02'}}},
                nvd={}, epss={'date':'2026-12-31','rows':{ID:[.45,.8]}},
                vendors={'Example':{'checked':STAMP,'items':[]}})


class ObservationTests(unittest.TestCase):
    def test_only_completed_public_run_fields_and_keep_cache_on_failure(self):
        raw=b'{"workflow_runs":[{"event":"workflow_dispatch","status":"completed","id":42,"created_at":"2027-01-01T00:01:00Z","conclusion":"success","actor":"ignored"},{"event":"push","status":"in_progress"}]}'
        result=obs.deployments(lambda _:raw,{},NOW)
        self.assertEqual(result,dict(checked=NOW,rows=[dict(id=42,source="workflow_dispatch",at=NOW-240,result="success")]))
        with patch('builtins.print'):
            self.assertEqual(obs.deployments(lambda _:b'{}',result,NOW+60),result)

    def test_patch_and_advisory_are_observed_once(self):
        before=example()
        before['zero']['rows'][ID]['patched']=''
        now=example()
        now['vendors']['Example']['items']=[dict(title='Patch',link='https://example.org/update')]
        pulse=obs.pulse(now,before,{},NOW+1800)
        self.assertEqual([e['kind'] for e in pulse['events']],['patch','advisory'])
        self.assertEqual(obs.pulse(now,now,pulse,NOW+3600)['events'],pulse['events'])
        self.assertFalse(obs.pulse(now,now,pulse,NOW+86400+1800)['events'])
        self.assertFalse(obs.pulse(now,{}, {},NOW)['events'])
        before['zero']['rows'].clear()
        self.assertEqual(obs.pulse(now,before,{},NOW)['events'][0]['kind'],'zero')

    def test_retention_and_skips(self):
        data=example()
        data['vendors']['Example']['error']=True
        old=obs.health(data,{},dict(Example=200,kev=500),NOW)
        new=obs.health(data,old,dict(kev=400),NOW+1800)
        col=new['names'].index('Example')
        self.assertEqual([r['ms'][col] for r in new['runs']],[-200,None])
        self.assertEqual(len(obs.health(data,new,{},NOW+30*86400)['runs']),2)

    def test_months_cross_years(self):
        reports=obs.monthly(example())
        self.assertEqual(len(reports),13)
        self.assertEqual(reports['2026-12']['patches'],[ID])
        self.assertEqual(reports['2026-11']['discoveries'],[ID])
        self.assertEqual(reports['2027-01']['deadlines'],[ID])
        self.assertEqual(reports['2026-12']['kev'],[ID])

    def test_missing_daily_scores_are_not_zero_and_series_keeps_index(self):
        data=example()
        blob=gzip.compress(f'#score_date:2026-12-30\ncve,epss,percentile\n{ID},0,0.8\n'.encode())
        prior={'ids':['CVE-2020-9999'], 'days':{'2025-12-01':[.4]}}
        series=obs.score_history(data,prior,lambda _:blob,1)
        self.assertEqual(series['days'],{'2026-12-30':[None,0.0],'2026-12-31':[None,.45]})
        with patch('builtins.print'):
            self.assertEqual(series,obs.score_history(data,series,lambda _:blob,2))

    def test_full_history_stays_inside_backup_limit(self):
        from tracker import load_cache,encode
        data={k:v for k,v in load_cache().items() if k not in ('scores','health','pulse','monthly')}
        # Production backfill is capped at 90 days. Size-check realistic retained data.
        if not data.get('epss',{}).get('rows'):
            self.skipTest('No portable seed')
        scores=obs.score_history(data,{},None,0)
        health=obs.health(data,{},dict.fromkeys(data['vendors'],9999),NOW)
        estimated=len(encode(data).encode())+90*len(encode(scores['days']))+2000*len(encode(health['runs']))
        self.assertLess(estimated,11_000_000)
