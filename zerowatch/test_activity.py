import copy
from datetime import datetime
import json
import unittest
from unittest.mock import patch
import backup
import notify

A = 'CVE-2026-1234'
B = 'CVE-2026-2345'
C = 'CVE-2026-3456'
D = 'CVE-2026-4567'


def base():
    return {'product':'Gateway', 'vendor':'Test','title':'Gateway update',
            'ransomware':False, 'patched':''}


class ActivityTests(unittest.TestCase):
    def setUp(self):
        self.data={'generated':'2026-12-30T00:00:00+00:00',
                   'zero':{'checked':'ok','rows':{A:base()}},
                   'kev':{'rows':{A:base()}},'vendors':{}}
        self.seen = {A:''}
        self.state = {}
        self.sent = []
        self.writes = []
        self.run_once()
        self.assertEqual(self.sent,[])
        self.data["generated"]="2026-12-30T02:00:00+00:00"

    def run_once(self, day=30, hour=12):
        return notify.cycle(self.data,self.seen,self.state,self.sent.append,
                            lambda:self.writes.append(copy.deepcopy(self.state)),
                            datetime(2026,12,day,hour),['gateway','private keyword'],lambda _:None)

    def test_zero_patch_ransom_watch_do_not_duplicate(self):
        self.data['kev']['rows'][B]=dict(base(),ransomware=True)
        self.data['zero']['rows'][B]=dict(base(),patched='2026-12-30',fixed='v2',
                advisory='https://vendor.example/b',action='Upgrade')
        self.data['nvd']={'rows':{B:{'score':9.5}}}
        self.data['epss']={'rows':{B:[0.89,0.99]}}
        self.assertEqual(self.run_once(),1)
        for text in ['New zero-day','Known ransomware','9.5','89.00%','v2','vendor.example']:
            self.assertIn(text,self.sent[0])
        self.assertEqual(self.run_once(),0)
        self.assertEqual(self.state['totals'],{'new':1,'patch':0,'ransom':1,'kev':1})
        self.assertEqual(self.run_once(31,8),0)
        self.assertEqual(self.run_once(31,9),1)
        self.assertEqual(self.run_once(31,10),0)
        self.assertIn('Daily briefing',self.sent[-1])
        self.assertNotIn('private keyword',json.dumps(self.state))

    def test_later_ransomware_and_new_filtered_kev(self):
        self.data['kev']['rows'].update({A:dict(base(),ransomware=True),B:base(),
            C:dict(base(),title='Other',product='Other')})
        self.assertEqual(self.run_once(),2)
        self.assertIn('Ransomware use confirmed',self.sent[0])
        self.assertIn('Watchlist',self.sent[1])
        self.assertEqual(self.state['totals']['kev'],2)
        self.data['generated']='2026-12-30T03:00:00+00:00'
        self.data['zero']['rows'][A]['patched']='2026-12-30'
        self.assertEqual(self.run_once(),1)
        self.assertIn('Patch now recorded',self.sent[-1])

    def test_watch_bulletins_and_delivery_retry(self):
        self.data['vendors']['Example']={'items':[
            dict(title='Gateway & server',link='https://example.org/a',ids=[],date='2026-12-30')]}
        self.assertEqual(self.run_once(),1)
        self.assertIn('Gateway &amp; server',self.sent[0])
        self.assertEqual(self.run_once(),0)
        self.data['generated']='2026-12-30T03:00:00+00:00'
        self.data['zero']['rows'][D]=base()
        def fail(*args):
            raise RuntimeError('offline')
        with self.assertRaises(RuntimeError):
            notify.cycle(self.data,self.seen,self.state,fail,lambda:None,datetime(2026,12,30),[])
        self.assertNotIn(D,self.seen)
        self.assertEqual(self.run_once(),1)
        self.assertEqual(self.run_once(),0)

    def test_backup_timing_and_fallback(self):
        choices=[(1000,backup.MIRROR),(900,backup.SITE)]
        self.assertFalse(backup.due(choices,1100))
        self.assertTrue(backup.due(choices,2800))
        self.assertTrue(backup.due([],1000))
        def get(base, *args):
            if base==backup.MIRROR:
                raise OSError('offline')
            return dict(self.data,schema=2,checked={'zero':'2026-01-01','kev':'2026-01-01'},
                        vendors={'Test':{}})
        self.assertEqual(backup.newest(choices,get)['schema'],2)

    def test_delayed_pages_publication(self):
        old = [(900,backup.SITE),(900,backup.MIRROR)]
        fresh = [(1100,backup.SITE),(900,backup.MIRROR)]
        with patch.object(backup,'candidates',side_effect=[old, fresh]) as probe, \
             patch.object(backup.time,'sleep') as sleep:
            self.assertEqual(backup.after_publish(1000), fresh)
            self.assertEqual(probe.call_count, 2)
            sleep.assert_called_once()
        with patch.object(backup,'candidates',return_value=old), patch.object(backup.time,'sleep') as sleep:
            self.assertEqual(backup.after_publish(0), old)
            sleep.assert_not_called()
            self.assertEqual(backup.after_publish(1000), old)
            self.assertEqual(sleep.call_count, 3)

    def test_choose_by_data_timestamp_when_manifest_is_ahead(self):
        def snapshot(day):
            iso = f'2026-01-{day:02d}T00:00:00+00:00'
            return dict(self.data,schema=2,checked={'zero':iso,'kev':iso},vendors={'Test':{}})
        feeds = {backup.SITE:snapshot(1), backup.MIRROR:snapshot(2)}
        options = [(backup.stamp(snapshot(3)),backup.SITE),
                   (backup.stamp(snapshot(2)),backup.MIRROR)]
        self.assertIs(backup.newest(options,lambda base,*args: feeds[base]), feeds[backup.MIRROR])

