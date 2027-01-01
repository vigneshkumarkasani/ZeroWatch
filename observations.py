"""Rolling public observations. No browser state, secrets or private alert rules."""
from datetime import date, datetime, timedelta, timezone
import json
import os
import time

from enrichment import parse_epss

ARCHIVE = 'https://raw.githubusercontent.com/empiricalsec/epss_scores/main/{}/epss_scores-{}.csv.gz'
CORE = {'zero':'Project Zero', 'kev':'CISA KEV', 'epss':'FIRST EPSS', 'nvd':'NIST NVD'}
RUNS = ('https://api.github.com/repos/vigneshkumarkasani/ZeroWatch/actions/'
        'workflows/refresh.yml/runs?branch=main&per_page=100')


def deployments(read, previous, now):
    """Include failed attempts that cannot publish their own status to Pages."""
    try:
        runs = json.loads(read(RUNS))['workflow_runs']
        rows = []
        for r in runs:
            if r['status']!='completed' or r['event'] not in ('push','schedule','workflow_dispatch'):
                continue
            stamp=int(datetime.fromisoformat(r['created_at'].replace('Z','+00:00')).timestamp())
            rows.append(dict(id=int(r['id']), at=stamp, source=r['event'],
                             result='success' if r['conclusion']=='success' else 'incomplete'))
        if rows:
            return dict(checked=now, rows=rows)
    except (ValueError, KeyError, TypeError, OSError, AttributeError):
        print('Workflow history unavailable, keeping prior run results.', flush=True)
    return previous


def timed(samples, name, task, *args):
    started = time.monotonic()
    try:
        return task(*args)
    finally:
        samples[name] = max(1, round((time.monotonic()-started)*1000))


def health(feeds, previous, samples, now):
    """Store signed milliseconds by stable column. Negative = failed, null = skipped."""
    sources = {**{key:feeds[key] for key in CORE}, **feeds['vendors']}
    names = list(previous.get('names', []))
    names.extend(sorted(sources.keys()-set(names)))
    runs = [r for r in previous.get('runs', []) if now-30*86400 < r['at'] < now]
    readings = []
    for name in names:
        if name not in samples or name not in sources:
            readings.append(None)
        else:
            readings.append((-1 if sources[name].get('error') else 1)*samples[name])
    trigger = os.getenv('GITHUB_EVENT_NAME', 'local')
    if os.getenv('GITHUB_WORKFLOW') == 'ZeroWatch backup':
        trigger = 'backup'
    runs.append(dict(at=now, source=trigger, ms=readings))
    return dict(names=names, runs=runs)


def score_history(feeds, previous, read, limit):
    """Append one score per recorded day. Never interpolate missing observations."""
    epss = feeds['epss']
    if not epss.get('date'):
        return previous
    end = date.fromisoformat(epss['date'])
    keys = feeds['zero']['rows'].keys() | feeds['kev']['rows'].keys()
    ids = list(previous.get('ids', []))
    ids.extend(sorted(keys-set(ids)))
    dates = [(end-timedelta(days=i)).isoformat() for i in range(90)]
    days = {d:values for d,values in previous.get('days', {}).items() if d in dates}
    def add(day, data):
        if data['date'] != day:
            raise ValueError('Unexpected EPSS archive date')
        days[day] = [data['rows'][key][0] if key in data['rows'] else None for key in ids]
    add(dates[0], epss)
    # Fill a few days per build, including the long-window endpoints early.
    missing = list(dict.fromkeys(dates[1:7]+[dates[29],dates[-1]]+dates))
    started = time.monotonic()
    for day in [d for d in missing if d not in days][:limit]:
        if time.monotonic()-started > 35:
            break
        try:
            add(day, parse_epss(read(ARCHIVE.format(day[:4],day)), keys))
        except (ValueError, OSError, EOFError) as exc:
            print('EPSS archive unavailable for',day,type(exc).__name__,flush=True)
    return dict(ids=ids, days=days)


def pulse(feeds, prior, previous, now):
    """Observe additions between snapshots, not the midnight of a date-only field."""
    start = previous.get('since', now)
    events = [e for e in previous.get('events', []) if now-86400 < e['at'] <= now]
    def record(kind, **fields):
        events.append(dict(at=now, kind=kind, **fields))
    if prior.get('generated') and prior.get('schema') == 2:
        stamp = int(datetime.fromisoformat(prior['generated']).timestamp())
        if 0 <= now-stamp <= 86400:
            start = min(start, stamp)
            old = prior['zero']['rows']
            for key, row in feeds['zero']['rows'].items():
                if key not in old:
                    record('zero', id=key)
                if row.get('patched') and not old.get(key,{}).get('patched'):
                    record('patch', id=key)
            for name, vendor in feeds['vendors'].items():
                prior_feed = prior.get('vendors',{}).get(name,{})
                if not prior_feed.get('checked') or vendor.get('error'):
                    continue
                known = {a['link'] for a in prior_feed['items']}
                for a in vendor['items']:
                    if a['link'] not in known:
                        record('advisory', vendor=name, title=a['title'], link=a['link'])
                        known.add(a['link'])
        else:
            start = now
    unique = {(e['kind'],e.get('id'),e.get('vendor'),e.get('link')):e for e in events}
    return dict(since=start, events=list(unique.values()))


def monthly(feeds):
    """Rebuild the current and twelve previous UTC calendar reports on every sync."""
    month = date.fromisoformat(feeds['generated'][:10]).replace(day=1)
    reports = {}
    for _ in range(13):
        reports[month.isoformat()[:7]] = dict(patches=[], discoveries=[], kev=[], deadlines=[])
        month = (month-timedelta(days=1)).replace(day=1)
    for source, field, category in [('zero','patched','patches'),('zero','discovered','discoveries'),
                                    ('kev','added','kev'),('kev','due','deadlines')]:
        for key, row in feeds[source]['rows'].items():
            period = (row.get(field) or '')[:7]
            if period in reports:
                reports[period][category].append(key)
    return reports


def observe(feeds, prior, samples, read, backfill=0):
    now = int(datetime.now(timezone.utc).timestamp())
    feeds['health'] = health(feeds, prior.get('health',{}), samples, now)
    if os.getenv('GITHUB_WORKFLOW')=='Refresh ZeroWatch' and feeds.get('schema')==2:
        feeds['deployments'] = deployments(read, prior.get('deployments',{}), now)
    feeds['pulse'] = pulse(feeds, prior, prior.get('pulse',{}), now)
    feeds['scores'] = score_history(feeds, prior.get('scores',{}), read, backfill)
    if feeds.get('generated'):
        feeds['monthly'] = monthly(feeds)
