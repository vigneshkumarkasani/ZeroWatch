"""Select the newest valid public snapshot. Never import code from a triggering run."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import time
import sys
from urllib.request import Request, urlopen

SITE = "https://vigneshkumarkasani.github.io/ZeroWatch/"
MIRROR = "https://raw.githubusercontent.com/vigneshkumarkasani/ZeroWatch/zerowatch-live/"


def read(base, name, limit):
    url = base+name+'?at='+str(int(time.time()))
    with urlopen(Request(url, headers={"User-Agent":"ZeroWatch-refresh/2"}),timeout=18) as response:
        data = response.read(limit+1)
        if len(data)>limit:
            raise ValueError("Oversized snapshot")
        return json.loads(data)


def stamp(data):
    if data.get("schema") != 2:
        raise ValueError("Unknown schema")
    checked = data.get("checked") or {k:data[k]["checked"] for k in ("zero","kev")}
    return min(datetime.fromisoformat(checked[k]).timestamp() for k in ("zero","kev"))


def candidates(get=read):
    choices = []
    for base in (SITE,MIRROR):
        try:
            ts = stamp(get(base,"status.json",12000))
            if ts <= time.time()+300:
                choices.append((ts,base))
        except (ValueError,KeyError,TypeError,OSError):
            continue
    return sorted(choices,reverse=True)


def newest(options, get=read):
    order = list(dict.fromkeys([base for _,base in options]+[SITE,MIRROR]))
    best = None
    advertised = max((ts for ts, _ in options), default=0)
    for base in order:
        try:
            snapshot = get(base,"feeds.json",12000000)
            if (snapshot["zero"]["rows"] and snapshot["kev"]["rows"] and snapshot["vendors"]
                    and stamp(snapshot) <= time.time()+300):
                if best is None or stamp(snapshot) > stamp(best):
                    best = snapshot
                if len(options) == 2 and stamp(best) >= advertised:
                    break
        except (ValueError,KeyError,TypeError,OSError):
            continue
    if best is not None:
        return best
    raise RuntimeError("No usable published snapshot")


def due(options, now):
    return not any(base==MIRROR for _,base in options) or now-options[0][0] >= 29*60


def deployment_start():
    if os.getenv("GITHUB_EVENT_NAME") != "workflow_run":
        return 0
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
    run = event["workflow_run"]
    if run.get("conclusion") != "success" or not run.get("run_started_at"):
        return 0
    return datetime.fromisoformat(run["run_started_at"].replace("Z", "+00:00")).timestamp()


def after_publish(started):
    """Pages can acknowledge the deploy while the previous manifest is still served."""
    options = candidates()
    for delay in (8, 20, 30):
        if not started or (options and options[0][0] >= started):
            break
        print("Waiting for the published check timestamps", delay, "seconds")
        time.sleep(delay)
        options = candidates()
    return options


def main():
    if sys.argv[1:] == ['--restore']:
        # A backup refresh may be newer than the Actions cache, which can also be evicted.
        path = Path('data/feeds.json')
        try:
            prior = json.loads(path.read_bytes()) if path.exists() else {}
            options = candidates()
            if options and (not prior.get('health') or options[0][0] > stamp(prior)):
                data = newest(options)
                if (not prior.get('health') or data.get('health')) and (not prior or stamp(data) > stamp(prior)):
                    path.write_text(json.dumps(data,ensure_ascii=False),encoding='utf-8')
                    print('Resumed observation history from the published snapshot.')
        except (KeyError, ValueError, OSError, RuntimeError, TypeError):
            print('No newer observation history available. Using the local cache.')
        return
    started = deployment_start()
    options = after_publish(started)
    now = time.time()
    latest = options[0][0] if options else 0
    refresh = due(options,now) or latest < started or os.getenv("FORCE")=="true"
    # Keep a single subscribable mirror URL fresh even when the primary is healthy.
    copy = bool(not refresh and options and options[0][1]==SITE and now-options[0][0]<900
                and all(t<options[0][0] for t,base in options if base==MIRROR))
    print("Latest core check",datetime.fromtimestamp(latest, timezone.utc) if latest else "unavailable")
    if refresh or copy:
        try:
            data = newest(options)
            if copy and stamp(data)<latest:
                print("Published data lags the manifest. Refreshing from the last valid snapshot.")
                refresh, copy = True, False
            Path("previous.json").write_text(json.dumps(data),encoding="utf-8")
        except RuntimeError:
            if copy:
                raise
            print("Using the pinned public seed data")
    print("Refresh sources", refresh, "Copy latest primary", copy)
    with open(os.environ["GITHUB_OUTPUT"],"a") as out:
        print("refresh="+str(refresh or copy).lower(),file=out)
        print("copy="+str(copy).lower(),file=out)


if __name__ == "__main__":
    main()

