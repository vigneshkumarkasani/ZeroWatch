"""Public NVD publication / CVSS data and FIRST EPSS snapshot, keyed by CVE."""
import csv
from datetime import datetime, timezone, timedelta
import gzip
import io
import json
import re
import time
from urllib.parse import urlsplit

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveIds="
EPSS = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def link(value):
    try:
        parsed = urlsplit(value)
        if parsed.scheme == "https" and re.fullmatch(r"[a-zA-Z0-9.-]+", parsed.netloc):
            return value
    except ValueError:
        pass
    return ""


def nvd_batch(body, keys):
    doc = json.loads(body)
    if doc["totalResults"] != len(doc["vulnerabilities"]):
        raise ValueError("Partial NVD response")
    out = {}
    for item in doc["vulnerabilities"]:
        record = item["cve"]
        key = record["id"]
        if key not in keys or key in out:
            raise ValueError("Unexpected NVD identifier")
        if record.get("vulnStatus") == "Rejected":
            continue
        row = {"published": datetime.fromisoformat(record["published"][:10]).date().isoformat(),
               "modified": record["lastModified"][:10], "checked": now()}
        metrics = record.get("metrics", {})
        for version in ("V40", "V31", "V30", "V2"):
            scores = metrics.get("cvssMetric"+version, [])
            if scores:
                rating = next((s for s in scores if s.get("type") == "Primary"), scores[0])
                data = rating["cvssData"]
                value = float(data["baseScore"])
                if not 0 <= value <= 10:
                    raise ValueError("Invalid CVSS score")
                row.update(score=value, version=data["version"], authority=rating.get("source",""))
                break
        vendors = [ref["url"] for ref in record.get("references", [])
                   if "Vendor Advisory" in ref.get("tags", []) and "Exploit" not in ref["tags"]
                   and link(ref["url"]) and urlsplit(ref["url"]).hostname not in {"github.com","gitlab.com"}]
        row["advisories"] = list(dict.fromkeys(vendors))[:3]
        out[key] = row
    return out


def refresh_nvd(keys, old, read, limit=3, delay=6.3, checkpoint=None):
    """Use the public rate allowance. Revisit a few of the oldest records each run."""
    rows = {k:v for k,v in old.get("rows", {}).items() if k in keys}
    seen = {k:v for k,v in old.get("unlisted", {}).items() if k in keys}
    cutoff = (datetime.now(timezone.utc)-timedelta(days=7)).isoformat()
    retry = (datetime.now(timezone.utc)-timedelta(days=1)).isoformat()
    pending = sorted((k for k in keys if k not in rows and seen.get(k,"") < retry), reverse=True)
    pending += sorted((k for k in rows if rows[k]["checked"] < cutoff), key=lambda k:rows[k]["checked"])
    result = {"rows": rows, "unlisted": seen, "checked": old.get("checked","")}
    for start in range(0, min(len(pending), limit*90), 90):
        batch = pending[start:start+90]
        if start:
            time.sleep(delay)
        try:
            returned = nvd_batch(read(NVD + ",".join(batch)), set(batch))
        except Exception as error:
            print("NVD update paused:", str(error)[:160], flush=True)
            result["error"] = True
            break
        for key in batch:
            if key in returned:
                rows[key] = returned[key]
                seen.pop(key, None)
            else:
                seen[key] = now()
                rows.pop(key, None)
        result["checked"] = now()
        if checkpoint:
            checkpoint(result)
        print(f"NVD: {len(rows)} of {len(keys)} matched", flush=True)
    result["pending"] = len(keys - rows.keys() - seen.keys())
    return result


def parse_epss(raw, keys):
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as file:
        body = file.read(50_000_001)
    if len(body) > 50_000_000:
        raise ValueError("Unexpected EPSS size")
    lines = io.StringIO(body.decode("utf-8-sig"))
    header = lines.readline()
    date = re.search(r"score_date:(\d{4}-\d\d-\d\d)", header)
    if not date or lines.readline().strip() != "cve,epss,percentile":
        raise ValueError("Unknown EPSS format")
    released = datetime.fromisoformat(date[1]).date().isoformat()
    scores = {}
    for row in csv.reader(lines):
        if not row or row[0] not in keys:
            continue
        key, score, percentile = row
        score, percentile = float(score), float(percentile)
        if not (0 <= score <= 1 and 0 <= percentile <= 1) or key in scores:
            raise ValueError("Invalid EPSS entry")
        scores[key] = [score, percentile]
    if keys and not scores:
        raise ValueError("No EPSS coverage")
    return {"date": released, "checked": now(), "rows": scores}


def refresh_epss(keys, old, read):
    try:
        updated = parse_epss(read(EPSS), keys)
        if updated["date"] < old.get("date", ""):
            raise ValueError("Older EPSS file")
        if len(updated["rows"]) < .9 * len(keys.intersection(old.get("rows", {}))):
            raise ValueError("EPSS coverage fell unexpectedly")
        return updated
    except Exception as error:
        print("EPSS update failed:", str(error)[:160], flush=True)
        return {**old, "error": True}
