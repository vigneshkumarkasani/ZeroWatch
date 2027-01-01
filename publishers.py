"""Normalize official advisory indexes. Fetch only registered URLs, never article bodies."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone, timedelta
from email.utils import parsedate_to_datetime
from html import unescape
from http.client import IncompleteRead
from io import BytesIO
import json
import os
from pathlib import Path
import re
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin
import xml.etree.ElementTree as ET
from zipfile import ZipFile

from enrichment import CVE, link, now


SOURCES = json.loads(Path(__file__).with_name("publishers.json").read_text(encoding="utf-8"))
INDEXES = {"Apple","Android","Google Pixel","Microsoft Office","Mozilla","Zyxel","Atlassian","OpenSSL"}
SECURITY_ONLY = {"Django", "Ruby", "Google Chrome"}
KEEP = 25
PSF = "https://github.com/psf/advisory-database"
PSF_ARCHIVE = "https://codeload.github.com/psf/advisory-database/zip/refs/heads/main"


def plain(s):
    return " ".join(unescape(re.sub(r"<[^>]*>", " ", s)).split())


def iso(s):
    s = s.strip()
    for fmt in ("%Y-%m-%d","%d %b %Y","%d %B %Y","%B %d, %Y","%B-%d-%Y"):
        try:
            return datetime.strptime(s[:10] if fmt=="%Y-%m-%d" else s,fmt).date().isoformat()
        except ValueError:
            pass
    try:
        return parsedate_to_datetime(s).date().isoformat()
    except (ValueError, TypeError, OverflowError):
        return ""


def xml_rows(name, raw):
    if re.search(rb"<!ENTITY",raw,re.I):
        raise ValueError("Unexpected XML entity")
    root = ET.fromstring(raw)
    for item in root.findall(".//{*}item") or root.findall(".//{*}entry"):
        def field(key):
            return (item.findtext("{*}"+key) or "").strip()
        title = plain(field("title"))
        text = " ".join(field(key) for key in ("description","summary","content","encoded"))
        stamp = field("published") or field("pubDate") or field("date") or field("updated")
        if name in SECURITY_ONLY and not re.search(r"CVE-\d{4}-|security (?:issue|fix|release|update|advisory)",title+" "+text,re.I):
            continue
        if name == "FreeBSD" and "FreeBSD-SA-" not in title:
            continue
        url = next(((el.get("href") or el.text or "").strip() for el in item.findall("{*}link")
                    if el.get("rel","alternate")=="alternate"),"")
        if name == "GitHub":
            ghsa = re.search(r"GHSA-[a-z0-9-]+",field("id"))
            if not ghsa or not CVE.search(title+" "+text):
                continue
            url = "https://github.com/advisories/"+ghsa[0]
        if name == "Google Chrome" and url.startswith("http://chromereleases.googleblog.com/"):
            url = url.replace("http:", "https:", 1)
        yield stamp,title,url,text


def json_rows(name, raw):
    data = json.loads(raw)
    if name == "Xen":
        for r in data[0]["xsas"]:
            if r.get("deallocated") or not r.get("title"):
                continue
            yield r.get("public_time") or "",r["title"],f"https://xenbits.xen.org/xsa/advisory-{int(r['xsa'])}.html",str(r.get("cve"))
    elif name == "curl":
        for r in data:
            key = next((k for k in r.get("aliases",[]) if CVE.fullmatch(k)), None)
            if key:
                yield r["published"],r["summary"],f"https://curl.se/docs/{key}.html",key
    elif name == "Red Hat":
        for r in data:
            yield r["public_date"],r["bugzilla_description"],"https://access.redhat.com/security/cve/"+r["CVE"],r["CVE"]
    else:
        for r in data:
            if r.get("state")=="published" and r.get("published_at") and not r.get("withdrawn_at"):
                yield r["published_at"],r["summary"],r["html_url"],r.get("cve_id") or ""


def index_rows(name, raw):
    text = re.sub(r"\s+", " ", raw.decode("utf-8"))
    if name in {"Apple","Android","Google Pixel","Zyxel"}:
        for row in re.findall(r"<tr\b[^>]*>(.*?)</tr>",text,re.I):
            cells = re.findall(r"<td\b[^>]*>(.*?)</td>",row,re.I)
            anchor = re.search(r'<a [^>]*href="([^"]+)"[^>]*>(.*?)</a>',row)
            if len(cells)<3 or not anchor:
                continue
            title = plain(anchor[2])
            if name in {"Android","Google Pixel"}:
                title += " security bulletin"
            yield plain(cells[2]),title,anchor[1],plain(row)
    elif name == "Atlassian":
        for url, stamp in re.findall(r'href="(https://confluence.atlassian.com/security/security-bulletin-([a-z]+-\d+-\d{4})-\d+.html)"',text):
            yield stamp,"Atlassian security bulletin Â· "+stamp.replace("-"," ").title(),url,""
    elif name == "Mozilla":
        for block in text.split("<h2>")[1:]:
            stamp = block.split("</h2>")[0]
            for url, title in re.findall(r'<a href="([^"]*?/advisories/mfsa[^"]+)">(.*?)</a>',block):
                yield stamp,plain(title),url,""
    elif name == "OpenSSL":
        for block in text.split('<h3 id="CVE-')[1:]:
            key = "CVE-"+block.split('"')[0]
            matched = re.search(r"Published at (.*?) Title (.*?) (?:Found by|Fix developed by|Affected|References)",plain(block))
            if matched:
                yield matched[1],matched[2],"#"+key,key
    elif name == "Microsoft Office":
        for block in text.split('<h2 id="')[1:]:
            stamp = block.split('"')[0]
            if CVE.search(block):
                yield stamp, "Microsoft 365 apps security updates Â· "+stamp.replace("-"," ").title(),"#"+stamp,block
    elif name.startswith("Apache Tomcat"):
        for block in text.split('<h3 id="Fixed_in_Apache_Tomcat_')[1:]:
            version = block.split('"')[0]
            match = re.search(r">(\d{4}-\d\d-\d\d)</span>",block)
            if match and CVE.search(block):
                yield match[1],"Security fixes in Apache Tomcat "+version,"#Fixed_in_Apache_Tomcat_"+version,block


def parse(name, url, raw):
    if name in INDEXES or name.startswith("Apache Tomcat"):
        rows = index_rows(name, raw)
    elif raw.lstrip().startswith((b"[",b"{")):
        rows = json_rows(name, raw)
    else:
        rows = xml_rows(name, raw)
    fixes = {}
    if url.startswith("https://api.github.com/repos/"):
        for advisory in json.loads(raw):
            versions = []
            for item in advisory.get("vulnerabilities") or []:
                version = item.get("patched_versions")
                package = (item.get("package") or {}).get("name")
                if version and package:
                    versions.append(f"{package} · {version}"[:180])
            if versions:
                fixes[advisory.get("html_url")] = " / ".join(dict.fromkeys(versions))[:650]
    distinct = {}
    for stamp,title,href,body in rows:
        published = iso(stamp)
        target = link(urljoin(url,unescape(href))) if href else ""
        if not published or not target or not title or title.upper().startswith(("REJECTED","WITHDRAWN")):
            continue
        ids = sorted(set(CVE.findall((title+" "+body+" "+target).upper())))
        row = {"date":published,"title":title[:250],"link":target,"ids":ids}
        if target in fixes:
            row["fixed"] = fixes[target]
        if (name == "Google Chrome" and target.startswith("https://chromereleases.googleblog.com/")
                and title.casefold() == "stable channel update for desktop"):
            summary = plain(body)
            explicit = re.findall(r"Google is aware that an exploit for (CVE-\d{4}-\d{4,}) exists in the wild\b",
                                  summary, re.I)
            if explicit:
                row["inWild"] = sorted({key.upper() for key in explicit} & set(ids))
            versions = re.search(r"Stable channel has been updated to (.{1,190}?)(?: which will|[.]\s|$)",summary,re.I)
            if versions:
                row["fixed"] = versions[1].strip()
        if target not in distinct or published > distinct[target]["date"]:
            distinct[target] = row
    if not distinct:
        raise ValueError("No dated security notices")
    return sorted(distinct.values(),key=lambda r:r["date"],reverse=True)[:KEEP]


def python_backup(raw, previous):
    """Supplement cached announcements with PSF records without replaying old alerts."""
    notices = list(previous.get("items", []))
    seen = {cve for item in notices for cve in item["ids"]}
    since = max((item["date"] for item in notices), default="")
    valid = 0
    with ZipFile(BytesIO(raw)) as archive:
        files = archive.infolist()
        if len(files) > 5000 or sum(f.file_size for f in files) > 30_000_000:
            raise ValueError("Oversized PSF database")
        for entry in files:
            match = re.fullmatch(r"advisory-database-main/advisories/python/(PSF-\d{4}-\d+)\.json", entry.filename)
            if not match or entry.file_size > 128_000:
                continue
            record = json.loads(archive.read(entry))
            if record.get("id") != match[1] or record.get("withdrawn"):
                continue
            ids = sorted({c for c in record.get("aliases", []) if CVE.fullmatch(c)})
            date = iso(record.get("published", ""))
            if not ids or not date:
                continue
            valid += 1
            if date < since or seen.intersection(ids):
                continue
            title = plain(record.get("summary") or record.get("details") or match[1])
            notices.append({"date": date, "ids": ids, "title": (ids[0]+" · "+title)[:250],
                            "link": f"{PSF}/blob/main/advisories/python/{match[1]}.json"})
            seen.update(ids)
    if not valid:
        raise ValueError("No usable PSF records")
    return sorted(notices, key=lambda r: r["date"], reverse=True)[:KEEP]


def read_advisory(url, read):
    """Allow a transient reset to clear without retrying permanent HTTP errors."""
    for delay in (1.5, 5):
        try:
            return read(url)
        except (URLError, TimeoutError, ConnectionError, IncompleteRead) as exc:
            if isinstance(exc, HTTPError):
                if exc.code not in (502, 503, 504):
                    raise
                exc.close()
            time.sleep(delay)
    return read(url)


def refresh(old, read, samples=None):
    cutoff = (datetime.now(timezone.utc)-timedelta(hours=1)).isoformat()
    def fetch(name):
        url = SOURCES[name]
        previous = old.get(name,{})
        if ("api.github.com/" in url and not os.getenv("ZEROWATCH_GITHUB_TOKEN")
                and previous.get("checked","") > cutoff and previous.get("url")==url):
            return previous
        start = time.monotonic()
        try:
            raw = read_advisory(url, read)
            items = parse(name,url,raw)
            return {"url":url,"checked":now(),"items":items}
        except Exception as err:
            print(f"{name} advisory feed unavailable: {str(err)[:100]}",flush=True)
            if name == "Python":
                try:
                    items = python_backup(read(PSF_ARCHIVE), previous)
                    print("Using the PSF database for Python advisories", flush=True)
                    return {"url":PSF, "checked":now(), "items":items, "fallback":"PSF database"}
                except Exception as fallback_error:
                    print(f"PSF database unavailable: {str(fallback_error)[:100]}", flush=True)
            return {"url":url,"items":[],**previous,"error":True}
        finally:
            if samples is not None:
                samples[name] = max(1, round((time.monotonic()-start)*1000))

    # Keep GitHub traffic separate and sequential, pausing after repeated failures.
    def github_group():
        saved = {}
        stopped = False
        for name in github:
            if stopped:
                saved[name] = {"url":SOURCES[name],"items":[],**old.get(name,{}),"error":True}
            else:
                saved[name] = fetch(name)
                if saved[name].get("error") and previous_failures(saved)>=3:
                    stopped = True
        return saved

    def previous_failures(saved):
        return sum(bool(item.get("error")) for item in list(saved.values())[-3:])

    github = [key for key,value in SOURCES.items() if "api.github.com/" in value]
    other = [key for key in SOURCES if key not in github]
    with ThreadPoolExecutor(max_workers=7) as pool:
        projects = pool.submit(github_group)
        feeds = dict(zip(other,pool.map(fetch,other)))
        feeds.update(projects.result())
    return dict(sorted(feeds.items()))
