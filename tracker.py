"""ZeroWatch. Build a portable tracker or serve it on loopback with local refresh."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import csv
from datetime import date, datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import re
import tempfile
import threading
import urllib.request
from urllib.parse import urlsplit
import webbrowser
import enrichment
import publishers
import catalog
import observations


ROOT = Path(__file__).resolve().parent
CACHE = ROOT / "data" / "feeds.json"
OUTPUT = ROOT / "ZeroWatch.html"
SHEET = "https://docs.google.com/spreadsheets/d/1lkNJ0uQwbeC1ZTRrxdtuPLCIl7mlUreoKfSIgajnSyY"
TAB = "1190662839"
FEEDS = {
    "zero": [f"{SHEET}/export?format=csv&gid={TAB}"],
    "kev": [
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
    ],
}
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
SYNC_LOCK = threading.Lock()


def clean(value):
    return " ".join(value.split())


def day(value):
    return date.fromisoformat(value.strip()).isoformat()


def advisory_url(value):
    """Only take the first HTTPS advisory. Ignore analysis and other references."""
    if not value.strip():
        return ""
    link = value.split()[0].rstrip(";,")
    parts = urlsplit(link)
    # Some advisory cells link to third-party analyses rather than updates.
    if parts.hostname in {"googleprojectzero.github.io", "github.com"}:
        return ""
    if parts.scheme == "https" and re.fullmatch(r"[a-zA-Z0-9.-]+", parts.netloc):
        return link
    return ""


def parse_zero(raw):
    rows = csv.DictReader(io.StringIO(raw.decode("utf-8-sig"), newline=""))
    required = {"CVE", "Vendor", "Product", "Type", "Date Patched", "Advisory"}
    if not required.issubset(rows.fieldnames or []):
        raise ValueError("Unrecognized Project Zero columns")
    entries = {}
    for index, row in enumerate(rows, 2):
        key = row["CVE"].strip().upper()
        if key in ("", "-"):
            continue
        if not CVE.fullmatch(key) or key in entries:
            raise ValueError(f"Invalid or repeated CVE on row {index}")
        patch = row["Date Patched"].strip()
        discovery = (row.get("Date Discovered") or "").strip()
        vendor = clean(row["Vendor"])
        entries[key] = {
            "vendor": {"TrendMicro": "Trend Micro", "VMWare": "VMware"}.get(vendor, vendor),
            "product": clean(row["Product"]),
            "type": clean(row["Type"]),
            "patched": day(patch) if patch else "",
            "advisory": advisory_url(row["Advisory"]),
            "row": index,
        }
        if re.fullmatch(r"\d{4}-\d\d-\d\d",discovery):
            entries[key]["discovered"] = day(discovery)
    if not entries:
        raise ValueError("Empty Project Zero export")
    return {"rows": entries}


def parse_kev(raw):
    catalog = json.loads(raw)
    entries = {}
    for row in catalog["vulnerabilities"]:
        key = row["cveID"].strip().upper()
        if not CVE.fullmatch(key) or key in entries:
            raise ValueError("Invalid or repeated CVE in KEV")
        entries[key] = {
            "vendor": clean(row["vendorProject"]),
            "product": clean(row["product"]),
            "title": clean(row["vulnerabilityName"]),
            "added": day(row["dateAdded"]),
            "due": day(row["dueDate"]),
            "action": clean(row["requiredAction"]),
            "ransomware": row.get("knownRansomwareCampaignUse") == "Known",
            "cwe": [c for c in row.get("cwes", []) if re.fullmatch(r"CWE-[0-9]+", c)],
        }
    if not entries or len(entries) != catalog["count"]:
        raise ValueError("Incomplete KEV catalog")
    return {"rows": entries, "release": day(catalog["dateReleased"][:10])}


def download(url):
    request = urllib.request.Request(url, headers={"User-Agent": "ZeroWatch/1.0 (local advisory viewer)"})
    # Use the job's read-only quota exclusively for registered public GitHub feeds.
    # Never carry the authorization header across a redirect.
    token = os.environ.get("ZEROWATCH_GITHUB_TOKEN")
    if token and url in publishers.SOURCES.values() and url.startswith("https://api.github.com/repos/"):
        request.add_unredirected_header("Authorization", "Bearer " + token)
    with urllib.request.urlopen(request, timeout=22) as response:
        if urlsplit(response.url).scheme != "https":
            raise ValueError("Insecure redirect")
        raw = response.read(15_000_001)
        if len(raw) > 15_000_000:
            raise ValueError("Unexpected feed size")
        return raw


def fetch(name, previous=None, read=download):
    parse = parse_zero if name == "zero" else parse_kev
    errors = []
    for url in FEEDS[name]:
        try:
            feed = parse(read(url))
            if previous:
                if len(feed["rows"]) < previous.get("projectCount",len(previous["rows"])) * 0.9:
                    raise ValueError("Record count dropped by more than 10%")
                if feed.get("release", "") < previous.get("release", ""):
                    raise ValueError("Older catalog release")
            feed.update(checked=datetime.now(timezone.utc).isoformat(timespec="seconds"), url=url)
            return feed
        except (OSError, ValueError, TypeError, KeyError, AttributeError, csv.Error) as exc:
            errors.append(str(exc))
    raise ValueError(" / ".join(errors))


def atomic_write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        temp.write(content.encode("utf-8"))
    try:
        os.replace(temp.name, path)
    finally:
        Path(temp.name).unlink(missing_ok=True)


def encode(data):
    return json.dumps(data, ensure_ascii=False, separators=(",", ":")).replace("<", "\\u003c")


def build(feeds):
    def source(filename):
        return (ROOT / "web" / filename).read_text(encoding="utf-8")

    if feeds.get('generated') and 'monthly' not in feeds:
        feeds = {**feeds, 'monthly': observations.monthly(feeds)}
    html = source("index.html").replace("/*STYLE*/", "\n".join(source(n+".css") for n in ("style","intel","insights","workspace")))
    js = source("app.js").replace("/*INTEL*/", "\n".join(source(n+".js") for n in ("intel","insights","workspace","reports")))
    html = html.replace("/*SCRIPT*/", js).replace("/*FEEDS*/", encode(feeds))
    atomic_write(OUTPUT, html)


def load_cache():
    return json.loads(CACHE.read_text(encoding="utf-8")) if CACHE.exists() else {}


def sync(full=False):
    feeds = load_cache()
    prior = feeds.copy()
    samples = {}
    with ThreadPoolExecutor(max_workers=2) as pool:
        tasks = {name: pool.submit(observations.timed, samples, name, fetch, name, feeds.get(name)) for name in FEEDS}
        for name, task in tasks.items():
            try:
                feeds[name] = task.result()
                print(f"{name}: {len(feeds[name]['rows']):,} CVEs", flush=True)
            except Exception as exc:
                print(f"{name} update failed: {exc}", flush=True)
                feeds.setdefault(name, {"rows": {}})["error"] = True
    if not any(feeds[key]["rows"] for key in FEEDS):
        raise RuntimeError("No feeds available. Connect to the internet and run --sync again.")
    # Fetch the advisory window before scoring so new vendor evidence is included.
    feeds["vendors"] = publishers.refresh(feeds.get("vendors", {}), download, samples)
    catalog.merge(feeds, prior)
    ids = feeds["zero"]["rows"].keys() | feeds["kev"]["rows"].keys()
    with ThreadPoolExecutor(max_workers=3) as pool:
        tasks = {
            "nvd": pool.submit(observations.timed, samples, "nvd", enrichment.refresh_nvd, ids, feeds.get("nvd", {}), download, 50 if full else 3),
            "epss": pool.submit(observations.timed, samples, "epss", enrichment.refresh_epss, ids, feeds.get("epss", {}), download),
        }
        for key, job in tasks.items():
            feeds[key] = job.result()
    if feeds['nvd'].get('checked') == prior.get('nvd',{}).get('checked') and not feeds['nvd'].get('error'):
        samples.pop('nvd', None)
    observations.observe(feeds, prior, samples, download, 8 if os.getenv('GITHUB_WORKFLOW')=='Refresh ZeroWatch' else 0)
    available = sum(not v.get("error") for v in feeds["vendors"].values())
    print(f"Publisher sources: {available}/{len(feeds['vendors'])} current", flush=True)
    atomic_write(CACHE, encode(feeds))
    build(feeds)
    return feeds


class TrackerHandler(BaseHTTPRequestHandler):
    def respond(self, content, mime):
        self.send_response(200)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self):
        if self.headers.get("Host") != self.server.host:
            return self.send_error(403)
        if self.path == "/":
            return self.respond(OUTPUT.read_bytes(), "text/html")
        self.send_error(404)

    def do_POST(self):
        if self.path != "/sync":
            return self.send_error(404)
        if (self.headers.get("Host") != self.server.host
                or self.headers.get("Origin") != "http://" + self.server.host
                or self.headers.get("X-ZeroWatch") != "sync"):
            return self.send_error(403)
        if not SYNC_LOCK.acquire(blocking=False):
            return self.send_error(409)
        try:
            data = sync()
            self.respond(encode(data).encode("utf-8"), "application/json")
        except (OSError, RuntimeError, ValueError) as exc:
            print(f"Refresh error: {exc}", flush=True)
            self.send_error(503)
        finally:
            SYNC_LOCK.release()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--sync", action="store_true", help="Download feeds, rebuild HTML and exit")
    mode.add_argument("--build", action="store_true", help="Rebuild HTML from cache and exit")
    parser.add_argument("--port", default=8765, type=int)
    parser.add_argument("--open", action="store_true", help="Open dashboard in a browser")
    args = parser.parse_args()
    if args.build and not CACHE.exists():
        parser.error("No local cache. Run python tracker.py --sync first.")
    if args.sync or not CACHE.exists():
        feeds = sync(full=True)
        if args.sync:
            return int(any(feeds[key].get("error") for key in (*FEEDS, "epss", "nvd"))
                       or any(v.get("error") for v in feeds["vendors"].values()))
    else:
        build(load_cache())
    if args.build:
        return 0
    with ThreadingHTTPServer(("127.0.0.1", args.port), TrackerHandler) as server:
        server.host = "127.0.0.1:" + str(server.server_port)
        url = "http://" + server.host + "/"
        print(f"ZeroWatch is available at {url}  (Ctrl+C to stop)", flush=True)
        if args.open:
            webbrowser.open(url)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
