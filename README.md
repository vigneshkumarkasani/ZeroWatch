# ZeroWatch

ZeroWatch combines public zero-day reports, CISA remediation information, NVD publication and severity data, daily FIRST EPSS, and a searchable directory of security notices. Bookmark CVEs, watch a product and keep review decisions in your browser.

**[Open ZeroWatch](https://vigneshkumarkasani.github.io/ZeroWatch/)** · [View refresh runs](https://github.com/vigneshkumarkasani/ZeroWatch/actions/workflows/refresh.yml)

The public site opens with the deployed snapshot. When the older core check reaches 30 minutes, the tab checks for new data and retries every three minutes while an update is late. The refresh button checks immediately. For a portable copy, download the ZeroWatch artifact from a completed workflow run, extract it and open `ZeroWatch.html`.

## Open the tracker

**For regular use** double-click `Open ZeroWatch.cmd` on Windows with Python 3.10 or newer. This starts the dashboard at [127.0.0.1:8765](http://127.0.0.1:8765/). Leave the terminal and dashboard open for automatic checks. Ctrl+C stops the server. The tracker uses the Python standard library and needs no API key.

**For offline use** open the generated `ZeroWatch.html` directly. To build it after cloning, run `python tracker.py --build`. To download fresh data, run `python tracker.py --sync` and reload the page.

Watchlists, alerts, review status and theme live in browser storage. GitHub Pages, local files and the local server have separate storage. Clearing site data can erase your preferences. CSV export includes the review status and watchlist flag for matching CVEs.

## Review a list

1. Open **Watchlist → Edit watchlist**. Paste CVE IDs after any you want to keep. The preview shows matches, pending IDs and any removals. Save the list. Unmatched IDs are checked against later snapshots.
2. Choose **Zero-days**, **CISA KEV** or **All CVEs**. The chart period changes only the chart. Click a vendor to filter the table. Press `/` to search. Filters include year, evidence, ransomware use and review status.
3. Open a row to compare the sources and check the advisory, remediation guidance and dates. Your review status describes your own environment.
4. Choose **CSV**, **JSON** or **PDF** beside **Export**. Downloads include all matching records across pages in their current sort order. PDF is a compact review sheet. Use JSON for full text, evidence dates and bulletin links. Files can contain your local review decisions. An unmatched watchlist ID has no row to export.
5. **Watchlist → Back up** saves a local JSON file of all saved IDs, including pending IDs. **Restore** opens a preview that merges IDs. Select **Save list** to confirm. Browser reviews, product alert settings and credentials stay out of the backup.

## Review updates

- [24h pulse](https://vigneshkumarkasani.github.io/ZeroWatch/#pulse) shows when a refresh first observed a listing, recorded a fix or found a new advisory link. It uses observation times, so a historical entry arriving today can appear here. A new zero-day with a dated fix can appear in two categories. Initial coverage starts at the first comparison between recent snapshots.
- [What’s changed](https://vigneshkumarkasani.github.io/ZeroWatch/#changes) compares new and revised CVEs and publisher notices with the previous snapshot viewed on this browser. The first visit sets a baseline. EPSS-only changes have a separate category.
- [Unpatched review](https://vigneshkumarkasani.github.io/ZeroWatch/#unpatched) selects zero-days without a patch date or fixed version. Verify patch availability with the vendor. KEV-only records lack uniform fix data and are excluded.
- **Priority** sorts by review urgency. Filter by level or open a CVE to inspect the reasons. This local heuristic adds 2 points for KEV, 1 for zero-day evidence, 3 for reported ransomware use, 1 for CVSS 7 to below 9 or 2 for 9 and above, and 2 for missing zero-day fix information. High starts at 3 points and urgent at 5. Review status always remains a separate local decision.
- In each CVE, choose **7D**, **30D** or **90D** for the daily EPSS chart. The axis ends on the latest score date. Missing observations remain blank. Each primary build attempts up to eight missing days from the [archive linked by FIRST](https://www.first.org/epss/data). The **Threat Intel Monitor** link opens the matching case when available in its recent coverage.
- [Calendar](https://vigneshkumarkasani.github.io/ZeroWatch/#calendar) combines recorded patch releases and CISA deadlines. Select a day for details or use the upcoming deadlines list. [Vendor profiles](https://vigneshkumarkasani.github.io/ZeroWatch/#vendors) group zero-days by vendor and product with dated fixes, KEV overlap and patch delay history.
- [Monthly reports](https://vigneshkumarkasani.github.io/ZeroWatch/#reports) are rebuilt at each refresh for the current UTC month and 12 earlier months. Their dates come from the latest evidence and can change when a source corrects its records. The public PDF and JSON report views exclude browser decisions.
- [Status](https://vigneshkumarkasani.github.io/ZeroWatch/#status) shows the older core check, refresh intervals, deployment history and a 30-day reliability leaderboard. Check success uses actual attempts and counts successful fallbacks. Timings include downloads, retries and parsing. Unattempted or reused checks have no sample. Collection starts at deployment. GitHub labels manual runs and external schedule requests as workflow dispatches, so look at intervals and failed runs together.

## Follow products and advisories

- **Advisories** searches the recent notices from the [publisher registry](publishers.json). The registry includes 163 feeds and indexes, including 110 GitHub-hosted project advisory feeds. Several publishers have more than one product feed. Each feed displays up to 25 of the notices returned by the source. Each source covers a rolling window.
- **Alerts** opens from the bell in the header or beside a publisher. Enter one phrase per line. A case-insensitive substring match on any phrase qualifies. Product and vendor names, bulletin headlines, referenced CVE IDs and watched IDs are checked. Saving sets a baseline. Subsequent additions and revisions appear in the inbox. The browser retains 100 messages. A daily change in EPSS alone does not create a message.
- In-browser alerts run on page load and data refresh. Desktop notifications require browser permission and either the GitHub Pages site or local server. Your browser keeps personal alert settings, watchlists and review decisions out of the public snapshot.
- In **Advisories**, orange CVE links open matched tracker records. Other IDs link to NVD. A notice can reference a CVE without being its primary vendor advisory. The publisher's page remains the authority for affected releases.
- **Sources** displays feed status, latest report dates and links. Checks use public RSS, Atom, JSON and vendor release indexes. Individual GitHub project feeds use the public [published advisory endpoint](https://docs.github.com/en/rest/security-advisories/repository-advisories). The Actions build checks them with a job token. Local unauthenticated checks reuse successful GitHub results for an hour and may reach the anonymous request limit.

## Telegram and patch follow-ups

The [Telegram workflow](https://github.com/vigneshkumarkasani/ZeroWatch/actions/workflows/zerowatch.yml) checks the newest public snapshot after each backup check and at 24 and 54 minutes past each UTC hour. [Bot setup and delivery rules](https://github.com/vigneshkumarkasani/ZeroWatch/blob/main/zerowatch/README.md) cover private product keywords, the daily briefing, CISA ransomware updates and bot credentials.

New listings include any known patch date. An unknown date becoming known triggers a separate update. Review status remains local until you change it. The six historical entries added during the coverage expansion were marked seen without sending alerts.

## Analytics and installation

[Analytics](https://vigneshkumarkasani.github.io/ZeroWatch/#analytics) filters by vendor and year. The median and distribution include only exact discovery and patch dates in chronological order. The discovery date recorded by Project Zero can differ from the first observed attack. The evidence timeline links directly to the reports. Dates with only month-level precision stay out of day counts.

On supporting browsers, open the HTTPS dashboard, then choose **Install app** or the browser's installation option. On iPhone, use **Share → Add to Home Screen**. After a successful visit, the app can reopen offline with cached public data. Reconnect for newer data. Browser alerts run only while the dashboard is open. Telegram works independently.

## Public data

| Endpoint | Contents |
| --- | --- |
| [JSON API v1](https://vigneshkumarkasani.github.io/ZeroWatch/api/v1/cves.json) | All tracked CVEs, evidence links, dates, fixed versions where available, CVSS, EPSS and KEV flags |
| [Monthly index](https://vigneshkumarkasani.github.io/ZeroWatch/api/v1/monthly.json) | CVE IDs grouped by UTC month and event type |
| [RSS](https://vigneshkumarkasani.github.io/ZeroWatch/rss.xml) | Up to 60 recent zero-day listings and patch updates, keyed by CVE and patch date |
| [Status](https://vigneshkumarkasani.github.io/ZeroWatch/status.json) | Snapshot generation time, core check times and record counts |
| [Full snapshot](https://vigneshkumarkasani.github.io/ZeroWatch/feeds.json) | All dashboard inputs, including the advisory directory |

These public GET endpoints require no key. API records use ISO dates. Missing information is null. EPSS is a probability from 0 to 1. Ransomware status is known or unknown. Compare the earlier of the two core timestamps in each status file to select the freshest snapshot. The [backup directory](https://github.com/vigneshkumarkasani/ZeroWatch/tree/zerowatch-live) has the same data paths, including [backup status](https://raw.githubusercontent.com/vigneshkumarkasani/ZeroWatch/zerowatch-live/status.json), [API](https://raw.githubusercontent.com/vigneshkumarkasani/ZeroWatch/zerowatch-live/api/v1/cves.json) and [RSS](https://raw.githubusercontent.com/vigneshkumarkasani/ZeroWatch/zerowatch-live/rss.xml). Each static endpoint reflects its own last successful build.

## What the dates mean

| View | Inclusion | Chart and date column |
| --- | --- | --- |
| Zero-days | CVEs from the [Google Project Zero tracking sheet](https://docs.google.com/spreadsheets/d/1lkNJ0uQwbeC1ZTRrxdtuPLCIl7mlUreoKfSIgajnSyY/edit#gid=1190662839), [reviewed incident reports](evidence.json) and scoped Chrome release evidence | Recorded patch date |
| CISA KEV | [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Addition to the catalog |
| All CVEs | Union by CVE ID | Earlier of the two available dates |

Zero-day describes historical exploitation before a public fix. The label accepts Project Zero's high-confidence assessments, individually reviewed incident reports and explicit Chrome desktop stable notices that name a specific CVE as exploited in the wild at release. Each additional record retains its evidence link. KEV records known exploitation and does not by itself establish zero-day timing. Neither list is comprehensive. Unknown dates are omitted from the corresponding chart and remain visible in the table. The dates do not establish when an attack began. A CISA due date comes from its catalog. Consult the current vendor guidance for applicability.

Where both sources list a CVE, All CVEs prefers the Project Zero vendor and product labels. The detail pane and search retain both names. Advisory links come from reviewed reports and Project Zero. For CISA references, open **CISA notes** in the detail pane.

The evidence timeline separates NVD publication, bulletin dates, KEV listing, and recorded patches. Additional source-linked observation dates are maintained in [events.json](events.json). These are manually verified examples with the precision of the original reports. The first exploitation date remains unknown for most records. Fixed releases are historical examples from the cited vendor or response team. Follow current vendor guidance for supported branches. GitHub-hosted package fixes come directly from the published advisory.

## Score provenance

- [NVD CVE API](https://nvd.nist.gov/developers/vulnerabilities) supplies the publication date, available CVSS base scores, metric provider and selected vendor advisory references. The newest available CVSS version is shown, favoring a primary assessment within that version. Metrics are refreshed in batches of up to 90 IDs, with a seven-day recheck interval for previously matched rows. The server checks up to three batches per refresh. The command-line sync also backfills larger gaps. This product uses data from the NVD API but is not endorsed or certified by the NVD.
- [FIRST EPSS](https://www.first.org/epss/data) supplies a dated probability and percentile from its daily CSV. The probability estimates exploitation in the next 30 days. Neither CVSS nor EPSS is proof of observed exploitation. Missing scores are shown as dashes and kept blank in exports.

When the Python security mailing list is unavailable, ZeroWatch checks the [Python Software Foundation advisory database](https://github.com/psf/advisory-database) for CPython notices. Existing announcements keep their original links. The Sources directory identifies the fallback. If both sources fail, ZeroWatch keeps the last notices and reports a warning.

## GitHub Pages deployment

On the live site, cron-job.org requests [Refresh ZeroWatch](.github/workflows/refresh.yml) on `main` at minutes 00 and 30 of each hour. This external job is separate from the repository. GitHub Actions also schedules the workflow at minutes 17 and 47 UTC and runs it on relevant pushes or manual dispatch. Either service can be delayed. The build checks the project, restores cached data, refreshes the feeds and saves the standalone HTML as a three-day Actions artifact. A separate job deploys the site to GitHub Pages.

The [backup check](.github/workflows/zerowatch-backup.yml) runs after each refresh and at minutes 05 and 35 UTC. It allows time for Pages to serve the new files before copying data to `zerowatch-live`. It rebuilds the mirror if publication is delayed or the core data is about 30 minutes old. The dashboard warns after 45 minutes. Compare the check times on [Pages](https://vigneshkumarkasani.github.io/ZeroWatch/status.json) and the [mirror](https://raw.githubusercontent.com/vigneshkumarkasani/ZeroWatch/zerowatch-live/status.json) to verify freshness. The source tree retains a seed snapshot for local builds.

## Maintenance

| Command | Effect |
| --- | --- |
| `python tracker.py --open` | Serve the dashboard locally and open the browser |
| `python tracker.py --port 8766` | Use a different loopback port |
| `python tracker.py --sync` | Refresh both feeds and regenerate the HTML |
| `python tracker.py --build` | Rebuild the HTML from the cached data and the files in `web/` |
| `python -m unittest -v` | Run offline parser and cache tests |
| `python catalog.py` then `python stage.py` | Create API, RSS and installable site assets in `_site` after building the dashboard |
| `python check_public.py` | Check staged API, RSS and offline mode, or add `--live` to test Pages |
| `python check_ui.py` | Run optional browser checks using Playwright for Python and Chrome |
| `python check_workspace.py` | Exercise the review views, downloads, local watchlist merge and responsive layouts with sample data |

The local dashboard requests a refresh when the older successful check is 30 minutes old and every 30 minutes thereafter while open. A sleeping computer or suspended browser tab can delay checks. The refresh button requests an immediate update. No system service or scheduled task is installed.

The importer downloads the public Project Zero combined tab as CSV and CISA's JSON feed. It can fall back to [CISA's own mirror](https://github.com/cisagov/kev-data). It sends no watchlist or review data. The local server serves only the dashboard and its refresh endpoint.

Each source updates independently. Invalid fields, duplicate IDs, mismatched KEV totals, an older KEV release or a record count drop over 10% trigger a warning and keep the prior valid source. The command exits nonzero on a partial refresh. Check **Sources** for the last successful check and the latest dates reported by each provider. A successful download can still contain delayed reporting.

The public cache in `data/feeds.json` and local `ZeroWatch.html` are regenerated. The editable interface is in `web/`. The optional browser check uses local snapshots with simulated alerts and a mocked refresh route. It does not send notifications.
