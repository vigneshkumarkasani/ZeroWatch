# ZeroWatch

ZeroWatch combines public zero-day reports, CISA remediation information, NVD publication and severity data, daily FIRST EPSS, and a searchable directory of security notices. Bookmark CVEs, watch a product and keep review decisions in your browser.

**[Open ZeroWatch on GitHub Pages](https://vigneshkumarkasani.github.io/ZeroWatch/)** · [View refresh runs](https://github.com/vigneshkumarkasani/ZeroWatch/actions/workflows/refresh.yml)

The public site opens with the most recently deployed snapshot and checks for a new one every 30 minutes while open. The refresh button checks the published snapshot immediately. For a portable copy, open a completed workflow run, download the ZeroWatch artifact, extract it and open `ZeroWatch.html`.

## Open the tracker

**For regular use** double-click `Open ZeroWatch.cmd` on Windows with Python 3.10 or newer. This starts the dashboard at [127.0.0.1:8765](http://127.0.0.1:8765/). Leave the terminal and dashboard open for automatic checks. Ctrl+C stops the server. The tracker uses the Python standard library and needs no API key.

**For offline use** open the generated `ZeroWatch.html` directly. To build it after cloning, run `python tracker.py --build`. To download fresh data, run `python tracker.py --sync` and reload the page.

Watchlists, alerts, review status and theme live in browser storage. GitHub Pages, local files and the local server have separate storage. Clearing site data can erase your preferences. CSV export includes the review status and watchlist flag for matching CVEs.

## Review a list

1. Open **Watchlist → Edit watchlist**. Paste CVE IDs after any you want to keep. The preview shows matches, pending IDs and any removals. Save the list. Unmatched IDs are checked against later snapshots.
2. Choose **Zero-days**, **CISA KEV** or **All CVEs**. The chart period changes only the chart. Click a vendor to filter the table. Press `/` to search. Filters include year, evidence, ransomware use and review status.
3. Open a row to compare the sources and check the advisory, remediation guidance and dates. Your review status describes your own environment.
4. **Export CSV** saves every matching row in sort order across all pages. An unmatched watchlist ID has no row to export.

## Follow products and advisories

- **Advisories** searches the recent notices from the [publisher registry](publishers.json). The initial set has 80 feeds and indexes, including 34 GitHub-hosted project security feeds. Several publishers have more than one product feed. Each feed displays up to 25 of the notices returned by the source. These are recent windows, not permanent archives.
- **Alerts** opens from the bell in the header or beside a publisher. Enter one phrase per line. A case-insensitive substring match on any phrase qualifies. Product and vendor names, bulletin headlines, referenced CVE IDs and watched IDs are checked. Saving sets a baseline. Subsequent additions and revisions appear in the inbox. The browser retains 100 messages. A daily change in EPSS alone does not create a message.
- In-browser alerts run on page load and data refresh. Desktop notifications require browser permission and either the GitHub Pages site or local server. Your browser keeps personal alert settings, watchlists and review decisions out of the public snapshot.
- In **Advisories**, orange CVE links open matched tracker records. Other IDs link to NVD. A notice can reference a CVE without being its primary vendor advisory. The publisher's page remains the authority for affected releases.
- **Sources** displays feed status, latest report dates and links. Checks use public RSS, Atom, JSON and vendor release indexes. Individual GitHub project feeds use the public [published advisory endpoint](https://docs.github.com/en/rest/security-advisories/repository-advisories). The Actions job checks them on each run using its read-only token. Local unauthenticated checks reuse successful GitHub results for one hour to stay within the API quota.

## Telegram and patch follow-ups

The [separate Telegram workflow](https://github.com/vigneshkumarkasani/threat-intel-monitor/actions/workflows/zerowatch.yml) checks the published snapshot at 24 and 54 minutes past the hour UTC, seven minutes after each scheduled refresh. It runs independently of open browser tabs. The destination is the monitor's configured chat. Personal watchlists and product rules stay in the browser.

The first run marked existing records as seen. Every newly listed Project Zero CVE gets one message with a direct dashboard link and the patch date if known. If a patch date first appears later, the chat receives a follow-up. A missing date means the patch status is unknown. A patched zero-day stays in the historical list. Your review status changes only when you update it.

## What the dates mean

| View | Inclusion | Chart and date column |
| --- | --- | --- |
| Zero-days | CVEs from the [Google Project Zero tracking sheet](https://docs.google.com/spreadsheets/d/1lkNJ0uQwbeC1ZTRrxdtuPLCIl7mlUreoKfSIgajnSyY/edit#gid=1190662839) | Recorded patch date |
| CISA KEV | [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Addition to the catalog |
| All CVEs | Union by CVE ID | Earlier of the two available dates |

Zero-day describes historical exploitation before a public fix. The label follows Project Zero's selection, which includes high-confidence assessments. Its scope is selective. KEV records known exploitation and does not by itself establish zero-day timing. Neither list is comprehensive. Unknown dates are omitted from the corresponding chart and remain visible in the table. The dates do not establish when an attack began. A CISA due date comes from its catalog. Consult the current vendor guidance for applicability.

Where both sources list a CVE, All CVEs prefers the Project Zero vendor and product labels. The detail pane and search retain both names. Advisory links come from Project Zero's advisory field. For CISA references, open **CISA notes** in the detail pane.

The evidence timeline separates NVD publication, bulletin dates, KEV listing, and recorded patches. Additional source-linked observation dates are maintained in [events.json](events.json). These are manually verified examples with the precision of the original reports. The first exploitation date remains unknown for most records. A zero-day label follows Project Zero membership even when other sources have additional details.

## Score provenance

- [NVD CVE API](https://nvd.nist.gov/developers/vulnerabilities) supplies the publication date, available CVSS base scores, metric provider and selected vendor advisory references. The newest available CVSS version is shown, favoring a primary assessment within that version. Metrics are refreshed in batches of up to 90 IDs, with a seven-day recheck interval for previously matched rows. The server checks up to three batches per refresh. The command-line sync also backfills larger gaps. This product uses data from the NVD API but is not endorsed or certified by the NVD.
- [FIRST EPSS](https://www.first.org/epss/data) supplies a dated probability and percentile from its daily CSV. The probability estimates exploitation in the next 30 days. Neither CVSS nor EPSS is proof of observed exploitation. Missing scores are shown as dashes and kept blank in exports.

## GitHub Pages deployment

[Refresh ZeroWatch](.github/workflows/refresh.yml) runs on relevant pushes to main, manual dispatch from main and every 30 minutes at 17 and 47 minutes past the hour UTC. GitHub may delay scheduled runs. The build job checks the project, restores the last public-data cache, refreshes the feeds and saves the standalone HTML as a three-day Actions artifact. A separate job deploys only `index.html` and `feeds.json` to GitHub Pages. The source tree retains a seed snapshot for local builds.

## Maintenance

| Command | Effect |
| --- | --- |
| `python tracker.py --open` | Serve the dashboard locally and open the browser |
| `python tracker.py --port 8766` | Use a different loopback port |
| `python tracker.py --sync` | Refresh both feeds and regenerate the HTML |
| `python tracker.py --build` | Rebuild the HTML from the cached data and the files in `web/` |
| `python -m unittest -v` | Run offline parser and cache tests |
| `python check_ui.py` | Run optional browser checks using Playwright for Python and Chrome |

The local dashboard requests a refresh when the older successful check is 30 minutes old and every 30 minutes thereafter while open. A sleeping computer or suspended browser tab can delay checks. The refresh button requests an immediate update. No system service or scheduled task is installed.

The importer downloads the public Project Zero combined tab as CSV and CISA's JSON feed. It can fall back to [CISA's own mirror](https://github.com/cisagov/kev-data). It sends no watchlist or review data. The local server serves only the dashboard and its refresh endpoint.

Each source updates independently. Invalid fields, duplicate IDs, mismatched KEV totals, an older KEV release or a record count drop over 10% trigger a warning and keep the prior valid source. The command exits nonzero on a partial refresh. Check **Sources** for the last successful check and the latest dates reported by each provider. A successful download can still contain delayed reporting.

The public cache in `data/feeds.json` and local `ZeroWatch.html` are regenerated. The editable interface is in `web/`. The optional browser check uses local snapshots with simulated alerts and a mocked refresh route. It does not send notifications.
