# ZeroWatch Telegram notifications

[Dashboard](https://vigneshkumarkasani.github.io/ZeroWatch/) · [Delivery runs](https://github.com/vigneshkumarkasani/ZeroWatch/actions/workflows/zerowatch.yml) · [Backup checks](https://github.com/vigneshkumarkasani/ZeroWatch/actions/workflows/zerowatch-backup.yml)

## Use a dedicated bot

1. Use [BotFather](https://t.me/BotFather) and send `/newbot`. Follow [Telegram's guide](https://core.telegram.org/bots/tutorial). Keep the token private.
2. Press **Start** in a private chat with the new bot, or add it to the existing group or channel with permission to post.
3. Open [Actions secrets](https://github.com/vigneshkumarkasani/ZeroWatch/settings/secrets/actions). Add `ZEROWATCH_CHAT_ID` for the destination chat. Then add `ZEROWATCH_BOT_TOKEN`. Both are required. Alerts stop with an error if either is missing.
4. Manually run **ZeroWatch Telegram alerts** on main to verify access and process real changes. **ZeroWatch Telegram preview** is separate and sends one labeled test when deliberately triggered by the owner.

## Private product rules

Individual alerts include a ZeroWatch record button, a link to patch guidance or a vendor advisory when available, NVD and Threat Intel Monitor. Patch follow-ups show the change from unknown to the recorded release date. The daily briefing links to the 24-hour pulse and calendar. Inline buttons open links and do not change your local review status.

Set the optional Actions secret `ZEROWATCH_WATCHLIST` to up to 100 comma-separated or newline-separated phrases. Examples include Chrome, Ivanti, or an exact CVE ID. The bell menu on the dashboard can copy the browser's terms and saved IDs. Saving them in GitHub is a separate step. Each match uses case-insensitive substring search over product, vendor, title and CVE fields.

These rules add alerts for newly listed KEVs and new or revised publisher notices. They never mute zero-days, patch follow-ups or known ransomware use. The initial snapshot is marked seen. The workflow uses one chat per installation. Changing bots keeps the same delivery history.

## What gets sent

- A new verified zero-day generates one message with the affected product, available CVSS and EPSS scores, evidence, patch status, action and links. A new record with a patch date gets a combined message.
- The first patch date recorded after an unknown date triggers a follow-up. Date corrections are silent. A missing date means the date is unknown. A patch release alone cannot confirm installation.
- The first CISA KEV **Known** ransomware flag is announced once. If it coincides with a new listing or patch, the bot includes it in the same message.
- The first successful check after 09:00 India time sends a briefing with changes since the previous briefing. The first day is a silent baseline. A new listing that already has a patch counts as a listing.
- The scheduled checks run at 24 and 54 minutes past the UTC hour. The separate backup also triggers a check after it finishes. GitHub scheduling and deployment delays can affect timing.

## Data and recovery

The backup runs after **Refresh ZeroWatch** finishes on main and at 5 and 35 minutes past the UTC hour. It ignores untrusted triggers and never executes code or artifacts from a triggering run. It compares both public timestamps, copies newer primary releases or rebuilds from the main branch when the newest snapshot is around 30 minutes old. Only public data is pushed to [zerowatch-live](https://github.com/vigneshkumarkasani/ZeroWatch/tree/zerowatch-live). The backup cannot repair a platform-wide Actions outage.

The independent `zerowatch-state` branch contains `delivered.json` and `activity.json`. These track public CVE IDs, patch dates, bulletin fingerprints and digest counters. Bot credentials, chat IDs and watch terms stay out of these files. Each accepted message is checkpointed before another send. An interruption between Telegram acceptance and the push can cause a repeat. If the branch is missing, the next run records every current CVE as already seen and sends nothing for them. A damaged ledger, stale core snapshot or unexpected drop in coverage stops delivery. Keep the baseline intact.

Run `python -I -B -m unittest discover -b -s zerowatch` for offline checks. Tests use synthetic data and never contact the chat.
