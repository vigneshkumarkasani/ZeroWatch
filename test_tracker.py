"""Offline feed and cache regression tests using small synthetic records."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import tracker


HEADER = b"CVE,Vendor,Product,Type,Date Patched,Advisory\r\n"
ROW = b'CVE-2020-1001,Example,"Client, Desktop",Logic Error,,https://example.org/update\r\n'
CATALOG = {
    "dateReleased": "2025-01-08T17:00:00Z",
    "count": 1,
    "vulnerabilities": [{
        "cveID": "CVE-2020-1001", "vendorProject": "Example",
        "product": "Client", "vulnerabilityName": "Example Client advisory",
        "dateAdded": "2025-01-08", "dueDate": "2025-01-29",
        "requiredAction": "Review the vendor advisory.",
        "knownRansomwareCampaignUse": "Unknown"
    }]
}


class FeedTests(unittest.TestCase):
    def test_zero_table_skips_placeholders_and_preserves_missing_date(self):
        raw = HEADER + b",,,,,\r\n-,,,,,\r\n" + ROW
        rows = tracker.parse_zero(raw)["rows"]
        self.assertEqual(len(rows), 1)
        entry = rows["CVE-2020-1001"]
        self.assertEqual(entry["patched"], "")
        self.assertEqual(entry["row"], 4)
        self.assertEqual(entry["product"], "Client, Desktop")

    def test_malformed_or_duplicate_rows_fail_closed(self):
        for payload in [b"oops", HEADER, HEADER + ROW * 2,
                        HEADER + ROW.replace(b"1001", b"oops"),
                        HEADER + ROW.replace(b"Error,,", b"Error,2025-02-31,")]:
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                tracker.parse_zero(payload)
        with self.assertRaises(ValueError):
            tracker.parse_kev(json.dumps({**CATALOG, "count": 3}))

    def test_links_and_embedded_json(self):
        for bad in ["javascript:alert(1)", "http://example.org", "https://bad@example.org",
                    "https://googleprojectzero.github.io/report", "https://github.com/other", ""]:
            self.assertEqual(tracker.advisory_url(bad), "")
        text = "</script><img src=x>"
        encoded = tracker.encode(text)
        self.assertNotIn("<", encoded)
        self.assertEqual(json.loads(encoded), text)

    def test_cisa_mirror_and_unknown_ransomware(self):
        def fallback(url):
            if url == tracker.FEEDS["kev"][0]:
                raise OSError("Unavailable")
            return json.dumps(CATALOG).encode()
        feed = tracker.fetch("kev", read=fallback)
        self.assertEqual(feed["url"], tracker.FEEDS["kev"][1])
        self.assertFalse(feed["rows"]["CVE-2020-1001"]["ransomware"])
        self.assertNotIn("patched", feed["rows"]["CVE-2020-1001"])

    def test_older_or_truncated_feeds_are_rejected(self):
        previous = {"release": "2025-01-09", "rows": {"a": {}}}
        with self.assertRaises(ValueError):
            tracker.fetch("kev", previous, lambda _: json.dumps(CATALOG).encode())
        with self.assertRaises(ValueError):
            tracker.fetch("zero", {"rows": {"a": {}, "b": {}}}, lambda _: HEADER + ROW)

    def test_partial_failure_retains_previous_rows_and_check_time(self):
        with TemporaryDirectory() as tmp, \
                patch.object(tracker, "CACHE", Path(tmp) / "cache.json"), \
                patch.object(tracker, "OUTPUT", Path(tmp) / "index.html"):
            old = tracker.fetch("zero", read=lambda _: HEADER + ROW)
            updated = tracker.fetch("kev", read=lambda _: json.dumps(CATALOG).encode())
            tracker.atomic_write(tracker.CACHE, tracker.encode({"zero": old}))

            def simulate(name, previous):
                if name == "zero":
                    raise OSError("offline")
                return updated

            with patch.object(tracker, "fetch", side_effect=simulate), patch("builtins.print"), \
                    patch.object(tracker.publishers, "refresh", return_value={}), \
                    patch.object(tracker.enrichment, "refresh_epss", return_value={}), \
                    patch.object(tracker.enrichment, "refresh_nvd", return_value={}):
                tracker.sync()
            actual = tracker.load_cache()
            self.assertEqual(actual["zero"], {**old, "error": True})
            self.assertEqual(actual["kev"], updated)
            html = tracker.OUTPUT.read_text(encoding="utf-8")
            self.assertIn(tracker.encode(actual), html)
            self.assertNotIn("/*FEEDS*/", html)


if __name__ == "__main__":
    unittest.main()
