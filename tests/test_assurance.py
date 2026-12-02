import sys
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import ingest

class AssuranceTests(unittest.TestCase):
    def setUp(self):
        ingest.STATS.clear()
        env = patch.dict(ingest.os.environ, {'NVD_MAX_PAGES': '4'})
        env.start()
        self.addCleanup(env.stop)

    def test_partial_and_resume(self):
        def fetch(url, **kwargs):
            from urllib.parse import urlparse, parse_qs
            offset = int(parse_qs(urlparse(url).query)["startIndex"][0])
            return json.dumps({"totalResults": 1001, "startIndex": offset,
                "vulnerabilities": [{"cve": {"id": f"CVE-2025-{i+1000}"}} for i in range(offset, min(offset+250,1001))]}).encode()
        with tempfile.TemporaryDirectory() as tmp, patch.object(ingest, "DATA", Path(tmp)), patch.object(ingest, "fetch", side_effect=fetch), patch.object(ingest.time, "sleep"):
            records = {}
            ingest.nvd(records)
            self.assertFalse(ingest.STATS["nvd"]["ok"])
            self.assertEqual(ingest.STATS["nvd"]["cursor"]["offset"], 1000)
            (Path(tmp)/"intelligence.json").write_text(json.dumps({"sources": ingest.STATS}))
            ingest.nvd(records)
            self.assertTrue(ingest.STATS["nvd"]["ok"])
            self.assertEqual(len(records), 1001)
            self.assertIsNone(ingest.STATS["nvd"]["cursor"])

    def test_kev_removal(self):
        records = {"CVE-2025-1000": {"inKEV": True, "exploitedKnown": True, "source": ["CISA KEV", "NVD"], "affectedSystems": [{"source": "CISA KEV"}, {"source": "NVD CPE"}]}}
        with patch.object(ingest, "fetch_json", return_value={"count": 1, "vulnerabilities": [{"cveID": "CVE-2025-1001"}]}):
            ingest.kev(records)
        self.assertFalse(records["CVE-2025-1000"]["inKEV"])
        self.assertEqual(records["CVE-2025-1000"]["source"], ["NVD"])
        self.assertEqual(records["CVE-2025-1000"]["affectedSystems"], [{"source": "NVD CPE"}])

    def test_rejected_and_revised(self):
        records = {cid: {"id": cid, "source": ["NVD"], "affectedSystems": [{"source":"NVD CPE","name":"old"}]} for cid in ("CVE-2025-1000","CVE-2025-1001")}
        page = {"totalResults": 2, "vulnerabilities": [{"cve":{"id":"CVE-2025-1000","vulnStatus":"Rejected"}},{"cve":{"id":"CVE-2025-1001"}}]}
        with tempfile.TemporaryDirectory() as tmp, patch.object(ingest,"DATA",Path(tmp)), patch.object(ingest,"fetch",return_value=json.dumps(page).encode()):
            ingest.nvd(records)
        self.assertTrue(records["CVE-2025-1000"]["nvdRejected"])
        self.assertEqual(records["CVE-2025-1001"]["affectedSystems"], [])

    def test_adaptive_page_size_and_resume(self):
        from urllib.parse import urlparse, parse_qs
        calls = []
        def fetch(url, **kwargs):
            q = parse_qs(urlparse(url).query)
            offset, size = int(q["startIndex"][0]), int(q["resultsPerPage"][0])
            calls.append((offset, size))
            self.assertEqual(kwargs["max_bytes"], 3_000_000)
            if size > 62:
                raise ValueError("source too large")
            return json.dumps({"totalResults": 250, "startIndex": offset,
                "vulnerabilities": [{"cve": {"id": f"CVE-2025-{i+1000}"}} for i in range(offset, min(offset+size,250))]}).encode()
        with tempfile.TemporaryDirectory() as tmp, patch.object(ingest, "DATA", Path(tmp)), patch.object(ingest, "fetch", side_effect=fetch), patch.object(ingest.time, "sleep"):
            records = {}
            ingest.nvd(records)
            self.assertEqual(calls[:3], [(0,250),(0,125),(0,62)])
            self.assertEqual(ingest.STATS["nvd"]["cursor"]["offset"], 248)
            self.assertEqual(ingest.STATS["nvd"]["cursor"]["pageSize"], 62)
            (Path(tmp)/"intelligence.json").write_text(json.dumps({"sources": ingest.STATS}))
            ingest.nvd(records)
            self.assertEqual(calls[-1], (248,62))
            self.assertTrue(ingest.STATS["nvd"]["ok"])
            self.assertEqual(len(records), 250)

    def test_single_oversized_record_does_not_advance(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(ingest, "DATA", Path(tmp)), patch.object(ingest, "fetch", side_effect=ValueError("source too large")) as fetch, patch.object(ingest.time, "sleep"):
            ingest.nvd({})
            self.assertEqual(fetch.call_count, 8)
            state = ingest.STATS["nvd"]
            self.assertFalse(state["ok"])
            self.assertEqual(state["cursor"]["offset"], 0)
            self.assertEqual(state["cursor"]["pageSize"], 1)
            self.assertEqual(state["error"], "source too large")

    def test_non_size_error_does_not_shrink(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(ingest, "DATA", Path(tmp)), patch.object(ingest, "fetch", side_effect=ValueError("HTTP 429")) as fetch, patch.object(ingest.time, "sleep"):
            ingest.nvd({})
            self.assertEqual(fetch.call_count, 1)
            self.assertEqual(ingest.STATS["nvd"]["cursor"]["pageSize"], 250)
            self.assertEqual(ingest.STATS["nvd"]["cursor"]["offset"], 0)

    def test_duplicate_page_restarts_window(self):
        page = {"totalResults": 2, "vulnerabilities": [{"cve":{"id":"CVE-2025-1000"}}]}
        with tempfile.TemporaryDirectory() as tmp, patch.object(ingest,"DATA",Path(tmp)), patch.object(ingest,"fetch",return_value=json.dumps(page).encode()), patch.object(ingest.time,"sleep"):
            ingest.nvd({})
            state=ingest.STATS["nvd"]
            self.assertFalse(state["ok"])
            self.assertEqual(state["cursor"]["offset"],0)
            self.assertIn("restart",state["error"])

    def test_changed_total_restarts_window(self):
        pages=[{"totalResults":3,"vulnerabilities":[{"cve":{"id":"CVE-2025-1000"}}]},
               {"totalResults":2,"vulnerabilities":[{"cve":{"id":"CVE-2025-1001"}}]}]
        with tempfile.TemporaryDirectory() as tmp, patch.object(ingest,"DATA",Path(tmp)), patch.object(ingest,"fetch",side_effect=[json.dumps(p).encode() for p in pages]), patch.object(ingest.time,"sleep"):
            ingest.nvd({})
            self.assertEqual(ingest.STATS["nvd"]["cursor"]["offset"],0)
            self.assertFalse(ingest.STATS["nvd"]["identityLedgerVerified"])
