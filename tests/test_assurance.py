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

    def test_kev_removal(self):
        records = {"CVE-2025-1000": {"inKEV": True, "exploitedKnown": True, "source": ["CISA KEV", "NVD"], "affectedSystems": [{"source": "CISA KEV"}, {"source": "NVD CPE"}]}}
        with patch.object(ingest, "fetch_json", return_value={"count": 1, "vulnerabilities": [{"cveID": "CVE-2025-1001"}]}):
            ingest.kev(records)
        self.assertFalse(records["CVE-2025-1000"]["inKEV"])
        self.assertEqual(records["CVE-2025-1000"]["source"], ["NVD"])
        self.assertEqual(records["CVE-2025-1000"]["affectedSystems"], [{"source": "NVD CPE"}])

    def test_rejected_and_revised(self):
        records = {cid: {"id": cid, "source": ["NVD"], "affectedSystems": [{"source":"NVD CPE","name":"old"}]} for cid in ("CVE-2025-1000","CVE-2025-1001")}
        ingest.merge_nvd_item(records,{"cve":{"id":"CVE-2025-1000","vulnStatus":"Rejected"}})
        ingest.merge_nvd_item(records,{"cve":{"id":"CVE-2025-1001"}})
        self.assertTrue(records["CVE-2025-1000"]["nvdRejected"])
        self.assertEqual(records["CVE-2025-1001"]["affectedSystems"], [])
