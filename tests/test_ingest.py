import unittest
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import ingest

class IngestionTests(unittest.TestCase):
    def test_cvss_primary(self):
        v={"cve":{"id":"CVE-2026-12345","descriptions":[{"lang":"en","value":"Example"}],
              "metrics":{"cvssMetricV31":[{"type":"Secondary","cvssData":{"baseScore":7.8}},{"type":"Primary","cvssData":{"baseScore":9.8,"vectorString":"CVSS:3.1/X"}}]}}}
        self.assertEqual(ingest.normalize_nvd(v)["cvss"],9.8)
    def test_rejected_excluded(self):
        self.assertIsNone(ingest.normalize_nvd({"cve":{"id":"CVE-2026-12345","vulnStatus":"Rejected"}}))
    def test_bad_ids_excluded(self):
        self.assertIsNone(ingest.normalize_nvd({"cve":{"id":"NOT-A-CVE"}}))
    def test_missing_not_zero(self):
        self.assertIsNone(ingest.score(None))
        self.assertIsNone(ingest.score("not available"))
        self.assertIsNone(ingest.score(11))
        self.assertEqual(ingest.score("0.013",1),0.013)
    def test_categorization(self):
        self.assertEqual(ingest.category("Siemens","PLC","device"),"ot")
        self.assertEqual(ingest.category("Unknown","Chrome","Browser"),"consumer")
        self.assertEqual(ingest.category("Acme","Server","RCE"),"it")
    def test_date(self):
        self.assertEqual(ingest.stamp("2026-10-01T07:00:00Z"),"2026-10-01")
        self.assertEqual(ingest.stamp("bad"),"")
    def test_refuse_insecure_url(self):
        with self.assertRaises(ValueError): ingest.fetch("http://example.com")
class NvdCatchUpTests(unittest.TestCase):
    start = "2026-11-24T00:00:00.000"
    split = "2026-11-26T00:00:00.000"
    end = "2026-11-28T00:00:00.000"
    prior = "2026-11-23T23:59:59.000"

    def run_job(self, snapshot, respond):
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        from urllib.parse import parse_qs, urlsplit
        import json
        def fetch(url, **unused):
            return json.dumps(respond(parse_qs(urlsplit(url).query))).encode()
        with TemporaryDirectory() as directory:
            data = Path(directory)
            (data / "intelligence.json").write_text(json.dumps({"sources":{"nvd":snapshot}}))
            with patch.object(ingest,"DATA",data), patch.object(ingest,"fetch",fetch), patch.object(ingest.time,"sleep"):
                ingest.nvd({})
                return dict(ingest.STATS["nvd"])

    def cursor(self, end=None):
        return {"start":self.start,"end":end or self.end,"offset":1,
                "seenIds":["CVE-2026-10001"],"expectedTotal":4,"pageSize":2}

    @staticmethod
    def page(request, total, *ids):
        return {"totalResults":total,"startIndex":int(request["startIndex"][0]),
                "vulnerabilities":[{"cve":{"id":cid}} for cid in ids]}

    def test_drift_splits_range_and_verifies_contiguous_tail(self):
        changed = self.run_job({"cursor":self.cursor(),"completedThrough":self.prior},
          lambda q: self.page(q,5,"CVE-2026-10002"))
        self.assertEqual(changed["completedThrough"],self.prior)
        self.assertFalse(changed["identityLedgerVerified"])
        self.assertEqual(changed["cursor"],{"start":self.start,"end":self.split,"offset":0,
           "seenIds":[],"expectedTotal":None,"pageSize":2,"catchUpThrough":self.end})
        def left(q):
            self.assertEqual((q["lastModStartDate"][0],q["lastModEndDate"][0]),(self.start,self.split))
            return self.page(q,2,"CVE-2026-10001","CVE-2026-10002")
        halfway = self.run_job(changed,left)
        self.assertTrue(halfway["partial"])
        self.assertEqual(halfway["completedThrough"],self.split)
        self.assertEqual(halfway["cursor"]["start"],self.split)
        def right(q):
            self.assertEqual((q["lastModStartDate"][0],q["lastModEndDate"][0]),(self.split,self.end))
            return self.page(q,1,"CVE-2026-10003")
        done = self.run_job(halfway,right)
        self.assertTrue(done["ok"])
        self.assertEqual(done["completedThrough"],self.end)
        self.assertIsNone(done["cursor"])

    def test_transport_failure_keeps_checkpoint(self):
        def fail(q):
            raise TimeoutError("upstream timeout")
        state = self.cursor()
        result = self.run_job({"cursor":state,"completedThrough":self.prior}, fail)
        self.assertFalse(result["ok"])
        self.assertEqual(result["completedThrough"],self.prior)
        self.assertEqual({k:result["cursor"][k] for k in state},state)

    def test_duplicate_at_minimum_width_does_not_create_zero_width_range(self):
        end = "2026-11-24T00:00:01.000"
        result = self.run_job({"cursor":self.cursor(end),"completedThrough":self.prior},
          lambda q: self.page(q,4,"CVE-2026-10001"))
        self.assertEqual(result["cursor"]["end"],end)
        self.assertEqual(result["cursor"]["offset"],0)
        self.assertFalse(result["identityLedgerVerified"])

if __name__=="__main__": unittest.main()
