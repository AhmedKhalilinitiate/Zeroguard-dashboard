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
    def test_kev_agency_links_separate_and_https(self):
        from unittest.mock import patch
        records = {}
        notes = "Use https://www.cisa.gov/guide. Not https://other.example/cisa or https://cisa.gov.evil.test/guide."
        with patch.object(ingest,"fetch_json",return_value={"vulnerabilities":[{"cveID":"CVE-2026-12345","requiredAction":"Verify mitigation.","notes":notes}]}):
            ingest.kev(records)
        self.assertEqual(records["CVE-2026-12345"]["kevAgencyLinks"],["https://www.cisa.gov/guide"])
        self.assertEqual(records["CVE-2026-12345"]["action"],"")

    def test_date(self):
        self.assertEqual(ingest.stamp("2026-10-01T07:00:00Z"),"2026-10-01")
        self.assertEqual(ingest.stamp("bad"),"")
    def test_refuse_insecure_url(self):
        with self.assertRaises(ValueError): ingest.fetch("http://example.com")
class NvdCatchUpTests(unittest.TestCase):
    START = "2026-12-01T00:00:00.000"
    END = "2026-12-02T00:00:00.000"

    def run_job(self, previous, respond, max_requests=12, now=None, catchup_requests=None, clock=None, max_seconds=900):
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        from urllib.parse import parse_qsl, urlsplit
        import json
        calls, records = [], {}
        def fetch(url, **kw):
            q = dict(parse_qsl(urlsplit(url).query))
            self.assertEqual(kw["max_bytes"],3_000_000)
            calls.append(q)
            return json.dumps(respond(q)).encode()
        end = ingest.datetime.fromisoformat(now or self.END).replace(tzinfo=ingest.timezone.utc)
        with TemporaryDirectory() as t:
            data = Path(t)
            from snapshot_store import write_document
            write_document(data, {"schema":1,"generatedAt":"2026-12-01T00:00:00Z","sources":{"nvd":previous},"vulnerabilities":[],"articles":[],"advisories":[],"reports":[],"indicators":[]})
            with patch.object(ingest,"NOW",end),patch.object(ingest,"DATA",data),patch.object(ingest,"fetch",fetch), \
                 patch.object(ingest.time,"sleep") as sleep, patch.object(ingest.time,"monotonic",side_effect=clock or (lambda: 0)), \
                 patch.dict(ingest.os.environ,{"NVD_MAX_PAGES":str(max_requests),"NVD_WINDOW_HOURS":"12",
                                               "NVD_CATCHUP_MAX_PAGES":str(catchup_requests or max_requests),
                                               "NVD_MAX_SECONDS":str(max_seconds)}):
                ingest.nvd(records)
                self.assertEqual(sleep.call_count,max(0,len(calls)-1))
                return dict(ingest.STATS["nvd"]),calls,records

    @staticmethod
    def page(q,total,*ids,when=None):
        return {"totalResults":total,"startIndex":int(q["startIndex"]),
                "vulnerabilities":[{"cve":{"id":i,"lastModified":when or q["lastModEndDate"]}} for i in ids]}

    def legacy(self):
        return {"cursor":{"start":self.START,"end":self.END,"offset":2000,"pageSize":125,
                          "seenIds":[],"expectedTotal":4652,"catchUpThrough":self.END}}

    def test_large_old_cursor_replayed_as_small_slices(self):
        result,calls,records=self.run_job(self.legacy(),lambda q:self.page(q,1,"CVE-2026-10000"))
        self.assertEqual([q["startIndex"] for q in calls],["0","0"])
        self.assertEqual(calls[0]["lastModStartDate"],self.START)
        self.assertEqual(calls[1]["lastModStartDate"],calls[0]["lastModEndDate"])
        self.assertEqual(result["completedThrough"],self.END)
        self.assertEqual(result["coverageStart"],self.START)
        self.assertTrue(result["ok"])
        self.assertEqual(result["verifiedSlices"],2)
        self.assertEqual(len(records),1)

    def test_budget_retains_contiguous_watermark_then_catches_up(self):
        first,calls,_=self.run_job(self.legacy(),lambda q:self.page(q,0),max_requests=1)
        self.assertFalse(first["ok"])
        self.assertEqual(first["completedThrough"],calls[0]["lastModEndDate"])
        self.assertEqual(first["cursor"]["start"],first["completedThrough"])
        second,more,_=self.run_job(first,lambda q:self.page(q,0),now="2026-12-02T01:00:00.000")
        self.assertEqual(more[0]["lastModStartDate"],first["completedThrough"])
        self.assertEqual(second["completedThrough"],"2026-12-02T01:00:00.000")
        self.assertTrue(second["ok"])

    def test_dense_window_splits_without_advancing_first(self):
        old=self.legacy()
        def dense(q):
            return self.page(q,3,"CVE-2026-10001") if q["lastModEndDate"]=="2026-12-01T12:00:00.000" else self.page(q,1,"CVE-2026-10002")
        done,calls,records=self.run_job(old,dense,max_requests=2)
        self.assertEqual(calls[0]["lastModStartDate"],calls[1]["lastModStartDate"])
        self.assertEqual(done["completedThrough"],"2026-12-01T06:00:00.000")
        self.assertNotIn("CVE-2026-10001",records)
        self.assertEqual(done["cursor"]["start"],done["completedThrough"])

    def test_dense_burst_reuses_verified_width_and_grows_afterward(self):
        from datetime import datetime, timedelta

        origin = datetime.fromisoformat(self.START)
        # One record per second until the end of a bulk modification burst.
        # Keep IDs and timestamps stable across overlapping inclusive queries.
        events = [(origin+timedelta(seconds=i), f"CVE-2026-{10000+i}")
                  for i in range(100)]

        def respond(q):
            start = datetime.fromisoformat(q["lastModStartDate"])
            end = datetime.fromisoformat(q["lastModEndDate"])
            matching = [(t, c) for t,c in events if start <= t <= end]
            return {"totalResults":len(matching), "startIndex":0,
                    "vulnerabilities":[{"cve":{"id":c,"lastModified":t.isoformat()}}
                                       for t,c in matching[:4]]}

        target = (origin+timedelta(minutes=10)).isoformat(timespec="milliseconds")
        previous = {"coverageStart":self.START, "preferredWindowMs":16000,
                    "completedThrough":self.START,
                    "cursor":{"version":2, "start":self.START, "pageSize":4,
                              "catchUpThrough":target}}
        result,calls,_ = self.run_job(previous,respond,max_requests=18,now=target)
        completed = datetime.fromisoformat(result["completedThrough"])
        self.assertGreaterEqual(completed, origin+timedelta(seconds=30))
        for first,second in zip(calls[3:],calls[4:]):
            self.assertEqual(first["lastModEndDate"],second["lastModStartDate"])
        self.assertEqual(result["cursor"]["start"], result["completedThrough"])

        resumed,_,records = self.run_job(result,respond,max_requests=80,now=target)
        self.assertTrue(resumed["ok"])
        self.assertEqual(resumed["completedThrough"],target)
        self.assertGreater(resumed["preferredWindowMs"], result["preferredWindowMs"])
        self.assertIn("CVE-2026-10099", records)

    def test_oversize_retries_follow_request_budget_and_resume(self):
        def respond(q):
            if int(q["resultsPerPage"])>62:
                raise ValueError("source too large")
            return self.page(q,1,"CVE-2026-10000")
        a,calls,_=self.run_job(self.legacy(),respond,max_requests=3)
        self.assertEqual([int(q["resultsPerPage"]) for q in calls],[250,125,62])
        self.assertEqual(a["cursor"]["pageSize"],62)
        b,more,_=self.run_job(a,respond,max_requests=1)
        self.assertEqual(more[0]["resultsPerPage"],"62")
        self.assertTrue(b["ok"])

    def test_single_oversize_and_rate_limit_do_not_advance(self):
        for error,length in [("source too large",8),("HTTP 429",1)]:
            def fail(q):raise ValueError(error)
            result,calls,_=self.run_job(self.legacy(),fail)
            self.assertEqual(len(calls),length)
            self.assertIsNone(result["completedThrough"])
            self.assertEqual(result["cursor"]["start"],self.START)
            self.assertIn(error,result["error"])

    def test_out_of_slice_and_duplicate_records_rejected_atomically(self):
        for bad in [lambda q:self.page(q,1,"CVE-2026-10001",when="2025-01-01T00:00:00.000"),
                    lambda q:self.page(q,2,"CVE-2026-10001","CVE-2026-10001")]:
            result,_,records=self.run_job(self.legacy(),bad)
            self.assertTrue(result["partial"])
            self.assertIsNone(result["completedThrough"])
            self.assertEqual(records,{})

    def test_minimum_timestamp_fallback_resumes_and_detects_drift(self):
        end="2026-12-01T00:00:00.001"
        prev={"coverageStart":self.START,"cursor":{"version":2,"start":self.START,"end":end,"catchUpThrough":end}}
        first,_,_=self.run_job(prev,lambda q:self.page(q,2,"CVE-2026-10000"),max_requests=1,now=end)
        self.assertEqual(first["cursor"]["offset"],1)
        done,calls,_=self.run_job(first,lambda q:self.page(q,2,"CVE-2026-10001"),now=end)
        self.assertEqual(calls[0]["startIndex"],"1")
        self.assertTrue(done["ok"])
        drift,_,_=self.run_job(first,lambda q:self.page(q,3,"CVE-2026-10000"),now=end)
        self.assertIsNone(drift["completedThrough"])
        self.assertEqual(drift["cursor"]["offset"],0)

    def test_transport_failure_preserves_previous_verified_boundary(self):
        first,_,_=self.run_job(self.legacy(),lambda q:self.page(q,0),max_requests=1)
        def broken(q):raise TimeoutError("NVD timed out")
        estimate,_,_=self.run_job(first,broken)
        self.assertTrue(estimate["partial"])
        self.assertTrue(estimate["identityLedgerVerified"])
        self.assertEqual(estimate["completedThrough"],first["completedThrough"])
        self.assertEqual(estimate["cursor"]["start"],first["completedThrough"])

    def test_larger_request_budget_only_for_backlog(self):
        respond = lambda q: self.page(q,0)
        fresh,_,_ = self.run_job(self.legacy(),respond,max_requests=1,catchup_requests=3)
        self.assertEqual(fresh["requests"],1)
        self.assertEqual(fresh["requestBudget"],1)
        self.assertEqual(fresh["stopReason"],"request_budget")
        older,_,_ = self.run_job(self.legacy(),respond,max_requests=1,catchup_requests=3,
                                 now="2026-12-03T00:00:00.000")
        self.assertEqual(older["requests"],3)
        self.assertEqual(older["requestBudget"],3)
        self.assertGreater(older["completedThrough"],fresh["completedThrough"])
        self.assertEqual(older["stopReason"],"request_budget")

    def test_transient_timeout_retries_exact_page_and_catches_up(self):
        attempts = []
        def respond(q):
            attempts.append(q)
            if len(attempts) == 2:
                raise ingest.urllib.error.URLError(TimeoutError("read timed out"))
            return self.page(q,0)
        result,calls,_ = self.run_job(self.legacy(),respond,max_requests=3)
        self.assertEqual(calls[1],calls[2])
        self.assertEqual(result["requests"],3)
        self.assertEqual(result["timeoutRetries"],1)
        self.assertEqual(result["verifiedSlices"],2)
        self.assertEqual(result["completedThrough"],self.END)
        self.assertEqual(result["error"],"")
        self.assertTrue(result["ok"])

    def test_persistent_timeout_retains_watermark_and_stops(self):
        first,_,_ = self.run_job(self.legacy(),lambda q:self.page(q,0),max_requests=1)
        def respond(q):
            raise TimeoutError("read timed out")
        for budget,tries in [(1,1),(5,2)]:
            result,calls,_ = self.run_job(first,respond,max_requests=budget)
            self.assertEqual(result["requests"],tries)
            self.assertEqual(result["timeoutRetries"],tries-1)
            self.assertEqual(calls,[calls[0]]*tries)
            self.assertEqual(result["completedThrough"],first["completedThrough"])
            self.assertEqual(result["cursor"],first["cursor"])
            self.assertEqual(result["error"],"read timed out")
            self.assertEqual(result["stopReason"],"error")

    def test_timeout_at_deadline_does_not_retry(self):
        def respond(q):
            raise TimeoutError("read timed out")
        result,calls,_ = self.run_job(self.legacy(),respond,clock=[0,1,30],max_seconds=60)
        self.assertEqual(len(calls),1)
        self.assertEqual(result["timeoutRetries"],0)
        self.assertEqual(result["error"],"read timed out")
        self.assertIsNone(result["completedThrough"])

    def test_time_budget_persists_verified_boundary_without_an_extra_request(self):
        respond = lambda q: self.page(q,0)
        result,calls,_ = self.run_job(self.legacy(),respond,max_requests=100,
                                      clock=[0,1,45],max_seconds=60)
        self.assertEqual(len(calls),1)
        self.assertEqual(result["stopReason"],"time_budget")
        self.assertEqual(result["error"],"")
        self.assertTrue(result["partial"])
        self.assertEqual(result["completedThrough"],calls[0]["lastModEndDate"])
        resumed,more,_ = self.run_job(result,respond)
        self.assertEqual(more[0]["lastModStartDate"],result["completedThrough"])
        self.assertEqual(resumed["completedThrough"],self.END)
        self.assertEqual(resumed["stopReason"],"caught_up")

    def test_missing_paging_metadata_does_not_certify_empty_slice(self):
        r,_,_=self.run_job(self.legacy(),lambda q:{"totalResults":0,"vulnerabilities":[]})
        self.assertFalse(r["ok"])
        self.assertEqual(r["error"],"Invalid NVD page metadata")

if __name__ == "__main__": unittest.main()
