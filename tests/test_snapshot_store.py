import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import snapshot_store as s

def fixture():
    return {"schema":1,"generatedAt":"2027-01-02T10:37:53Z","sources":{"kev":{"ok":True},"nvd":{"cursor":{"seenIds":["CVE-2026-1000"],"offset":1}}},
            "vulnerabilities":[{"id":"CVE-2026-1000","description":"ألف","source":["CISA KEV"]},{"id":"CVE-2026-1001","nvdRejected":True,"source":[]}],
            "articles":[{"title":"A"}],"advisories":[{"title":"B"}],"reports":[{"title":"C"}],"indicators":[{"value":"192.0.2.1"}]}

class SnapshotStorageTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.p=Path(self.tmp.name)
    def legacy(self):
        d=fixture(); raw=(json.dumps(d,ensure_ascii=False,indent=2)+"\n").encode()
        (self.p/s.RAW).write_bytes(raw)
        (self.p/s.STATUS).write_text(json.dumps({"generatedAt":d["generatedAt"],"records":len(d["vulnerabilities"]),"sources":d["sources"],"legacyExtra":"retain"}))
        return d,raw
    def canonical(self):
        d,raw=self.legacy(); status=s.migrate(self.p)
        return d,raw,status
    def test_legacy_to_gzip_exact_and_repeated_migration(self):
        d,raw,status=self.canonical()
        self.assertFalse((self.p/s.RAW).exists())
        a=s.read(self.p)
        self.assertEqual(a.raw,raw);self.assertEqual(a.document,d)
        self.assertEqual(a.status["legacyExtra"],"retain")
        before=(self.p/s.GZ).read_bytes()
        self.assertEqual(s.migrate(self.p),status)
        self.assertEqual((self.p/s.GZ).read_bytes(),before)
        self.assertEqual(s.zip_bytes(raw),before)
        self.assertEqual(s.digest(raw),status["storage"]["rawSha256"])
    def test_new_refresh_preserves_sections_and_updates_pair(self):
        d,raw,status=self.canonical()
        s.materialize(self.p)
        d["generatedAt"]="2027-01-02T12:00:00Z"
        d["vulnerabilities"].append({"id":"CVE-2026-1002"})
        s.write_document(self.p,d)
        self.assertEqual(s.read(self.p).document,d)
        self.assertFalse((self.p/s.RAW).exists())
        self.assertNotEqual(s.read(self.p).status["storage"]["rawSha256"],status["storage"]["rawSha256"])
    def test_corrupt_gzip_never_reads_old_raw(self):
        d,raw,status=self.canonical()
        (self.p/s.RAW).write_bytes(raw)
        (self.p/s.GZ).write_bytes(b"invalid gzip")
        with self.assertRaises((OSError,ValueError,EOFError)): s.read(self.p)
        with self.assertRaises((OSError,ValueError,EOFError)): s.write_document(self.p,d)
        self.assertEqual((self.p/s.RAW).read_bytes(),raw)
    def test_ingest_fails_before_network_when_prior_corrupt(self):
        import ingest
        self.canonical();(self.p/s.GZ).write_bytes(b"broken")
        with patch.object(ingest,"DATA",self.p),patch.object(ingest,"kev") as kev:
            with self.assertRaises((OSError,ValueError,EOFError)):ingest.main()
            kev.assert_not_called()
    def test_truncated_gzip_refused(self):
        self.canonical(); p=self.p/s.GZ;p.write_bytes(p.read_bytes()[:-3])
        with self.assertRaises((OSError,EOFError,ValueError)): s.read(self.p)
    def test_dual_same_ok_different_refused(self):
        d,raw,status=self.canonical();s.materialize(self.p)
        self.assertEqual(s.read(self.p).raw,raw)
        (self.p/s.RAW).write_bytes(raw+b" ")
        with self.assertRaisesRegex(ValueError,"Conflicting"):s.read(self.p)
    def test_status_generation_count_source_digest_mismatch(self):
        d,raw,status=self.canonical()
        for key,value in [("generatedAt","bad"),("records",999),("sources",{}),("storage",{})]:
            with self.subTest(key=key):
                bad=copy.deepcopy(status);bad[key]=value
                (self.p/s.STATUS).write_text(json.dumps(bad))
                with self.assertRaises(ValueError):s.read(self.p)
        (self.p/s.STATUS).write_text(json.dumps(status))
        self.assertEqual(s.read(self.p).raw,raw)
    def test_valid_gzip_wrong_bytes_refused(self):
        d,raw,status=self.canonical()
        (self.p/s.GZ).write_bytes(s.zip_bytes(raw+b" "))
        with self.assertRaisesRegex(ValueError,"digest"):s.read(self.p)
    def test_missing_gzip_cannot_fall_back_to_materialized_raw(self):
        d,raw,status=self.canonical();s.materialize(self.p);(self.p/s.GZ).unlink()
        with self.assertRaisesRegex(ValueError,"Canonical compressed"):s.read(self.p)
    def test_only_true_empty_is_initial(self):
        self.assertIsNone(s.read(self.p,allow_missing=True))
        (self.p/s.STATUS).write_text("{}")
        with self.assertRaises(FileNotFoundError):s.read(self.p,allow_missing=True)
        (self.p/s.STATUS).unlink();(self.p/s.RAW).write_text("{}")
        with self.assertRaises(FileNotFoundError):s.read(self.p,allow_missing=True)
    def test_failed_replace_restores_prior_canonical_pair(self):
        d,raw,status=self.canonical(); before={x:(self.p/x).read_bytes() for x in (s.GZ,s.STATUS)}
        real=s.os.replace
        def fail_once(src,dst):
            if Path(dst).name==s.STATUS:raise OSError("simulated status write failure")
            return real(src,dst)
        d["generatedAt"]="2027-01-02T12:00:00Z"
        with patch.object(s.os,"replace",side_effect=fail_once):
            with self.assertRaises(OSError):s.write_document(self.p,d)
        self.assertEqual({x:(self.p/x).read_bytes() for x in before},before)
        self.assertEqual(s.read(self.p).raw,raw)
        self.assertFalse(list(self.p.glob(".snapshot-*")))
    def test_failed_migration_preserves_legacy_bytes(self):
        d,raw=self.legacy();status=(self.p/s.STATUS).read_bytes()
        real=s.os.replace
        def fail(src,dst):
            if Path(dst).name==s.STATUS:raise OSError("simulated failure")
            return real(src,dst)
        with patch.object(s.os,"replace",side_effect=fail):
            with self.assertRaises(OSError):s.migrate(self.p)
        self.assertEqual((self.p/s.RAW).read_bytes(),raw)
        self.assertEqual((self.p/s.STATUS).read_bytes(),status)
        self.assertFalse((self.p/s.GZ).exists())
    def test_publish_materializes_exact_legacy_without_gzip(self):
        d,raw,status=self.canonical();s.materialize(self.p,publish=True)
        self.assertEqual((self.p/s.RAW).read_bytes(),raw)
        self.assertFalse((self.p/s.GZ).exists())
        published=json.loads((self.p/s.STATUS).read_text())
        self.assertEqual({k:v for k,v in published.items() if k!="overview"},status)
        self.assertEqual(published["overview"]["active"],1)
        self.assertEqual(published["overview"]["severity"],[0,0,0,0,1])
        self.assertEqual(published["overview"]["rawSha256"],s.digest(raw))
        self.assertEqual([v["id"] for v in published["overview"]["priority"]],["CVE-2026-1000"])
    def test_limits_and_duplicate_refused_without_overwrite(self):
        d,raw,status=self.canonical();before=(self.p/s.GZ).read_bytes()
        with patch.object(s,"MAX_GZIP",5):
            with self.assertRaises(ValueError):s.write_document(self.p,d)
        self.assertEqual((self.p/s.GZ).read_bytes(),before)
        d["vulnerabilities"].append(d["vulnerabilities"][0])
        with self.assertRaises(ValueError):s.write_document(self.p,d)
        self.assertEqual(s.read(self.p).raw,raw)
if __name__=="__main__":unittest.main()
