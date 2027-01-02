import unittest
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import affected
import csaf
class AffectedTests(unittest.TestCase):
 def test_nvd_ranges(self):
  configs=[{"nodes":[{"cpeMatch":[{"vulnerable":True,"criteria":"cpe:2.3:a:acme:product:*:*:*:*:*:*:*:*","versionStartIncluding":"1.2","versionEndExcluding":"2.0"},{"vulnerable":False,"criteria":"cpe:2.3:a:other:fixed:1:*:*:*:*:*:*:*"}]}]}]
  rows=affected.nvd_configurations(configs,"CVE-2026-12345")
  self.assertEqual(len(rows),1)
  self.assertEqual(rows[0]["name"],"acme product")
  self.assertEqual(rows[0]["version"],">=1.2, <2.0")
 def test_csaf_known_affected_only(self):
  v={"product_status":{"known_affected":["a"],"fixed":["b"],"known_not_affected":["c"]}}
  rows=affected.csaf_affected(v,{"a":"Controller 2.0","b":"Controller 3.0","c":"Controller 4.0"},"CISA CSAF OT","https://example.org/a")
  self.assertEqual([x["name"] for x in rows],["Controller 2.0"])
 def test_preserves_explicit_vendor_for_affected_id_only(self):
  def product(pid, name):
   return {"category":"product_version","name":name,"product":{"product_id":pid,"name":name}}
  def vendor(name, *branches):
   return {"category":"vendor","name":name,"branches":list(branches)}
  doc={"document":{"csaf_version":"2.0","tracking":{"id":"TEST-01"},"publisher":{"name":"Not The Manufacturer"}},
       "product_tree":{"branches":[vendor("Alpha",product("a","Controller"),product("x","Ambiguous")),
                    vendor("Beta",product("b","Switch"),product("x","Ambiguous"),product("fixed","Patched")),
                    product("orphan","Orphan")]},
       "vulnerabilities":[{"cve":"CVE-2026-12345","product_status":{
         "known_affected":["a","x","orphan"],"first_affected":["b"],"fixed":["fixed"]}}]}
  url=csaf.BASE+"OT/white/test-01.json"
  _, changes=csaf.parse_advisory(doc,url,"OT")
  rows=changes[0]["affectedSystems"]
  self.assertEqual({x["name"]:x.get("vendor") for x in rows},
                   {"Controller":"Alpha","Ambiguous":None,"Orphan":None,"Switch":"Beta"})
  self.assertTrue(all(x["url"]==url for x in rows))
  self.assertEqual(affected.finalize({"affectedSystems":rows})["identityEvidence"]["vendors"],["Alpha","Beta"])
 def test_vendor_less_duplicate_cannot_hide_new_source_evidence(self):
  row={"name":"Controller","source":"CISA CSAF OT","url":"https://example.org/a"}
  duplicate={**row,"vendor":"Alpha"}
  conflicting={**row,"vendor":"Beta"}
  result=affected.combine([row],[duplicate,conflicting])
  self.assertEqual([x["vendor"] for x in result],["Alpha","Beta"])
 def test_ghsa_package(self):
  row={"vulnerabilities":[{"package":{"ecosystem":"npm","name":"node-lib"},"vulnerable_version_range":"<2.3.4","first_patched_version":{"identifier":"2.3.4"}}]}
  result=affected.ghsa_versions(row)
  self.assertEqual(result[0]["name"],"npm: node-lib")
  self.assertEqual(result[0]["version"],"<2.3.4")
 def test_unknown_not_fabricated(self):
  d=affected.finalize({"id":"CVE-2026-11111","product":"npm","inKEV":False})
  self.assertEqual(d["affectedSystemLabel"],affected.UNKNOWN)
  self.assertEqual(d["affectedSystems"],[])
 def test_kev_product_family(self):
  d=affected.finalize({"id":"CVE-2026-11111","vendor":"Example","product":"Controller","inKEV":True})
  self.assertEqual(d["affectedSystemLabel"],"Example Controller")
 def test_kev_generic_product_preserves_authoritative_manufacturer(self):
  row={"name":"apple macos","source":"NVD CPE","url":"https://nvd.nist.gov/vuln/detail/CVE-2023-43000"}
  r=affected.finalize({"id":"CVE-2023-43000","vendor":"Apple","product":"Multiple Products","inKEV":True,"affectedSystems":[row]})
  self.assertEqual(r["vendor"],"Apple")
  self.assertEqual(r["product"],"apple macos")
  self.assertEqual(r["identityEvidence"]["status"],"KEV manufacturer; product scope requires review")
  self.assertIn("CISA KEV",r["identityEvidence"]["source"])
  self.assertNotIn("vendor",r["affectedSystems"][0])
  self.assertEqual(r["identityEvidence"]["vendors"],[])
 def test_kev_generic_product_does_not_invent_product(self):
  r=affected.finalize({"vendor":"VMware","product":"Multiple Products","inKEV":True})
  self.assertEqual(r["vendor"],"VMware")
  self.assertEqual(r["product"],"")
  self.assertEqual(r["affectedSystems"],[])
  self.assertEqual(r["affectedSystemLabel"],affected.UNKNOWN)
 def test_nonkev_generic_vendor_not_preserved(self):
  r=affected.finalize({"vendor":"VMware","product":"Multiple Products","inKEV":False})
  self.assertEqual(r["vendor"],"")
  self.assertEqual(r["product"],"")
 def test_generic_kev_does_not_override_structured_manufacturers(self):
  r=affected.finalize({"vendor":"Apple","product":"Multiple Products","inKEV":True,"affectedSystems":[{"name":"Different product","vendor":"Other","product":"Product","source":"CVE CNA"}]})
  self.assertEqual(r["vendor"],"Other")
  self.assertEqual(r["identityEvidence"]["vendors"],["Other"])
 def test_generic_kev_finalization_is_idempotent(self):
  import copy
  r=affected.finalize({"vendor":"Apple","product":"Multiple Products","inKEV":True,
   "affectedSystems":[{"name":"apple macos","source":"NVD CPE"}]})
  before=copy.deepcopy(r)
  self.assertEqual(affected.finalize(r),before)
  self.assertEqual(r["kevIdentity"],{"vendor":"Apple","product":"Multiple Products"})
  self.assertFalse(any(x["source"]=="CISA KEV" for x in r["affectedSystems"]))
 def test_cached_aggregate_labels_cannot_create_new_claim(self):
  r=affected.finalize({"vendor":"Multiple vendors","product":"Multiple affected products","inKEV":True,
   "identityEvidence":{"status":"structured source evidence","source":"NVD CPE"}})
  self.assertEqual(r["affectedSystems"],[])
  self.assertEqual(r["vendor"],"")
  self.assertEqual(r["product"],"")
 def test_fresh_kev_identity_overrides_stale_generic_claim(self):
  r=affected.finalize({"inKEV":True,"vendor":"Apple","product":"Multiple Products","kevIdentity":{"vendor":"Apple","product":"Multiple Products"},
   "_kevIdentity":{"vendor":"Apple","product":"macOS"},"identityEvidence":{"status":"KEV manufacturer; product scope requires review","source":"CISA KEV"}})
  self.assertEqual(r["product"],"macOS")
  self.assertNotIn("kevIdentity",r)
  self.assertNotIn("_kevIdentity",r)
  import copy
  before=copy.deepcopy(r)
  self.assertEqual(affected.finalize(r),before)
 def test_fresh_empty_kev_claim_removes_stale_raw_identity(self):
  r=affected.finalize({"inKEV":True,"kevIdentity":{"vendor":"Apple","product":"Multiple Products"},
   "_kevIdentity":{"vendor":"","product":""},"identityEvidence":{"status":"KEV manufacturer; product scope requires review","source":"CISA KEV"}})
  self.assertNotIn("kevIdentity",r)
  self.assertEqual(r["vendor"],"")
  self.assertEqual(r["product"],"")
 def test_source_identity_and_cpe_preserved(self):
  cpe="cpe:2.3:a:fortinet:fortios:*:*:*:*:*:*:*:*"
  rows=affected.nvd_configurations([{"nodes":[{"cpeMatch":[{"vulnerable":True,"criteria":cpe}]}]}],"CVE-2026-1234")
  result=affected.finalize({"id":"CVE-2026-1234","affectedSystems":rows})
  self.assertEqual(result["vendor"],"fortinet")
  self.assertEqual(result["product"],"fortios")
  self.assertEqual(result["affectedSystems"][0]["cpe"],cpe)
  self.assertEqual(result["affectedSystems"][0]["applicability"],"configuration review required")
 def test_legacy_label_does_not_guess_vendor(self):
  r=affected.finalize({"affectedSystems":[{"name":"Vendor Relay 100","source":"NVD CPE"}]})
  self.assertEqual(r["vendor"],"")
  self.assertEqual(r["product"],"Vendor Relay 100")
 def test_package_identity_without_fake_vendor(self):
  rows=affected.ghsa_versions({"vulnerabilities":[{"package":{"name":"@example/test","ecosystem":"npm"}}]})
  r=affected.finalize({"affectedSystems":rows})
  self.assertEqual(r["vendor"],"")
  self.assertEqual(r["product"],"@example/test")
 def test_multiple_vendors_and_removed_evidence(self):
  rows=[{"name":"a relay","vendor":"a","product":"relay","source":"NVD CPE"},{"name":"b switch","vendor":"b","product":"switch","source":"NVD CPE"}]
  r=affected.finalize({"affectedSystems":rows})
  self.assertEqual(r["vendor"],"Multiple vendors")
  self.assertEqual(r["identityEvidence"]["products"],["relay","switch"])
  r["affectedSystems"]=[]
  affected.finalize(r)
  self.assertEqual(r["vendor"],"")
  self.assertEqual(r["product"],"")
if __name__=="__main__":unittest.main()
