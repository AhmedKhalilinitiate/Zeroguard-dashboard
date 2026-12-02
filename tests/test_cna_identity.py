import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import affected

class CNAIdentityTests(unittest.TestCase):
    def record(self, status="affected", state="PUBLISHED"):
        return {"cveMetadata":{"cveId":"CVE-2025-1234","state":state},
                "containers":{"cna":{"affected":[{"vendor":"Example","product":"PLC","versions":[{"version":"1","status":status}]}]}}}
    def test_affected(self):
        rows = affected.cna_affected(self.record(), "CVE-2025-1234")
        self.assertEqual(rows[0]["vendor"], "Example")
        self.assertEqual(rows[0]["product"], "PLC")
        self.assertEqual(affected.finalize({"affectedSystems":rows})["vendor"], "Example")
    def test_unaffected_and_unknown(self):
        for status in ("unaffected","unknown"):
            self.assertEqual(affected.cna_affected(self.record(status), "CVE-2025-1234"), [])
    def test_wrong_id(self):
        with self.assertRaises(ValueError):
            affected.cna_affected(self.record(), "CVE-2025-1235")
    def test_rejected(self):
        with self.assertRaises(ValueError):
            affected.cna_affected(self.record(state="REJECTED"), "CVE-2025-1234")
    def test_placeholder_product(self):
        rec = self.record()
        rec["containers"]["cna"]["affected"][0]["product"] = "n/a"
        self.assertEqual(affected.cna_affected(rec, "CVE-2025-1234"), [])
