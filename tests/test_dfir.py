import unittest,tempfile,shutil,json
from pathlib import Path
from dfir.core import *
ROOT=Path(__file__).resolve().parents[1]/"cases"
class TestEvidence(unittest.TestCase):
    def test_cases(self):
        for n in range(1,6):
            with self.subTest(case=n):
                result=analyze(ROOT/f"IR-{n:03}")
                self.assertEqual(result["event_count"],7 if n==5 else 6)
    def test_count(self):self.assertEqual(sum(analyze(p)["event_count"] for p in ROOT.iterdir() if p.is_dir()),31)
    def test_hashes(self):self.assertEqual(len(verify(ROOT/"IR-005")[1]),3)
    def test_sort(self):
        timeline=analyze(ROOT/"IR-001")["timeline"]
        self.assertEqual(timeline,sorted(timeline,key=lambda e:(e["timestamp"],e["evidence"])))
    def test_timezone(self):self.assertEqual(utc("2026-01-11T09:00:00-05:00"),"2026-01-11T14:00:00+00:00")
    def test_naive(self):
        with self.assertRaises(ValueError):utc("2026-01-11T09:00:00")
    def test_email(self):self.assertEqual(analyze(ROOT/"IR-005")["indicator_candidates"]["domains"],["account-review.example.invalid"])
    def test_ip(self):self.assertIn("192.0.2.10",analyze(ROOT/"IR-001")["indicator_candidates"]["ips"])
    def test_invalid_ip(self):self.assertIsNone(indicator("not-an-ip"))
    def test_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            folder=Path(d)/"case";shutil.copytree(ROOT/"IR-001",folder)
            (folder/"endpoint.jsonl").write_text("tampered")
            with self.assertRaises(ValueError):analyze(folder)
    def test_path_traversal(self):
        with tempfile.TemporaryDirectory() as d:
            folder=Path(d)/"case";shutil.copytree(ROOT/"IR-001",folder)
            manifest=json.loads((folder/"manifest.json").read_text());manifest["evidence"][0]["path"]="../escape"
            (folder/"manifest.json").write_text(json.dumps(manifest))
            with self.assertRaises(ValueError):verify(folder)
    def test_duplicate_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            folder=Path(d)/"case";shutil.copytree(ROOT/"IR-001",folder)
            manifest=json.loads((folder/"manifest.json").read_text());manifest["evidence"].append(manifest["evidence"][0])
            (folder/"manifest.json").write_text(json.dumps(manifest))
            with self.assertRaises(ValueError):verify(folder)
    def test_evidence_references(self):
        case=analyze(ROOT/"IR-001");self.assertEqual(len({e["evidence"] for e in case["timeline"]}),6)
if __name__=="__main__":unittest.main()
