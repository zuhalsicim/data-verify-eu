import unittest
from data_verify_eu import (
    audit_dataset,
    to_jsonld_manifest,
    to_sarif,
    verify_switching_equivalence,
)
from data_verify_eu.cli import run_builtin_vectors


class TestDataVerifyEU(unittest.TestCase):
    def test_compliant_eo_dataset_passes(self):
        schema = {
            "id": {"type": "string", "nullable": False},
            "ts": {"type": "timestamp", "nullable": False},
            "val": {"type": "number", "nullable": False},
        }
        rows = [
            {"id": "1", "ts": "2026-12-28T10:00:00Z", "val": 274.15},
            {"id": "2", "ts": "2026-12-28T11:00:00+01:00", "val": 275.25},
        ]
        meta = {"license": "CC-BY-4.0", "crs_or_domain": "EPSG:4326", "units": "K"}
        rep = audit_dataset("ok-ds", rows, schema, metadata=meta)
        self.assertTrue(rep.passed)
        self.assertEqual(len(rep.findings), 0)
        self.assertEqual(rep.metrics["etsi_tr_104_180_completeness"], 1.0)

    def test_catches_completeness_duplicate_tz_pii_and_metadata(self):
        schema = {
            "id": {"type": "string", "nullable": False},
            "ts": {"type": "timestamp", "nullable": False},
            "note": {"type": "string", "nullable": True},
        }
        rows = [
            {"id": "A", "ts": "2026-12-28 10:00:00", "note": "alice@example.eu"},
            {"id": "A", "ts": "2026-12-28T11:00:00Z", "note": None},
        ]
        rep = audit_dataset("bad-ds", rows, schema, metadata={}, completeness_min=0.95)
        self.assertFalse(rep.passed)
        rule_ids = {f.rule_id for f in rep.findings}
        self.assertTrue({"DVE001", "DVE002", "DVE004", "DVE005", "DVE008"}.issubset(rule_ids))

    def test_catches_cloud_switching_fp32_drift_and_key_loss(self):
        src = [
            {"id": "1", "temp": 274.1528391042},
            {"id": "2", "temp": 275.4019283746},
        ]
        exp = [
            {"id": "1", "temp": 274.15283203125},  # FP32 truncation
        ]
        rep = verify_switching_equivalence(
            "switch-drift",
            src,
            exp,
            numeric_fields=["temp"],
            source_metadata={"crs": "EPSG:4326", "units": "K"},
            exported_metadata={"crs": "EPSG:4326"},
            rel_tol=1e-9,
        )
        self.assertFalse(rep.passed)
        rule_ids = {f.rule_id for f in rep.findings}
        self.assertEqual(rule_ids, {"DVE006", "DVE007", "DVE008"})

    def test_sarif_and_jsonld_outputs_well_formed(self):
        reps = run_builtin_vectors()
        sarif = to_sarif(reps)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 5)
        manifest = to_jsonld_manifest(reps)
        self.assertEqual(manifest["@type"], "prov:Bundle")
        self.assertFalse(manifest["dve:allPassed"])
        self.assertEqual(len(manifest["dve:audits"]), 4)


if __name__ == "__main__":
    unittest.main()
