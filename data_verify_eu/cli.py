"""Command-line entry point for data-verify-eu."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List

from . import (
    AuditReport,
    audit_dataset,
    to_jsonld_manifest,
    to_sarif,
    verify_switching_equivalence,
)


def run_builtin_vectors() -> List[AuditReport]:
    """Execute deterministic EU Data Act & ETSI TR 104 180 demonstration vectors."""
    reports: List[AuditReport] = []

    # Vector 1: Compliant European Earth Observation dataset (PASS)
    eo_schema = {
        "id": {"type": "string", "nullable": False},
        "observed_at": {"type": "timestamp", "nullable": False},
        "temp_kelvin": {"type": "number", "nullable": False},
        "station_region": {"type": "string", "nullable": False},
    }
    eo_meta = {
        "license": "CC-BY-4.0",
        "crs_or_domain": "EPSG:4326",
        "units": "K (SI Kelvin)",
    }
    eo_source = [
        {"id": "DE-MR-001", "observed_at": "2026-12-28T10:00:00Z", "temp_kelvin": 274.1528391042, "station_region": "Hesse"},
        {"id": "DE-MR-002", "observed_at": "2026-12-28T11:00:00Z", "temp_kelvin": 275.4019283746, "station_region": "Hesse"},
        {"id": "EU-BE-003", "observed_at": "2026-12-28T11:00:00Z", "temp_kelvin": 276.8812345678, "station_region": "Brussels"},
    ]
    reports.append(audit_dataset("eu-eo-compliant-dataspace", eo_source, eo_schema, metadata=eo_meta))
    reports.append(
        verify_switching_equivalence(
            "eu-eo-switching-lossless",
            eo_source,
            eo_source,
            numeric_fields=["temp_kelvin"],
            source_metadata=eo_meta,
            exported_metadata=eo_meta,
        )
    )

    # Vector 2: Silent FP64->FP32 truncation + CRS/unit drop during Cloud Switching (FAIL — catches DVE007 & DVE008!)
    eo_corrupted = [
        {"id": "DE-MR-001", "observed_at": "2026-12-28T10:00:00Z", "temp_kelvin": 274.15283203125, "station_region": "Hesse"},
        {"id": "DE-MR-002", "observed_at": "2026-12-28T11:00:00Z", "temp_kelvin": 275.40191650390625, "station_region": "Hesse"},
        {"id": "EU-BE-003", "observed_at": "2026-12-28T11:00:00Z", "temp_kelvin": 276.8812255859375, "station_region": "Brussels"},
    ]
    reports.append(
        verify_switching_equivalence(
            "eu-cloud-switching-fp32-drift",
            eo_source,
            eo_corrupted,
            numeric_fields=["temp_kelvin"],
            source_metadata=eo_meta,
            exported_metadata={"license": "CC-BY-4.0"},  # dropped CRS & units!
            rel_tol=1e-9,
        )
    )

    # Vector 3: Data-space export with duplicate key, naive timestamp & unmasked PII (FAIL — catches DVE002/004/005!)
    bad_rows = [
        {"id": "REC-1", "observed_at": "2026-12-28 10:00:00", "temp_kelvin": 274.1, "station_region": "contact: operator@example.eu"},
        {"id": "REC-1", "observed_at": "2026-12-28T11:00:00Z", "temp_kelvin": 275.2, "station_region": "Hesse"},
    ]
    reports.append(audit_dataset("eu-dataspace-quality-defects", bad_rows, eo_schema, metadata=eo_meta))
    return reports


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="data-verify-eu",
        description="Deterministic EU Data Act & ETSI TR 104 180 / EN 304 311 Conformance Verifier",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in EU Data Act & ETSI Q-DATAI conformance vectors")
    parser.add_argument("--sarif-out", type=Path, help="Write OASIS SARIF 2.1.0 output JSON")
    parser.add_argument("--manifest-out", type=Path, help="Write DCAT/JSON-LD provenance manifest JSON")
    args = parser.parse_args(argv)

    reports = run_builtin_vectors()
    sarif = to_sarif(reports)
    manifest = to_jsonld_manifest(reports)

    if args.sarif_out:
        args.sarif_out.parent.mkdir(parents=True, exist_ok=True)
        args.sarif_out.write_text(json.dumps(sarif, indent=2), encoding="utf-8")
    if args.manifest_out:
        args.manifest_out.parent.mkdir(parents=True, exist_ok=True)
        args.manifest_out.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    for rep in reports:
        status = "PASS" if rep.passed else "FAIL"
        print(f"[{status}] {rep.dataset_id}: {len(rep.findings)} findings | sha256={rep.dataset_sha256[:12]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
