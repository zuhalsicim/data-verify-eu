"""
data_verify_eu — Deterministic Data-Quality, Cloud/Edge Switching Equivalence
and Machine-Readable Conformance Verifier (SARIF 2.1.0 + JSON-LD) aligned with:
  - EU Data Act (Regulation (EU) 2023/2854, Articles 33-35)
  - CEN/CLC/JTC 25 (Mandate M/614: WG 3 Data Governance & WG 4 Cloud/Edge)
  - ISO/IEC JTC 1/SC 38 (Cloud Portability & Interoperability)
  - ETSI TC DATA (ETSI TR 104 180 V1.1.1 / DEN/DATA-00304311 EN 304 311 Q-DATAI)

Zero external dependencies (Python 3.10+ standard library only). Apache-2.0 License.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

__version__ = "0.1.0"

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")
ISO_TZ_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$")

RULES: Dict[str, Dict[str, str]] = {
    "DVE001": {
        "name": "CompletenessThresholdBreach",
        "shortDescription": "ETSI TR 104 180 / EN 304 311 completeness ratio below normative threshold",
        "standardRef": "ETSI TR 104 180 (Completeness) / CEN-CLC JTC 25 WG 3",
        "severity": "error",
    },
    "DVE002": {
        "name": "DuplicatePrimaryKeyViolation",
        "shortDescription": "Duplicate entity keys detected in exported dataset",
        "standardRef": "ETSI TR 104 180 (Uniqueness & Consistency) / CEN-CLC JTC 25 WG 3",
        "severity": "error",
    },
    "DVE003": {
        "name": "SchemaTypeConformanceFailure",
        "shortDescription": "Field value violates declared DCAT/schema data type or nullability",
        "standardRef": "EU Data Act Art. 33 / CEN-CLC JTC 25 WG 2 & WG 3",
        "severity": "error",
    },
    "DVE004": {
        "name": "TimestampTimezoneLoss",
        "shortDescription": "Timestamp lacks explicit ISO-8601 UTC/offset timezone preservation",
        "standardRef": "ETSI TR 104 180 (Timeliness) / ISO-IEC JTC 1 SC 38 Portability",
        "severity": "warning",
    },
    "DVE005": {
        "name": "UnmaskedPersonalDataLeak",
        "shortDescription": "Potential unmasked PII (email/IBAN) detected in public data-space export",
        "standardRef": "ETSI TR 104 180 (Privacy) / EU Data Act & GDPR",
        "severity": "error",
    },
    "DVE006": {
        "name": "SwitchingRowOrKeyLoss",
        "shortDescription": "Cloud/edge switching export lost or altered record cardinality or primary keys",
        "standardRef": "EU Data Act Art. 35 (Functional Equivalence) / CEN-CLC JTC 25 WG 4 / ISO-IEC JTC 1 SC 38",
        "severity": "error",
    },
    "DVE007": {
        "name": "NumericalPrecisionDrift",
        "shortDescription": "Silent FP64->FP32/FP16 numerical precision loss or NaN/Inf introduced during switching",
        "standardRef": "EU Data Act Art. 35 / ETSI TR 104 180 (Accuracy & Reliability)",
        "severity": "error",
    },
    "DVE008": {
        "name": "SemanticMetadataLoss",
        "shortDescription": "Required physical units, CRS, or provenance metadata dropped during portability export",
        "standardRef": "EU Data Act Art. 33 / CEN-CLC JTC 25 WG 3 (DCAT) / ETSI TR 104 409",
        "severity": "error",
    },
}


@dataclass
class Finding:
    rule_id: str
    severity: str
    message: str
    location: str
    standard_ref: str
    metric_value: Optional[float] = None
    threshold: Optional[float] = None


@dataclass
class AuditReport:
    dataset_id: str
    timestamp_utc: str
    tool_version: str
    record_count: int
    metrics: Dict[str, Any]
    findings: List[Finding] = field(default_factory=list)
    passed: bool = True
    dataset_sha256: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "dataset_id": self.dataset_id,
            "timestamp_utc": self.timestamp_utc,
            "tool_version": self.tool_version,
            "record_count": self.record_count,
            "dataset_sha256": self.dataset_sha256,
            "passed": self.passed,
            "metrics": self.metrics,
            "findings": [asdict(f) for f in self.findings],
        }


def canonical_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _is_null(v: Any) -> bool:
    if v is None:
        return True
    if isinstance(v, str) and v.strip() == "":
        return True
    if isinstance(v, float) and (math.isnan(v) or math.isinf(v)):
        return True
    return False


def audit_dataset(
    dataset_id: str,
    records: Sequence[Dict[str, Any]],
    schema: Dict[str, Dict[str, Any]],
    primary_key: str = "id",
    metadata: Optional[Dict[str, Any]] = None,
    required_metadata_keys: Sequence[str] = ("license", "crs_or_domain", "units"),
    completeness_min: float = 0.98,
    scan_pii: bool = True,
) -> AuditReport:
    """Audit a single dataset against ETSI TR 104 180 / EN 304 311 & Data Act Art. 33 metrics."""
    findings: List[Finding] = []
    n_rows = len(records)
    fields = list(schema.keys())
    total_cells = n_rows * len(fields) if n_rows and fields else 1
    non_null_cells = 0
    seen_keys = set()
    dup_keys = 0
    type_errors = 0
    tz_warnings = 0
    pii_hits = 0

    for idx, row in enumerate(records):
        pk = row.get(primary_key)
        if pk is not None:
            if pk in seen_keys:
                dup_keys += 1
                findings.append(
                    Finding(
                        rule_id="DVE002",
                        severity="error",
                        message=f"Duplicate primary key '{pk}' at row {idx}.",
                        location=f"{dataset_id}:row[{idx}].{primary_key}",
                        standard_ref=RULES["DVE002"]["standardRef"],
                    )
                )
            seen_keys.add(pk)

        for col, spec in schema.items():
            val = row.get(col)
            if not _is_null(val):
                non_null_cells += 1
            elif not spec.get("nullable", True):
                type_errors += 1
                findings.append(
                    Finding(
                        rule_id="DVE003",
                        severity="error",
                        message=f"Non-nullable field '{col}' is null/empty at row {idx}.",
                        location=f"{dataset_id}:row[{idx}].{col}",
                        standard_ref=RULES["DVE003"]["standardRef"],
                    )
                )
                continue

            if val is None:
                continue

            expected = spec.get("type", "string")
            if expected == "number":
                if isinstance(val, bool) or not isinstance(val, (int, float)) or math.isnan(val) or math.isinf(val):
                    type_errors += 1
                    findings.append(
                        Finding(
                            rule_id="DVE003",
                            severity="error",
                            message=f"Field '{col}' expected finite number, got {type(val).__name__} ({val!r}) at row {idx}.",
                            location=f"{dataset_id}:row[{idx}].{col}",
                            standard_ref=RULES["DVE003"]["standardRef"],
                        )
                    )
            elif expected == "timestamp":
                if not isinstance(val, str) or not ISO_TZ_RE.match(val):
                    tz_warnings += 1
                    findings.append(
                        Finding(
                            rule_id="DVE004",
                            severity="warning",
                            message=f"Timestamp '{col}'='{val}' lacks explicit ISO-8601 timezone offset at row {idx}.",
                            location=f"{dataset_id}:row[{idx}].{col}",
                            standard_ref=RULES["DVE004"]["standardRef"],
                        )
                    )
            elif expected == "string":
                if not isinstance(val, str):
                    type_errors += 1
                    findings.append(
                        Finding(
                            rule_id="DVE003",
                            severity="error",
                            message=f"Field '{col}' expected string, got {type(val).__name__} at row {idx}.",
                            location=f"{dataset_id}:row[{idx}].{col}",
                            standard_ref=RULES["DVE003"]["standardRef"],
                        )
                    )
                elif scan_pii and (EMAIL_RE.search(val) or IBAN_RE.search(val)):
                    pii_hits += 1
                    findings.append(
                        Finding(
                            rule_id="DVE005",
                            severity="error",
                            message=f"Potential unmasked personal identifier (email/IBAN) in '{col}' at row {idx}.",
                            location=f"{dataset_id}:row[{idx}].{col}",
                            standard_ref=RULES["DVE005"]["standardRef"],
                        )
                    )

    completeness = round(non_null_cells / total_cells, 6) if n_rows else 0.0
    if completeness < completeness_min:
        findings.append(
            Finding(
                rule_id="DVE001",
                severity="error",
                message=f"Completeness ratio {completeness:.4f} is below normative minimum {completeness_min:.4f}.",
                location=f"{dataset_id}:dataset",
                standard_ref=RULES["DVE001"]["standardRef"],
                metric_value=completeness,
                threshold=completeness_min,
            )
        )

    meta = metadata or {}
    missing_meta = [k for k in required_metadata_keys if not meta.get(k)]
    for mk in missing_meta:
        findings.append(
            Finding(
                rule_id="DVE008",
                severity="error",
                message=f"Required portability/DCAT metadata key '{mk}' is missing.",
                location=f"{dataset_id}:metadata.{mk}",
                standard_ref=RULES["DVE008"]["standardRef"],
            )
        )

    uniqueness = round(len(seen_keys) / n_rows, 6) if n_rows else 1.0
    metrics = {
        "etsi_tr_104_180_completeness": completeness,
        "etsi_tr_104_180_uniqueness": uniqueness,
        "etsi_tr_104_180_schema_errors": type_errors,
        "etsi_tr_104_180_timeliness_tz_warnings": tz_warnings,
        "etsi_tr_104_180_privacy_pii_leaks": pii_hits,
        "dcat_missing_metadata_keys": missing_meta,
    }
    passed = all(f.severity != "error" for f in findings)
    return AuditReport(
        dataset_id=dataset_id,
        timestamp_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        tool_version=__version__,
        record_count=n_rows,
        metrics=metrics,
        findings=findings,
        passed=passed,
        dataset_sha256=canonical_sha256({"records": list(records), "metadata": meta}),
    )


def verify_switching_equivalence(
    dataset_id: str,
    source_records: Sequence[Dict[str, Any]],
    exported_records: Sequence[Dict[str, Any]],
    numeric_fields: Sequence[str],
    primary_key: str = "id",
    source_metadata: Optional[Dict[str, Any]] = None,
    exported_metadata: Optional[Dict[str, Any]] = None,
    rel_tol: float = 1e-9,
    abs_tol: float = 1e-12,
) -> AuditReport:
    """
    Verify EU Data Act Article 35 functional & numerical equivalence between a
    source cloud/edge dataset and its post-switching exported counterpart.
    """
    findings: List[Finding] = []
    src_map = {r.get(primary_key): r for r in source_records}
    exp_map = {r.get(primary_key): r for r in exported_records}

    missing_keys = sorted(str(k) for k in set(src_map.keys()) - set(exp_map.keys()))
    extra_keys = sorted(str(k) for k in set(exp_map.keys()) - set(src_map.keys()))
    if len(source_records) != len(exported_records) or missing_keys or extra_keys:
        findings.append(
            Finding(
                rule_id="DVE006",
                severity="error",
                message=(
                    f"Record/key mismatch across cloud switching: source={len(source_records)}, "
                    f"exported={len(exported_records)}, missing={missing_keys[:5]}, extra={extra_keys[:5]}."
                ),
                location=f"{dataset_id}:switching_cardinality",
                standard_ref=RULES["DVE006"]["standardRef"],
            )
        )

    max_rel_err = 0.0
    max_abs_err = 0.0
    drift_count = 0
    for key, s_row in src_map.items():
        if key not in exp_map:
            continue
        e_row = exp_map[key]
        for col in numeric_fields:
            sv = s_row.get(col)
            ev = e_row.get(col)
            if sv is None and ev is None:
                continue
            if sv is None or ev is None or not isinstance(ev, (int, float)) or math.isnan(ev) or math.isinf(ev):
                drift_count += 1
                findings.append(
                    Finding(
                        rule_id="DVE007",
                        severity="error",
                        message=f"Numeric corruption on key '{key}', field '{col}': source={sv!r} -> exported={ev!r}.",
                        location=f"{dataset_id}:key[{key}].{col}",
                        standard_ref=RULES["DVE007"]["standardRef"],
                    )
                )
                continue
            abs_err = abs(float(sv) - float(ev))
            rel_err = abs_err / max(abs(float(sv)), 1e-15)
            max_abs_err = max(max_abs_err, abs_err)
            max_rel_err = max(max_rel_err, rel_err)
            if abs_err > abs_tol and rel_err > rel_tol:
                drift_count += 1
                findings.append(
                    Finding(
                        rule_id="DVE007",
                        severity="error",
                        message=(
                            f"Silent precision drift on key '{key}', field '{col}': "
                            f"source={sv} vs exported={ev} (rel_err={rel_err:.3e} > tol={rel_tol:.1e})."
                        ),
                        location=f"{dataset_id}:key[{key}].{col}",
                        standard_ref=RULES["DVE007"]["standardRef"],
                        metric_value=rel_err,
                        threshold=rel_tol,
                    )
                )

    s_meta = source_metadata or {}
    e_meta = exported_metadata or {}
    dropped_meta = [k for k, v in s_meta.items() if e_meta.get(k) != v]
    for mk in dropped_meta:
        findings.append(
            Finding(
                rule_id="DVE008",
                severity="error",
                message=f"Metadata '{mk}' altered/dropped during export: {s_meta.get(mk)!r} -> {e_meta.get(mk)!r}.",
                location=f"{dataset_id}:metadata.{mk}",
                standard_ref=RULES["DVE008"]["standardRef"],
            )
        )

    metrics = {
        "source_records": len(source_records),
        "exported_records": len(exported_records),
        "missing_keys_count": len(missing_keys),
        "max_relative_error": max_rel_err,
        "max_absolute_error": max_abs_err,
        "precision_drift_violations": drift_count,
        "dropped_or_altered_metadata": dropped_meta,
    }
    passed = all(f.severity != "error" for f in findings)
    return AuditReport(
        dataset_id=dataset_id,
        timestamp_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        tool_version=__version__,
        record_count=len(exported_records),
        metrics=metrics,
        findings=findings,
        passed=passed,
        dataset_sha256=canonical_sha256({"source": list(source_records), "exported": list(exported_records)}),
    )


def to_sarif(reports: Sequence[AuditReport]) -> Dict[str, Any]:
    """Export conformance findings as an OASIS SARIF 2.1.0 document."""
    rules_list = [
        {
            "id": rid,
            "name": meta["name"],
            "shortDescription": {"text": meta["shortDescription"]},
            "properties": {"standardReference": meta["standardRef"]},
        }
        for rid, meta in RULES.items()
    ]
    results = []
    for rep in reports:
        for f in rep.findings:
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": f.severity,
                    "message": {"text": f.message},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f.location},
                            }
                        }
                    ],
                    "properties": {
                        "datasetId": rep.dataset_id,
                        "standardReference": f.standard_ref,
                        "metricValue": f.metric_value,
                        "threshold": f.threshold,
                    },
                }
            )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "data-verify-eu",
                        "version": __version__,
                        "informationUri": "https://github.com/zuhalsicim/data-verify-eu",
                        "rules": rules_list,
                    }
                },
                "results": results,
            }
        ],
    }


def to_jsonld_manifest(reports: Sequence[AuditReport]) -> Dict[str, Any]:
    """Export DCAT / JSON-LD machine-readable verification provenance manifest."""
    return {
        "@context": {
            "dcat": "http://www.w3.org/ns/dcat#",
            "dct": "http://purl.org/dc/terms/",
            "prov": "http://www.w3.org/ns/prov#",
            "dve": "https://zuhalsicimkaradavut.com/data-verify-eu/vocab#",
        },
        "@type": "prov:Bundle",
        "dct:title": "DATA-VERIFY-EU Machine-Readable Conformance Provenance Manifest",
        "dct:conformsTo": [
            "EU Data Act Regulation (EU) 2023/2854 Articles 33-35",
            "CEN/CLC/JTC 25 Mandate M/614 (WG 3 & WG 4)",
            "ISO/IEC JTC 1/SC 38 Cloud Portability",
            "ETSI TR 104 180 V1.1.1 / DEN/DATA-00304311 (EN 304 311 Q-DATAI)",
            "OASIS SARIF 2.1.0",
        ],
        "prov:wasGeneratedBy": {
            "@type": "prov:SoftwareAgent",
            "dct:identifier": f"data-verify-eu@{__version__}",
            "dcat:landingPage": "https://github.com/zuhalsicim/data-verify-eu",
        },
        "dve:allPassed": all(r.passed for r in reports),
        "dve:audits": [r.to_dict() for r in reports],
    }
