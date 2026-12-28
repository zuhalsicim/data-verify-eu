# DATA-VERIFY-EU (v0.1 Baseline Proof-of-Concept)

**Deterministic Data-Quality, Cloud/Edge Switching Equivalence & Machine-Readable Conformance Verifier (`SARIF 2.1.0` + `DCAT/PROV JSON-LD`)**

- **Live Zero-CDN Browser Sandbox:** https://zuhalsicimkaradavut.com/data-verify-eu/
- **License:** Apache-2.0 (zero external runtime dependencies; Python 3.10+ stdlib + zero-CDN browser sandbox)
- **Target European & International Standards Alignment:**
  - **EU Data Act** (Regulation (EU) 2023/2854, Articles 33–35) & **Mandate M/614**
  - **CEN/CLC/JTC 25** (WG 2 Dataspaces, WG 3 Data Management & Governance, WG 4 Cloud & Edge) via German mirror committee **DIN `NA 043-01-38 AA`**
  - **ISO/IEC JTC 1/SC 38** (Cloud Computing & Distributed Platform Portability)
  - **ETSI TC DATA** (`ETSI TR 104 180` V1.1.1 — 18 Quantitative Data Quality Metrics, `ETSI TR 104 409`, `DEN/DATA-00304311` / `EN 304 311` Q-DATAI Framework)
  - **OASIS SARIF 2.1.0** & **W3C DCAT / PROV-O JSON-LD**

## Why This Exists
When datasets move across cloud/edge providers or Common European Data Spaces, standard transfer checksums pass even while silent **FP64→FP32 numerical truncation**, **duplicate keys**, **naive timestamp timezone loss**, **unmasked PII**, or **dropped CRS/unit metadata** break EU Data Act functional equivalence. `data-verify-eu` provides a lightweight, deterministic, CI-automatable conformance baseline demonstrating executable checks for rules **`DVE001`–`DVE008`**.

## Quick Start (Zero Dependencies)
```bash
python -m unittest discover -s tests -v
python -m data_verify_eu.cli --demo --sarif-out artifacts/demo.sarif.json --manifest-out artifacts/demo.jsonld
```

## Conformance Rule Matrix (`DVE001`–`DVE008`)
| Rule | Check | Standards Reference |
| :--- | :--- | :--- |
| `DVE001` | Completeness threshold breach | `ETSI TR 104 180` (Completeness) / `CEN/CLC/JTC 25` WG 3 |
| `DVE002` | Duplicate primary key violation | `ETSI TR 104 180` (Uniqueness) / `CEN/CLC/JTC 25` WG 3 |
| `DVE003` | Schema type / nullability violation | EU Data Act Art. 33 / `CEN/CLC/JTC 25` WG 2–3 |
| `DVE004` | Missing ISO-8601 UTC/offset timezone | `ETSI TR 104 180` (Timeliness) / `ISO/IEC JTC 1/SC 38` |
| `DVE005` | Unmasked PII (email / IBAN) leak | `ETSI TR 104 180` (Privacy) / EU Data Act & GDPR |
| `DVE006` | Cloud/edge switching cardinality/key loss | EU Data Act Art. 35 / `CEN/CLC/JTC 25` WG 4 / `SC 38` |
| `DVE007` | Silent FP64→FP32/FP16 numerical precision drift | EU Data Act Art. 35 / `ETSI TR 104 180` (Accuracy) |
| `DVE008` | Dropped units / CRS / DCAT provenance metadata | EU Data Act Art. 33 / `ETSI TR 104 409` / `CEN/CLC/JTC 25` WG 3 |
