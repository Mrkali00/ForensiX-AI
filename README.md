# ForensiX AI — AI-Assisted Digital Forensics System (Mini Project)

A Streamlit web application that ingests CSV/JSON evidence, flags suspicious artifacts with an
explainable rule engine plus an Isolation-Forest ML layer, verifies SHA-256 integrity, and
generates PDF/CSV investigation reports.

## Run (Windows / Linux)
```
python -m venv venv
venv\Scripts\activate          # Linux/macOS: source venv/bin/activate
pip install -r requirements.txt
python generate_sample_data.py            # creates sample_data/*.csv|json
python generate_multiformat_samples.py    # creates .log .xml .xlsx .db .jsonl samples
python generate_world_samples.py          # 14 formats, 46 people from 42 countries -> sample_data/world/
streamlit run app.py
```
Open http://localhost:8501 → **Evidence Intake** → upload a file from `sample_data/` (or your own).

## Modules (mapped to synopsis)
| Synopsis module | File / page |
|---|---|
| Evidence Upload | `app.py` → Evidence Intake (accepts ANY file type) |
| File reading (any format) | `converter.py` (used automatically by Evidence Intake) |
| Data Preprocessing | `engine.preprocess()` |
| Suspicious Artifact Detection | `engine.detect()` (8 rules) + `engine.ml_anomaly()` |
| Risk Classification | `engine.risk_label()` (High ≥60, Medium ≥30, Low >0) |
| Integrity Verification | `engine.sha256_*`, Integrity Lab page |
| Evidence Search | Evidence Explorer page |
| Report Generation | `report.py`, Reports page |
| Dashboard | Command Center page |
| Storage / chain of custody | `db.py` (SQLite: evidence, findings, audit_log) |

## Detection rules
1. Brute force: ≥5 failed logins per user or IP within 10 min
2. Successful login after a failure burst
3. Off-hours activity (00:00–05:00)
4. Sensitive filenames / archive staging
5. High-impact events (privilege escalation, log cleared, USB, deletes…)
6. Bulk file activity (≥8 file events in 10 min)
7. One user from ≥4 IPs
8. Missing/invalid timestamps

Thresholds are constants at the top of `engine.py`.

## Test without the UI
`python test_engine.py`

Risk labels are triage indicators only — human verification is required.

## Reading any file type (automatic)
`converter.convert_any(name, bytes)` auto-detects the type (magic bytes first, then extension) and returns a
forensic-schema CSV and JSON (`timestamp,user,event_type,filename,ip_address,status,raw,source`).

| Input | How it is handled |
|---|---|
| CSV / TSV / JSON / JSONL | columns auto-mapped (time, username, action, src_ip…) |
| XLSX / ODS | every sheet merged |
| XML (incl. Windows event XML) | repeating elements flattened to rows |
| HTML | tables extracted, else page text |
| TXT / LOG | syslog, Apache and ISO-timestamp lines parsed into fields |
| DOCX / PPTX / PDF | text extracted then parsed like a log |
| SQLite .db | every table read |
| ZIP | each member converted and merged |
| Unknown binary / EVTX | printable strings + a metadata record |

Rules: the ORIGINAL file is hashed and never changed; timestamps are never invented (records without
one are kept blank and flagged); syslog lines without a year assume the current year and say so.
Run `python test_converter.py` to test every format.

## World sample evidence (`sample_data/world/`)
46 fictional users with names from 42 countries, delivered as CSV, TSV, JSON, JSONL, XML, XLSX, syslog,
Apache log, SQLite, HTML, TXT, PDF, DOCX and ZIP. Every file contains the same five planted scenarios
(brute force + takeover, midnight data theft with USB and log clearing, one account from five IPs,
odd-hour account creation, off-hours deletions). All data is fictional.
