# PhishTrace: An Explainable Forensic Portal for Email Header and Phishing Analysis

Information Security project | M. Mustafa (23L-0596), Zeeshan Zahid (23L-0645), and Muhammad Hassan Tariq (Roll No. 1001).

PhishTrace is a local email forensic application. It analyzes saved EML evidence, records named rule findings, computes evidence hashes, and provides an explainable classical URL classifier as an advisory signal. It does not visit extracted URLs, render email HTML as active content, or execute attachments.

## Quick start (Windows PowerShell)

Run these commands from the extracted project root. Python 3.13.3 was the verified development environment. Use the repository requirements file; retain the exact working package versions for submission.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python run.py
```

Open http://127.0.0.1:8000. On a fresh instance, the terminal and `instance/FIRST_RUN_CREDENTIALS.txt` contain temporary passwords for `admin`, `analyst` and `viewer`. Change each password at first login; do not share these credentials. To reset an existing password, stop the server and run `python scripts/reset_password.py admin` (substitute the intended account). The database is local; do not delete it merely to recover access.

## Demonstration

As analyst or administrator, upload `fixtures/t1_phish_credential.eml` and `fixtures/t1_legit_statement.eml`. Open Indicators, Machine Learning, Authentication, Links and IOCs & Related Cases. Compare the independent rule verdict and URL advisory scores. Upload `t5_same_msgid_altered.eml` and `t1_phish_attachment.eml` to demonstrate correlation and attachment hashing. Export JSON and HTML reports, and IOC JSON. As administrator, inspect audit and integrity pages. The restricted viewer has summary access only; full evidence and exports require authorization.

## Verify installation

```powershell
python -m pytest -o addopts="" -ra
node --check static/app.js
python -c "from app.engine.url_classifier import load_model; m,d=load_model(); print(d['model_name'],d['model_version'],d['threshold'])"
python -u scripts/evaluate_hybrid.py
```

Last verified baseline: 176 tests passed, one non-blocking Starlette/httpx deprecation warning; model `hannousse_random_forest`, version `8ae817c90045`, threshold `0.43004552194970375`; policy 3.0.0. Node.js is needed for the optional JavaScript syntax check, not runtime. Do not rerun training to launch the application. `evaluate_hybrid.py` writes current evaluation outputs; preserve historical copies first.

## Required runtime and test artifacts

Keep `app/`, `static/`, `fixtures/`, `tests/`, `scripts/`, `run.py`, `pytest.ini`, `requirements.txt`, `models/` and `reports/ml/`. The deployed loader requires `models/candidates/hannousse_random_forest.joblib`, its metadata, `reports/ml/robust/validation_results.json`, `dataset_audit.json` and `split_manifest.csv`. The original loader is retained for historical tests and experiments; retain its artifacts and `reports/ml/dataset_summary.json`. Preserve all saved benchmark reports for the performance dashboard and tests. Do not use untrusted joblib files. Raw training CSVs and processed NPZ are not needed for normal inference; see `docs/11_ml_methodology.md` for reproduction.

## Configuration and privacy

The default server binds to loopback only. The original internal `MF_` environment variables, `mf_session` cookie and `mailforensics.db` filename are retained for compatibility. Defaults include 2 MiB uploads, 500 URLs, 25 attachments, 200 MIME parts and 500 header lines. The local instance contains sensitive material; exclude `instance/`, `.env`, credentials, backups, private emails, `.venv/` and caches from submission. Keep `.env.example` only after checking that it contains no real secrets. Do not expose the development server publicly.

## Documentation

See `docs/08_final_report.md` for the consolidated report; `docs/02_architecture.md`, `docs/03_threat_model.md`, `docs/04_test_plan.md` and `docs/11_ml_methodology.md` for technical details. The URL benchmark is 88.11% accurate on 1,691 held-out Hannousse URLs; the rule-led email benchmark is 95.95% accurate on 74 synthetic emails. These are separate tasks and not operational accuracy estimates. ML does not improve the automatic email verdict on the evaluated corpus.
