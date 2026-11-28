# Team record and project milestones

Project team as stated in the original proposal: M. Mustafa (23L-0596), Zeeshan Zahid (23L-0645), and Muhammad Hassan Tariq (Roll No. 1001).

Development milestones: core forensic and security workflow; static URL feature extraction and classical model training; dataset bias diagnosis and candidate selection; explainable ML integration and advisory policy; performance dashboard; IOC and case correlation; authentication and report privacy hardening; documentation and release verification.

## Team Allocation & Contributions

| Member | Roll No. | Primary Ownership |
|---|---|---|
| M. Mustafa | 23L-0596 | **Classical ML Pipeline & Evaluation:** 32 offline lexical URL features (`app/engine/url_features.py`), PhiUSIIL/LegitPhish/Hannousse dataset curation and bias diagnosis, domain-disjoint `StratifiedGroupKFold` training (`scripts/prepare_dataset.py`, `train_models.py`, `train_robust_models.py`), Logistic Regression & Random Forest benchmarking, Hybrid V3 advisory integration (`app/engine/url_classifier.py`, `deployed_model.py`), tree-path local explanations, ML performance dashboard (`app/engine/ml_performance.py`, `ml_scope.py`), ML test suite (`test_ml_*.py`, `test_url_features.py`), and `docs/11_ml_methodology.md`. |
| Zeeshan Zahid | 23L-0645 | **Backend API, Security & Repository Layer:** FastAPI endpoints and middleware (`app/main.py`), business logic and server-side RBAC (`app/services.py`), PBKDF2-HMAC-SHA256 authentication, session/CSRF/rate-limiting (`app/security.py`), SQLite schema and tamper-evident SHA-256 hash-chained audit log (`app/repository.py`), input schemas, error catalogue, and secret redaction (`app/schemas.py`, `errors.py`, `redact.py`), STRIDE threat model (`docs/03_threat_model.md`), and security/authorization/audit tests (`test_authz.py`, `test_audit.py`, `test_admin_rules.py`, `test_security_regressions.py`). |
| Muhammad Hassan Tariq | 1001 | **Core Forensic Engine, Frontend UI, Reporting & QA:** Rule-based forensic analysis stages (`app/engine/upload.py`, `timeline.py`, `auth_results.py`, `urls.py`, `attachments.py`, `rules.py`, `domains.py`, `pipeline.py`), sanitised HTML/JSON report export (`app/engine/report.py`), IOC extraction and related-case correlation (`app/engine/ioc.py`, `app/ioc_service.py`), vanilla JS/CSS browser interface (`static/index.html`, `app.js`, `style.css`), synthetic fixture generation and rule evaluation (`scripts/make_fixtures.py`, `evaluate.py`), mandatory tests (`test_t1`–`test_t6`, `test_t_final_robustness.py`, `test_ioc.py`, `test_report_privacy.py`), and architecture/user/admin documentation (`docs/01`–`02`, `04`–`09`). |

All three members are prepared to explain the end-to-end forensic workflow, security boundaries, ML methodology, evaluation results, and limitations during the viva demonstration.
