# PhishTrace: An Explainable Forensic Portal for Email Header and Phishing Analysis

Information Security project | M. Mustafa (23L-0596), Zeeshan Zahid (23L-0645), Muhammad Hassan Tariq (Roll No. 1001) | 27 November 2026

## 1. Introduction and objectives

PhishTrace is a locally deployable email forensic portal that converts saved EML evidence into transparent findings, an explainable assessment and an exportable investigation record. Its purpose is to help an analyst inspect the evidence behind a decision instead of relying on an unexplained phishing label.

The original proposal identified seven core requirements: safe upload, header timeline, authentication result parsing, static URL analysis, attachment hashing, case notes and report generation. Following the instructor’s feedback, classical machine learning was added as an essential component. The final implementation also includes a model evaluation dashboard and exact-match IOC correlation.

### Objectives

- Provide an end-to-end workflow from EML upload to forensic report export.
- Link detection decisions to named rules, weights and recorded evidence.
- Preserve original evidence and record security-relevant actions.
- Train and evaluate a classical URL classifier using reproducible domain-disjoint splits.
- Provide independent ML explanations without allowing unreliable URL predictions to override forensic decisions.

### Scope

The system runs on an ordinary laptop using Python, FastAPI, SQLite, JavaScript, the standard email parser, BeautifulSoup and scikit-learn. No paid services, external website interaction, active payload execution, production hosting or live cryptographic authentication verification are required.

## 2. Functional requirements and design

| Requirement | Implementation |
| --- | --- |
| FR-1: Safe upload | Server-side validation, size and structure limits, original evidence SHA-256, duplicate detection. |
| FR-2: Header timeline | Received-hop extraction and chronological anomaly indicators. |
| FR-3: Authentication | Recorded SPF, DKIM and DMARC claims; sender impersonation and mismatch indicators. |
| FR-4: URL analysis | Static lexical and mismatch rules; 32-feature classical URL classifier. |
| FR-5: Attachment hashing | Static metadata and cryptographic hashes; attachments never executed. |
| FR-6: Case notes | Authorized investigation notes with recognizable-secret redaction. |
| FR-7: Reports | Escaped HTML and JSON, best-effort privacy reduction and canonical SHA-256 checksum. |
| Extensions | ML performance dashboard, IOC inventory, export and related-case correlation. |

### Rule-based decision

The score is the sum of weights of distinct enabled rules, capped at 100. The default thresholds are 30 for suspicious and 60 for phishing. Administrators may change rules through versioned configuration. Each result retains its rule findings, weights, severity, version and recommended action. Triage is a separate analyst-controlled status.

### Roles

Administrators manage users, rules, audit and integrity in addition to investigation. Analysts can investigate, annotate, reanalyze and export. Viewers have restricted summary access. Server-side checks enforce authorization independently of the browser.

## 3. Architecture and trust boundaries

The system follows a layered architecture with a browser interface, an API/service layer, a forensic engine, a repository and offline evaluation fixtures. ML inference and IOC correlation are independent components rather than replacements for the rule engine.

![Figure 1. Logical application architecture.](diagrams/architecture.png)

The API accepts untrusted input and validates the session, role and request. The service coordinates evidence retention and analysis. SQLite stores cases, analyses, notes, rules, users, sessions and audit events. Raw EML bytes are retained separately. Model artifacts and feature metadata must originate from a trusted local distribution.

## 4. Data flow and evidence handling

![Figure 2. Data-flow diagram with application trust boundary.](diagrams/dfd.png)

Original evidence is hashed and preserved. Duplicate evidence is identified using SHA-256. Distinct EML files sharing a recorded Message-ID may be retained as separate cases. Reanalysis adds a historical record instead of rewriting the original evidence. Stored data is accessed through authorized service operations.

URL strings and attachment contents are handled offline. The system does not resolve or visit extracted links, verify authentication via DNS, or execute attachments. Reports use escaped output and privacy filtering; IOC exports omit full URLs, bodies, mailbox addresses and raw Message-IDs. These controls reduce risk but do not guarantee anonymity.

## 5. Classical machine learning methodology

The original PhiUSIIL experiment used 234,891 cleaned records and domain-separated partitions. Although its Random Forest achieved 97.87% internal test accuracy, all legitimate training URLs were HTTPS homepages. Subsequent diagnostics showed that this structural shortcut caused excessive warnings on other URL structures.

LegitPhish was audited rather than merged: 61,844 records remained after excluding overlapping domains, of which only 275 were legitimate. The imbalance did not address the original limitation. The Hannousse dataset supplied both legitimate and phishing non-root and HTTP URLs.

| Hannousse partition | URLs | Legitimate | Phishing | Domains |
| --- | --- | --- | --- | --- |
| Train | 5,073 | 2,621 | 2,452 | 3,525 |
| Validation | 1,692 | 874 | 818 | 1,164 |
| Test | 1,691 | 874 | 817 | 1,091 |

The source contained 11,430 URLs. Cleaning retained 11,411 and removal of domains present in PhiUSIIL left 8,456 records. Labels were standardized to 0 for legitimate and 1 for phishing. Grouped five-fold stratification (seed 42) assigned fold 0 to testing, fold 1 to validation and the remaining folds to training. No domain overlap occurred between partitions.

### Features and model selection

Thirty-two lexical features cover lengths, character ratios, separators, domain structure, HTTPS, explicit scheme, IP hosts, user information, ports, punycode, shorteners, suspicious terms, path depth and entropy. Precomputed website features were not used. Logistic Regression used standardized features, balanced weights and 2,000 maximum iterations. Random Forest used 100 trees, maximum depth 18, minimum leaf size 2 and balanced weights.

Thresholds maximized validation F1. Random Forest achieved validation F1 0.87279 versus 0.82426 for Logistic Regression and was selected before testing. Its threshold is 0.43004552194970375 and the frozen artifact version is 8ae817c90045.

## 6. URL benchmark and explainability

All three models were evaluated on the same 1,691 held-out Hannousse URLs. The original model is a cross-source transfer baseline; the candidates are evaluated within the Hannousse source on unseen domains. These results are not estimates of contemporary operational accuracy.

| Metric | Original RF | Hannousse LR | Hannousse RF |
| --- | --- | --- | --- |
| Accuracy | 58.19% | 80.43% | 88.11% |
| Precision | 53.64% | 73.82% | 85.16% |
| Recall | 99.14% | 92.17% | 91.31% |
| F1 | 69.62% | 81.98% | 88.13% |
| ROC-AUC | 66.50% | 92.38% | 95.45% |
| False-positive rate | 80.09% | 30.55% | 14.87% |
| False-negative rate | 0.86% | 7.83% | 8.69% |

| Model | TP | TN | FP | FN |
| --- | --- | --- | --- | --- |
| Original RF | 810 | 174 | 700 | 7 |
| Hannousse LR | 753 | 607 | 267 | 64 |
| Hannousse RF | 746 | 744 | 130 | 71 |

The candidate reduces errors from 707 to 201 on the common test set and reduces legitimate non-root FPR from 100% to 22.81%. The trade-off is a higher false-negative rate; homepage phishing FNR remains 43.55%. RF training took 0.9553 seconds in the reported run.

### Local explanations

Tree-path changes in class probability are accumulated per feature and averaged over the forest. The baseline plus contributions reconstructs the raw score. All 79 candidate URL explanations were generated with a maximum reconstruction error of 2.22 × 10⁻¹⁶. The contributions describe model behavior, not causal effects.

## 7. Email evaluation and Hybrid V3

The email corpus contains 74 synthetic messages, 37 legitimate and 37 phishing. Suspicious and phishing verdicts count as positive. ML-only metrics use only the 64 emails with scored URLs. The two benchmarks must not be conflated.

| Method (email level) | N | Accuracy | F1 | FP | FN |
| --- | --- | --- | --- | --- | --- |
| Rules only | 74 | 95.95% | 95.89% | 1 | 2 |
| Original raw ML | 64 | 43.75% | 60.87% | 36 | 0 |
| Candidate raw ML | 64 | 56.25% | 66.67% | 28 | 0 |
| Candidate + unrestricted escalation* | 74 | 60.81% | 71.29% | 28 | 1 |
| Hybrid V3 (final) | 74 | 95.95% | 95.89% | 1 | 2 |

*Counterfactual experiment only. Unrestricted escalation with the candidate identifies one additional phishing message but adds 27 false positives. The final system therefore retains the rule verdict and exposes ML warnings independently. The proposal originally anticipated review on disagreement; V3 makes these warnings advisory rather than mandating review for ML-only disagreement because of the observed false positives.

| Final V3 measurement | Result |
| --- | --- |
| Precision / recall | 97.22% / 94.59% |
| TP / TN / FP / FN | 35 / 36 / 1 / 2 |
| ML-scored emails / abstentions | 64 / 10 |
| URLs scored / warning emails | 79 / 56 |
| Signal differences / automatic escalations | 28 / 0 |
| Mean / p95 pipeline latency | 51.20 / 87.06 ms |
| Mean / p95 ML latency | 41.44 / 71.01 ms |

The final review rate is 48.65%. ML adds investigation evidence but does not improve automatic email classification accuracy on this corpus. Latency excludes browser and HTTP overhead.

## 8. Security analysis and residual risks

| Threat | Mitigation | Residual risk |
| --- | --- | --- |
| Password guessing | Salted PBKDF2, rate limit, lockout | Local secrets; rate limits reset |
| Session theft / CSRF | Random tokens, expiry, HttpOnly, SameSite, CSRF header | Local HTTP is not encrypted |
| Unauthorized access | Server-side role enforcement | No tenant isolation |
| SQL injection | Parameterized queries | New queries need review |
| Stored XSS | Safe DOM text, escaped report, CSP | New rendering paths need review |
| Malformed / oversized input | Size and structural limits | Not exhaustive resource protection |
| SSRF / malware execution | Offline lexical analysis only | Cannot inspect live behavior |
| Evidence / audit tampering | Evidence SHA-256; chained audit hashes | Full storage rewrite or truncation |
| Privacy leakage | Host-only structured links and best-effort text redaction | Free-form data may retain secrets |
| Model substitution | Artifact digest, feature schema and threshold checks | Untrusted joblib is unsafe |
| Misclassification / attribution | Advisory ML, exact IOC matching | Human review remains necessary |

The application is a local academic tool, not a hardened public service. Use only trusted model artifacts, restrict filesystem access, protect passwords and backups, and keep the server bound to loopback. A report digest is not a digital signature; an audit chain needs a separately trusted anchor to reliably detect complete reconstruction or truncation.

## 9. Verification and investigation examples

### Automated validation

The latest verified complete local regression run on 27 November 2026 collected 176 tests and passed all 176 in 62.48 seconds, with a single non-blocking Starlette/httpx deprecation warning. This is the Phase 11 baseline. The post-branding run and complete release archive are separate verification steps.

| Observed demonstration | Measured result |
| --- | --- |
| Credential phishing EML | Rule score 100; 12 findings; 3 unique URLs; maximum ML score 95.33%; phishing verdict retained. |
| Legitimate statement EML | Rule score 0; 2 unique URLs; maximum ML score 83.76%; clean verdict retained; advisory difference displayed. |
| IOC inventory | 8 indicators; 2 comparison cases scanned; 1 related case with 2 shared indicators. |
| Report privacy tests | 8 passed; test secrets removed and hashes preserved. |
| IOC tests | 13 passed; authorization, matching and export verified. |
| Final model policy tests | 12 passed; model integrity, no automatic escalation and report integration. |

### Lessons learned

High within-source accuracy can conceal structural shortcuts. Dataset analysis and grouped splits are more informative than accuracy alone. A URL classifier and an email rule engine answer different questions. Combining both automatically may reduce overall reliability. Local explanations and independent advisory scores make model limitations inspectable without forcing a potentially incorrect decision.

The final clean verdict does not guarantee legitimacy. Two synthetic phishing messages were missed by the rules, including a URL-free business email compromise example. These cases remain documented rather than hidden by threshold tuning.

## 10. Conclusion and references

PhishTrace delivers the seven proposed forensic capabilities plus a trained classical URL classifier, local explanations, an evaluation dashboard, IOC export and related-case matching. The final approach maintains rule-led decisions and provides independent ML evidence. Its 176-test baseline and repeatable experiments support a locally demonstrable academic investigation workflow.

### Limitations and future work

Future evaluation should use independently collected and authorized contemporary URL and email data, assess operational false positives, examine URL-free attacks, and improve resource-exhaustion and privacy testing. Key-backed integrity or trusted external audit anchoring would strengthen evidence authenticity. Deep learning, live website reputation and production deployment are outside the implemented scope.

### Reproduction and supporting evidence

The repository README documents installation and startup. The accompanying methodology records the data preparation, grouped splits, model comparison and evaluation commands. Saved artifacts are located in models/ and reports/ml/. The final archive must retain the provenance files required by model loading and exclude credentials, private evidence, live databases and backups.

### References

1. PhishTrace project proposal, M. Mustafa, Zeeshan Zahid, and Muhammad Hassan Tariq. Original project requirements and scope.

2. PhiUSIIL Phishing URL dataset. UCI Machine Learning Repository, dataset 967. https://archive.ics.uci.edu/dataset/967/phiusil-phishing-url-dataset

3. Hannousse, A., & Yahiouche, S. (2021). Web page phishing detection. Mendeley Data, V3. https://doi.org/10.17632/c2gw7fy2j4.3

4. Hannousse, A., & Yahiouche, S. (2021). Towards benchmark datasets for machine learning based website phishing detection: An experimental study. https://doi.org/10.1016/j.engappai.2021.104347

5. Project-generated evaluation records: reports/ml/robust/, reports/ml/hybrid_evaluation.json, and local regression output dated 27 November 2026.

---

## Appendix A — Individual Contribution Statements

| Member | Roll No. | Role & Primary Deliverables |
|---|---|---|
| M. Mustafa | 23L-0596 | **Classical ML Pipeline, Bias Diagnosis & Evaluation:** Designed and implemented the 32 offline lexical URL features (`app/engine/url_features.py`), curated and audited the PhiUSIIL, LegitPhish, and Hannousse datasets (`scripts/prepare_dataset.py`, `audit_dataset.py`, `audit_external_dataset.py`), diagnosed structural shortcut bias in the initial PhiUSIIL model (`scripts/diagnose_ml.py`), trained and selected the domain-disjoint Hannousse Random Forest using `StratifiedGroupKFold` (`scripts/train_models.py`, `train_robust_models.py`), integrated the trusted model loader, tree-path local explanations, and Hybrid V3 advisory policy (`app/engine/url_classifier.py`, `deployed_model.py`, `ml_scope.py`, `ml_performance.py`), ran hybrid/email benchmarks (`scripts/evaluate_hybrid.py`, `evaluate_candidate_emails.py`), authored `docs/11_ml_methodology.md`, and wrote the ML test suites (`tests/test_ml_*.py`, `tests/test_url_features.py`). |
| Zeeshan Zahid | 23L-0645 | **Backend API, Authentication, Security & Repository Layer:** Implemented the FastAPI HTTP endpoints, CSRF enforcement, security headers, and safe error handling (`app/main.py`, `app/errors.py`, `app/schemas.py`), server-side business logic and RBAC authorization (`app/services.py`), PBKDF2-HMAC-SHA256 password hashing, session lifecycle, and rate limiting/lockout (`app/security.py`), SQLite persistence, content-addressed evidence storage, and the trigger-enforced SHA-256 hash-chained audit log (`app/repository.py`), secret/PII redaction (`app/redact.py`), the 16-threat STRIDE security analysis (`docs/03_threat_model.md`), and the authorization, audit-integrity, rule-governance, and security regression tests (`tests/test_authz.py`, `tests/test_audit.py`, `tests/test_admin_rules.py`, `tests/test_security_regressions.py`). |
| Muhammad Hassan Tariq | 1001 | **Core Forensic Engine, Frontend UI, Reporting & QA:** Built the five-stage deterministic forensic engine (`app/engine/upload.py`, `timeline.py`, `auth_results.py`, `urls.py`, `attachments.py`, `rules.py`, `domains.py`, `pipeline.py`), sanitised JSON/HTML report generation with self-verifying SHA-256 checksums (`app/engine/report.py`), IOC extraction and related-case correlation (`app/engine/ioc.py`, `app/ioc_service.py`), the vanilla HTML/CSS/JS browser interface (`static/index.html`, `static/app.js`, `static/style.css`), synthetic email fixture generation and rule evaluation (`scripts/make_fixtures.py`, `scripts/evaluate.py`), mandatory evaluation tests (`tests/test_t1`–`test_t6`, `tests/test_t_final_robustness.py`, `tests/test_ioc.py`, `tests/test_report_privacy.py`), and system/user/admin documentation (`docs/01_design_specification.md`, `02_architecture.md`, `04_test_plan.md`–`09_demo_script.md`). |

### Statement — M. Mustafa (23L-0596)
I led the classical machine learning extension and evaluation for PhishTrace, covering offline lexical URL feature engineering, dataset auditing, domain-grouped cross-validation, model selection, local tree-path explainability, Hybrid V3 advisory integration, ML performance reporting, and the ML test suites.

### Statement — Zeeshan Zahid (23L-0645)
I led the backend API, authentication, authorization, persistence, and security hardening of PhishTrace, covering FastAPI routing, PBKDF2/session/CSRF controls, server-side RBAC, SQLite storage, the tamper-evident hash-chained audit trail, secret redaction, STRIDE threat modeling, and security/audit tests.

### Statement — Muhammad Hassan Tariq (Roll No. 1001)
I led the rule-based forensic engine, browser interface, reporting, IOC correlation, and QA test fixtures for PhishTrace, covering safe EML parsing, header/auth/URL/attachment analysis, sanitised report export, the frontend dashboard, synthetic evaluation fixtures, mandatory T1–T6/T-final tests, and core documentation.
