# Test plan and verified results

Latest full local run: Python 3.13.3, pytest 9.2.0, 27 November 2026. 176 collected and passed, zero failed; 62.48 seconds; one Starlette/httpx deprecation warning. This is the Phase 11 baseline, not a claim of a fresh post-branding run.

| Test group | Count | Actual result |
|---|---:|---|
| Admin rules | 5 | Passed |
| Audit | 5 | Passed |
| Authorization | 27 | Passed |
| Engine units | 18 | Passed |
| Notes / report | 4 | Passed |
| IOC | 13 | Passed |
| ML final policy | 12 | Passed |
| ML integration | 18 | Passed |
| ML performance | 5 | Passed |
| ML scope | 9 | Passed |
| Report privacy | 8 | Passed |
| Security regressions | 10 | Passed |
| T1 legitimate/phishing | 4 | Passed |
| T2 malformed | 4 | Passed |
| T3 encoded | 2 | Passed |
| T4 misleading links | 2 | Passed |
| T5 duplicates | 2 | Passed |
| T6 evidence hashing | 3 | Passed |
| Final robustness | 9 | Passed |
| URL features | 16 | Passed |
| Total | 176 | Passed |

## Functional evidence and manual verification
| Input / operation | Expected | Observed or status |
|---|---|---|
| `t1_phish_credential.eml` | Phishing; named findings; ML advisory | Live: score 100, 12 indicators, 3 unique URLs, max ML 95.33% |
| `t1_legit_statement.eml` | Clean; ML not allowed to override | Live: score 0, 2 unique URLs, max ML 83.76%, signal difference |
| IOC tab of legitimate case | Typed inventory and related cases | Live: 8 indicators, 2 cases scanned, 1 related case with 2 shared values |
| Malformed/encoded/misleading/duplicate fixtures | Safe rejection or intended findings | Automated groups passed |
| Unauthorized IOC and performance endpoints | 401/403 | Automated tests passed |
| Privacy-reduced report export | Secrets removed in test cases; hashes intact | Automated tests passed |
| Final branding, dashboard rendering, expanded explanations, live downloads, audit/integrity | Expected UI behavior | Verify on final package; not all final browser outputs supplied |

Run `python -m pytest -o addopts="" -ra` and `node --check static/app.js` from project root. Use `python -u scripts/evaluate_hybrid.py` to regenerate current benchmark results. Keep original V1/V2/V3 reports separate. Save actual final run output after packaging.

## Evaluation convention
Phishing is the positive class. For email evaluation, suspicious and phishing count as positive. Accuracy = (TP+TN)/N; precision = TP/(TP+FP); recall = TP/(TP+FN); F1 = harmonic mean of precision and recall; FPR = FP/(FP+TN); FNR = FN/(FN+TP). Undefined rates are not zero. ML-only email metrics are computed only over 64 scored emails, not all 74. See ML methodology for numerical results and dataset separation.
