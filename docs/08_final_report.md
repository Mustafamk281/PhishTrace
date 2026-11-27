# MailForensics: Email Header and Phishing Investigator — Final Report

**Course:** Information Security · **Proposal:** 40 · **Class 3, Group 8**
**Team:** _Member A — name, roll no._ · _Member B — name, roll no._ · _Member C — name, roll no._ · _(Member D)_
**Date:** _submission date_

> Every claim in this report links to a test, screenshot, log excerpt or measured result, as the
> acceptance criteria require. Test names refer to `tests/`; results are in `reports/test_results.md`;
> metrics in `reports/evaluation.md`; screenshots in `docs/screenshots/`.

---

## 1. Introduction
Phishing remains the most common first step of an intrusion. When a user reports a suspicious email,
an analyst has the raw message but must manually read headers, authentication results, links and
attachments to decide what it is — and later justify that decision. **MailForensics** turns a saved
`.eml` file into an explainable, reproducible verdict: every warning names the rule that fired and the
exact evidence it matched, every decision records the ruleset version that produced it, and every
action is written to a tamper-evident audit log.

### Objectives (from the proposal) and how they were met
| Objective | Result | Evidence |
|---|---|---|
| Complete input-to-result workflow | Upload → 5 analysis stages → verdict → notes → report | `docs/screenshots/03_case_indicators.png`, `test_t1_legit_phish.py` |
| Every warning / score / decision explainable | Score = sum of listed rule weights; each finding has explanation + evidence | `test_phishing_message_names_specific_indicators` |
| Protect data, credentials, sessions, uploads, logs | 16-threat model, each mitigation tested | `docs/03_threat_model.md`, `test_authz.py`, `test_audit.py` |
| Measure effectiveness with positive, negative, edge and misuse tests | 85 automated tests + labelled 74-message corpus | `reports/test_results.md`, `reports/evaluation.md` |

## 2. System overview
* **Users:** administrator (rules, users, audit), analyst (normal workflow), restricted viewer (summaries).
  Authorization is enforced on the server (`Service.authorize`), not in the UI.
* **Architecture:** the five layers required by the proposal (browser UI, API/service, security engine,
  repository with append-only audit, test fixtures) — `docs/02_architecture.md`, `docs/diagrams/architecture.png`.
* **Data flow and trust boundaries:** `docs/diagrams/dfd.png` (four boundaries: browser, server,
  parsing boundary for untrusted bytes, disk).
* **Stack:** Python, FastAPI, standard `email` parser, BeautifulSoup, SQLite, vanilla JavaScript — exactly
  the stack suggested in the proposal. Runs from VS Code on a laptop, no Docker or paid services.

## 3. Functional requirements
| FR | Implementation | Demonstration |
|---|---|---|
| FR-1 Safe EML upload | Extension, size (before and during reading), binary magic bytes, header structure, required headers, MIME part / header / attachment limits; rejected files are audited; exact duplicates detected by SHA-256 | `test_t2_malformed.py`, `test_t_final_robustness.py`, `test_t5_duplicates.py` |
| FR-2 Header timeline | Received headers parsed into hops (from, by, IP + type, protocol, time, delay); clock anomalies, long delays, missing routing trail | `docs/screenshots/04_timeline.png`, `test_clock_anomaly_detected` |
| FR-3 SPF/DKIM/DMARC parsing | Top-most Authentication-Results trusted (injected lower copies ignored), Received-SPF fallback; Reply-To / Return-Path / display-name / look-alike / mixed-script identity checks | `docs/screenshots/05_authentication.png`, `test_injected_authentication_results_header_is_not_trusted` |
| FR-4 URL features | Links from decoded HTML and text (never fetched): text ≠ destination, raw IP (incl. decimal/hex), `@` trick, punycode, look-alike, shortener, excessive subdomains, no HTTPS, suspicious TLD | `docs/screenshots/07_links.png`, `test_t4_misleading_links.py` |
| FR-5 Attachment hashes | SHA-256 + MD5 in memory; double extension, executable, macro, magic-byte mismatch, HTML attachment; never written or executed | `docs/screenshots/06_attachments.png`, `test_message_and_attachment_hashes_are_correct` |
| FR-6 Case notes | Append-only notes (DB triggers), automatic redaction of passwords / keys / card / CNIC numbers, triage workflow | `docs/screenshots/08_notes_redaction.png`, `test_notes_are_added_redacted_and_append_only` |
| FR-7 Report | Sanitised JSON and printable HTML; masked mailboxes, defanged URLs, no bodies; report SHA-256 makes later edits detectable | `docs/screenshots/18_html_report.png`, `test_json_report_is_sanitised`, `test_exported_report_is_self_verifying` |

Note: the proposal's acceptance criteria mention "six functional requirements" but list seven; all seven are implemented.

## 4. Security design
### 4.1 Detection method (the "explicit security method")
33 named rules in five stages (`docs/01_design_specification.md` §7). Score = sum of the weights of the
**distinct** enabled rules that fired, capped at 100; verdict by two thresholds (30 suspicious, 60 phishing).
Rule IDs, weights, thresholds, ruleset version and engine version are stored with each result, so any
decision can be reproduced from the stored evidence (`test_rule_change_is_traceable_end_to_end`).

### 4.2 Protection of the system itself
| Control | Implementation | Evidence |
|---|---|---|
| Password storage | PBKDF2-HMAC-SHA256, 600 000 iterations, random salt | `test_passwords_and_tokens_not_stored_in_plaintext` |
| Brute force | Lockout (5 tries / 15 min), per-IP rate limit, generic errors | `test_account_lockout_and_admin_unlock`, `test_login_rate_limit` |
| Sessions | Random token stored hashed; HttpOnly + SameSite=Strict; idle 30 min / absolute 8 h; revoked on role change | `test_idle_session_expires`, `test_privilege_change_revokes_sessions` |
| CSRF | Per-session token in `X-CSRF-Token` header | `test_csrf_required_for_state_changes` |
| Authorization | Server-side role checks; generic denial; denial logged | `test_unauthenticated_and_unauthorised_requests`, `docs/screenshots/14_viewer_denied.png` |
| Injection | Parameterised SQL, allow-listed columns, escaped LIKE, strict schemas | `test_search_filter_is_injection_safe` |
| Stored XSS | textContent rendering, CSP `self`, HTML-escaped reports | `test_html_report_escapes_attacker_content` |
| Safe errors | Stable codes + reference id, no stack traces | `test_internal_failure_is_safe` |
| Audit | Append-only (triggers), SHA-256 hash chain, redaction | `test_chain_detects_tampering`, `docs/screenshots/15_audit_log_verified.png` |
| Evidence integrity | Content-addressed files re-hashed at start-up and before re-analysis | `test_tampered_stored_evidence_is_detected`, `docs/screenshots/16_integrity.png` |
| High-impact actions | Rule change, user change, evidence purge require admin + explicit confirmation | `test_rule_change_requires_confirmation_and_admin`, `test_evidence_purge_requires_typed_confirmation` |

Full threat model (16 threats, STRIDE, mapped to mitigations and tests): `docs/03_threat_model.md`.

## 5. Evaluation
### 5.1 Mandatory test cases
All mandatory cases T1–T6 and T-final are automated and record *input, expected result, actual result,
evidence and pass/fail* (`reports/test_results.md`). **Result: 85 / 85 automated tests passed (100 %)**,
above the 80 % acceptance threshold, with no open authorization, injection, secret-exposure or
unsafe-file-handling defects.

### 5.2 Detection metrics (rule-based project: coverage, FP, FN, latency)
Corpus: 74 labelled synthetic messages (37 phishing, 37 legitimate), including 4 deliberately hard cases.
Positive = verdict *suspicious* or *phishing*. Source: `reports/evaluation.md` (re-generate with `python scripts/evaluate.py`).

| Metric | Value |
|---|---|
| True positives / false negatives | 35 / 2 |
| True negatives / false positives | 36 / 1 |
| Precision | 97.2 % |
| Recall (detection rate) | 94.6 % |
| False-positive rate | 2.7 % |
| Decision latency (mean / p95) | ≈ 3 ms / ≈ 5 ms per message |
| Rule coverage | 90.9 % of rules fired on the corpus (all 33 are exercised by the test suite) |

**Errors explained.** Both false negatives are the hard cases by design: a business-email-compromise
message from a genuinely compromised internal account (authentication passes, no links) and a phish sent
through clean, authenticated infrastructure. The false positive is a legitimate marketing email that uses
a URL shortener, plain-HTTP tracking and a Reply-To on a support domain. These show the limits of header
and URL rules (see §7) and are exactly the trade-off visible in the threshold sweep: raising the
suspicious threshold to 40 removes the false positive but doubles missed phishing (FN 2 → 4).

### 5.3 Illustrative working example (proposal page 3)
1. Analyst signs in and submits a normal sample → *clean*, score 0, no critical warning (`t1_legit_statement.eml`).
2. Analyst submits a suspicious variant → *phishing*, naming each indicator, not just "unsafe" (`docs/screenshots/03_case_indicators.png`).
3. Both appear in history with filters; a sanitised report is exported (`docs/screenshots/02_case_list.png`, `18_html_report.png`).
4. Administrator raises one threshold and one rule weight with a reason → ruleset v2 (`09_rules_before_save.png`, `10_rules_saved_history.png`).
5. Analyst re-analyses: score 30 → 50 under v2; both results kept and the change is traceable in the audit log (`11_history_after_rule_change.png`, `15_audit_log_verified.png`).
6. A viewer trying to open the protected record receives a generic denial, which is logged without exposing the record (`14_viewer_denied.png`).

## 6. Deliverables checklist
| Deliverable (proposal) | Location |
|---|---|
| Source and setup guide | `app/`, `static/`, `README.md` |
| Sanitised sample data | `fixtures/`, `scripts/make_fixtures.py` |
| Architecture / data-flow diagrams | `docs/02_architecture.md`, `docs/diagrams/` |
| Threat model | `docs/03_threat_model.md` |
| Test plan / results | `docs/04_test_plan.md`, `reports/test_results.md`, `reports/evaluation.md` |
| User and administrator guide | `docs/05_user_guide.md`, `docs/06_admin_guide.md` |
| Limitations and ethics statement | `docs/07_limitations_and_ethics.md` |
| Final report | this document |
| Reproducible 10–15 min demonstration | `docs/09_demo_script.md` |

## 7. Limitations and future work
Rule-based detection misses phishing from clean or compromised infrastructure; metrics are on synthetic
data; no live DNS/DKIM verification, link visiting or malware sandboxing (all out of scope); look-alike
detection is heuristic; the audit chain detects but cannot prevent tampering by someone controlling the
laptop. Details: `docs/07_limitations_and_ethics.md`.
Future work: optional offline DKIM signature verification with cached keys; full Public Suffix List;
threat-intelligence hash lookup from a local feed; ML text classifier as an *additional* explainable signal;
signed (HMAC) audit head anchored externally.

## 8. Conclusion
MailForensics meets all seven functional requirements and every mandatory evaluation case. It produces
explainable, reproducible verdicts from untrusted email files without ever executing, opening or fetching
attacker content, and it protects its own data, users and audit trail according to a tested threat model.

## Appendix A — Team contributions
| Member | Role (proposal) | Main components |
|---|---|---|
| A | Backend / data / authentication | `app/main.py`, `app/services.py`, `app/security.py`, `app/repository.py` |
| B | Security engine / evaluation fixtures | `app/engine/*`, `fixtures/`, `scripts/make_fixtures.py`, `scripts/evaluate.py` |
| C | Frontend / reporting / integration | `static/*`, `app/engine/report.py`, docs and screenshots |
| D (if 4) | Automation, security testing, packaging, QA | `tests/`, `pytest.ini`, `scripts/backup.py`, packaging |
