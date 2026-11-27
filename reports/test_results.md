# Test results (generated automatically by `pytest`)

Run at 2026-11-27 13:45 UTC · **176/176 automated tests passed (100.0%)** · acceptance threshold 80%.

## T1

| Input | Expected | Actual | Evidence | Status |
|---|---|---|---|---|
| t1_legit_statement.eml | status completed, verdict clean, no high-severity (critical) indicator | status completed, verdict clean, score 0, high=[] | rules fired: none; SPF/DKIM/DMARC=pass/pass/pass | **PASS** |
| t1_legit_with_attachment.eml | status completed, verdict clean, no high-severity (critical) indicator | status completed, verdict clean, score 0, high=[] | rules fired: none; SPF/DKIM/DMARC=pass/pass/pass | **PASS** |
| t1_phish_credential.eml | verdict phishing; specific indicators ['AUTH-DMARC-FAIL', 'AUTH-SPF-FAIL', 'HDR-DISPLAYNAME-SPOOF', 'HDR-LOOKALIKE-SENDER', 'HDR-REPLYTO-MISMATCH', 'URL-IP-HOST', 'URL-TEXT-HREF-MISMATCH'] (not just 'unsafe') | verdict phishing, score 100, rules ['AUTH-DKIM-NONE', 'AUTH-DMARC-FAIL', 'AUTH-SPF-FAIL', 'CNT-URGENCY', 'HDR-DISPLAYNAME-SPOOF', 'HDR-LOOKALIKE-SENDER', 'HDR-REPLYTO-MISMATCH', 'HDR-RETURNPATH-MISMATCH', 'URL-IP-HOST', 'URL-NO-HTTPS', 'URL-SHORTENER', 'URL-TEXT-HREF-MISMATCH'] | HDR-LOOKALIKE-SENDER: From: alerts@secur3bank.example; URL-TEXT-HREF-MISMATCH: text=https://www.securebank.example/login -> href=http://203.0.113.45/securebank/login; AUTH-DMARC-FAIL: Authentication-Results: mx1.unimail.example; spf=fail smtp.mailfrom=secur3bank.example; dkim=none; dmarc=fail header.from=secur3bank.example | **PASS** |
| t1_phish_attachment.eml | verdict phishing; specific indicators ['ATT-DOUBLE-EXT', 'ATT-MACRO', 'ATT-RISKY-EXT', 'ATT-TYPE-MISMATCH', 'AUTH-DKIM-FAIL', 'AUTH-DMARC-FAIL'] (not just 'unsafe') | verdict phishing, score 100, rules ['ATT-DOUBLE-EXT', 'ATT-MACRO', 'ATT-RISKY-EXT', 'ATT-TYPE-MISMATCH', 'AUTH-DKIM-FAIL', 'AUTH-DMARC-FAIL', 'AUTH-SPF-SOFTFAIL', 'CNT-URGENCY'] | ATT-DOUBLE-EXT: Invoice_88213.pdf.exe sha256=0c9f7ab13ba6c1f86f0486b8f51bbbf800e397fd25ca94cb9e927810dee59da1; ATT-RISKY-EXT: Invoice_88213.pdf.exe detected=exe; AUTH-DMARC-FAIL: Authentication-Results: mx1.unimail.example; spf=softfail smtp.mailfrom=vendor-payments.example; dkim=fail header.d=vendor-payments.example; dmarc=fail header.from=vendor-payments.example | **PASS** |

## T2

| Input | Expected | Actual | Evidence | Status |
|---|---|---|---|---|
| t2_malformed_headers.eml (line without colon, broken From, bad dates, missing MIME boundary) | parsed safely; HDR-MALFORMED and HDR-DATE-INVALID with the exact defects as evidence | status completed, rules ['AUTH-MISSING', 'HDR-DATE-INVALID', 'HDR-MALFORMED'] | MIME defect: MissingHeaderBodySeparatorDefect; Not a valid header line: 'This line has no colon and is not a header'; From: InvalidHeaderDefect | **PASS** |
| t2_not_an_email.eml (plain text, no header block) | 422 E_EML_STRUCTURE, no case created, rejection audited | 422 E_EML_STRUCTURE | audit: case.reject E_EML_STRUCTURE | **PASS** |
| t2_binary_disguised.eml (MZ executable bytes with .eml name) | 422 E_EML_STRUCTURE naming the real type | 422 The file content is a Windows executable, not an email message. | magic-byte check in upload.validate_upload | **PASS** |
| message without a From header | 422 E_EML_STRUCTURE | 422 Required header 'From' is missing. | required-header check | **PASS** |

## T3

| Input | Expected | Actual | Evidence | Status |
|---|---|---|---|---|
| t3_legit_encoded_utf8.eml (UTF-8 encoded-word subject, base64 body with German/Urdu text) | subject shown decoded, link found inside base64 body, verdict clean | subject 'Ihr Konto wurde aktualisiert – Bestätigung', verdict clean | links decoded: ['https://portal.unimail.example/settings'] | **PASS** |
| t3_phish_encoded.eml (base64 subject, Cyrillic homoglyph name, QP HTML with &#-entity link text, punycode host) | subject decoded; HDR-MIXED-SCRIPT, URL-PUNYCODE, HDR-LOOKALIKE-SENDER, URL-TEXT-HREF-MISMATCH; verdict phishing | subject 'Urgent action required: confirm your password', verdict phishing, rules ['AUTH-DKIM-NONE', 'AUTH-DMARC-FAIL', 'AUTH-SPF-FAIL', 'CNT-URGENCY', 'HDR-DISPLAYNAME-SPOOF', 'HDR-ENCODED', 'HDR-LOOKALIKE-SENDER', 'HDR-MIXED-SCRIPT', 'URL-LOOKALIKE', 'URL-PUNYCODE', 'URL-TEXT-HREF-MISMATCH'] | text=securebank.example/verify -> href=https://xn--scurbnk-6fg4bd.example/verify | **PASS** |

## T4

| Input | Expected | Actual | Evidence | Status |
|---|---|---|---|---|
| t4_misleading_links.eml — link containing 'securebank.example.account-verify.login-check.docs-share.example' | URL-LOOKALIKE with that link as evidence | URL-LOOKALIKE fired | href=https://securebank.example.account-verify.login-check.docs-share.example/open href=https://unimail-login.example/sso | **PASS** |
| t4_misleading_links.eml — link containing 'securebank.example.account-verify' | URL-MANY-SUBDOMAINS with that link as evidence | URL-MANY-SUBDOMAINS fired | host=securebank.example.account-verify.login-check.docs-share.example | **PASS** |
| t4_misleading_links.eml — link containing '@198.51.100.66' | URL-AT-SIGN with that link as evidence | URL-AT-SIGN fired | href=https://www.securebank.example@198.51.100.66/doc | **PASS** |
| t4_misleading_links.eml — link containing '198.51.100.66' | URL-IP-HOST with that link as evidence | URL-IP-HOST fired | href=https://www.securebank.example@198.51.100.66/doc | **PASS** |
| t4_misleading_links.eml — link containing 'unimail-login.example' | URL-TEXT-HREF-MISMATCH with that link as evidence | URL-TEXT-HREF-MISMATCH fired | text=https://www.securebank.example/doc -> href=https://www.securebank.example@198.51.100.66/doc text=portal.unimail.example -> href=https://unimail-login.examp | **PASS** |
| t4_misleading_links.eml — link containing 'tinyurl.com' | URL-SHORTENER with that link as evidence | URL-SHORTENER fired | href=https://tinyurl.com/q4budget | **PASS** |
| t4_misleading_links.eml — link containing 'docs-share.top' | URL-SUSPICIOUS-TLD with that link as evidence | URL-SUSPICIOUS-TLD fired | host=files.docs-share.top | **PASS** |
| t1_legit_statement.eml — matching link text | no link features (negative control) | features [[], [], []] | 3 links | **PASS** |

## T5

| Input | Expected | Actual | Evidence | Status |
|---|---|---|---|---|
| t1_phish_credential.eml submitted twice | same case id returned, duplicate=true, one case, audited | 201->200, same id=True, cases=1 | case.duplicate audit events: 1 | **PASS** |
| t5_same_msgid_altered.eml (same Message-ID as the statement, body changed) | new case (different hash) with HDR-MSGID-DUPLICATE pointing at the original case | new case=True, finding=yes | related case: 2661b214d37b4247a320d31608033948 | **PASS** |

## T6

| Input | Expected | Actual | Evidence | Status |
|---|---|---|---|---|
| audit row for a decision edited directly in SQLite (trigger dropped) | chain verification fails at that row | valid=False, reason=content hash mismatch | broken_at seq 5 | **PASS** |
| t1_phish_attachment.eml (3 attachments) | evidence SHA-256/MD5 = hash of uploaded bytes; each attachment SHA-256 = hash of its decoded payload | evidence match=True, attachments match=True | evidence 41e3cb840257278c…; Invoice_88213.pdf.exe=0c9f7ab13ba6…, Payment_Form.docm=7a93da3ff931…, Remittance.pdf=6646fcdda944… | **PASS** |
| stored evidence file modified on disk after upload | integrity check reports hash mismatch; re-analysis refused (409) | integrity ok=False, problems=[{'case_id': 'e6566d2f63ec4e879fb007963aca8cd4', 'problem': 'evidence hash mismatch'}], reanalyze=409 | Stored evidence failed its integrity check; re-analysis refused. | **PASS** |
| exported JSON report, then verdict edited to 'clean' | original verifies; edited report fails verification | original=True, edited=False | report_sha256 80083821d15069ca… | **PASS** |

## T-final

| Input | Expected | Actual | Evidence | Status |
|---|---|---|---|---|
| upload of 263633 bytes and 466944 bytes (limit 262144) | 413 E_FILE_TOO_LARGE; huge body refused by Content-Length before it is read | 413 E_FILE_TOO_LARGE; 413 E_FILE_TOO_LARGE | no case created | **PASS** |
| file named .exe; empty .eml; request without a file | 415 E_FILE_TYPE; 400 E_FILE_EMPTY; 422 E_VALIDATION | 415 E_FILE_TYPE; 400 E_FILE_EMPTY; 422 E_VALIDATION | server-side validation, stable error codes | **PASS** |
| no session uploads; viewer opens an existing and a non-existent case; viewer uploads | 401 for anonymous; identical generic 403 for both cases (no existence leak); 403 upload; attempts logged | anon 401; real 403 {'error': {'code': 'E_FORBIDDEN', 'message': 'Access denied.'}}; fake 403; upload 403 | 3 access.denied audit events, e.g. {'attempted': 'case.view', 'required_roles': ['admin', 'analyst']} | **PASS** |
| same file submitted 5 times | one case, same id each time | 1 id(s), 1 case(s) | {'8f91465c3eb34123aeba7a29c2722ff5'} | **PASS** |
| unexpected exception inside a handler (simulated) | 500 E_INTERNAL with a reference id; no stack trace or secret text; error audited with same ref | 500 {'error': {'code': 'E_INTERNAL', 'message': 'An internal error occurred.', 'ref': 'fbd5fda054e1'}} | audit error.internal ref=fbd5fda054e1 | **PASS** |
| server restarted on the same instance/ directory | case, analysis and notes persist; audit chain and evidence verify at start-up; re-analysis works | case verdict phishing, notes 1, integrity ok=True, reanalyze 200 | system.start events: 2; chain checked 9 events | **PASS** |

## Admin rule change

| Input | Expected | Actual | Evidence | Status |
|---|---|---|---|---|
| phish_html_attachment.eml; admin sets suspicious=35 and ATT-HTML weight 10→30, then analyst re-analyses | new ruleset version; new result differs and records the new version; both results kept in history; change audited with diff | v1 suspicious/30 → v2 suspicious/50; history=2 | rules.ATT-HTML.weight: 10 -> 30; thresholds.suspicious: 30 -> 35 | **PASS** |

## FR-6

| Input | Expected | Actual | Evidence | Status |
|---|---|---|---|---|
| note containing a password and a card number | stored with both values redacted; author/time recorded | User clicked. Their password: [REDACTED] card [REDACTED-NUMBER] | redactions=2, author=analyst | **PASS** |

## FR-7

| Input | Expected | Actual | Evidence | Status |
|---|---|---|---|---|
| JSON export of the credential-phishing case | attachment download; masked mailboxes; defanged URLs; no message body; decision with ruleset/thresholds | attachment; filename="phishtrace_case_d4981b52.json" | links ['hxxp://203[.]0[.]113[.]45/[REDACTED]', 'hxxps://bit[.]ly/[REDACTED]']; note 'Reported by s***@unimail.example' | **PASS** |
| email whose Subject contains <script> and <img onerror> | HTML report shows the text escaped, never as markup | escaped | html.escape on every value | **PASS** |

## All automated tests

| Test | Outcome |
|---|---|
| `tests/test_admin_rules.py::test_disabling_a_rule_removes_it_from_score` | passed |
| `tests/test_admin_rules.py::test_evidence_purge_requires_typed_confirmation` | passed |
| `tests/test_admin_rules.py::test_invalid_ruleset_rejected` | passed |
| `tests/test_admin_rules.py::test_rule_change_is_traceable_end_to_end` | passed |
| `tests/test_admin_rules.py::test_rule_change_requires_confirmation_and_admin` | passed |
| `tests/test_audit.py::test_audit_rows_cannot_be_updated_or_deleted` | passed |
| `tests/test_audit.py::test_chain_detects_tampering` | passed |
| `tests/test_audit.py::test_email_addresses_are_masked_in_audit` | passed |
| `tests/test_audit.py::test_required_events_are_logged` | passed |
| `tests/test_audit.py::test_secrets_never_reach_the_audit_log` | passed |
| `tests/test_authz.py::test_account_lockout_and_admin_unlock` | passed |
| `tests/test_authz.py::test_admin_endpoints_denied_to_other_roles[GET-/api/admin/audit-analyst]` | passed |
| `tests/test_authz.py::test_admin_endpoints_denied_to_other_roles[GET-/api/admin/audit-viewer]` | passed |
| `tests/test_authz.py::test_admin_endpoints_denied_to_other_roles[GET-/api/admin/audit/verify-analyst]` | passed |
| `tests/test_authz.py::test_admin_endpoints_denied_to_other_roles[GET-/api/admin/audit/verify-viewer]` | passed |
| `tests/test_authz.py::test_admin_endpoints_denied_to_other_roles[GET-/api/admin/health-analyst]` | passed |
| `tests/test_authz.py::test_admin_endpoints_denied_to_other_roles[GET-/api/admin/health-viewer]` | passed |
| `tests/test_authz.py::test_admin_endpoints_denied_to_other_roles[GET-/api/admin/rules-analyst]` | passed |
| `tests/test_authz.py::test_admin_endpoints_denied_to_other_roles[GET-/api/admin/rules-viewer]` | passed |
| `tests/test_authz.py::test_admin_endpoints_denied_to_other_roles[GET-/api/admin/users-analyst]` | passed |
| `tests/test_authz.py::test_admin_endpoints_denied_to_other_roles[GET-/api/admin/users-viewer]` | passed |
| `tests/test_authz.py::test_csrf_required_for_state_changes` | passed |
| `tests/test_authz.py::test_first_login_password_change_enforced_on_server` | passed |
| `tests/test_authz.py::test_idle_session_expires` | passed |
| `tests/test_authz.py::test_invalid_filter_values_rejected` | passed |
| `tests/test_authz.py::test_login_rate_limit` | passed |
| `tests/test_authz.py::test_logout_invalidates_session` | passed |
| `tests/test_authz.py::test_passwords_and_tokens_not_stored_in_plaintext` | passed |
| `tests/test_authz.py::test_privilege_change_revokes_sessions` | passed |
| `tests/test_authz.py::test_search_filter_is_injection_safe[%'; DROP TABLE cases; --]` | passed |
| `tests/test_authz.py::test_search_filter_is_injection_safe[' OR '1'='1]` | passed |
| `tests/test_authz.py::test_search_filter_is_injection_safe[\\]` | passed |
| `tests/test_authz.py::test_search_filter_is_injection_safe[_%_]` | passed |
| `tests/test_authz.py::test_session_cookie_flags` | passed |
| `tests/test_authz.py::test_viewer_cannot_write` | passed |
| `tests/test_authz.py::test_weak_password_rejected` | passed |
| `tests/test_authz.py::test_wrong_password_and_unknown_user_look_identical` | passed |
| `tests/test_engine_units.py::test_authentication_results_parsing` | passed |
| `tests/test_engine_units.py::test_clean_verdict_never_shows_high_severity` | passed |
| `tests/test_engine_units.py::test_clock_anomaly_detected` | passed |
| `tests/test_engine_units.py::test_default_config_valid` | passed |
| `tests/test_engine_units.py::test_injected_authentication_results_header_is_not_trusted` | passed |
| `tests/test_engine_units.py::test_lookalike_detection[login.securebank.example.evil.example-True]` | passed |
| `tests/test_engine_units.py::test_lookalike_detection[paypa1.com-True]` | passed |
| `tests/test_engine_units.py::test_lookalike_detection[secur3bank.example-True]` | passed |
| `tests/test_engine_units.py::test_lookalike_detection[securebank-login.example-True]` | passed |
| `tests/test_engine_units.py::test_lookalike_detection[securebank.example-False]` | passed |
| `tests/test_engine_units.py::test_lookalike_detection[unrelated.example-False]` | passed |
| `tests/test_engine_units.py::test_lookalike_detection[www.securebank.example-False]` | passed |
| `tests/test_engine_units.py::test_lookalike_detection[xn--scurbnk-6fg4bd.example-True]` | passed |
| `tests/test_engine_units.py::test_mixed_script` | passed |
| `tests/test_engine_units.py::test_received_parsing` | passed |
| `tests/test_engine_units.py::test_redaction_helpers` | passed |
| `tests/test_engine_units.py::test_registrable_domain_and_ip` | passed |
| `tests/test_engine_units.py::test_scoring_counts_each_rule_once_and_caps` | passed |
| `tests/test_fr_notes_report.py::test_html_report_escapes_attacker_content` | passed |
| `tests/test_fr_notes_report.py::test_json_report_is_sanitised` | passed |
| `tests/test_fr_notes_report.py::test_notes_are_added_redacted_and_append_only` | passed |
| `tests/test_fr_notes_report.py::test_triage_status_workflow` | passed |
| `tests/test_ioc.py::test_indicator_extraction_and_privacy` | passed |
| `tests/test_ioc.py::test_invalid_host_rejected[<script>.example]` | passed |
| `tests/test_ioc.py::test_invalid_host_rejected[a@example.com]` | passed |
| `tests/test_ioc.py::test_invalid_host_rejected[bad host.example]` | passed |
| `tests/test_ioc.py::test_invalid_host_rejected[https://example.com/a]` | passed |
| `tests/test_ioc.py::test_ioc_access_and_export[admin]` | passed |
| `tests/test_ioc.py::test_ioc_access_and_export[analyst]` | passed |
| `tests/test_ioc.py::test_ioc_access_denied[None-401]` | passed |
| `tests/test_ioc.py::test_ioc_access_denied[viewer-403]` | passed |
| `tests/test_ioc.py::test_matching_is_exact_and_typed` | passed |
| `tests/test_ioc.py::test_missing_case` | passed |
| `tests/test_ioc.py::test_related_cases` | passed |
| `tests/test_ioc.py::test_scan_limit` | passed |
| `tests/test_ml_final_policy.py::test_abstention_and_failure_handling[not_applicable-False]` | passed |
| `tests/test_ml_final_policy.py::test_abstention_and_failure_handling[partial-True]` | passed |
| `tests/test_ml_final_policy.py::test_abstention_and_failure_handling[unavailable-True]` | passed |
| `tests/test_ml_final_policy.py::test_candidate_artifact_corruption` | passed |
| `tests/test_ml_final_policy.py::test_candidate_deployment` | passed |
| `tests/test_ml_final_policy.py::test_html_report_contains_final_policy` | passed |
| `tests/test_ml_final_policy.py::test_rule_verdict_preserved[False-clean]` | passed |
| `tests/test_ml_final_policy.py::test_rule_verdict_preserved[False-phishing]` | passed |
| `tests/test_ml_final_policy.py::test_rule_verdict_preserved[False-suspicious]` | passed |
| `tests/test_ml_final_policy.py::test_rule_verdict_preserved[True-clean]` | passed |
| `tests/test_ml_final_policy.py::test_rule_verdict_preserved[True-phishing]` | passed |
| `tests/test_ml_final_policy.py::test_rule_verdict_preserved[True-suspicious]` | passed |
| `tests/test_ml_integration.py::test_duplicate_urls` | passed |
| `tests/test_ml_integration.py::test_hybrid_policy[clean-0-not_applicable-clean-False]` | passed |
| `tests/test_ml_integration.py::test_hybrid_policy[clean-0-ok-clean-False]` | passed |
| `tests/test_ml_integration.py::test_hybrid_policy[clean-0-partial-clean-True]` | passed |
| `tests/test_ml_integration.py::test_hybrid_policy[clean-1-ok-suspicious-True]` | passed |
| `tests/test_ml_integration.py::test_hybrid_policy[phishing-0-ok-phishing-True]` | passed |
| `tests/test_ml_integration.py::test_hybrid_policy[suspicious-0-ok-suspicious-True]` | passed |
| `tests/test_ml_integration.py::test_long_url_inference` | passed |
| `tests/test_ml_integration.py::test_ml_excludes_raw_url_tokens` | passed |
| `tests/test_ml_integration.py::test_ml_persisted_in_case` | passed |
| `tests/test_ml_integration.py::test_ml_report_export` | passed |
| `tests/test_ml_integration.py::test_model_checksum_rejects_corruption` | passed |
| `tests/test_ml_integration.py::test_model_loads_successfully` | passed |
| `tests/test_ml_integration.py::test_model_unavailable_fallback` | passed |
| `tests/test_ml_integration.py::test_no_url_abstention` | passed |
| `tests/test_ml_integration.py::test_prediction_explanation_consistency` | passed |
| `tests/test_ml_integration.py::test_prediction_is_deterministic` | passed |
| `tests/test_ml_integration.py::test_url_limit_reported` | passed |
| `tests/test_ml_performance.py::test_anonymous_cannot_access_performance` | passed |
| `tests/test_ml_performance.py::test_authorized_performance_access[admin]` | passed |
| `tests/test_ml_performance.py::test_authorized_performance_access[analyst]` | passed |
| `tests/test_ml_performance.py::test_missing_evaluation_reports` | passed |
| `tests/test_ml_performance.py::test_viewer_cannot_access_performance` | passed |
| `tests/test_ml_scope.py::test_applicable_warning_can_escalate` | passed |
| `tests/test_ml_scope.py::test_raw_warning_cannot_escalate` | passed |
| `tests/test_ml_scope.py::test_structural_scope[http://python.org/-expected2]` | passed |
| `tests/test_ml_scope.py::test_structural_scope[https://192.0.2.10/-expected4]` | passed |
| `tests/test_ml_scope.py::test_structural_scope[https://example.org/-expected3]` | passed |
| `tests/test_ml_scope.py::test_structural_scope[https://python.org/-expected0]` | passed |
| `tests/test_ml_scope.py::test_structural_scope[https://python.org/downloads/-expected1]` | passed |
| `tests/test_ml_scope.py::test_unsupported_prediction_retained` | passed |
| `tests/test_ml_scope.py::test_unsupported_url_cannot_suppress_rules` | passed |
| `tests/test_report_privacy.py::test_embedded_secret_redaction` | passed |
| `tests/test_report_privacy.py::test_report_preserves_ml_evidence` | passed |
| `tests/test_report_privacy.py::test_report_privacy_end_to_end` | passed |
| `tests/test_report_privacy.py::test_report_url_redaction[http://privateuser:privatepass@example.com:8080/account-hxxp://example[.]com/[REDACTED]]` | passed |
| `tests/test_report_privacy.py::test_report_url_redaction[https://[2001:db8::1]/private?token=SECRET123-hxxps://[2001[:]db8[:][:]1]/[REDACTED]]` | passed |
| `tests/test_report_privacy.py::test_report_url_redaction[https://[broken/private-[REDACTED-URL]]` | passed |
| `tests/test_report_privacy.py::test_report_url_redaction[https://example.com/reset?token=SECRET123-hxxps://example[.]com/[REDACTED]]` | passed |
| `tests/test_report_privacy.py::test_report_url_redaction[www.example.com/private/path?key=SECRET123-www[.]example[.]com/[REDACTED]]` | passed |
| `tests/test_security_regressions.py::test_dummy_password_cost_matches_settings` | passed |
| `tests/test_security_regressions.py::test_duplicate_does_not_bypass_file_type` | passed |
| `tests/test_security_regressions.py::test_invalid_config_shape_rejected[changes0]` | passed |
| `tests/test_security_regressions.py::test_invalid_config_shape_rejected[changes1]` | passed |
| `tests/test_security_regressions.py::test_invalid_config_shape_rejected[changes2]` | passed |
| `tests/test_security_regressions.py::test_invalid_config_shape_rejected[changes3]` | passed |
| `tests/test_security_regressions.py::test_invalid_config_shape_rejected[changes4]` | passed |
| `tests/test_security_regressions.py::test_invalid_config_shape_rejected[changes5]` | passed |
| `tests/test_security_regressions.py::test_invalid_config_shape_rejected[changes6]` | passed |
| `tests/test_security_regressions.py::test_invalid_config_shape_rejected[changes7]` | passed |
| `tests/test_t1_legit_phish.py::test_legitimate_message_is_clean_without_critical_warning[t1_legit_statement.eml]` | passed |
| `tests/test_t1_legit_phish.py::test_legitimate_message_is_clean_without_critical_warning[t1_legit_with_attachment.eml]` | passed |
| `tests/test_t1_legit_phish.py::test_phishing_message_names_specific_indicators[t1_phish_attachment.eml-expected_rules1]` | passed |
| `tests/test_t1_legit_phish.py::test_phishing_message_names_specific_indicators[t1_phish_credential.eml-expected_rules0]` | passed |
| `tests/test_t2_malformed.py::test_binary_disguised_as_eml_is_rejected` | passed |
| `tests/test_t2_malformed.py::test_file_with_no_headers_is_rejected_before_processing` | passed |
| `tests/test_t2_malformed.py::test_malformed_headers_are_flagged_not_crashed` | passed |
| `tests/test_t2_malformed.py::test_missing_from_header_is_rejected` | passed |
| `tests/test_t3_encoded.py::test_legit_utf8_base64_message_is_decoded_and_clean` | passed |
| `tests/test_t3_encoded.py::test_phishing_hidden_behind_encoding_is_detected` | passed |
| `tests/test_t4_misleading_links.py::test_each_misleading_link_technique_is_identified` | passed |
| `tests/test_t4_misleading_links.py::test_matching_link_text_is_not_flagged` | passed |
| `tests/test_t5_duplicates.py::test_exact_duplicate_returns_existing_case` | passed |
| `tests/test_t5_duplicates.py::test_same_message_id_with_altered_content_is_linked` | passed |
| `tests/test_t6_evidence_hashing.py::test_exported_report_is_self_verifying` | passed |
| `tests/test_t6_evidence_hashing.py::test_message_and_attachment_hashes_are_correct` | passed |
| `tests/test_t6_evidence_hashing.py::test_tampered_stored_evidence_is_detected` | passed |
| `tests/test_t_final_robustness.py::test_internal_failure_is_safe` | passed |
| `tests/test_t_final_robustness.py::test_oversized_upload_rejected` | passed |
| `tests/test_t_final_robustness.py::test_path_traversal_filename_is_sanitised` | passed |
| `tests/test_t_final_robustness.py::test_recovery_after_restart` | passed |
| `tests/test_t_final_robustness.py::test_repeated_submission_is_idempotent` | passed |
| `tests/test_t_final_robustness.py::test_security_headers_present` | passed |
| `tests/test_t_final_robustness.py::test_unauthenticated_and_unauthorised_requests` | passed |
| `tests/test_t_final_robustness.py::test_unknown_route_and_bad_ids_fail_safely` | passed |
| `tests/test_t_final_robustness.py::test_wrong_type_and_empty_file_rejected` | passed |
| `tests/test_url_features.py::test_domain_grouping` | passed |
| `tests/test_url_features.py::test_feature_extraction_deterministic` | passed |
| `tests/test_url_features.py::test_feature_vector_shape` | passed |
| `tests/test_url_features.py::test_invalid_urls[]` | passed |
| `tests/test_url_features.py::test_invalid_urls[https://]` | passed |
| `tests/test_url_features.py::test_invalid_urls[https://example.com/a b]` | passed |
| `tests/test_url_features.py::test_invalid_urls[https://example.com:99999/]` | passed |
| `tests/test_url_features.py::test_invalid_urls[javascript:alert(1)]` | passed |
| `tests/test_url_features.py::test_invalid_urls[mailto:user@example.com]` | passed |
| `tests/test_url_features.py::test_invalid_urls[url6]` | passed |
| `tests/test_url_features.py::test_ip_address_detection` | passed |
| `tests/test_url_features.py::test_long_url_not_truncated` | passed |
| `tests/test_url_features.py::test_normalization` | passed |
| `tests/test_url_features.py::test_offline_feature_extraction` | passed |
| `tests/test_url_features.py::test_percent_encoded_features` | passed |
| `tests/test_url_features.py::test_userinfo_detection` | passed |
