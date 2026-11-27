# 01 — Design Specification (Week 1 deliverable)

Project: **MailForensics — Email Header and Phishing Investigator** (Proposal 40, Class 3, Group 8)

The proposal requires that the data model, roles, input schema, decision/result schema and
audit-event format are defined *before* screens are built. This document is that definition;
the code in `app/` implements it exactly.

---

## 1. Requirements traceability

| Proposal item | Where it is implemented | How it is verified |
|---|---|---|
| FR-1 Safe EML upload | `app/engine/upload.py`, `POST /api/cases` | `tests/test_t_final_robustness.py`, `tests/test_fr_upload.py` |
| FR-2 Header timeline | `app/engine/timeline.py` | `tests/test_t2_malformed.py`, `tests/test_engine_units.py` |
| FR-3 SPF/DKIM/DMARC parsing | `app/engine/auth_results.py` | `tests/test_t1_legit_phish.py`, `tests/test_engine_units.py` |
| FR-4 URL features | `app/engine/urls.py` | `tests/test_t4_misleading_links.py` |
| FR-5 Attachment hashes | `app/engine/attachments.py` | `tests/test_t6_evidence_hashing.py` |
| FR-6 Case notes | `app/services.py::add_note`, `POST /api/cases/{id}/notes` | `tests/test_fr_notes_report.py` |
| FR-7 Report | `app/engine/report.py`, `GET /api/cases/{id}/report` | `tests/test_fr_notes_report.py` |
| Layered architecture (5 layers) | `static/` → `main.py` → `engine/` → `repository.py` → `fixtures/` | `docs/02_architecture.md` |
| Admin / analyst / viewer, server-side authorization | `app/security.py::require_role` | `tests/test_authz.py` |
| Stable error codes, no stack traces | `app/errors.py` | `tests/test_t_final_robustness.py` |
| Append-only audit log | `app/repository.py` (SQLite triggers + hash chain) | `tests/test_audit.py` |
| Rule name / version / threshold / reason stored with every result | `analyses` table, `result_json` | `tests/test_admin_rules.py` |
| Server-side validation of type, size, structure, fields | `app/engine/upload.py`, Pydantic models in `app/schemas.py` | `tests/test_t_final_robustness.py` |
| Server-generated IDs, parameterised SQL | `uuid4` in `repository.py`; all SQL uses `?` placeholders | code review, `tests/test_authz.py` (injection attempts) |
| CSRF protection with cookie sessions | `app/security.py::check_csrf` | `tests/test_authz.py` |
| Password hashing, session expiry, rate limiting, lockout | `app/security.py` | `tests/test_authz.py` |
| Dashboard: status, severity, evidence, action, history, filters | `static/app.js` | demo + screenshots |
| High-impact actions need authorization + confirmation | rule change, user change, evidence purge (`confirm` field) | `tests/test_admin_rules.py` |
| Logging of login, config change, submission, decision, export, failure, admin | `app/services.py` → `repository.append_audit` | `tests/test_audit.py` |
| Redaction of secrets / personal data | `app/redact.py` | `tests/test_fr_notes_report.py` |
| Data-flow diagram + ≥ 8 threats | `docs/02_architecture.md`, `docs/03_threat_model.md` | — |
| T1–T6, T-final | `tests/` | `reports/test_results.md` |
| ≥ 80 % automated tests passing | `pytest` | `reports/test_results.md` |
| FP / FN / coverage / decision latency | `scripts/evaluate.py` | `reports/evaluation.md` |

Note: the acceptance criteria say "all six functional requirements", but the proposal lists **seven**
(FR-1 … FR-7). We implement and demonstrate all seven.

---

## 2. Roles and permissions (least privilege)

| Action | admin | analyst | viewer |
|---|:-:|:-:|:-:|
| Log in / log out / change own password | ✔ | ✔ | ✔ |
| List cases (sanitised columns only) | ✔ | ✔ | ✔ |
| View sanitised case summary | ✔ | ✔ | ✔ |
| View full case evidence (headers, URLs, attachments, notes) | ✔ | ✔ | ✘ generic denial, logged |
| Upload EML (FR-1) | ✔ | ✔ | ✘ |
| Re-analyse a case with current rules | ✔ | ✔ | ✘ |
| Add case notes / set triage status (FR-6) | ✔ | ✔ | ✘ |
| Export report (FR-7) | ✔ | ✔ | ✘ |
| Change rules / thresholds (confirmation required) | ✔ | ✘ | ✘ |
| Manage users (confirmation required) | ✔ | ✘ | ✘ |
| Read and verify audit log | ✔ | ✘ | ✘ |
| Purge stored evidence file (confirmation required) | ✔ | ✘ | ✘ |
| System integrity / health report | ✔ | ✘ | ✘ |

Every check is done on the **server** in `require_role(...)`; the UI only hides buttons for convenience.

---

## 3. Data model (SQLite, `instance/mailforensics.db`)

```
users            (id TEXT PK uuid, username UNIQUE, password_hash, role, active,
                  failed_attempts, locked_until, must_change_password, created_at)
sessions         (token_hash PK sha256(token), user_id FK, csrf_token, created_at,
                  last_seen, expires_at)
cases            (id TEXT PK uuid, created_by FK, created_at, original_filename (sanitised),
                  evidence_sha256, evidence_md5, size_bytes, message_id_hash,
                  status, triage_status, evidence_retained, latest_analysis_id)
analyses         (id TEXT PK uuid, case_id FK, created_at, created_by, engine_version,
                  ruleset_version, score, verdict, severity, latency_ms, result_json)
notes            (id TEXT PK uuid, case_id FK, author_id FK, created_at, body, redactions)
rule_config      (version INTEGER PK, config_json, changed_by, changed_at, reason)
audit_events     (seq INTEGER PK AUTOINCREMENT, ts, actor_id, actor_name, actor_role,
                  action, target_type, target_id, outcome, ip, details_json,
                  prev_hash, hash)   -- UPDATE/DELETE blocked by triggers
```

* Raw `.eml` evidence is stored content-addressed as `instance/evidence/<sha256>.eml.bin`
  (never executed, never served back to the browser). Attachments are **hashed in memory and never written to disk**.
* `message_id_hash` stores SHA-256 of the Message-ID (used for near-duplicate detection) instead of the raw value.
* Session tokens are stored only as SHA-256 hashes; passwords only as PBKDF2-HMAC-SHA256 hashes.

---

## 4. Input schema (FR-1 safe EML upload)

| Field | Rule | Error code |
|---|---|---|
| `file` (multipart) | required | `E_VALIDATION` |
| filename | must end with `.eml`; sanitised to `[A-Za-z0-9._-]`, max 120 chars | `E_FILE_TYPE` (415) |
| size | 1 byte … `MF_MAX_UPLOAD_BYTES` (default 2 MiB) | `E_FILE_EMPTY` (400) / `E_FILE_TOO_LARGE` (413) |
| content | no NUL bytes in header block; must not start with a known binary signature (MZ, PK, %PDF, ELF …) | `E_EML_STRUCTURE` (422) |
| structure | header block must parse and contain `From` plus at least one of `Date`, `Received`, `Subject`, `Message-ID` | `E_EML_STRUCTURE` (422) |
| limits | ≤ 200 MIME parts, ≤ 500 header lines, ≤ 25 attachments | `E_EML_STRUCTURE` (422) |

Other request bodies (notes, rules, users, status) are validated by Pydantic models in `app/schemas.py`
(types, lengths, enumerations) and rejected with `E_VALIDATION` (422).

---

## 5. Decision / result schema (stored in `analyses.result_json`)

```json
{
  "engine_version": "1.0.0",
  "ruleset_version": 3,
  "thresholds": {"suspicious": 30, "phishing": 60},
  "score": 85, "verdict": "phishing", "severity": "high",
  "recommended_action": "Quarantine the message, block sender domain and linked hosts, notify recipients.",
  "evidence": {"sha256": "…", "md5": "…", "size_bytes": 2310},
  "summary": {"subject": "…", "from": "…", "to_count": 1, "date": "…", "message_id_present": true,
              "encoded_headers": ["Subject"]},
  "findings": [
    {"rule_id": "URL-TEXT-HREF-MISMATCH", "name": "Link text points to a different domain",
     "severity": "high", "weight": 30, "stage": "url_features",
     "explanation": "Visible text shows securebank.example but the link goes to 203.0.113.45.",
     "evidence": ["text=https://securebank.example/login href=http://203.0.113.45/login"]}
  ],
  "score_breakdown": [{"rule_id": "…", "weight": 30}],
  "stages": {"upload": {...}, "timeline": {...}, "authentication": {...},
             "urls": {...}, "attachments": {...}},
  "latency_ms": 4.2
}
```

* **Score** = sum of weights of *distinct* rules that fired, capped at 100 (one rule firing on 5 links counts once, all 5 are listed as evidence).
* **Verdict**: `clean` (< suspicious), `suspicious` (≥ suspicious threshold), `phishing` (≥ phishing threshold).
* **Severity**: highest severity among fired rules (`info` < `low` < `medium` < `high`).
* Rule IDs, weights, thresholds, ruleset version and engine version are stored with **every** result, so any decision can be reproduced.

---

## 6. Audit-event format

```json
{"seq": 42, "ts": "2026-10-25T12:00:00Z", "actor_id": "…", "actor_name": "analyst",
 "actor_role": "analyst", "action": "case.submit", "target_type": "case", "target_id": "…",
 "outcome": "success", "ip": "127.0.0.1",
 "details": {"sha256": "…", "verdict": "phishing", "score": 85},
 "prev_hash": "<hash of seq 41>", "hash": "sha256(prev_hash || canonical_json(event))"}
```

Actions logged: `auth.login`, `auth.login_failed`, `auth.locked`, `auth.logout`, `auth.password_change`,
`case.submit`, `case.reject`, `case.duplicate`, `case.reanalyze`, `case.view`, `case.status`, `note.add`,
`report.export`, `rules.update`, `user.create`, `user.update`, `evidence.purge`, `access.denied`,
`csrf.failed`, `rate.limited`, `error.internal`, `system.start`.

`details` passes through `redact.redact_details()` (passwords, tokens, CSRF values removed; email
addresses masked). The table is append-only: SQLite triggers abort any `UPDATE` or `DELETE`, and the
SHA-256 hash chain lets the admin prove that no row was altered or removed.

---

## 7. Detection rules (ruleset version 1 defaults — editable by admin)

| Rule ID | Stage | Default weight | Severity | Fires when |
|---|---|---:|---|---|
| AUTH-SPF-FAIL | authentication | 20 | high | SPF result `fail` |
| AUTH-SPF-SOFTFAIL | authentication | 10 | medium | SPF `softfail` / `neutral` |
| AUTH-DKIM-FAIL | authentication | 20 | high | DKIM `fail` |
| AUTH-DKIM-NONE | authentication | 5 | low | no DKIM signature result |
| AUTH-DMARC-FAIL | authentication | 25 | high | DMARC `fail` |
| AUTH-MISSING | authentication | 10 | medium | no Authentication-Results / Received-SPF at all |
| HDR-REPLYTO-MISMATCH | authentication | 15 | medium | Reply-To domain ≠ From domain |
| HDR-RETURNPATH-MISMATCH | authentication | 10 | medium | Return-Path domain ≠ From domain |
| HDR-DISPLAYNAME-SPOOF | authentication | 20 | high | display name names a protected brand / contains an address from another domain |
| HDR-LOOKALIKE-SENDER | authentication | 30 | high | From domain imitates a protected domain |
| HDR-MIXED-SCRIPT | authentication | 20 | high | display name or domain mixes Latin with Cyrillic/Greek look-alikes |
| HDR-MALFORMED | upload | 10 | medium | parser reported header/MIME defects |
| HDR-DATE-INVALID | timeline | 5 | low | Date header missing or unparsable |
| HDR-MSGID-DUPLICATE | upload | 5 | low | another case already has the same Message-ID |
| HDR-ENCODED | upload | 0 | info | RFC 2047 encoded headers present (shown decoded) |
| TL-NO-RECEIVED | timeline | 10 | medium | no Received headers |
| TL-CLOCK-ANOMALY | timeline | 10 | medium | hop timestamps go backwards / Date is after first hop |
| TL-LONG-DELAY | timeline | 5 | low | a hop delay exceeds `max_hop_delay_seconds` |
| URL-TEXT-HREF-MISMATCH | url_features | 30 | high | visible link text names a different domain than the href |
| URL-IP-HOST | url_features | 20 | high | link host is a raw IP address |
| URL-PUNYCODE | url_features | 15 | medium | host contains `xn--` |
| URL-LOOKALIKE | url_features | 30 | high | host imitates / embeds a protected brand |
| URL-SHORTENER | url_features | 10 | medium | known URL-shortener host |
| URL-AT-SIGN | url_features | 20 | high | `user@host` trick in URL |
| URL-MANY-SUBDOMAINS | url_features | 10 | medium | more than `max_subdomains` labels |
| URL-NO-HTTPS | url_features | 5 | low | plain `http://` link |
| URL-SUSPICIOUS-TLD | url_features | 5 | low | TLD in the suspicious list |
| ATT-DOUBLE-EXT | attachments | 30 | high | e.g. `invoice.pdf.exe` |
| ATT-RISKY-EXT | attachments | 25 | high | executable / script extension |
| ATT-MACRO | attachments | 20 | high | macro-enabled Office file |
| ATT-TYPE-MISMATCH | attachments | 15 | medium | magic bytes disagree with extension |
| ATT-HTML | attachments | 10 | medium | HTML attachment (credential-page trick) |
| CNT-URGENCY | content | 5 | low | urgency / credential-lure phrases |

Thresholds: `suspicious = 30`, `phishing = 60`. URLs are **never fetched**; attachments are **never opened or executed**.
