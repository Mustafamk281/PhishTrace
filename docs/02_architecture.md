# 02 — Architecture and Data Flow

## 1. Layered design (as required by the proposal)

![Layered architecture](diagrams/architecture.png)

| Layer | Code | Responsibility | Security logic here |
|---|---|---|---|
| 1. Browser interface | `static/index.html`, `static/app.js`, `static/style.css` | Validated input, explainable output, dashboard | Renders attacker text only via `textContent`; CSP `self` only; never decides permissions |
| 2. API / service | `app/main.py`, `app/services.py`, `app/security.py`, `app/schemas.py`, `app/errors.py` | Authentication, authorization, business rules, safe errors | Sessions, CSRF, RBAC, rate limits, Pydantic validation, error catalogue, audit calls |
| 3. Security engine | `app/engine/*.py` | Detection and forensic logic | All FR-1…FR-5 checks, scoring, report building — **no web or DB code**, so each function is unit-testable |
| 4. Repository | `app/repository.py` | Records and append-only audit events | Parameterised SQL, SQLite triggers, SHA-256 hash chain, versioned rules |
| 5. Test fixtures | `fixtures/`, `scripts/make_fixtures.py`, `tests/` | Safe sample inputs | Reserved domains / documentation IPs only; fake "executables" are harmless bytes |

"Security logic must not live only in presentation code": the UI hides buttons for convenience, but
every permission is enforced in `Service.authorize()` on the server (tested in `tests/test_authz.py`).

## 2. Data-flow diagram with trust boundaries

![Data-flow diagram](diagrams/dfd.png)

| Boundary | What crosses it | Controls at the boundary |
|---|---|---|
| **TB1** user → browser | Credentials, a suspicious `.eml` chosen by the analyst | Password field never stored client-side; file sent as multipart only |
| **TB1 → TB2** browser → server | HTTP requests with session cookie | `HttpOnly`, `SameSite=Strict` cookie; `X-CSRF-Token` on every state change; RBAC; rate limits; body size cut-off before reading; server listens on 127.0.0.1 only |
| **TB2 → TB3** service → engine | Untrusted email bytes | Type/size/structure validation first; parsed with Python's `email` library only; links never fetched; attachments hashed in memory, never written or executed; part/header/attachment limits |
| **TB2 → TB4** server → disk | DB rows, audit events, raw evidence | Parameterised SQL; audit append-only (triggers) + hash chain; evidence named by SHA-256 and re-verified before use; secrets redacted before logging |
| **TB2 → TB1** server → browser | Results, reports | Role-based views (viewer gets sanitised summary); safe JSON errors; reports masked, defanged and self-hashing |

## 3. Detailed working sequence (proposal steps 1–7)

```
Analyst ──upload .eml──► POST /api/cases
  1 FR-1 Safe upload ......... authorise(analyst|admin) → rate limit → validate_upload (ext, size,
                               magic bytes, header block, From + Date/Received/Subject/Message-ID)
                               → reject early with stable code + audit "case.reject"
                               → duplicate check by SHA-256 (T5) → parse_message (defects → HDR-MALFORMED)
  2 FR-2 Header timeline ..... Received headers → hops (from/by/IP/time/delay) → clock anomaly, long delay
  3 FR-3 SPF/DKIM/DMARC ...... top-most Authentication-Results (+Received-SPF fallback) → identity checks
                               (Reply-To, Return-Path, display name, look-alike, mixed script)
  4 FR-4 URL features ........ decoded HTML/text bodies → links (never fetched) → 9 link rules
  5 FR-5 Attachment hashes ... SHA-256/MD5 in memory → extension / magic-byte / macro checks
     scoring ................. distinct enabled rules × weights → score/verdict/severity, stored with
                               ruleset version, thresholds, engine version, latency
  6 FR-6 Case notes .......... append-only, secrets redacted, triage status workflow
  7 FR-7 Report .............. sanitised JSON / printable HTML + report SHA-256 → audit "report.export"
```
Only validated, normalised data passes from one stage to the next, each stage returns its own
`stage` data plus explainable `findings` (rule id, explanation, evidence).

## 4. API endpoints

| Method | Path | Roles | Purpose |
|---|---|---|---|
| POST | `/api/auth/login` | public | Sign in (rate limited, lockout) |
| POST | `/api/auth/logout` | any | Sign out |
| GET | `/api/auth/me` | any | Current user + CSRF token |
| POST | `/api/auth/change-password` | any | Change own password |
| POST | `/api/cases` | analyst, admin | Submit `.eml` (FR-1…FR-5) |
| GET | `/api/cases` | all | List + filters (viewer: sanitised columns) |
| GET | `/api/stats` | all | Dashboard counts |
| GET | `/api/cases/{id}` | analyst, admin | Full evidence view |
| GET | `/api/cases/{id}/summary` | all | Sanitised summary |
| POST | `/api/cases/{id}/reanalyze` | analyst, admin | Re-run with current ruleset |
| POST | `/api/cases/{id}/notes` | analyst, admin | FR-6 |
| PATCH | `/api/cases/{id}/status` | analyst, admin | Triage status |
| GET | `/api/cases/{id}/report?format=json\|html` | analyst, admin | FR-7 export |
| GET / PUT | `/api/admin/rules` | admin | Read / change ruleset (confirm required) |
| GET / POST / PATCH | `/api/admin/users[/{id}]` | admin | User management (confirm required) |
| GET | `/api/admin/audit`, `/api/admin/audit/verify` | admin | Audit review / chain verification |
| POST | `/api/admin/cases/{id}/purge-evidence` | admin | Retention purge (typed confirmation) |
| GET | `/api/admin/health` | admin | Integrity report |
| GET | `/api/health` | public | Liveness |

Error format (all endpoints): `{"error": {"code": "E_…", "message": "…"}}` — see `app/errors.py`
for the full catalogue. Stack traces are never returned.

## 5. Technology

Python 3.10+ · FastAPI · Uvicorn · Python `email` standard library · BeautifulSoup4 · SQLite ·
vanilla JavaScript (no framework, no CDN). Runs from VS Code on an ordinary laptop; Docker not required.
These match the proposal's suggested stack exactly.
