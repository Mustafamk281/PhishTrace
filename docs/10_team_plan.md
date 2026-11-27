# 10 — Team Allocation and Five-Week Plan

## Team allocation (from the proposal)
| Member | Owns | Must also be able to explain |
|---|---|---|
| **A — Backend / data / authentication** | `app/main.py`, `app/services.py`, `app/security.py`, `app/repository.py`, `app/schemas.py`, `app/errors.py` | How a rule fires; how the report is sanitised |
| **B — Security engine / evaluation fixtures** | `app/engine/*`, `fixtures/`, `scripts/make_fixtures.py`, `scripts/evaluate.py` | Session/CSRF flow; audit hash chain |
| **C — Frontend / reporting / integration** | `static/*`, `app/engine/report.py`, screenshots, user guide | Why textContent prevents XSS; RBAC on the server |
| **D — Automation, security testing, packaging, QA** (4-person team) | `tests/`, `pytest.ini`, `scripts/backup.py`, `scripts/reset_password.py`, README, release zip | Every T-case and what it proves |

"Everyone must understand the full system" — use the viva questions in `docs/09_demo_script.md` as a
team quiz in Week 5.

## Five-week plan
| Week | Proposal goal | Concrete outputs in this repository | Owner(s) | Done when |
|---|---|---|---|---|
| **W1** | Requirements, research, threat model, wireframes, architecture, test data | `docs/01_design_specification.md` (data model, roles, schemas, audit format, rule list), `docs/02_architecture.md` + diagrams, `docs/03_threat_model.md`, `scripts/make_fixtures.py` | All; B fixtures | Design reviewed by whole team before any screen is built |
| **W2** | Data model, authentication, API skeleton, one end-to-end slice | `repository.py` schema, login/logout/sessions/CSRF, `POST /api/cases` → FR-1 → stored case, minimal case list | A, C | Analyst can log in, upload a fixture, see a case row |
| **W3** | Security engine, dashboard, audit trail, features | FR-2…FR-7 engine modules, scoring, audit chain, case detail tabs, notes, report export, admin rules/users/audit pages | B engine, A audit, C UI | All T1–T6 fixtures produce the expected indicators in the UI |
| **W4** | Integration, adversarial tests, measurement, accessibility, hardening | `tests/` (T1–T6, T-final, authz, audit), `scripts/evaluate.py`, security headers, rate limits, lockout, keyboard navigation and labels | D (with all) | ≥ 80 % tests pass; no open critical defect; evaluation report generated |
| **W5** | Fixes, evaluation, documentation, packaging, demo rehearsal | guides, limitations/ethics, final report, screenshots, demo script, backup/restore drill, release zip | All | Two full timed demo rehearsals under 15 minutes |

## Definition of done for any feature
1. Server-side validation and authorization in the service layer.
2. Audit event written (success and failure).
3. At least one positive and one negative/misuse test.
4. Shown in the UI with its evidence.
5. Mentioned in the relevant guide.
