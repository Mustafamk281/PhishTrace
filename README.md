# MailForensics — Email Header and Phishing Investigator

Information Security project · Proposal 40 · Class 3, Group 8

A local forensic portal that analyses saved `.eml` files for **routing, authentication, link, attachment
and impersonation indicators**, returns an **explainable verdict** (every warning names its rule and
evidence), and keeps a **tamper-evident audit trail** so any decision can be reproduced.

Nothing in an uploaded email is ever executed, opened, rendered as HTML or fetched from the network.

---

## 1. Setup (Windows, macOS or Linux — VS Code)

Requirements: **Python 3.10 or newer** (check with `python --version`). No Docker, database server or
internet access is needed after installing packages.

```bash
# 1. open the project folder in VS Code, then in the terminal:
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS / Linux:
source .venv/bin/activate

# 2. install dependencies
pip install -r requirements.txt

# 3. (optional) copy settings
copy .env.example .env        # Windows   (macOS/Linux: cp .env.example .env)

# 4. start the server
python run.py
```
Open **http://127.0.0.1:8000**.

On the first start, three accounts (`admin`, `analyst`, `viewer`) are created with **random passwords**
printed in the terminal and saved in `instance/FIRST_RUN_CREDENTIALS.txt`. Each user must change the
password at first login. For a demo you can preset them in `.env` (see `.env.example`) *before* the first start.

On Windows you can also double-click **`run_windows.bat`** (it creates the virtual environment the first time).
In VS Code, the *Run and Debug* panel has "MailForensics: run server" and "run tests".

## 2. Try it in two minutes
1. Sign in as `analyst`, set a new password.
2. Drag files from `fixtures/` onto the upload box:
   * `t1_legit_statement.eml` → **clean**, score 0
   * `t1_phish_credential.eml` → **phishing**, with 12 named indicators
   * `t2_not_an_email.eml` → rejected before processing (`E_EML_STRUCTURE`)
3. Open a case and look through the tabs; add a note; export the HTML report.
4. Sign in as `admin` (private window) → Rules / Users / Audit log / Integrity.

## 3. Tests and measurements
```bash
python -m pytest               # 85 automated tests → reports/test_results.md
python scripts/evaluate.py     # FP / FN / precision / recall / latency / coverage → reports/evaluation.md
python scripts/make_fixtures.py   # (re)generate the synthetic test emails (deterministic)
```

## 4. Project structure
```
app/                     Layer 2 API/service + Layer 4 repository
  main.py                  HTTP endpoints, CSRF, safe error handlers, security headers
  services.py              business rules, server-side authorization, audit calls
  security.py              password hashing, sessions, CSRF, rate limiter
  repository.py            SQLite, append-only hash-chained audit log
  schemas.py, errors.py    input validation, stable error codes
  redact.py                masking / redaction helpers
  engine/                Layer 3 security engine (pure, unit-testable)
    upload.py              FR-1 safe upload + parsing
    timeline.py            FR-2 header timeline
    auth_results.py        FR-3 SPF/DKIM/DMARC + sender identity
    urls.py                FR-4 URL features
    attachments.py         FR-5 attachment hashes
    pipeline.py            scoring and verdict
    report.py              FR-7 report
    rules.py, domains.py   rule catalogue / look-alike helpers
static/                  Layer 1 browser interface (no frameworks, no CDN)
fixtures/                Layer 5 safe synthetic test emails + labelled corpus
tests/                   pytest suite (T1–T6, T-final, authz, audit, admin, units)
scripts/                 make_fixtures, evaluate, backup, reset_password
docs/                    design, architecture + diagrams, threat model, test plan, guides,
                         limitations & ethics, final report, demo script, team plan, screenshots
reports/                 generated test results and evaluation metrics
```

## 5. Documentation
| Document | Contents |
|---|---|
| [01 Design specification](docs/01_design_specification.md) | traceability matrix, roles, data model, input / result schemas, audit format, rule list |
| [02 Architecture](docs/02_architecture.md) | 5-layer design, data-flow diagram with trust boundaries, API |
| [03 Threat model](docs/03_threat_model.md) | 16 STRIDE threats → mitigations → tests |
| [04 Test plan](docs/04_test_plan.md) | T1–T6, T-final, supporting tests, how to run |
| [05 User guide](docs/05_user_guide.md) | analyst and viewer |
| [06 Administrator guide](docs/06_admin_guide.md) | users, rules, audit, integrity, configuration, backup / recovery |
| [07 Limitations & ethics](docs/07_limitations_and_ethics.md) | |
| [08 Final report](docs/08_final_report.md) | |
| [09 Demo script](docs/09_demo_script.md) | 13-minute walkthrough + viva questions |
| [10 Team plan](docs/10_team_plan.md) | member allocation, 5-week plan |

## 6. Troubleshooting
| Problem | Fix |
|---|---|
| `python` not found (Windows) | Install Python from python.org and tick "Add to PATH", or use `py` instead of `python` |
| Port 8000 busy | Set `MF_PORT=8001` in `.env` |
| Lost the first-run passwords | Stop the server, `python scripts/reset_password.py admin` |
| Want a clean start | Stop the server and delete the `instance/` folder (this deletes all cases) |
| Upload says "Security token missing" | Reload the page (session/CSRF token expired) |
