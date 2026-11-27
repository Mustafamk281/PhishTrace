# 06 — Administrator Guide

## First run
`python run.py` creates `instance/` (database + evidence) and three accounts — `admin`, `analyst`,
`viewer` — with **random** passwords printed in the console and written to
`instance/FIRST_RUN_CREDENTIALS.txt`. Each user must change the password at first login.
Delete that file after you have handed out the passwords.
(For a scripted demo you can preset passwords with `MF_ADMIN_PASSWORD`, `MF_ANALYST_PASSWORD`,
`MF_VIEWER_PASSWORD` in `.env` before the first run.)

## Users (Users page)
* **Add user** — username, temporary password, role. New users must change the password at first login.
* **Change role / disable / enable / unlock** — each asks for confirmation. Changing a role or disabling a
  user signs that user out everywhere immediately. You cannot remove your own admin role.

## Rules and thresholds (Rules page)
* Change verdict thresholds (suspicious ≥ N, phishing ≥ M), enable/disable individual rules, change
  weights (0–100), and edit the lists (protected domains, URL shorteners, suspicious TLDs, urgency phrases).
* A **reason** is required. After confirming, the change is saved as a **new ruleset version**; earlier
  versions are kept (append-only) and shown in *Change history*. Invalid settings (e.g. suspicious ≥ phishing,
  unknown rules, weights > 100) are rejected.
* Existing results are never silently changed. Analysts re-analyse a case to apply the new version; both
  results stay in the case History and the audit log records the before/after.
* Add your organisation's real domains to *protected domains* so look-alikes of them are detected.

## Audit log (Audit log page)
* Shows every login (success/failure/lockout), submission, rejection, decision, view, note, export,
  rule change, user change, access denial, CSRF failure, rate-limit hit, internal error and start-up.
* Filter by action prefix (e.g. `case.`), outcome, actor or target.
* **Verify chain** recomputes the SHA-256 chain. "Chain intact" proves no row was altered, inserted or
  removed in the middle. Details are redacted (no passwords/tokens; emails masked).

## Integrity page
* Re-checks the audit chain and re-hashes every retained evidence file against its recorded SHA-256.
  The same check runs automatically at every start-up and is logged as `system.start`.
* **Purge raw evidence** (retention): deletes the stored `.eml` bytes for one case after you type the case
  ID twice. The analysis, hashes, notes and audit trail are kept; the case can no longer be re-analysed.

## Configuration (`.env` / environment variables)
| Variable | Default | Meaning |
|---|---|---|
| `MF_DATA_DIR` | `./instance` | Where the database and evidence are stored |
| `MF_MAX_UPLOAD_BYTES` | 2097152 | Maximum `.eml` size |
| `MF_PBKDF2_ITERATIONS` | 600000 | Password hashing cost |
| `MF_SESSION_IDLE_MINUTES` / `MF_SESSION_ABSOLUTE_HOURS` | 30 / 8 | Session expiry |
| `MF_LOCKOUT_THRESHOLD` / `MF_LOCKOUT_MINUTES` | 5 / 15 | Account lockout |
| `MF_LOGIN_RATE_PER_MINUTE` / `MF_UPLOAD_RATE_PER_MINUTE` | 10 / 30 | Rate limits |
| `MF_RETAIN_RAW_EVIDENCE` | true | Keep raw `.eml` bytes (needed for re-analysis) |
| `MF_COOKIE_SECURE` | false | Set `true` only if served over HTTPS |
| `MF_PORT` | 8000 | Port (server always binds to 127.0.0.1) |

## Backup and recovery
* **Backup:** stop the server, then `python scripts/backup.py` — copies `instance/` to
  `backups/instance-<timestamp>/` using SQLite's online backup API and prints the audit head hash.
  Keep the printed head hash somewhere separate: it lets you prove later that the log was not truncated.
* **Restore:** stop the server, rename the broken `instance/`, copy a backup folder to `instance/`, start
  the server. Open *Integrity* — the start-up check verifies chain and evidence.
* **Server crashed / laptop restarted:** just run `python run.py` again. All data is in SQLite (WAL mode),
  sessions survive, and the start-up integrity check is logged.
* **Forgot admin password:** stop the server and run
  `python scripts/reset_password.py admin` — sets a new random password (printed once), unlocks the account,
  forces a change at next login and writes an audit event.
* **Integrity check fails:** do not delete anything. Export the audit log (Audit page), note the broken
  sequence number, restore the latest good backup into a *separate* folder and compare.
