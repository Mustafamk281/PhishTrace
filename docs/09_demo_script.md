# 09 — Demonstration Script (≈ 13 minutes)

**Before the demo (5 min, off-camera)**
```bash
# fresh, reproducible state
rm -rf instance            # Windows: rmdir /s /q instance
# preset demo passwords so nobody types random strings live (put these in .env)
#   MF_ADMIN_PASSWORD=AdminDemo2026  MF_ANALYST_PASSWORD=AnalystDemo2026  MF_VIEWER_PASSWORD=ViewerDemo2026
python run.py
```
Open three browser windows: normal window (analyst), private window (admin), second private window or
other browser (viewer). Have `fixtures/` open in File Explorer.

| Time | Who speaks | Action | What to say / point at |
|---|---|---|---|
| 0:00–1:00 | A | Title slide / README | Problem: analysts have raw email but need an explainable, defensible decision. Show the architecture diagram (5 layers) and DFD with 4 trust boundaries. |
| 1:00–2:00 | A | Login as analyst with a **wrong** password, then correct | Generic error (no user enumeration); lockout after 5; PBKDF2; HttpOnly SameSite cookie + CSRF header. |
| 2:00–3:30 | B | Upload `t1_legit_statement.eml` | **Normal sample**: completed, clean, score 0, no critical warning. Show Authentication tab: SPF/DKIM/DMARC pass. |
| 3:30–6:00 | B | Upload `t1_phish_credential.eml` | **Adverse sample**: phishing 100. Walk the Indicators: look-alike `secur3bank`, link text shows securebank.example but goes to a raw IP, DMARC fail, Reply-To mismatch. "Each warning names the rule and the evidence — not just 'unsafe'." Show Timeline and Links tabs; links are text, never fetched. |
| 6:00–7:00 | B | Upload `t3_phish_encoded.eml`, `t4_misleading_links.eml` | Encoded subject decoded; Cyrillic homoglyphs; punycode; 7 link tricks. |
| 7:00–7:45 | B | Upload `t2_not_an_email.eml`, then the phishing file again | Rejected before processing with `E_EML_STRUCTURE`; duplicate returns the existing case (T5). |
| 7:45–8:45 | C | Notes tab: type "user did not click, password: hunter2" → Add; set triage *confirmed phishing*; **Export HTML report** | Password auto-redacted; append-only notes. Open report: masked addresses, defanged links, evidence + report SHA-256. |
| 8:45–10:30 | C | Admin window → Rules: suspicious 30→35, ATT-HTML weight 10→30, reason → Save (confirm dialog). Analyst: upload `phish_html_attachment.eml` *before* the change, re-analyse after, open History | **The proposal's working example**: ruleset v2, score 30 → 50, both results kept; decisions reproducible by version. |
| 10:30–11:15 | C | Viewer window: list → open a case → paste a full-case URL `#/case/<id>` | Viewer sees only summaries; protected record → "Access denied". |
| 11:15–12:30 | D/A | Admin → Audit log → filter `access.` → **Verify chain**; Integrity page | Denial logged without exposing the record; rule change with diff; hash chain intact; evidence re-hashed at start-up. |
| 12:30–13:30 | D | Terminal: `python -m pytest` then open `reports/test_results.md`, `reports/evaluation.md` | 85/85 tests (≥ 80 % required); T1–T6, T-final with input/expected/actual/evidence/pass; precision 97 %, recall 95 %, 1 FP / 2 FN explained honestly; ≈ 3 ms per decision. |
| 13:30–14:00 | A | Close | Limitations (rule-based, synthetic data, no live DNS) and ethics (reserved domains, no network contact). |

**Backup plan:** if live upload fails, show `docs/screenshots/` in order 01 → 18 while explaining the
same points; the test run still proves behaviour.

**Likely viva questions (everyone must be able to answer)**
1. *Why trust only the top-most Authentication-Results header?* — It is added by our receiving server;
   anything below could have been written by the sender (threat T13).
2. *How do you know the score is explainable?* — It is literally the sum of the listed rule weights; each
   rule shows its evidence; ruleset version and thresholds are stored with the result.
3. *What stops a viewer reading evidence by calling the API directly?* — `Service.authorize` on the server;
   the UI hiding buttons is only convenience.
4. *How would someone tamper with the audit log, and how do you detect it?* — Triggers block UPDATE/DELETE;
   if someone bypasses them on disk, the SHA-256 chain no longer verifies.
5. *Why not click/fetch the links to check them?* — It would alert the attacker and could reach internal
   hosts (SSRF); static analysis is safe and sufficient for the indicators we use.
6. *Why did you miss the BEC sample?* — It comes from a genuinely authenticated account with no links;
   header/URL rules cannot see intent. That is a documented limitation.
7. *Why PBKDF2 and not plain SHA-256?* — Slow, salted key derivation makes offline guessing expensive.
8. *How is XSS prevented if the email subject contains `<script>`?* — textContent rendering, CSP without
   inline scripts, and html.escape in reports (test proves it).
