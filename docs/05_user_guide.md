# 05 — User Guide (Analyst and Viewer)

## Signing in
Open <http://127.0.0.1:8000> and sign in. On first login you must choose a new password
(10+ characters, letters and digits, not containing your username). After 5 wrong passwords the account
locks for 15 minutes — ask an administrator to unlock it. Sessions end after 30 minutes of inactivity.

## Getting a suspicious email as an .eml file
* **Outlook on the web / new Outlook:** open the message → ⋯ (More actions) → **Download** → *Download as EML*.
  (Classic desktop Outlook saves `.msg`, which is a different format and is not accepted.)
* **Gmail (web):** open the message → ⋮ (More) → **Download message** — this saves a `.eml`.
* **Thunderbird:** right-click → **Save As…** → `.eml`.
Only handle real suspicious mail if your instructor has approved it. For the project use the files in `fixtures/`.

## Analyst workflow
1. **Submit evidence** — on the *Cases* page drop one or more `.eml` files on the upload box.
   The file is checked (type, size ≤ 2 MiB, structure) before anything is analysed. If you upload the exact
   same file again you are taken to the existing case (no duplicate is created).
2. **Read the verdict** — the case page shows:
   * **Verdict** `clean` / `suspicious` / `phishing`, **score** 0–100 with the two thresholds on the meter,
     **severity** (highest-severity rule that fired), and the **recommended action**.
   * The evidence SHA-256 and the ruleset/engine version that produced the decision.
3. **Check the evidence** in the tabs:
   | Tab | What it shows |
   |---|---|
   | Indicators | Every rule that fired, its weight, an explanation and the exact evidence it matched. The score is the sum of these weights. |
   | Header timeline | Each mail server hop (from, by, IP, time, delay). Backwards timestamps suggest forged headers. |
   | Authentication | SPF / DKIM / DMARC results recorded by the receiving server, plus sender identity (display name, Reply-To, Return-Path). |
   | Links | Visible text vs real destination for every link, with the features found. Links are never opened. |
   | Attachments | File name, declared vs detected type, size, SHA-256 and MD5, flags. Attachments are never opened. |
   | Notes | Your investigation notes (see below). |
   | History | Every analysis of this case, including re-analyses after rule changes. |
4. **Triage** — set the status to *open*, *confirmed phishing*, *false positive* or *closed*.
5. **Notes** — notes are append-only (they cannot be edited, add a correction as a new note).
   Passwords, API keys, card numbers and CNIC numbers typed into a note are automatically replaced with
   `[REDACTED]`.
6. **Re-analyse** — after the administrator changes the rules, click *Re-analyse with current rules*.
   The old result stays in History so both decisions can be compared.
7. **Export** — *Export HTML report* (open it and use Print → Save as PDF) or *Export JSON*.
   Reports mask mailbox names (`a***@domain`), defang links (`hxxps://evil[.]example`), exclude the
   message body, and carry a SHA-256 so any later edit can be detected.

Use the filters (verdict, severity, triage, search by file name / hash / case ID) to find cases.

## Viewer
Viewers see the case list (date, verdict, score, severity, triage) and a summary of each case with the
recommended action and indicator names. They cannot see headers, links, attachments, notes or files,
cannot upload and cannot export. Attempts to open protected data show "Access denied" and are logged.

## Reading the rules (what each indicator means)
| Indicator | Plain meaning |
|---|---|
| SPF / DKIM / DMARC failed | The sending domain does not vouch for this message |
| Reply-To / Return-Path mismatch | Replies or bounces go somewhere other than the visible sender |
| Display name impersonation | The name says "SecureBank" but the address is from another domain |
| Look-alike sender / link | `secur3bank`, `paypa1`, Cyrillic letters, or the brand inside another domain |
| Link text ≠ destination | The link shows one website but opens another |
| Raw IP / `@` in link / shortener / punycode | Common tricks to hide where a link goes |
| Double extension / executable / macro / HTML attachment | Attachment types used to run code or show fake login pages |
| Clock anomaly / no Received headers | Routing headers look forged or missing |
| Malformed headers | The message breaks email format rules |
| Urgency wording | Pressure phrases such as "within 24 hours" |
