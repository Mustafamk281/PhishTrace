# 07 — Limitations and Ethics Statement

## Limitations
1. **Rule-based, not intelligent.** Detection depends on explicit rules and weights. Phishing that uses
   clean infrastructure (a compromised real account, a properly authenticated new domain with no
   look-alike) can pass as *clean*. Our own evaluation shows this: the two "hard" phishing samples were
   missed (`reports/evaluation.md`). The verdict is a triage aid, not proof.
2. **Synthetic evaluation data.** All metrics come from messages we generated. They show the rules work
   as designed; they do **not** estimate real-world accuracy. A real study would need a labelled,
   ethically sourced corpus.
3. **No live verification.** SPF/DKIM/DMARC results are *read* from the headers recorded by the receiving
   server; we do not query DNS or re-verify DKIM signatures (no external network is in scope). If the
   receiving server's header is missing, we report "missing" rather than guessing. We trust the top-most
   Authentication-Results header, which assumes the receiving server behaves as RFC 8601 describes.
4. **Static link analysis only.** Links are never visited, so redirects behind shorteners, and pages that
   are malicious only at visit time, are not seen.
5. **Attachments are not analysed for malware.** We hash them and check extension, magic bytes and macro
   types. Hashes can be compared with threat-intelligence lists manually; no sandboxing is done.
6. **Look-alike detection is heuristic.** A small homoglyph table, one-character edit distance and a
   built-in list of multi-label suffixes (no full Public Suffix List). Uncommon scripts or tricks may be
   missed; brand names inside unrelated domains (e.g. a genuine `securebank-news.example`) can be a
   false positive. The admin-maintained protected-domain list controls this.
7. **Tamper evidence, not tamper proofing.** The audit chain and evidence hashes *detect* changes made
   with raw file access; they cannot stop someone with full control of the laptop from deleting the
   whole database or truncating the newest events. Storing the head hash separately (see backup script)
   reduces this risk.
8. **Local single-user scope.** In-memory rate limits reset when the server restarts; the server binds to
   127.0.0.1 without TLS. Production hosting is explicitly out of scope.
9. **Raw evidence retention.** By default the original `.eml` bytes are stored (needed for reproducible
   re-analysis). They may contain personal data; administrators must purge them under their retention policy.

## Ethics statement
* **Purpose.** MailForensics is a defensive teaching tool: it helps an analyst explain *why* an email is
  suspicious. It contains no capability to send email, craft phishing or attack any system.
* **Safe test data.** All fixtures use reserved names (`*.example`, RFC 2606) and documentation IP ranges
  (RFC 5737). The "malicious" attachments are harmless byte strings that only start like executables.
  No real organisation, person or live infrastructure is targeted.
* **No external contact.** The system never fetches links, resolves domains or contacts senders, so
  analysing a message cannot alert an attacker or harm a third party (proved by a test that disables
  network sockets).
* **Privacy and data minimisation.** Message bodies are not exported; mailbox names are masked in reports
  and logs; Message-IDs are stored only as hashes; notes auto-redact passwords and ID/card numbers;
  attachments are never written to disk; viewers see only summaries; raw evidence can be purged.
* **Consent and approval.** Only instructor-approved inputs should be analysed. Real emails from other
  people must not be uploaded without the owner's permission.
* **Accountability.** Every action is attributable through the audit log, and every decision is
  reproducible from the stored ruleset version — so the tool's output can be challenged and checked.
* **Human in the loop.** The verdict is advice. Final decisions (blocking, reporting a person) should be
  made by a human who reviews the evidence, especially given the false positives/negatives documented above.
* **Use of AI assistance.** Parts of this project were developed with help from an AI assistant. All team
  members have reviewed the code and documentation and are able to explain every component.
  *(Keep or edit this line according to your course's policy on AI use.)*
