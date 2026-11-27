# Threat model

Assets: raw email evidence, case results, user credentials and sessions, rules, notes, audit records, local model artifacts and evaluation metadata. Adversaries include unauthenticated callers, restricted users, malicious email senders and users supplying crafted files. The host administrator and model distribution channel must be trusted; the local development server is not a hardened public service.

| Threat | Mitigation | Residual risk |
|---|---|---|
| Credential guessing | Salted PBKDF2-HMAC-SHA256, default 600,000 iterations; rate limit and lockout | In-memory rate limits reset on restart; local credential exposure |
| Account enumeration | Generic errors and dummy password verification work | Timing equivalence not formally proven |
| Session theft | Random session token, hashed token storage, expiry, HttpOnly/SameSite cookie | Local HTTP is not transport encryption |
| CSRF | Session-bound token for state-changing operations | XSS or host compromise can defeat protections |
| Unauthorized case access | Server-side role checks and generic denials | Broad analyst access is intentional; not tenant isolation |
| SQL injection | Parameterized database queries | New queries require equivalent review |
| Stored XSS | Text DOM construction, escaped HTML report and restrictive CSP | Novel rendering paths require review |
| Oversized/malformed input | Upload size and structural limits; safe parser failure | Limits are not a complete resource-exhaustion guarantee |
| SSRF / tracking / payload execution | No live URL requests, DNS verification or attachment execution | Lexical inspection cannot detect all malicious content |
| Evidence alteration | SHA-256 recorded and compared; original evidence retained | Attacker controlling both storage and metadata can rewrite them |
| Audit tampering | Chained event hashes and verification | Complete chain reconstruction or truncation requires external trusted anchor to detect reliably |
| Report disclosure | Structured URL host-only export; recognizable secret and mailbox redaction | Free-form text and domains may still reveal sensitive data |
| Model substitution | Local artifact digest, feature schema/version and threshold checks | Checksums are not signatures; untrusted joblib may execute code |
| False attribution / ML errors | Advisory-only policy; typed IOC matches; explicit limitations | Analyst judgment remains necessary |

Audit logs record security-relevant operations and outcomes. Redaction is partial. Never include local credentials, private evidence, session records or backups in a submission archive. Store any audit head hash separately if independent historical anchoring is required.
