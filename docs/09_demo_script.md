# Live demonstration and viva

Before the presentation: run the full tests, verify the dashboard, ensure temporary credentials are changed, check that existing cases are synthetic, and keep the server local. Use a clean demo instance if appropriate; never delete the working evidence database without a backup.

| Sequence | Action | Explanation |
|---|---|---|
| 1 | Sign in as analyst | Server-side authentication, roles and CSRF |
| 2 | Upload `t1_phish_credential.eml` | Named findings, score 100, capped weighted sum |
| 3 | Open timeline/authentication/links | Recorded claims and offline inspection |
| 4 | Open Machine Learning | 32 lexical features, Random Forest, score and decision-path explanation |
| 5 | Upload `t1_legit_statement.eml` | Rule score 0; ML warning 83.76%; V3 preserves clean verdict |
| 6 | Upload `t5_same_msgid_altered.eml` | Related-case matching by typed indicators; verify actual shared hash |
| 7 | Upload `t1_phish_attachment.eml` | Static attachment hash; no execution |
| 8 | Export report and IOC JSON | Privacy reduction, checksum, authorization |
| 9 | Open ML Performance | Compare original vs candidate on identical URL test split; distinguish email results |
| 10 | Sign in as admin; verify audit and integrity | Explain hash-chain limitations and evidence retention |

## Viva preparation
- Why Random Forest? It gave higher validation F1 than Logistic Regression, supports nonlinear feature interactions and local tree-path explanations, and runs on CPU.
- Why not the original 97.87% model? Its legitimate training examples were all HTTPS root URLs. On the same independent Hannousse test partition its accuracy was 58.19%, versus 88.11% for the new candidate.
- Does ML improve email accuracy? No. Unrestricted escalation added false positives; V3 is advisory only and preserves the rules-only 95.95% synthetic email accuracy.
- Why split by domain? Different URLs from one site may be similar; group separation reduces leakage across train, validation and test.
- What does 95.33% mean? A model risk score for a URL, not a calibrated probability that the entire email is malicious.
- Does SPF failure prove spoofing? No. It is a recorded, unverified claim from an uploaded file.
- Does a shared domain establish a campaign? No. It is a lead for investigation.
- Is SHA-256 a signature? No. It checks consistency with a recorded digest; authenticity needs a trusted signature or anchor.
- Why no live URL checks? The application is a safe offline forensic lab; visiting links could expose users or trigger payloads.
- What is the biggest limitation? Dataset shift and synthetic email evaluation; rule-based URL-free attacks can also be missed.
