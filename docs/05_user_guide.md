# User guide

Start from the project root with `python run.py`; open http://127.0.0.1:8000. Use the locally generated account credentials and complete first-login password change.

1. Sign in as analyst or administrator and upload an EML fixture from `fixtures/`. A duplicate evidence submission returns the existing case rather than creating an identical raw-evidence record.
2. Open the case. Inspect the rule score, verdict, named indicators, recommended action and Hybrid V3 advisory assessment. A high URL score is not a verdict and a clean rule result is not proof of safety.
3. Inspect Header timeline, Authentication, Links and Attachments. Authentication values are recorded claims. Do not open extracted links or execute attachments.
4. In Machine Learning, examine model version, threshold, raw scores and expand a prediction to inspect feature contributions. No URLs are eligible for automatic escalation in V3.
5. Open IOCs & Related Cases. Inspect defanged domains/IPs and hashes. Expand shared evidence before inferring relationships; use Open case to inspect a match. Export IOC JSON if authorized.
6. Add a note, update triage and export privacy-reduced HTML or JSON. Do not insert credentials or personal data in notes. Review exports before disclosure.
7. Re-analyze an existing case when the current engine or rules differ from stored history. This preserves the original evidence and creates a new analysis record.
8. Open ML Performance to view saved benchmarks, confusion counts, coverage and limitations. This is a historical evaluation dashboard, not a measurement of operational accuracy.

Viewer accounts can read restricted summaries only. Contact an administrator for investigation access.
