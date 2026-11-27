# Administrator guide

Use an administrator account for rule configuration, users, audit and integrity. Set strong, unique passwords; initial passwords are local secrets. First login requires password change. To recover an account, stop the server and execute `python scripts/reset_password.py admin` (or the target username). Change the new temporary password immediately.

Rule management: edit only intended weights, thresholds, enable flags or lists; provide the required reason and confirmation. New rule versions do not retroactively alter recorded analyses. Reanalyze explicitly and inspect history.

Audit: inspect actions and outcomes; `ioc.read` and `ioc.export` represent IOC access. Verify chain from the audit page. Integrity: compare retained evidence to its recorded digest. These checks are tamper-evident, not tamper-proof. Preserve an external trusted audit head if chain reconstruction or truncation must be detected. Evidence purge is an administrative operation with explicit confirmation; never purge evidence simply to make a demo clean.

Backup: `python scripts/backup.py` uses SQLite backup and copies evidence. Stop the server or quiesce writes when a consistent database/evidence snapshot is required. Backups contain private material; protect and exclude them from submission. Restore only in an isolated local instance and verify hashes before use.

For deployment, keep the loopback binding. Retain legacy `MF_` configuration names and database/session identifiers. Do not modify model bytes or feature code without regenerating and validating provenance metadata. Never load a model received from an unknown party.
