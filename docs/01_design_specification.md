# Design specification

## Problem and scope
Provide a locally deployable, reproducible email investigation workflow with transparent findings and evidence preservation. No external website interaction, production hosting, active malware analysis or live cryptographic email authentication is in scope.

| Requirement | Implementation | Evidence |
|---|---|---|
| FR-1 Safe EML upload | Server-side size, structure and filename checks; evidence hashing; duplicate handling | T1, T2, T5, T6 and robustness/security tests |
| FR-2 Header timeline | Parse Received hops and recorded delays; flag anomalies | Engine units; timeline fixtures |
| FR-3 Authentication | Parse SPF, DKIM and DMARC claims; sender and alignment indicators | Engine units and phishing case |
| FR-4 URL analysis | Static links, display/destination mismatch, IPs, shorteners; offline 32-feature ML | T4, URL features and ML tests |
| FR-5 Attachments | Static metadata, SHA-256 and MD5; no execution | Engine units and attachment fixtures |
| FR-6 Notes | Authorized notes and recognizable-secret redaction | Notes/report tests |
| FR-7 Reports | Escaped printable HTML and JSON, partial redaction, canonical SHA-256 | Report and privacy regression tests |
| Extension | ML performance dashboard, IOC export, exact case correlation | ML performance and IOC tests |

## Functional behavior
Scores are sums of weights for distinct enabled rules, capped at 100. Default thresholds are 30 for suspicious and 60 for phishing. Findings retain named rule identifiers, explanations and evidence. Rule configurations are versioned. Severity and triage are distinct from the verdict. Hybrid V3 retains the rule verdict and displays independent URL scores and signal differences; incomplete or unavailable ML can require review without changing the verdict. A clean verdict is not proof of safety.

## Access control
Admin: investigation plus rule/user management, audit and integrity. Analyst: full investigation, notes, triage, reanalysis, report and IOC export, ML performance. Viewer: list, summary and aggregate case statistics; no full case, export or admin access. Authorization is enforced server-side. The first login requires password change. All roles require an authenticated session.

## Persistence
SQLite tables: users, sessions, cases, analyses, notes, rule_config, audit_events. Cases point to latest analyses; reanalysis creates historical records. Retained raw EML is stored separately, with cryptographic hashes. Identical evidence is deduplicated; distinct bytes with matching recorded Message-ID are retained and may be related. IOC scans compare latest stored analyses (up to 500 other cases, return up to 25, show up to 20 shared indicators per match). No schema change is required for the ML or IOC extension.
