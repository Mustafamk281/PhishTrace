# Classical machine learning methodology and results

## Dataset investigation
PhiUSIIL (UCI dataset 967) contains 235,795 raw records. After cleaning, 234,891 remained. Grouped train/validation/test counts: 165,071 / 36,314 / 33,506. Original Random Forest internal test accuracy 97.87%, F1 97.33%. All legitimate training records were HTTPS root URLs, revealing a major shortcut risk. On synthetic emails, it flagged every scored email. LegitPhish was audited, not used for training: 101,219 raw records, 99,884 cleaned, 61,844 domain-independent from PhiUSIIL; only 275 independent legitimate records versus 61,569 phishing. This highly skewed distribution was unsuitable for the intended correction.

Hannousse/Yahiouche Web page phishing detection v3: 11,430 raw records (5,715 per class), 11,411 cleaned, 8,456 remaining after excluding domains present in the original dataset; 4,369 legitimate, 4,087 phishing. Legitimate non-root 2,582 and phishing non-root 3,644. The original dataset and candidate partitions do not share groups. Only raw URL strings and labels were used; precomputed page-derived features were excluded. Labels standardized to 0 legitimate and 1 phishing. Remove missing/invalid records, duplicate normalized URLs and conflicting canonical labels, then group by normalized domain. StratifiedGroupKFold (5 folds, seed 42): fold 0 test, fold 1 validation, folds 2–4 train. Zero domain overlap between splits.

| Split | Total | Legitimate | Phishing | Domains |
|---|---:|---:|---:|---:|
| Train | 5073 | 2621 | 2452 | 3525 |
| Validation | 1692 | 874 | 818 | 1164 |
| Test | 1691 | 874 | 817 | 1091 |

## Features and training
32 lexical features (feature schema 1.0.0): URL, hostname, path, query and fragment lengths; hostname labels, subdomain count, TLD length, hostname hyphens; hostname digit ratio, URL digit/letter/special ratios; dot, hyphen, slash, query parameter, equals, ampersand and percent-encoded counts; HTTPS, explicit scheme, IP address, userinfo, explicit port, punycode, shortener and suspicious TLD flags; suspicious keyword count, path depth, URL and hostname entropy. Offline domain parsing uses a local suffix snapshot. No page content is fetched. LR uses StandardScaler and balanced class weights, max_iter 2000. RF uses 100 trees, max depth 18, min leaf 2 and balanced class weights. Seed 42. Each threshold maximizes validation F1; ties choose the higher threshold. Candidate selected before held-out testing: RF validation F1 0.87279 versus LR 0.82426. RF threshold 0.43004552194970375 (unchanged); model version 8ae817c90045. Candidate RF training time 0.9553 s; artifact approximately 1.45 MiB.

## Common held-out URL benchmark
| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | FPR | FNR |
|---|---:|---:|---:|---:|---:|---:|---:|
| Original RF | 58.19% | 53.64% | 99.14% | 69.62% | 66.50% | 80.09% | 0.86% |
| Hannousse LR | 80.43% | 73.82% | 92.17% | 81.98% | 92.38% | 30.55% | 7.83% |
| Hannousse RF | 88.11% | 85.16% | 91.31% | 88.13% | 95.45% | 14.87% | 8.69% |

| Model | TP | TN | FP | FN |
|---|---:|---:|---:|---:|
| Original RF | 810 | 174 | 700 | 7 |
| Hannousse LR | 753 | 607 | 267 | 64 |
| Hannousse RF | 746 | 744 | 130 | 71 |

RF reduces non-root legitimate FPR from 100% to 22.81%. Homepage phishing FNR remains 43.55%; HTTP non-root legitimate FPR is 25.29%. Original RF is an external-transfer baseline on this test set; candidate is a domain-disjoint within-source benchmark. This is not independent operational generalization.

## Email benchmark and Hybrid V3
74 synthetic emails (37 positive, 37 negative). Rules-only and V3 both yield TP35 TN36 FP1 FN2, accuracy 95.95%, precision 97.22%, recall 94.59%, F1 95.89%. Original raw ML on 64 covered emails: 43.75% accuracy, 100% FPR. Candidate raw ML: 56.25% accuracy, 50% precision, 100% recall, 66.67% F1, 77.78% FPR. Hypothetical unrestricted candidate escalation: accuracy 60.81%, TP36 TN9 FP28 FN1; adds one TP and 27 FP relative to rules. V3 therefore disables automatic escalation. 64 emails scored, 10 raw abstentions, 79 URLs analyzed, 56 warning emails, 28 signal differences, zero automatic escalations. Review rate 48.65%. Mean pipeline 51.20 ms, p95 87.06 ms; mean ML 41.44 ms, p95 71.01 ms (excludes browser/HTTP overhead). All 79 candidate URL explanations generated; maximum reconstruction error 2.22e-16. Tree-path feature contributions reconstruct the score but do not establish causation.

## Reproduction and provenance
Use the exact tested environment and the source files expected by the scripts. Inspect `scripts/prepare_dataset.py` for the original CSV path, and keep the original processed `dataset/processed/url_dataset.npz` for the candidate experiment. Download the Hannousse version 3 file `dataset_B_05_2020.csv` as `dataset/Hannousse.csv`. External audit expects `dataset/LegitPhish.csv`; obtain the identical local file before attempting reproduction. Do not bundle raw data without confirming reuse terms and provenance. Run from project root:

```powershell
python -u scripts/prepare_dataset.py
python -u scripts/train_models.py
python -u scripts/train_robust_models.py
python -u scripts/evaluate_candidate_emails.py
python -u scripts/evaluate_hybrid.py
```

These are experiment scripts, not installation steps. Retraining may overwrite metadata and produce different artifact hashes; perform it in a separate copy, keep frozen release artifacts unchanged. Original diagnosis/audit scripts must use the original model loader when applicable. Verify dataset, split, feature and model digests before comparing results. Preserve `reports/ml/robust/` and historical `reports/ml/hybrid_v1`, `hybrid_v2`, `hybrid_v3`.

Dataset references: UCI PhiUSIIL, https://archive.ics.uci.edu/dataset/967/phiusil-phishing-url-dataset ; Hannousse, A. and Yahiouche, S. (2021), Web page phishing detection, Mendeley Data V3, https://doi.org/10.17632/c2gw7fy2j4.3 ; related study https://doi.org/10.1016/j.engappai.2021.104347 . LegitPhish source URL and license must be checked against the original download record before redistribution; the audit alone does not establish provenance or licensing.
