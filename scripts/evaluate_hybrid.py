
"""Compare rules, raw URL ML, applicable ML and hybrid email review."""

import json
import sys

from pathlib import Path

import numpy as np
import pandas as pd

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)


ROOT = Path(__file__).resolve().parent.parent

sys.path.insert(0, str(ROOT))

from app.engine import analyze_eml

from app.engine.rules import default_config

from app.engine.url_classifier import (
    load_model,
    POLICY_VERSION
)

from evaluate import load_samples


REPORT_DIR = ROOT / "reports" / "ml"


def summarize(labels, predictions):

    if not labels:

        return {
            "samples": 0,
            "accuracy": None,
            "precision": None,
            "recall": None,
            "f1": None,
            "tp": 0,
            "tn": 0,
            "fp": 0,
            "fn": 0,
            "false_positive_rate": None,
            "false_negative_rate": None
        }

    y = np.asarray(labels)

    pred = np.asarray(predictions)

    tn, fp, fn, tp = confusion_matrix(
        y,
        pred,
        labels=[0, 1]
    ).ravel()

    return {

        "samples": len(y),

        "accuracy": float(
            accuracy_score(y, pred)
        ),

        "precision": (
            float(
                precision_score(
                    y, pred, zero_division=0
                )
            )
            if tp + fp
            else None
        ),

        "recall": (
            float(
                recall_score(
                    y, pred, zero_division=0
                )
            )
            if tp + fn
            else None
        ),

        "f1": (
            float(
                f1_score(
                    y, pred, zero_division=0
                )
            )
            if 2 * tp + fp + fn
            else None
        ),

        "tp": int(tp),

        "tn": int(tn),

        "fp": int(fp),

        "fn": int(fn),

        "false_positive_rate": (
            float(fp / (fp + tn))
            if fp + tn
            else None
        ),

        "false_negative_rate": (
            float(fn / (fn + tp))
            if fn + tp
            else None
        )
    }


def main():

    REPORT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    _, metadata = load_model()

    config = default_config()

    rows = []

    for path, label in load_samples():

        result = analyze_eml(
            path.read_bytes(),
            path.name,
            config,
            1,
            max_bytes=2 * 1024 * 1024,
            include_ml=True
        )

        ml = result["ml"]

        hybrid = result["hybrid"]

        if ml["status"] == "unavailable":

            raise RuntimeError(
                "ML unavailable during evaluation"
            )

        ml_prediction = None

        if ml["analyzed_urls"] > 0:

            ml_prediction = int(
                ml["high_risk_urls"] > 0
            )

        eligible_prediction = None

        if ml["eligible_urls"] > 0:

            eligible_prediction = int(
                ml["eligible_high_risk_urls"] > 0
            )

        rows.append({

            "file": path.name,

            "label": (
                1 if label == "phishing" else 0
            ),

            "rule_score": result["score"],

            "rule_verdict": result["verdict"],

            "rules_prediction": int(
                result["verdict"] != "clean"
            ),

            "ml_prediction": ml_prediction,

            "ml_status": ml["status"],

            "ml_max_score": ml["max_risk_score"],

            "ml_analyzed_urls": ml["analyzed_urls"],

            "ml_eligible_urls": ml["eligible_urls"],

            "ml_outside_scope_urls": (
                ml["outside_scope_urls"]
            ),

            "ml_eligible_prediction": (
                eligible_prediction
            ),

            "ml_max_eligible_score": (
                ml["max_eligible_risk_score"]
            ),

            "hybrid_verdict": hybrid["verdict"],

            "hybrid_verdict_prediction": int(
                hybrid["verdict"] != "clean"
            ),

            "hybrid_prediction": int(
                hybrid["review_required"]
            ),

            "disagreement": hybrid["disagreement"],

            "raw_ml_warning": hybrid["raw_ml_warning"],

            "eligible_ml_warning": (
                hybrid["eligible_ml_warning"]
            ),

            "scope_limited": hybrid["ml_scope_limited"],

            "policy_version": hybrid["policy_version"],

            "latency_ms": result["latency_ms"],

            "ml_latency_ms": ml["latency_ms"]
        })

        print(

            f"{path.name}: "

            f"rules={result['verdict']}, "

            f"ML={ml['status']}, "

            f"eligible={ml['eligible_urls']}, "

            f"outside_scope={ml['outside_scope_urls']}, "

            f"hybrid={hybrid['verdict']}, "

            f"review={hybrid['review_required']}",

            flush=True
        )

    if not rows:

        raise RuntimeError(
            "No labelled email samples were found"
        )

    covered = [

        r for r in rows

        if r["ml_prediction"] is not None
    ]

    complete_coverage = [

        r for r in covered

        if r["ml_status"] == "ok"
    ]

    eligible = [

        r for r in rows

        if r["ml_eligible_prediction"] is not None
    ]

    fully_eligible = [

        r for r in eligible

        if r["ml_status"] == "ok"

        and r["ml_outside_scope_urls"] == 0
    ]

    def metrics_for(subset, key):

        return summarize(

            [r["label"] for r in subset],

            [r[key] for r in subset]
        )

    comparison = {

        "rules_all_emails":
            metrics_for(
                rows,
                "rules_prediction"
            ),

        "hybrid_all_emails":
            metrics_for(
                rows,
                "hybrid_prediction"
            ),

        "hybrid_verdict_all_emails":
            metrics_for(
                rows,
                "hybrid_verdict_prediction"
            ),

        "rules_ml_covered":
            metrics_for(
                covered,
                "rules_prediction"
            ),

        "ml_only_covered":
            metrics_for(
                covered,
                "ml_prediction"
            ),

        "hybrid_ml_covered":
            metrics_for(
                covered,
                "hybrid_prediction"
            ),

        "ml_only_complete_coverage":
            metrics_for(
                complete_coverage,
                "ml_prediction"
            ),

        "rules_eligible_subset":
            metrics_for(
                eligible,
                "rules_prediction"
            ),

        "ml_eligible_subset":
            metrics_for(
                eligible,
                "ml_eligible_prediction"
            ),

        "hybrid_eligible_subset":
            metrics_for(
                eligible,
                "hybrid_verdict_prediction"
            ),

        "ml_fully_eligible_subset":
            metrics_for(
                fully_eligible,
                "ml_eligible_prediction"
            )
    }

    new_true_positives = [

        r["file"] for r in rows

        if r["label"] == 1

        and r["rules_prediction"] == 0

        and r["hybrid_prediction"] == 1
    ]

    new_false_positives = [

        r["file"] for r in rows

        if r["label"] == 0

        and r["rules_prediction"] == 0

        and r["hybrid_prediction"] == 1
    ]

    suppressed_raw_warnings = [

        r["file"] for r in rows

        if r["raw_ml_warning"]

        and not r["eligible_ml_warning"]
    ]

    latencies = [
        r["latency_ms"] for r in rows
    ]

    ml_latencies = [
        r["ml_latency_ms"] for r in rows
    ]

    summary = {

        "dataset": "synthetic_email_corpus",

        "policy_version": POLICY_VERSION,

        "model_version": metadata["model_version"],

        "model_threshold": metadata["threshold"],

        "positive_definition": (
            "Flagged for phishing investigation or review"
        ),

        "metric_definitions": {

            "hybrid_all_emails":
                "Cases referred for analyst review",

            "hybrid_verdict_all_emails":
                "Cases classified suspicious or phishing",

            "ml_only_covered":
                "Raw ML classification on scored emails",

            "ml_eligible_subset":
                "ML classification on emails with at least "
                "one URL eligible for automatic escalation"
        },

        "total_emails": len(rows),

        "ml_covered_emails": len(covered),

        "ml_complete_coverage_emails": (
            len(complete_coverage)
        ),

        "ml_abstentions": len(rows) - len(covered),

        "ml_coverage": len(covered) / len(rows),

        "ml_eligible_emails": len(eligible),

        "ml_fully_eligible_emails": len(fully_eligible),

        "ml_eligible_email_coverage": (
            len(eligible) / len(rows)
        ),

        "ml_decision_abstentions": (
            len(rows) - len(eligible)
        ),

        "ml_analyzed_url_count": sum(
            r["ml_analyzed_urls"] for r in rows
        ),

        "ml_eligible_url_count": sum(
            r["ml_eligible_urls"] for r in rows
        ),

        "ml_outside_scope_url_count": sum(
            r["ml_outside_scope_urls"] for r in rows
        ),

        "scope_limited_emails": sum(
            r["scope_limited"] for r in rows
        ),

        "hybrid_review_rate": (
            sum(
                r["hybrid_prediction"]
                for r in rows
            ) / len(rows)
        ),

        "hybrid_verdict_positive_rate": (
            sum(
                r["hybrid_verdict_prediction"]
                for r in rows
            ) / len(rows)
        ),

        "disagreements": sum(
            r["disagreement"] for r in rows
        ),

        "raw_ml_warning_emails": sum(
            r["raw_ml_warning"] for r in rows
        ),

        "eligible_ml_warning_emails": sum(
            r["eligible_ml_warning"] for r in rows
        ),

        "raw_warnings_not_used_for_escalation": (
            suppressed_raw_warnings
        ),

        "new_true_positives": new_true_positives,

        "new_false_positives": new_false_positives,

        "latency": {

            "pipeline_mean_ms": float(
                np.mean(latencies)
            ),

            "pipeline_p95_ms": float(
                np.percentile(latencies, 95)
            ),

            "ml_mean_ms": float(
                np.mean(ml_latencies)
            ),

            "ml_p95_ms": float(
                np.percentile(ml_latencies, 95)
            )
        },

        "comparison": comparison,

        "limitations": [

            "The email corpus is synthetic.",

            "Email labels are not independent labels "
            "for each extracted URL.",

            "Raw model predictions and applicable "
            "predictions are evaluated separately.",

            "Recovery of rule-based performance through "
            "abstention does not establish improved "
            "classifier generalization."
        ]
    }

    pd.DataFrame(rows).to_csv(

        REPORT_DIR / "email_predictions.csv",

        index=False
    )

    (
        REPORT_DIR / "hybrid_evaluation.json"
    ).write_text(

        json.dumps(
            summary,
            indent=2,
            allow_nan=False
        ),

        encoding="utf-8"
    )

    frame = pd.DataFrame([

        {
            "method": name,
            **metrics
        }

        for name, metrics in comparison.items()
    ])

    frame.to_csv(

        REPORT_DIR / "hybrid_comparison.csv",

        index=False
    )

    print("\n" + "=" * 75)

    print("HYBRID EMAIL EVALUATION")

    print("Policy version:", POLICY_VERSION)

    print("=" * 75)

    print(
        frame.round(4).to_string(index=False)
    )

    print(
        "\nRaw ML coverage:",
        len(covered),
        "/",
        len(rows)
    )

    print(
        "Raw ML abstentions:",
        len(rows) - len(covered)
    )

    print(
        "ML automatic-escalation email coverage:",
        len(eligible),
        "/",
        len(rows)
    )

    print(
        "Applicable ML decision abstentions:",
        len(rows) - len(eligible)
    )

    print(
        "Escalation-eligible ML URLs:",
        summary["ml_eligible_url_count"]
    )

    print(
        "URLs excluded from automatic escalation:",
        summary["ml_outside_scope_url_count"]
    )

    print(
        "Total analyzed URLs:",
        summary["ml_analyzed_url_count"]
    )

    print(
        "Raw ML warning emails:",
        summary["raw_ml_warning_emails"]
    )

    print(
        "Escalation-eligible ML warning emails:",
        summary["eligible_ml_warning_emails"]
    )

    print(
        "Raw warnings not used for escalation:",
        len(suppressed_raw_warnings)
    )

    print(
        "Hybrid review rate:",
        summary["hybrid_review_rate"]
    )

    print(
        "New true positives:",
        new_true_positives
    )

    print(
        "New false positives:",
        new_false_positives
    )

    print(
        "Rule/ML signal differences:",
        summary["disagreements"]
    )

    print(
        "Latency:",
        json.dumps(
            summary["latency"],
            indent=2
        )
    )

    print("\nEvaluation reports saved to:", REPORT_DIR)


if __name__ == "__main__":

    main()
